//! 호스트를 IPv4 주소로 해석하는 모듈(DoH 또는 시스템 DNS). 성공은 응답 TTL(30초~5분), 실패는 30초 동안 부정 캐시한다. 같은 호스트의 동시 질의는 한 번만 보낸다. 광고 도메인 차단 목록(`AdBlocklist`)의 호스트 일치 판정도 맡는다.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use rustls::ClientConfig;

use crate::{doh, tls};

/// 응답 TTL을 쓸 때의 최소 캐시 시간(초).
const MIN_TTL: u64 = 30;
/// 응답 TTL을 쓸 때의 최대 캐시 시간(초). TTL을 모르면 이 값을 쓴다.
const MAX_TTL: u64 = 300;
/// 실패 결과(NXDOMAIN 등)를 캐시하는 시간(초).
const NEG_TTL: u64 = 30;

/// 주소를 얻은 방식.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// 호스트가 이미 IPv4 주소 문자열이었다.
    Literal,
    /// 암호화 DNS(DoH)로 얻었다.
    Doh,
    /// 시스템 확인자로 얻었다.
    System,
    /// 캐시에서 얻었다.
    Cache,
}

impl Source {
    /// 로그에 쓰는 이름.
    pub fn label(self) -> &'static str {
        match self {
            Source::Literal => "IP 리터럴",
            Source::Doh => "DoH",
            Source::System => "시스템 DNS",
            Source::Cache => "캐시",
        }
    }
}

/// 호스트를 IPv4 주소 하나로 바꾼다. `use_doh`이면 DoH를 먼저 쓰고, 실패하면 시스템 확인자로 넘어간다.
#[allow(dead_code)]
pub fn resolve(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<Ipv4Addr, String> {
    let doh = live_doh(cfg);
    resolve_with(&doh, host, use_doh, false, logs)
        .and_then(|(ips, src, _)| first(&ips, src))
        .map(|(ip, _)| ip)
}

/// DoH 질의 한 번을 맡는 함수. 질의 바이트와 로그를 받아 응답 바이트를 돌려준다. 실제 값은 `tls::doh_query`이고, 테스트는 가짜를 넣는다.
type DohFn<'a> = dyn Fn(&[u8], &mut Vec<String>) -> Result<Vec<u8>, String> + Sync + 'a;

/// 서버 목록을 `query`로 happy-eyeballs 방식으로 질의하는 DoH 함수를 만든다. 서버별 질의는 `query`가 맡는다.
fn race_doh(
    servers: Vec<Ipv4Addr>,
    query: Arc<doh::ServerQuery>,
    delay: Duration,
) -> impl Fn(&[u8], &mut Vec<String>) -> Result<Vec<u8>, String> + Sync {
    move |q: &[u8], l: &mut Vec<String>| doh::race_servers(&servers, query.clone(), q, delay, l)
}

/// 실제 서버별 DoH 질의. 연결 풀과 keep-alive는 `tls::doh_query_at`이 그대로 쓴다.
fn live_server_query(cfg: &Arc<ClientConfig>) -> Arc<doh::ServerQuery> {
    let cfg = cfg.clone();
    Arc::new(move |ip: Ipv4Addr, q: &[u8], l: &mut Vec<String>| -> Result<Vec<u8>, String> {
        tls::doh_query_at(&cfg, ip, q, l)
    })
}

/// 실제 DoH 질의 함수. `tls::DOH_SERVERS`(1.1.1.1, 1.0.0.1, 8.8.8.8)에 `doh::HAPPY_DELAY` 간격으로 경쟁 질의한다.
fn live_doh(cfg: &Arc<ClientConfig>) -> impl Fn(&[u8], &mut Vec<String>) -> Result<Vec<u8>, String> + Sync {
    race_doh(tls::DOH_SERVERS.to_vec(), live_server_query(cfg), doh::HAPPY_DELAY)
}

/// 해석 결과: 주소 목록, 출처, DoH 응답의 최소 TTL(초, 모르면 None).
type Resolved = (Vec<IpAddr>, Source, Option<u32>);

/// 호스트의 주소를 얻는다. 목록은 IPv4가 먼저, IPv6가 뒤다. `use_doh`이면 DoH로 A를 묻고, `want_v6`이면 AAAA도 묻는다.
/// DoH에서 주소를 얻지 못하면 시스템 확인자로 넘어간다. `want_v6`가 false이면 시스템 결과도 IPv4만 쓴다.
/// 해석 과정의 로그는 `logs`에 쌓는다.
fn resolve_with(
    doh: &DohFn<'_>,
    host: &str,
    use_doh: bool,
    want_v6: bool,
    logs: &mut Vec<String>,
) -> Result<Resolved, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        logs.push("주소가 이미 IP입니다".into());
        return Ok((vec![IpAddr::V4(ip)], Source::Literal, None));
    }
    let mut doh_err = None;
    if use_doh {
        let started = Instant::now();
        let mut addrs: Vec<IpAddr> = Vec::new();
        let mut ttl = None;
        // A와 AAAA를 동시에 묻는다. 순서대로 물으면 새 호스트마다 두 번의 DoH 왕복을 기다려 첫 연결이 늦어진다.
        let mut v6_logs: Vec<String> = Vec::new();
        let (a_res, v6_res) = if want_v6 {
            std::thread::scope(|scope| {
                let v6_handle = scope.spawn(|| doh_lookup(doh, host, doh::TYPE_AAAA, &mut v6_logs));
                let a_res = doh_lookup(doh, host, doh::TYPE_A, logs);
                let v6_res = v6_handle.join().unwrap_or_else(|_| {
                    Err("DoH AAAA 질의 스레드가 비정상 종료했습니다".to_string())
                });
                (a_res, Some(v6_res))
            })
        } else {
            (doh_lookup(doh, host, doh::TYPE_A, logs), None)
        };
        match a_res {
            Ok((list, t)) if !list.is_empty() => {
                addrs.extend(list);
                ttl = t;
            }
            Ok(_) => {
                logs.push("DoH 응답에 A 레코드가 없습니다".into());
                doh_err = Some("DoH 응답에 A 레코드가 없습니다".to_string());
            }
            Err(e) => {
                logs.push(format!("DoH 실패: {e}"));
                doh_err = Some(e);
            }
        }
        logs.extend(v6_logs);
        // AAAA 실패는 IPv4 결과를 지우지 않는다.
        if let Some(v6_res) = v6_res {
            match v6_res {
                Ok((list, t)) => {
                    addrs.extend(list);
                    ttl = min_opt(ttl, t);
                }
                Err(e) => logs.push(format!("DoH AAAA 실패, IPv4 결과만 씁니다: {e}")),
            }
        }
        if !addrs.is_empty() {
            logs.push(format!("DoH 응답: {}개 주소, {}ms", addrs.len(), started.elapsed().as_millis()));
            return Ok((addrs, Source::Doh, ttl));
        }
    } else {
        logs.push("암호화 DNS가 꺼져 있어 시스템 확인자를 사용합니다".into());
    }
    // 시스템 확인자로 대신 해석한다. 중복은 첫 등장 순서를 지키며 빼고, IPv4를 앞에 둔다.
    let mut addrs: Vec<IpAddr> = Vec::new();
    let system = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("시스템 DNS 확인 실패: {e}"))?;
    for a in system {
        let ip = a.ip();
        if (want_v6 || ip.is_ipv4()) && !addrs.contains(&ip) {
            addrs.push(ip);
        }
    }
    addrs.sort_by_key(|ip| ip.is_ipv6());
    if addrs.is_empty() {
        return Err(doh_err.unwrap_or_else(|| "주소를 찾지 못했습니다".to_string()));
    }
    logs.push(format!("시스템 확인자 결과: {}개 주소", addrs.len()));
    Ok((addrs, Source::System, None))
}

/// DoH로 `rtype` 질의 하나를 보내 주소 목록과 응답의 최소 TTL을 돌려준다. 그 타입의 레코드가 없으면 빈 목록이다.
fn doh_lookup(
    doh: &DohFn<'_>,
    host: &str,
    rtype: u16,
    logs: &mut Vec<String>,
) -> Result<(Vec<IpAddr>, Option<u32>), String> {
    let id = next_id();
    let q = doh::build_query_type(id, host, rtype);
    let resp = doh(&q, logs)?;
    let list = doh::parse_records(&resp, id, rtype)?;
    Ok((list, min_ttl_of(&resp, rtype)))
}

/// 두 TTL 중 작은 값을 고른다. 한쪽이 없으면 다른 쪽을 쓴다.
fn min_opt(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// 목록에서 첫 IPv4 주소를 골라 단일 주소 결과로 바꾼다. IPv4가 없으면 Err다.
fn first(ips: &[IpAddr], src: Source) -> Result<(Ipv4Addr, Source), String> {
    ips.iter()
        .find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .map(|ip| (ip, src))
        .ok_or_else(|| "주소를 찾지 못했습니다".to_string())
}

/// 해석 결과. 성공이면 주소 목록과 출처, 실패면 오류 문자열이다.
type Outcome = Result<(Vec<IpAddr>, Source), String>;

/// 같은 호스트를 동시에 묻는 요청들이 결과를 기다리는 자리.
#[derive(Default)]
struct Slot {
    outcome: Mutex<Option<Outcome>>,
    ready: Condvar,
}

impl Slot {
    fn set(&self, outcome: Outcome) {
        *self.outcome.lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
        self.ready.notify_all();
    }

    fn wait(&self) -> Outcome {
        let mut guard = self.outcome.lock().unwrap_or_else(|e| e.into_inner());
        while guard.is_none() {
            guard = self.ready.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.clone().unwrap_or_else(|| Err("해석 결과가 없습니다".to_string()))
    }
}

/// 캐시 항목.
enum Entry {
    /// 해석 중이다. 같은 키의 요청은 `Slot`에서 결과를 기다린다.
    Pending(Arc<Slot>),
    /// 해석이 끝났다. `until`까지 쓴다. 실패도 짧게 저장한다(부정 캐시).
    Done { outcome: Outcome, until: Instant },
}

/// (호스트 소문자, DoH 사용 여부, IPv6 요청 여부)를 키로 하는 해석 캐시. 같은 키의 동시 질의는 한 번만 해석한다.
/// 적중과 미스를 세어 `cache_stats`로 보인다.
#[derive(Default)]
struct DnsCache {
    map: Mutex<HashMap<(String, bool, bool), Entry>>,
    /// 질의 없이 결과를 얻은 횟수. 저장된 결과를 쓰거나 진행 중인 질의를 기다린 경우다.
    hits: AtomicU64,
    /// 새로 질의를 시작한 횟수.
    misses: AtomicU64,
}

impl DnsCache {
    /// 캐시에 있으면 그 결과를 돌려준다. 없으면 `resolve`로 해석해 결과를 저장한다.
    fn get_or_resolve<F>(&self, key: (String, bool, bool), logs: &mut Vec<String>, resolve: F) -> Outcome
    where
        F: FnOnce(&mut Vec<String>) -> Result<Resolved, String>,
    {
        let slot = {
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            map.retain(|_, e| !matches!(e, Entry::Done { until, .. } if *until <= now));
            match map.get(&key) {
                Some(Entry::Done { outcome, .. }) => {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    logs.push(format!("캐시에서 {} 결과 사용", key.0));
                    return outcome.clone().map(|(ips, _)| (ips, Source::Cache));
                }
                Some(Entry::Pending(slot)) => {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    let slot = slot.clone();
                    drop(map);
                    logs.push(format!("{} 질의가 진행 중이라 결과를 기다림", key.0));
                    return slot.wait().map(|(ips, _)| (ips, Source::Cache));
                }
                None => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    let slot = Arc::new(Slot::default());
                    map.insert(key.clone(), Entry::Pending(slot.clone()));
                    slot
                }
            }
        };
        // 네트워크 해석 중에는 잠금을 풀어 둔다.
        let (outcome, secs) = match resolve(logs) {
            Ok((ips, src, ttl)) => (Ok((ips, src)), cache_secs(ttl)),
            Err(e) => (Err(e), NEG_TTL),
        };
        logs.push(format!("결과를 {secs}초 캐시"));
        let until = Instant::now() + Duration::from_secs(secs);
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, Entry::Done { outcome: outcome.clone(), until });
        slot.set(outcome.clone());
        outcome
    }

    /// (적중, 미스, 만료되지 않은 항목 수). 만료된 항목은 세기 전에 지운다. 해석 중인 항목도 항목 수에 든다.
    fn stats(&self) -> (u64, u64, usize) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, e| !matches!(e, Entry::Done { until, .. } if *until <= now));
        (self.hits.load(Ordering::Relaxed), self.misses.load(Ordering::Relaxed), map.len())
    }
}

/// 성공 결과를 캐시할 시간(초). 응답 TTL을 최소 30초, 최대 5분 안에서 쓰고, TTL이 없으면 5분이다.
fn cache_secs(ttl: Option<u32>) -> u64 {
    ttl.map_or(MAX_TTL, u64::from).clamp(MIN_TTL, MAX_TTL)
}

static CACHE: OnceLock<DnsCache> = OnceLock::new();

/// 캐시를 거쳐 해석한다. IP 리터럴은 캐시하지 않는다. 키는 호스트 소문자, DoH 사용 여부, IPv6 요청 여부다.
fn lookup_cached(
    cache: &DnsCache,
    doh: &DohFn<'_>,
    host: &str,
    use_doh: bool,
    want_v6: bool,
    logs: &mut Vec<String>,
) -> Outcome {
    if host.parse::<Ipv4Addr>().is_ok() {
        return resolve_with(doh, host, use_doh, want_v6, logs).map(|(ips, src, _)| (ips, src));
    }
    let key = (host.to_ascii_lowercase(), use_doh, want_v6);
    cache.get_or_resolve(key, logs, |logs| resolve_with(doh, host, use_doh, want_v6, logs))
}

/// 주소 목록에서 IPv4만 골라 순서대로 낸다.
fn ipv4_only(ips: &[IpAddr]) -> Vec<Ipv4Addr> {
    ips.iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .collect()
}

/// `resolve_all`에 캐시를 더한 것. 성공은 응답 TTL 기준으로, 실패는 30초 동안 저장하고 `Source::Cache`로 돌려준다.
/// 같은 호스트를 동시에 묻는 요청은 한 번만 보내고 결과를 나눈다. IP 리터럴은 캐시하지 않는다.
/// IPv4 주소만 돌려주고 AAAA는 묻지 않는다. IPv6까지 필요하면 `resolve_addrs_cached`를 쓴다.
#[allow(dead_code)]
pub fn resolve_all_cached(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<(Vec<Ipv4Addr>, Source), String> {
    let doh = live_doh(cfg);
    lookup_cached(CACHE.get_or_init(DnsCache::default), &doh, host, use_doh, false, logs)
        .map(|(ips, src)| (ipv4_only(&ips), src))
}

/// `resolve_all_cached`와 같은 캐시를 쓰되, DoH이면 AAAA도 묻고 IPv4 주소를 앞에, IPv6 주소를 뒤에 둔 목록을 돌려준다.
/// 두 종류 요청은 캐시 항목을 따로 쓴다. 기존 호출자는 IPv4만 받으므로 `resolve_all_cached`의 시그니처는 그대로 둔다.
pub fn resolve_addrs_cached(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<(Vec<IpAddr>, Source), String> {
    let doh = live_doh(cfg);
    lookup_cached(CACHE.get_or_init(DnsCache::default), &doh, host, use_doh, true, logs)
}

/// `resolve_all_cached`의 첫 주소만 돌려준다.
#[allow(dead_code)]
pub fn resolve_cached(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<(Ipv4Addr, Source), String> {
    resolve_all_cached(cfg, host, use_doh, logs).and_then(|(ips, src)| {
        ips.first()
            .map(|ip| (*ip, src))
            .ok_or_else(|| "주소를 찾지 못했습니다".to_string())
    })
}

/// 주소 캐시의 (적중, 미스, 항목 수)를 돌려준다. 적중은 질의 없이 결과를 얻은 횟수, 미스는 새로 질의를 시작한 횟수다.
/// 항목 수는 만료되지 않은 항목이다. 프로세스 시작 뒤 누적이고, 캐시를 아직 쓰지 않았으면 (0, 0, 0)이다.
#[allow(dead_code)]
pub fn cache_stats() -> (u64, u64, usize) {
    CACHE.get().map_or((0, 0, 0), DnsCache::stats)
}

/// DNS 응답 답변 섹션에서 `want` 타입(A 또는 AAAA) 레코드의 TTL 중 가장 작은 값(초)을 돌려준다. 그 레코드가 없으면 None이다.
/// 답변이 잘렸으면 거기까지 읽은 값 중 최소를 돌려준다. `doh::parse_records`와 같은 순서로 읽되 TTL만 본다.
fn min_ttl_of(buf: &[u8], want: u16) -> Option<u32> {
    if buf.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        p = skip_name(buf, p)? + 4;
    }
    let want_len = if want == doh::TYPE_AAAA { 16 } else { 4 };
    let mut min: Option<u32> = None;
    for _ in 0..an {
        let Some(next) = skip_name(buf, p) else {
            break;
        };
        p = next;
        if p + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let ttl = u32::from_be_bytes([buf[p + 4], buf[p + 5], buf[p + 6], buf[p + 7]]);
        let rdlen = u16::from_be_bytes([buf[p + 8], buf[p + 9]]) as usize;
        p += 10;
        if p + rdlen > buf.len() {
            break;
        }
        if rtype == want && rdlen == want_len {
            min = Some(min.map_or(ttl, |m| m.min(ttl)));
        }
        p += rdlen;
    }
    min
}

/// 이름을 건너뛰고 다음 위치를 돌려준다. 압축 포인터는 2바이트다.
fn skip_name(buf: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let b = *buf.get(p)?;
        if b & 0xC0 == 0xC0 {
            return Some(p + 2);
        }
        if b == 0 {
            return Some(p + 1);
        }
        p += 1 + b as usize;
    }
}

/// DNS 질의 id를 현재 시각의 하위 비트로 만든다.
fn next_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1);
    (n & 0xffff) as u16 | 1
}

/// 광고·팝업 네트워크 도메인 기본 목록. 공개 필터 목록(EasyList)에 흔히 든 것만 넣었고, 성인 사이트 도메인은 넣지 않았다.
pub const DEFAULT_AD_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googletagservices.com",
    "adnxs.com",
    "taboola.com",
    "outbrain.com",
    "adsrvr.org",
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "adsterra.com",
    "revcontent.com",
    "mgid.com",
    "zedo.com",
    "adform.net",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "casalemedia.com",
    "media.net",
    "smartadserver.com",
    "adcolony.com",
    "moatads.com",
    "amazon-adsystem.com",
    "2mdn.net",
    "adsafeprotected.com",
    "bidswitch.net",
    "yieldmo.com",
    "sharethrough.com",
    "teads.tv",
    "adroll.com",
    "admob.com",
    "onclickads.net",
    // 0.11.3 보강: 공개 필터 목록(EasyList)에 있는 팝업·레이어 광고 네트워크 서버 도메인 20개(합계 53개).
    // 성인 사이트 자체 도메인은 넣지 않았다.
    // 팝업·팝언더
    "magsrv.com",
    "popmyads.com",
    "clickadu.com",
    "hilltopads.net",
    "adcash.com",
    "ad-maven.com",
    "adsupply.com",
    "clickaine.com",
    "realsrv.com",
    "exdynsrv.com",
    "exoclick.com",
    "tsyndicate.com",
    // 레이어·네이티브·푸시·디스플레이
    "adskeeper.com",
    "pushnami.com",
    "bidvertiser.com",
    "zemanta.com",
    "adyoulike.com",
    "ligatus.com",
    "adtechus.com",
    "lijit.com",
];

/// 사용자 차단 목록을 다시 확인하는 간격.
const BLOCKLIST_RELOAD: Duration = Duration::from_secs(60);

/// 광고 차단 목록. 기본 목록과 사용자 파일을 따로 두고 호스트 이름을 거른다.
/// 판정할 때마다 마지막 확인 뒤 60초가 지났는지 보고, 지났으면 파일 수정 시각이 바뀌었을 때만 다시 읽는다.
pub struct AdBlocklist {
    path: Option<PathBuf>,
    state: Mutex<BlockState>,
}

struct BlockState {
    /// 앱에 들어 있는 내장 광고 목록 규칙. 호스트 전체 또는 그 상위 도메인과 비교한다.
    default_rules: HashSet<String>,
    /// 사용자 파일(`blocklist.txt`)에서 읽은 규칙. 내장 목록과 따로 두어 항상 적용한다.
    user_rules: HashSet<String>,
    /// 사용자 파일에서 읽은 규칙 수(로그용).
    user_count: usize,
    /// 마지막으로 읽었을 때의 파일 수정 시각. 파일이 없었으면 None이다.
    mtime: Option<SystemTime>,
    /// 마지막으로 수정 시각을 확인한 때.
    checked: Instant,
}

impl AdBlocklist {
    /// `path`의 사용자 목록과 기본 목록을 읽어 만든다. `path`가 None이거나 파일이 없으면 기본 목록만 쓴다.
    pub fn new(path: Option<PathBuf>, now: Instant) -> Self {
        let state = load(path.as_deref(), now);
        Self {
            path,
            state: Mutex::new(state),
        }
    }

    /// 로그에 쓰는 요약. 기본 규칙 수와 사용자 규칙 수다.
    pub fn describe(&self) -> String {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        format!("기본 {}개, 사용자 {}개", DEFAULT_AD_DOMAINS.len(), state.user_count)
    }

    /// 호스트가 내장 목록이나 사용자 목록에 일치하면 true다. `now`로 마지막 확인 뒤 60초가 지났는지 본다.
    #[allow(dead_code)]
    pub fn is_blocked(&self, host: &str, now: Instant) -> bool {
        self.is_blocked_with(host, now, true)
    }

    /// 호스트가 차단 목록에 일치하는지 본다. 사용자 규칙은 항상 보고, 내장 목록 규칙은 `builtin`이 true일 때만 본다.
    /// `now`로 마지막 확인 뒤 60초가 지났는지 보고, 지났으면 파일 수정 시각이 바뀌었을 때만 다시 읽는다.
    pub fn is_blocked_with(&self, host: &str, now: Instant, builtin: bool) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if now.saturating_duration_since(state.checked) >= BLOCKLIST_RELOAD {
            state.checked = now;
            if let Some(path) = &self.path {
                if file_mtime(path) != state.mtime {
                    *state = load(Some(path), now);
                }
            }
        }
        matches_rules(&state.user_rules, host) || (builtin && matches_rules(&state.default_rules, host))
    }

    /// 사용자 파일을 지금 다시 읽는다. 수정 시각과 60초 간격을 기다리지 않고 바로 적용할 때 쓴다.
    pub fn reload(&self, now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *state = load(self.path.as_deref(), now);
    }
}

/// 파일을 읽어 기본 목록과 합친 상태를 만든다. 파일이 없거나 읽지 못하면 사용자 규칙은 비어 있다.
fn load(path: Option<&Path>, now: Instant) -> BlockState {
    let (user, mtime) = match path {
        Some(p) => (
            fs::read(p).map(|b| parse_rules(&decode_text(&b))).unwrap_or_default(),
            file_mtime(p),
        ),
        None => (Vec::new(), None),
    };
    let user_count = user.len();
    let default_rules: HashSet<String> = DEFAULT_AD_DOMAINS.iter().map(|d| d.to_string()).collect();
    let user_rules: HashSet<String> = user.into_iter().collect();
    BlockState {
        default_rules,
        user_rules,
        user_count,
        mtime,
        checked: now,
    }
}

/// 파일 수정 시각. 파일이 없거나 읽을 수 없으면 None이다.
fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// 파일 바이트를 텍스트로 해독한다. UTF-8 BOM(EF BB BF), UTF-16 LE BOM(FF FE), UTF-16 BE BOM(FE FF)을 판별하고,
/// BOM이 없으면 UTF-8로 보고 잘못된 바이트는 대체 문자로 바꾼다. 사용자 차단 목록 읽기와 추가가 같은 규칙을 쓰게 한 곳에 둔다.
pub fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// 사용자 목록 텍스트를 규칙으로 바꾼다. 한 줄에 규칙 하나이고, `#` 뒤는 주석이다.
/// 앞뒤의 `.`은 떼고 소문자로 맞춘다. 가운데 공백이 남는 줄은 버린다.
pub fn parse_rules(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let rule = line.split('#').next().unwrap_or("").trim();
            let rule = rule.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
            (!rule.is_empty() && !rule.contains(char::is_whitespace)).then_some(rule)
        })
        .collect()
}

/// 호스트가 규칙과 같거나 규칙의 하위 도메인이면 true다. `a.example.com`은 `example.com`에 일치하고 `badexample.com`은 일치하지 않는다.
fn matches_rules(rules: &HashSet<String>, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let mut rest = host.as_str();
    loop {
        if rules.contains(rest) {
            return true;
        }
        match rest.split_once('.') {
            Some((_, parent)) => rest = parent,
            None => return false,
        }
    }
}

/// 사용자 차단 목록 경로(`%APPDATA%\SNI Browser\blocklist.txt`). `APPDATA`가 없으면 None이다.
pub fn user_blocklist_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|appdata| blocklist_path_in(Path::new(&appdata)))
}

/// `appdata` 아래의 차단 목록 경로. 테스트가 임시 폴더로 바꿔 볼 수 있게 따로 뺐다.
fn blocklist_path_in(appdata: &Path) -> PathBuf {
    appdata.join("SNI Browser").join("blocklist.txt")
}

/// 등록 도메인으로 묶을 때 쓰는 흔한 2단계 접미사. 이 접미사 아래에서는 라벨 세 개를 남긴다.
const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr", "co.uk", "com.au", "co.jp", "com.cn", "com.tw", "com.hk", "com.br", "co.nz",
];

/// 호스트의 등록 도메인을 돌려준다. 마지막 두 라벨을 쓰고, `co.kr`처럼 흔한 2단계 접미사 아래이면 세 라벨을 쓴다.
/// 소문자로 맞추고 끝 점을 뗀다. 라벨이 두 개 이하이거나 IP 주소이면 그대로 돌려준다. 공개 접미사 전체 목록을 쓰지 않는 간단한 규칙이다.
#[allow(dead_code)]
pub fn registrable_domain(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<IpAddr>().is_ok() {
        return host;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host;
    }
    let keep = if TWO_LEVEL_SUFFIXES.contains(&labels[n - 2..].join(".").as_str()) { 3 } else { 2 };
    labels[n - keep..].join(".")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn key(host: &str) -> (String, bool, bool) {
        (host.to_string(), true, false)
    }

    /// 답변만 있는 DNS 응답을 만든다. 질의 이름은 build_query 결과를 쓰고, 답변 이름은 압축 포인터다.
    fn response(answers: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]); // id, 응답, RD, RA
        m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        m.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        m.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        m.extend_from_slice(&doh::build_query(0x1234, "www.youtube.com")[12..]);
        for (rtype, ttl, rdata) in answers {
            m.extend_from_slice(&[0xC0, 0x0C]);
            m.extend_from_slice(&rtype.to_be_bytes());
            m.extend_from_slice(&[0, 1]); // CLASS IN
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            m.extend_from_slice(rdata);
        }
        m
    }

    #[test]
    fn min_ttl_takes_smallest_a_record_ttl() {
        let cname = vec![4, b'e', b'd', b'g', b'e', 0xC0, 0x0C];
        let msg = response(&[(5, 10, cname), (1, 120, vec![1, 2, 3, 4]), (1, 60, vec![5, 6, 7, 8]), (28, 1, vec![0; 16])]);
        assert_eq!(min_ttl_of(&msg, doh::TYPE_A), Some(60));
    }

    #[test]
    fn min_ttl_is_none_without_a_record_or_on_short_input() {
        let msg = response(&[(28, 30, vec![0; 16])]);
        assert_eq!(min_ttl_of(&msg, doh::TYPE_A), None);
        assert_eq!(min_ttl_of(&[0u8; 5], doh::TYPE_A), None);
    }

    #[test]
    fn min_ttl_keeps_value_read_before_truncation() {
        let msg = response(&[(1, 90, vec![1, 2, 3, 4]), (1, 40, vec![5, 6, 7, 8])]);
        assert_eq!(min_ttl_of(&msg[..msg.len() - 1], doh::TYPE_A), Some(90));
    }

    #[test]
    fn min_ttl_of_aaaa_reads_only_aaaa_records() {
        let msg = response(&[(28, 50, vec![0; 16]), (28, 20, vec![1; 16]), (1, 5, vec![1, 2, 3, 4])]);
        assert_eq!(min_ttl_of(&msg, doh::TYPE_AAAA), Some(20));
        assert_eq!(min_ttl_of(&msg, doh::TYPE_A), Some(5));
    }

    #[test]
    fn cache_seconds_are_clamped_between_30s_and_5min() {
        assert_eq!(cache_secs(Some(5)), 30);
        assert_eq!(cache_secs(Some(120)), 120);
        assert_eq!(cache_secs(Some(86_400)), 300);
        assert_eq!(cache_secs(None), 300);
    }

    #[test]
    fn failure_is_cached_as_negative_entry() {
        let cache = DnsCache::default();
        let calls = AtomicUsize::new(0);
        let mut logs = Vec::new();
        for _ in 0..2 {
            let r = cache.get_or_resolve(key("nx.example"), &mut logs, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("DNS 오류 코드 3".to_string())
            });
            assert_eq!(r.unwrap_err(), "DNS 오류 코드 3");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn success_is_cached_and_second_answer_comes_from_cache() {
        let cache = DnsCache::default();
        let calls = AtomicUsize::new(0);
        let mut logs = Vec::new();
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let first_result = cache.get_or_resolve(key("example.com"), &mut logs, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok((vec![ip], Source::Doh, Some(100)))
        });
        assert_eq!(first_result.unwrap(), (vec![ip], Source::Doh));
        let second = cache.get_or_resolve(key("example.com"), &mut logs, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok((vec![], Source::System, None))
        });
        assert_eq!(second.unwrap(), (vec![ip], Source::Cache));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn concurrent_queries_for_one_host_resolve_once() {
        let cache = DnsCache::default();
        let calls = AtomicUsize::new(0);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        let mut logs = Vec::new();
                        cache.get_or_resolve(key("slow.example"), &mut logs, |_| {
                            calls.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(100));
                            Ok((vec![ip], Source::Doh, Some(60)))
                        })
                    })
                })
                .collect();
            for h in handles {
                assert_eq!(h.join().unwrap().unwrap().0, vec![ip]);
            }
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // 8개 요청 중 하나만 질의를 시작했고, 나머지는 진행 중 결과를 기다리거나 저장된 결과를 썼다.
        assert_eq!(cache.stats(), (7, 1, 1));
    }

    /// 실제 DoH 응답이 캐시되고 두 번째 질의는 캐시에서 나오는지 본다. `cargo test -- --ignored`로 실행한다.
    #[test]
    #[ignore]
    fn real_doh_result_is_cached_with_ttl() {
        let _guard = tls::DOH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = tls::build_config();
        let mut logs = Vec::new();
        let (ips, src) = resolve_all_cached(&cfg, "www.youtube.com", true, &mut logs).unwrap();
        assert_eq!(src, Source::Doh, "{logs:?}");
        let secs: u64 = logs
            .iter()
            .find_map(|l| l.strip_prefix("결과를 ")?.strip_suffix("초 캐시")?.parse().ok())
            .unwrap_or_else(|| panic!("캐시 로그가 없습니다: {logs:?}"));
        assert!((MIN_TTL..=MAX_TTL).contains(&secs), "{secs}초");
        let mut logs2 = Vec::new();
        let (ips2, src2) = resolve_all_cached(&cfg, "WWW.YouTube.com", true, &mut logs2).unwrap();
        assert_eq!((ips2, src2), (ips, Source::Cache), "{logs2:?}");
        println!("www.youtube.com: 캐시 {secs}초, 두 번째 질의 로그 {logs2:?}");
    }

    #[test]
    fn ip_literal_skips_cache_and_network() {
        let cfg = tls::build_config();
        let mut logs = Vec::new();
        let (ips, src) = resolve_all_cached(&cfg, "10.1.2.3", true, &mut logs).unwrap();
        assert_eq!((ips, src), (vec![Ipv4Addr::new(10, 1, 2, 3)], Source::Literal));
    }

    #[test]
    fn ad_rule_matches_exact_host_and_subdomains_only() {
        let rules: HashSet<String> = ["example.com".to_string()].into();
        assert!(matches_rules(&rules, "example.com"));
        assert!(matches_rules(&rules, "a.b.example.com"));
        assert!(matches_rules(&rules, "EXAMPLE.com."));
        assert!(!matches_rules(&rules, "badexample.com"));
        assert!(!matches_rules(&rules, "example.com.evil.net"));
        assert!(!matches_rules(&rules, "com"));
    }

    #[test]
    fn default_list_blocks_ad_hosts_but_not_video_hosts() {
        assert_eq!(DEFAULT_AD_DOMAINS.len(), 53);
        let now = Instant::now();
        let list = AdBlocklist::new(None, now);
        assert!(list.is_blocked("ad.doubleclick.net", now));
        assert!(list.is_blocked("pagead2.googlesyndication.com", now));
        assert!(!list.is_blocked("www.youtube.com", now));
        assert!(!list.is_blocked("rr3---sn-abc.googlevideo.com", now));
    }

    /// 0.11.3에 보강한 광고 네트워크 도메인은 하위 도메인까지 막고, 내장 목록을 끄면 적용하지 않는다.
    #[test]
    fn new_ad_network_domains_block_subdomains_only_when_builtin_enabled() {
        let now = Instant::now();
        let list = AdBlocklist::new(None, now);
        assert!(DEFAULT_AD_DOMAINS.contains(&"magsrv.com"));
        // 하위 도메인과 대소문자·끝 점은 정규화해 막는다.
        assert!(list.is_blocked("a.magsrv.com", now));
        assert!(list.is_blocked("A.MAGSRV.COM.", now));
        assert!(list.is_blocked("cdn.popmyads.com", now));
        assert!(list.is_blocked("delivery.exoclick.com", now));
        assert!(list.is_blocked("static.adskeeper.com", now));
        // 이름이 비슷한 다른 도메인은 막지 않는다.
        assert!(!list.is_blocked("notmagsrv.com", now));
        assert!(!list.is_blocked("magsrv.com.example.org", now));
        // 내장 목록은 "광고 도메인 차단"이 꺼지면(builtin=false) 적용하지 않는다.
        assert!(!list.is_blocked_with("a.magsrv.com", now, false));
        assert!(!list.is_blocked_with("magsrv.com", now, false));
        assert!(list.is_blocked_with("a.magsrv.com", now, true));
        // 기본 목록은 소문자·중복 없음·앞 점 없음이어야 한다.
        let unique: HashSet<&str> = DEFAULT_AD_DOMAINS.iter().copied().collect();
        assert_eq!(unique.len(), DEFAULT_AD_DOMAINS.len());
        for d in DEFAULT_AD_DOMAINS {
            assert_eq!(*d, d.to_ascii_lowercase().as_str());
            assert!(!d.is_empty() && !d.starts_with('.'));
        }
    }

    #[test]
    fn parse_rules_skips_blank_lines_comments_and_spaced_lines() {
        let text = "# 헤더 주석\n\nads.example.org  # 줄 끝 주석\n  .Track.Example.NET.\r\nbad host\n#만 주석\n";
        assert_eq!(parse_rules(text), vec!["ads.example.org", "track.example.net"]);
    }

    #[test]
    fn user_blocklist_path_is_under_appdata() {
        assert_eq!(
            blocklist_path_in(Path::new(r"C:\tmp\appdata")),
            Path::new(r"C:\tmp\appdata\SNI Browser\blocklist.txt")
        );
    }

    /// 시작 때 파일을 읽고, 60초가 지나고 수정 시각이 바뀐 뒤에만 다시 읽는지, 파일이 사라지면 사용자 규칙을 뺐는지 본다.
    #[test]
    fn user_file_is_read_at_start_and_reloaded_after_60s_when_mtime_changes() {
        let dir = std::env::temp_dir().join(format!("sni-blocklist-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocklist.txt");
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        fs::write(&path, "first.example.org\n").unwrap();
        fs::File::options().write(true).open(&path).unwrap().set_modified(t1).unwrap();

        let t0 = Instant::now();
        let list = AdBlocklist::new(Some(path.clone()), t0);
        assert!(list.is_blocked("first.example.org", t0));
        assert_eq!(list.describe(), format!("기본 {}개, 사용자 1개", DEFAULT_AD_DOMAINS.len()));

        // 내용과 수정 시각을 바꾸되, 30초 뒤에는 아직 다시 읽지 않는다.
        fs::write(&path, "second.example.org\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(t1 + Duration::from_secs(10))
            .unwrap();
        assert!(list.is_blocked("first.example.org", t0 + Duration::from_secs(30)));
        assert!(!list.is_blocked("second.example.org", t0 + Duration::from_secs(30)));

        // 61초 뒤에는 수정 시각이 바뀌었으므로 다시 읽는다.
        assert!(!list.is_blocked("first.example.org", t0 + Duration::from_secs(61)));
        assert!(list.is_blocked("second.example.org", t0 + Duration::from_secs(61)));

        // 파일을 지우면 122초 뒤 사용자 규칙이 빠진다.
        fs::remove_file(&path).unwrap();
        assert!(!list.is_blocked("second.example.org", t0 + Duration::from_secs(122)));
        assert!(list.is_blocked("ad.doubleclick.net", t0 + Duration::from_secs(122)));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// 사용자 규칙은 내장 목록을 끄고 판정해도 항상 막고, 내장 규칙은 켰을 때만 막는다.
    #[test]
    fn user_rules_apply_even_when_builtin_list_is_off() {
        let dir = std::env::temp_dir().join(format!("sni-blocklist-builtin-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocklist.txt");
        fs::write(&path, "myblock.example.org\n").unwrap();
        let now = Instant::now();
        let list = AdBlocklist::new(Some(path.clone()), now);
        // 내장 목록을 끄면 내장 규칙은 통과하고 사용자 규칙만 막는다.
        assert!(!list.is_blocked_with("ad.doubleclick.net", now, false));
        assert!(!list.is_blocked_with("www.youtube.com", now, false));
        assert!(list.is_blocked_with("myblock.example.org", now, false));
        assert!(list.is_blocked_with("sub.myblock.example.org", now, false));
        // 내장 목록을 켜면 둘 다 막는다.
        assert!(list.is_blocked_with("ad.doubleclick.net", now, true));
        assert!(list.is_blocked_with("myblock.example.org", now, true));
        // 기존 is_blocked는 내장 목록을 켠 것과 같다.
        assert!(list.is_blocked("ad.doubleclick.net", now));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// 등록 도메인 계산 표. 라벨 두 개 이하, IP, 2단계 접미사 아래의 세 라벨을 확인한다.
    #[test]
    fn registrable_domain_keeps_two_labels_and_three_under_two_level_suffix() {
        let table = [
            ("www.youtube.com", "youtube.com"),
            ("youtube.com", "youtube.com"),
            ("a.b.c.example.com", "example.com"),
            ("ad.doubleclick.net.", "doubleclick.net"),
            ("WWW.Example.CO.KR.", "example.co.kr"),
            ("example.co.kr", "example.co.kr"),
            ("news.example.or.kr", "example.or.kr"),
            ("co.kr", "co.kr"),
            ("news.bbc.co.uk", "bbc.co.uk"),
            ("shop.example.com.au", "example.com.au"),
            ("localhost", "localhost"),
            ("", ""),
            ("192.168.0.1", "192.168.0.1"),
            ("[2001:db8::1]", "[2001:db8::1]"),
        ];
        for (host, want) in table {
            assert_eq!(registrable_domain(host), want, "{host}");
        }
    }

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn ip6() -> Ipv6Addr {
        "2001:db8::1".parse().unwrap()
    }

    /// 질의 섹션을 그대로 따르고 답변을 채운 가짜 DoH 응답을 만든다. id는 질의의 id를 쓴다.
    fn reply(query: &[u8], answers: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&query[0..2]); // id
        m.extend_from_slice(&[0x81, 0x80]); // 응답, RD, RA
        m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        m.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        m.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        m.extend_from_slice(&query[12..]); // 질의 섹션
        for (rtype, ttl, rdata) in answers {
            m.extend_from_slice(&[0xC0, 0x0C]); // 이름: 질의 이름 압축 포인터
            m.extend_from_slice(&rtype.to_be_bytes());
            m.extend_from_slice(&[0, 1]); // CLASS IN
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            m.extend_from_slice(rdata);
        }
        m
    }

    /// 질의 타입마다 답을 정하는 가짜 DoH. 질의한 타입을 `calls`에 쌓는다. `answer`는 (TTL, rdata) 목록이나 오류를 돌려준다.
    fn fake_doh<'a>(
        calls: &'a Mutex<Vec<u16>>,
        answer: impl Fn(u16) -> Result<Vec<(u32, Vec<u8>)>, String> + Sync + 'a,
    ) -> impl Fn(&[u8], &mut Vec<String>) -> Result<Vec<u8>, String> + Sync + 'a {
        move |q: &[u8], _logs: &mut Vec<String>| -> Result<Vec<u8>, String> {
            let rtype = u16::from_be_bytes([q[q.len() - 4], q[q.len() - 3]]);
            calls.lock().unwrap().push(rtype);
            let answers: Vec<(u16, u32, Vec<u8>)> = answer(rtype)?
                .into_iter()
                .map(|(ttl, rdata)| (rtype, ttl, rdata))
                .collect();
            Ok(reply(q, &answers))
        }
    }

    #[test]
    fn cache_stats_counts_hits_misses_and_live_entries() {
        let cache = DnsCache::default();
        let mut logs = Vec::new();
        assert_eq!(cache.stats(), (0, 0, 0));
        cache
            .get_or_resolve(key("a.example"), &mut logs, |_| Ok((vec![ip4(1, 2, 3, 4)], Source::Doh, Some(60))))
            .unwrap();
        assert_eq!(cache.stats(), (0, 1, 1));
        cache
            .get_or_resolve(key("a.example"), &mut logs, |_| unreachable!("두 번째는 캐시에서 나와야 합니다"))
            .unwrap();
        assert_eq!(cache.stats(), (1, 1, 1));
        let _ = cache.get_or_resolve(key("nx.example"), &mut logs, |_| Err("DNS 오류 코드 3".to_string()));
        assert_eq!(cache.stats(), (1, 2, 2));
    }

    #[test]
    fn expired_entries_are_dropped_before_counting() {
        let cache = DnsCache::default();
        let mut logs = Vec::new();
        cache
            .get_or_resolve(key("live.example"), &mut logs, |_| Ok((vec![ip4(2, 2, 2, 2)], Source::Doh, Some(60))))
            .unwrap();
        // 방금 만료된 항목을 직접 넣는다. 통계는 세기 전에 이것을 지워야 한다.
        cache.map.lock().unwrap().insert(
            key("old.example"),
            Entry::Done { outcome: Ok((vec![ip4(1, 1, 1, 1)], Source::Doh)), until: Instant::now() },
        );
        assert_eq!(cache.stats(), (0, 1, 1));
    }

    #[test]
    fn resolve_puts_ipv4_before_ipv6_and_uses_smallest_ttl() {
        let calls = Mutex::new(Vec::new());
        let aaaa = ip6().octets().to_vec();
        let doh = fake_doh(&calls, |rtype| match rtype {
            doh::TYPE_A => Ok(vec![(120, vec![1, 2, 3, 4]), (60, vec![5, 6, 7, 8])]),
            _ => Ok(vec![(45, aaaa.clone())]),
        });
        let mut logs = Vec::new();
        let (ips, src, ttl) = resolve_with(&doh, "example.com", true, true, &mut logs).unwrap();
        assert_eq!(ips, vec![ip4(1, 2, 3, 4), ip4(5, 6, 7, 8), IpAddr::V6(ip6())]);
        assert_eq!(src, Source::Doh);
        assert_eq!(ttl, Some(45));
        // A와 AAAA는 동시에 나가므로 도착 순서는 정해져 있지 않다. 둘 다 한 번씩 물었는지만 본다.
        let mut seen = calls.lock().unwrap().clone();
        seen.sort();
        assert_eq!(seen, vec![doh::TYPE_A, doh::TYPE_AAAA]);
    }

    #[test]
    fn doh_asks_a_and_aaaa_concurrently() {
        // A 질의가 AAAA 질의가 시작되기를 기다린다. 순서대로 물으면 AAAA가 시작되지 않아 A가 시간 초과로 실패한다.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let tx = Mutex::new(Some(tx));
        let rx = Mutex::new(rx);
        let calls = Mutex::new(Vec::new());
        let aaaa = ip6().octets().to_vec();
        let doh = fake_doh(&calls, |rtype| {
            if rtype == doh::TYPE_A {
                let started = rx
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_millis(500))
                    .is_ok();
                if !started {
                    return Err("AAAA 질의가 시작되지 않았습니다".to_string());
                }
                Ok(vec![(120, vec![1, 2, 3, 4])])
            } else {
                if let Some(t) = tx.lock().unwrap().take() {
                    let _ = t.send(());
                }
                Ok(vec![(60, aaaa.clone())])
            }
        });
        let started = Instant::now();
        let mut logs = Vec::new();
        let (ips, src, ttl) = resolve_with(&doh, "example.com", true, true, &mut logs).unwrap();
        assert_eq!(ips, vec![ip4(1, 2, 3, 4), IpAddr::V6(ip6())]);
        assert_eq!(src, Source::Doh);
        assert_eq!(ttl, Some(60));
        assert!(
            started.elapsed() < std::time::Duration::from_millis(450),
            "A와 AAAA가 동시에 나가지 않았습니다: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn aaaa_is_not_asked_when_ipv6_is_off() {
        let calls = Mutex::new(Vec::new());
        let doh = fake_doh(&calls, |_| Ok(vec![(120, vec![1, 2, 3, 4])]));
        let mut logs = Vec::new();
        let (ips, src, _) = resolve_with(&doh, "example.com", true, false, &mut logs).unwrap();
        assert_eq!(ips, vec![ip4(1, 2, 3, 4)]);
        assert_eq!(src, Source::Doh);
        assert_eq!(*calls.lock().unwrap(), vec![doh::TYPE_A]);
    }

    #[test]
    fn aaaa_failure_keeps_ipv4_answers() {
        let calls = Mutex::new(Vec::new());
        let doh = fake_doh(&calls, |rtype| {
            if rtype == doh::TYPE_A {
                Ok(vec![(120, vec![1, 2, 3, 4])])
            } else {
                Err("AAAA 질의 실패".to_string())
            }
        });
        let mut logs = Vec::new();
        let (ips, src, ttl) = resolve_with(&doh, "example.com", true, true, &mut logs).unwrap();
        assert_eq!((ips, src, ttl), (vec![ip4(1, 2, 3, 4)], Source::Doh, Some(120)));
        assert!(logs.iter().any(|l| l.contains("AAAA 실패")), "{logs:?}");
    }

    #[test]
    fn ipv6_only_answer_is_returned_when_a_is_empty() {
        let calls = Mutex::new(Vec::new());
        let aaaa = ip6().octets().to_vec();
        let doh = fake_doh(&calls, |rtype| {
            if rtype == doh::TYPE_A {
                Ok(vec![])
            } else {
                Ok(vec![(30, aaaa.clone())])
            }
        });
        let mut logs = Vec::new();
        let (ips, src, ttl) = resolve_with(&doh, "v6only.example", true, true, &mut logs).unwrap();
        assert_eq!((ips, src, ttl), (vec![IpAddr::V6(ip6())], Source::Doh, Some(30)));
    }

    #[test]
    fn ip_literal_never_touches_doh_or_cache() {
        let doh = |_q: &[u8], _l: &mut Vec<String>| -> Result<Vec<u8>, String> { panic!("IP 주소는 질의하면 안 됩니다") };
        let cache = DnsCache::default();
        let mut logs = Vec::new();
        let (ips, src, ttl) = resolve_with(&doh, "10.1.2.3", true, true, &mut logs).unwrap();
        assert_eq!((ips, src, ttl), (vec![ip4(10, 1, 2, 3)], Source::Literal, None));
        let got = lookup_cached(&cache, &doh, "10.1.2.3", true, true, &mut logs).unwrap();
        assert_eq!(got, (vec![ip4(10, 1, 2, 3)], Source::Literal));
        assert_eq!(cache.stats(), (0, 0, 0));
    }

    #[test]
    fn ipv4_and_ipv6_lookups_are_cached_separately() {
        let cache = DnsCache::default();
        let calls = Mutex::new(Vec::new());
        let doh = fake_doh(&calls, |_| Ok(vec![(120, vec![1, 2, 3, 4])]));
        let mut logs = Vec::new();
        lookup_cached(&cache, &doh, "example.com", true, false, &mut logs).unwrap();
        lookup_cached(&cache, &doh, "example.com", true, true, &mut logs).unwrap();
        assert_eq!(cache.stats(), (0, 2, 2), "IPv6 요청은 별도 항목이라 질의를 한 번 더 해야 합니다");
        lookup_cached(&cache, &doh, "EXAMPLE.com", true, false, &mut logs).unwrap();
        assert_eq!(cache.stats(), (1, 2, 2), "같은 키(소문자 호스트)는 캐시에서 나와야 합니다");
    }

    #[test]
    fn first_skips_ipv6_and_fails_without_ipv4() {
        assert!(first(&[IpAddr::V6(ip6())], Source::Doh).is_err());
        assert_eq!(
            first(&[IpAddr::V6(ip6()), ip4(1, 2, 3, 4)], Source::Doh).unwrap(),
            (Ipv4Addr::new(1, 2, 3, 4), Source::Doh)
        );
    }

    /// 첫 서버가 늦으면 다음 서버의 답을 쓰는지 본다. 실제와 같은 `race_doh` 조합을 가짜 서버 질의로 만든다.
    #[test]
    fn doh_race_uses_next_server_when_first_is_slow() {
        let query: Arc<doh::ServerQuery> = Arc::new(move |ip: Ipv4Addr, q: &[u8], _l: &mut Vec<String>| -> Result<Vec<u8>, String> {
            if ip == Ipv4Addr::new(10, 0, 0, 1) {
                std::thread::sleep(Duration::from_millis(1500));
                Ok(reply(q, &[(1, 300, vec![9, 9, 9, 9])]))
            } else {
                Ok(reply(q, &[(1, 300, vec![1, 2, 3, 4])]))
            }
        });
        let servers = vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];
        let doh = race_doh(servers, query, Duration::from_millis(20));
        let mut logs = Vec::new();
        let started = Instant::now();
        let (ips, src, _) = resolve_with(&doh, "example.com", true, false, &mut logs).unwrap();
        assert_eq!((ips, src), (vec![ip4(1, 2, 3, 4)], Source::Doh));
        assert!(started.elapsed() < Duration::from_millis(1000), "{:?}", started.elapsed());
        assert!(logs.iter().any(|l| l.contains("10.0.0.2 먼저 응답")), "{logs:?}");
    }

    #[test]
    fn min_opt_takes_the_present_minimum() {
        assert_eq!(min_opt(None, None), None);
        assert_eq!(min_opt(Some(5), None), Some(5));
        assert_eq!(min_opt(None, Some(7)), Some(7));
        assert_eq!(min_opt(Some(9), Some(7)), Some(7));
    }
}
