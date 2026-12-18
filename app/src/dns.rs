//! 호스트를 IPv4 주소로 해석하는 모듈(DoH 또는 시스템 DNS). 성공은 응답 TTL(30초~5분), 실패는 30초 동안 부정 캐시한다. 같은 호스트의 동시 질의는 한 번만 보낸다. 광고 도메인 차단 목록(`AdBlocklist`)의 호스트 일치 판정도 맡는다.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};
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
    resolve_all(cfg, host, use_doh, logs)
        .and_then(|(ips, src, _)| first(ips, src))
        .map(|(ip, _)| ip)
}

/// 호스트의 IPv4 주소를 모두 얻는다. DoH 응답의 A 레코드 전부, 시스템 확인자는 IPv4 전부다.
/// 결과는 비어 있지 않다. 세 번째 값은 DoH 응답에서 읽은 A 레코드의 최소 TTL(초)이고, 모르면 None이다.
/// 해석 과정의 로그는 `logs`에 쌓는다.
fn resolve_all(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<(Vec<Ipv4Addr>, Source, Option<u32>), String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        logs.push("주소가 이미 IP입니다".into());
        return Ok((vec![ip], Source::Literal, None));
    }
    let mut doh_err = None;
    if use_doh {
        let started = Instant::now();
        let id = next_id();
        let q = doh::build_query(id, host);
        match tls::doh_query(cfg, &q, logs) {
            Ok(resp) => match doh::parse_answers(&resp, id) {
                Ok(list) if !list.is_empty() => {
                    logs.push(format!(
                        "DoH 응답: {}개 주소, {}ms",
                        list.len(),
                        started.elapsed().as_millis()
                    ));
                    return Ok((list, Source::Doh, min_a_ttl(&resp)));
                }
                Ok(_) => {
                    logs.push("DoH 응답에 A 레코드가 없습니다".into());
                    doh_err = Some("DoH 응답에 A 레코드가 없습니다".to_string());
                }
                Err(e) => {
                    logs.push(format!("DoH 응답 해석 실패: {e}"));
                    doh_err = Some(e);
                }
            },
            Err(e) => {
                logs.push(format!("DoH 실패: {e}"));
                doh_err = Some(e);
            }
        }
    } else {
        logs.push("암호화 DNS가 꺼져 있어 시스템 확인자를 사용합니다".into());
    }
    // 시스템 확인자로 대신 해석한다. 중복은 첫 등장 순서를 지키며 뺀다.
    let mut addrs: Vec<Ipv4Addr> = Vec::new();
    let system = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("시스템 DNS 확인 실패: {e}"))?;
    for a in system {
        if let IpAddr::V4(v4) = a.ip() {
            if !addrs.contains(&v4) {
                addrs.push(v4);
            }
        }
    }
    if addrs.is_empty() {
        return Err(doh_err.unwrap_or_else(|| "주소를 찾지 못했습니다".to_string()));
    }
    logs.push(format!("시스템 확인자 결과: {}개 주소", addrs.len()));
    Ok((addrs, Source::System, None))
}

/// 목록의 첫 주소를 골라 단일 주소 결과로 바꾼다.
fn first(ips: Vec<Ipv4Addr>, src: Source) -> Result<(Ipv4Addr, Source), String> {
    ips.first()
        .copied()
        .map(|ip| (ip, src))
        .ok_or_else(|| "주소를 찾지 못했습니다".to_string())
}

/// 해석 결과. 성공이면 주소 목록과 출처, 실패면 오류 문자열이다.
type Outcome = Result<(Vec<Ipv4Addr>, Source), String>;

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

/// (호스트 소문자, DoH 사용 여부)를 키로 하는 해석 캐시. 같은 키의 동시 질의는 한 번만 해석한다.
#[derive(Default)]
struct DnsCache {
    map: Mutex<HashMap<(String, bool), Entry>>,
}

impl DnsCache {
    /// 캐시에 있으면 그 결과를 돌려준다. 없으면 `resolve`로 해석해 결과를 저장한다.
    fn get_or_resolve<F>(&self, key: (String, bool), logs: &mut Vec<String>, resolve: F) -> Outcome
    where
        F: FnOnce(&mut Vec<String>) -> Result<(Vec<Ipv4Addr>, Source, Option<u32>), String>,
    {
        let slot = {
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            map.retain(|_, e| !matches!(e, Entry::Done { until, .. } if *until <= now));
            match map.get(&key) {
                Some(Entry::Done { outcome, .. }) => {
                    logs.push(format!("캐시에서 {} 결과 사용", key.0));
                    return outcome.clone().map(|(ips, _)| (ips, Source::Cache));
                }
                Some(Entry::Pending(slot)) => {
                    let slot = slot.clone();
                    drop(map);
                    logs.push(format!("{} 질의가 진행 중이라 결과를 기다림", key.0));
                    return slot.wait().map(|(ips, _)| (ips, Source::Cache));
                }
                None => {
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
}

/// 성공 결과를 캐시할 시간(초). 응답 TTL을 최소 30초, 최대 5분 안에서 쓰고, TTL이 없으면 5분이다.
fn cache_secs(ttl: Option<u32>) -> u64 {
    ttl.map_or(MAX_TTL, u64::from).clamp(MIN_TTL, MAX_TTL)
}

static CACHE: OnceLock<DnsCache> = OnceLock::new();

/// `resolve_all`에 캐시를 더한 것. 성공은 응답 TTL 기준으로, 실패는 30초 동안 저장하고 `Source::Cache`로 돌려준다.
/// 같은 호스트를 동시에 묻는 요청은 한 번만 보내고 결과를 나눈다. IP 리터럴은 캐시하지 않는다.
#[allow(dead_code)]
pub fn resolve_all_cached(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<(Vec<Ipv4Addr>, Source), String> {
    if host.parse::<Ipv4Addr>().is_ok() {
        return resolve_all(cfg, host, use_doh, logs).map(|(ips, src, _)| (ips, src));
    }
    let key = (host.to_ascii_lowercase(), use_doh);
    CACHE
        .get_or_init(DnsCache::default)
        .get_or_resolve(key, logs, |logs| resolve_all(cfg, host, use_doh, logs))
}

/// `resolve_all_cached`의 첫 주소만 돌려준다.
#[allow(dead_code)]
pub fn resolve_cached(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<(Ipv4Addr, Source), String> {
    resolve_all_cached(cfg, host, use_doh, logs).and_then(|(ips, src)| first(ips, src))
}

/// DNS 응답 답변 섹션의 A 레코드 TTL 중 가장 작은 값(초)을 돌려준다. A 레코드가 없으면 None이다.
/// 답변이 잘렸으면 거기까지 읽은 값 중 최소를 돌려준다. `doh::parse_answers`와 같은 순서로 읽되 TTL만 본다.
fn min_a_ttl(buf: &[u8]) -> Option<u32> {
    if buf.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        p = skip_name(buf, p)? + 4;
    }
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
        if rtype == 1 && rdlen == 4 {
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
            fs::read_to_string(p).map(|t| parse_rules(&t)).unwrap_or_default(),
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn key(host: &str) -> (String, bool) {
        (host.to_string(), true)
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
        assert_eq!(min_a_ttl(&msg), Some(60));
    }

    #[test]
    fn min_ttl_is_none_without_a_record_or_on_short_input() {
        let msg = response(&[(28, 30, vec![0; 16])]);
        assert_eq!(min_a_ttl(&msg), None);
        assert_eq!(min_a_ttl(&[0u8; 5]), None);
    }

    #[test]
    fn min_ttl_keeps_value_read_before_truncation() {
        let msg = response(&[(1, 90, vec![1, 2, 3, 4]), (1, 40, vec![5, 6, 7, 8])]);
        assert_eq!(min_a_ttl(&msg[..msg.len() - 1]), Some(90));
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
        let ip = Ipv4Addr::new(93, 184, 216, 34);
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
        let ip = Ipv4Addr::new(10, 0, 0, 1);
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
        assert!((20..=40).contains(&DEFAULT_AD_DOMAINS.len()));
        let now = Instant::now();
        let list = AdBlocklist::new(None, now);
        assert!(list.is_blocked("ad.doubleclick.net", now));
        assert!(list.is_blocked("pagead2.googlesyndication.com", now));
        assert!(!list.is_blocked("www.youtube.com", now));
        assert!(!list.is_blocked("rr3---sn-abc.googlevideo.com", now));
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
}
