//! 호스트를 IPv4 주소로 해석하는 모듈(DoH 또는 시스템 DNS). 결과는 5분 동안 캐시한다.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::ClientConfig;

use crate::{doh, tls};

/// 캐시 항목의 유효 시간. 고정 5분이다.
const CACHE_TTL: Duration = Duration::from_secs(300);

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

/// 호스트를 IPv4 주소로 바꾼다. `use_doh`이면 DoH를 먼저 쓰고, 실패하면 시스템 확인자로 넘어간다.
#[allow(dead_code)]
pub fn resolve(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<Ipv4Addr, String> {
    resolve_src(cfg, host, use_doh, logs).map(|(ip, _)| ip)
}

/// `resolve`와 같은 일을 하고, 주소를 얻은 방식도 함께 돌려준다.
fn resolve_src(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<(Ipv4Addr, Source), String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        logs.push("주소가 이미 IP입니다".into());
        return Ok((ip, Source::Literal));
    }
    let mut doh_err = None;
    if use_doh {
        let id = next_id();
        let q = doh::build_query(id, host);
        match tls::doh_query(cfg, &q, logs) {
            Ok(resp) => match doh::parse_answers(&resp, id) {
                Ok(list) if !list.is_empty() => {
                    logs.push(format!("DoH(1.1.1.1) 응답: {}개 주소", list.len()));
                    return Ok((list[0], Source::Doh));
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
    // 시스템 확인자로 대신 해석한다.
    let addrs: Vec<_> = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("시스템 DNS 확인 실패: {e}"))?
        .collect();
    for a in addrs {
        if let IpAddr::V4(v4) = a.ip() {
            logs.push(format!("시스템 확인자 결과: {v4}"));
            return Ok((v4, Source::System));
        }
    }
    Err(doh_err.unwrap_or_else(|| "주소를 찾지 못했습니다".to_string()))
}

/// (호스트 소문자, DoH 사용 여부) → (주소, 만료 시각).
type Cache = HashMap<(String, bool), (Ipv4Addr, Instant)>;

static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

/// `resolve`에 5분 TTL 캐시를 더한 것. 캐시에서 찾으면 `Source::Cache`를 돌려준다.
/// IP 리터럴은 캐시하지 않는다.
#[allow(dead_code)]
pub fn resolve_cached(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<(Ipv4Addr, Source), String> {
    let key = (host.to_ascii_lowercase(), use_doh);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, (_, until)| *until > now);
        if let Some((ip, _)) = map.get(&key) {
            logs.push(format!("캐시에서 {host} → {ip}"));
            return Ok((*ip, Source::Cache));
        }
    }
    // 네트워크 해석 중에는 잠금을 풀어 둔다.
    let (ip, src) = resolve_src(cfg, host, use_doh, logs)?;
    if src != Source::Literal {
        let until = Instant::now() + CACHE_TTL;
        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, (ip, until));
    }
    Ok((ip, src))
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
