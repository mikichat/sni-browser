//! VPN Gate 공개 서버 목록을 받아 해석하고 TCP 응답시간을 병렬로 재는 모듈이다. collector의 기능을 옮겼다.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::ClientConnection;

/// 목록을 받을 HTTPS 주소다.
pub const LIST_URL: &str = "https://www.vpngate.net/api/iphone/";
/// HTTPS가 실패할 때 같은 목록을 받는 HTTP 주소다.
const LIST_URL_HTTP: &str = "http://www.vpngate.net/api/iphone/";
/// 목록 캐시의 기본 최대 나이다. VPN Gate 서버 부담을 줄이려고 1시간으로 둔다.
pub const CACHE_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// 병렬 측정 스레드 수의 기본 상한이다.
pub const DEFAULT_MAX_THREADS: usize = 32;
/// 목록 응답 전체(머리글과 chunked 틀 포함)의 상한이다.
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// 직접 GET의 연결 제한 시간이다.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 직접 GET 소켓의 읽기·쓰기 제한 시간이다.
const IO_TIMEOUT: Duration = Duration::from_secs(20);
/// `remote`에 포트가 없을 때 쓰는 OpenVPN 기본 포트다.
const DEFAULT_PORT: u16 = 1194;
/// 캐시 파일 이름이다.
const CACHE_FILE: &str = "vpngate.csv";
/// 측정 캐시 파일 이름이다.
const PROBE_CACHE_FILE: &str = "vpngate-probe.csv";
/// 측정 캐시 항목의 최대 나이다. 목록 캐시와 같이 1시간이다.
pub const PROBE_CACHE_MAX_AGE: Duration = Duration::from_secs(60 * 60);

/// OpenVPN 전송 방식이다. `tcp`와 `tcp-client`는 Tcp, `udp`는 Udp다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// 목록의 base64 설정을 해석한 값이다. 인증서와 키 블록은 BEGIN·END 줄을 포함한 PEM 원문이다.
#[derive(Debug, Clone, PartialEq)]
pub struct OvpnConfig {
    pub remote_host: String,
    pub remote_port: u16,
    pub proto: Proto,
    /// `cipher` 값이고, 없으면 `data-ciphers` 값이다. 둘 다 없으면 빈 문자열이다.
    pub cipher: String,
    /// `auth` 값이다. 없으면 빈 문자열이다.
    pub auth: String,
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// 목록의 서버 한 대다.
#[derive(Debug, Clone, PartialEq)]
pub struct VpnServer {
    pub host: String,
    pub ip: IpAddr,
    pub country_long: String,
    pub country_short: String,
    /// VPN Gate 점수다.
    pub score: u64,
    /// VPN Gate가 알려 준 핑(ms)이다. 직접 잰 값이 아니다.
    pub ping_ms: u32,
    /// VPN Gate가 알려 준 속도(bps)다.
    pub speed_bps: u64,
    pub sessions: u32,
    pub config: OvpnConfig,
}

/// 서버 하나의 TCP 측정 결과다. UDP 서버는 재지 않고 `skipped`를 true로 둔다.
#[derive(Debug, Clone, PartialEq)]
pub struct Probe {
    /// `servers`에서의 위치다.
    pub idx: usize,
    /// 연결에 성공한 횟수다.
    pub ok: u32,
    /// 시도한 횟수다. 건너뛴 서버는 0이다.
    pub rounds: u32,
    /// 성공한 연결들의 평균 시간(ms)이다. 성공이 하나도 없으면 None이다.
    pub avg_ms: Option<f64>,
    pub skipped: bool,
}

/// OpenVPN 설정 텍스트를 해석한다. CRLF를 허용하고 `#`·`;`로 시작하는 줄은 주석으로 건너뛴다.
/// `<ca>`·`<cert>`·`<key>` 블록은 BEGIN·END 줄을 포함한 PEM 원문으로 돌려준다.
/// `remote`와 세 블록이 없거나 값이 잘못되면 Err다. `proto`가 없으면 OpenVPN 기본값인 udp를 쓴다.
pub fn parse_ovpn_config(text: &str) -> Result<OvpnConfig, String> {
    let mut remote = None;
    let mut proto = None;
    let mut cipher = None;
    let mut data_ciphers = None;
    let mut auth = None;
    let (mut ca, mut cert, mut key) = (None, None, None);
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(tag) = line.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            match tag {
                "ca" => ca = Some(take_block(&mut lines, tag)?),
                "cert" => cert = Some(take_block(&mut lines, tag)?),
                "key" => key = Some(take_block(&mut lines, tag)?),
                _ => {}
            }
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["remote", host, rest @ ..] if remote.is_none() => {
                let port = match rest.first() {
                    Some(p) => p.parse::<u16>().map_err(|_| format!("remote 포트가 잘못되었습니다: {p}"))?,
                    None => DEFAULT_PORT,
                };
                remote = Some((host.to_string(), port));
            }
            ["proto", p, ..] if proto.is_none() => {
                proto = Some(match *p {
                    "tcp" | "tcp-client" => Proto::Tcp,
                    "udp" => Proto::Udp,
                    other => return Err(format!("지원하지 않는 proto입니다: {other}")),
                });
            }
            ["cipher", c, ..] if cipher.is_none() => cipher = Some(c.to_string()),
            ["data-ciphers", c, ..] if data_ciphers.is_none() => data_ciphers = Some(c.to_string()),
            ["auth", a, ..] if auth.is_none() => auth = Some(a.to_string()),
            _ => {}
        }
    }
    let (remote_host, remote_port) = remote.ok_or("remote 줄이 없습니다")?;
    Ok(OvpnConfig {
        remote_host,
        remote_port,
        proto: proto.unwrap_or(Proto::Udp),
        cipher: cipher.or(data_ciphers).unwrap_or_default(),
        auth: auth.unwrap_or_default(),
        ca_pem: ca.ok_or("<ca> 블록이 없습니다")?,
        cert_pem: cert.ok_or("<cert> 블록이 없습니다")?,
        key_pem: key.ok_or("<key> 블록이 없습니다")?,
    })
}

/// `</tag>` 줄이 나올 때까지 줄을 모은다. 빈 줄은 버리고 나머지는 줄바꿈으로 이어 돌려준다.
fn take_block<'a>(lines: &mut impl Iterator<Item = &'a str>, tag: &str) -> Result<String, String> {
    let mut body = String::new();
    for line in lines {
        if line.strip_prefix("</").and_then(|s| s.strip_suffix('>')) == Some(tag) {
            return Ok(body);
        }
        if !line.is_empty() {
            body.push_str(line);
            body.push('\n');
        }
    }
    Err(format!("<{tag}> 블록이 닫히지 않았습니다"))
}

/// VPN Gate 목록 텍스트를 서버 목록으로 해석한다.
/// `*`로 시작하는 줄과 `#` 머리글을 뺀 행이 서버다. 컬럼 위치는 머리글 이름으로 찾는다.
/// 설정 base64는 마지막 컬럼이다. Message 안의 쉼표가 있어도 맞도록 rsplit으로 얻는다.
/// 머리글이나 필요한 컬럼이 없으면 빈 목록이고, 해석되지 않는 행은 건너뛴다.
pub fn parse_list(text: &str) -> Vec<VpnServer> {
    let Some(header) = text.lines().find(|l| l.starts_with('#')) else {
        return Vec::new();
    };
    let names: Vec<&str> = header.trim_start_matches('#').split(',').map(str::trim).collect();
    let col = |name: &str| names.iter().position(|n| *n == name);
    let (
        Some(i_host),
        Some(i_ip),
        Some(i_score),
        Some(i_ping),
        Some(i_speed),
        Some(i_country_long),
        Some(i_country_short),
        Some(i_sessions),
        Some(_),
    ) = (
        col("HostName"),
        col("IP"),
        col("Score"),
        col("Ping"),
        col("Speed"),
        col("CountryLong"),
        col("CountryShort"),
        col("NumVpnSessions"),
        col("OpenVPN_ConfigData_Base64"),
    )
    else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with(['*', '#']))
        .filter_map(|line| {
            let cols: Vec<&str> = line.split(',').collect();
            let field = |i: usize| cols.get(i).map_or("", |s| s.trim());
            let config = decode_b64(line.rsplit(',').next()?).and_then(|t| parse_ovpn_config(&t).ok())?;
            Some(VpnServer {
                host: field(i_host).to_string(),
                ip: field(i_ip).parse().ok()?,
                country_long: field(i_country_long).to_string(),
                country_short: field(i_country_short).to_string(),
                score: field(i_score).parse().ok()?,
                ping_ms: field(i_ping).parse().ok()?,
                speed_bps: field(i_speed).parse().ok()?,
                sessions: field(i_sessions).parse().ok()?,
                config,
            })
        })
        .collect()
}

/// 표준 base64를 디코드해 UTF-8 문자열로 만든다. 공백과 `=`은 무시한다.
/// 허용되지 않은 문자가 있거나 결과가 UTF-8이 아니면 None이다.
fn decode_b64(s: &str) -> Option<String> {
    let mut bits: u32 = 0;
    let mut n: u32 = 0;
    let mut out: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        bits = (bits << 6) | v as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    String::from_utf8(out).ok()
}

/// 목록을 받는다. `get`은 주소 하나를 받아 본문을 돌려준다. R22에서는 프록시 경유 함수를 넘긴다.
/// HTTPS가 실패하거나 빈 응답이면 같은 목록을 HTTP 주소로 한 번 더 받는다. 둘 다 실패하면 오류를 줄바꿈으로 이어 돌려준다.
pub fn fetch_list(get: impl Fn(&str) -> Result<String, String>) -> Result<String, String> {
    let mut errors = Vec::new();
    for url in [LIST_URL, LIST_URL_HTTP] {
        match get(url) {
            Ok(text) if !text.trim().is_empty() => return Ok(text),
            Ok(_) => errors.push(format!("{url}: 빈 응답")),
            Err(e) => errors.push(format!("{url}: {e}")),
        }
    }
    Err(errors.join("\n"))
}

/// Windows 기본 TLS(Schannel)를 쓰는 시스템 `curl.exe`로 https 주소를 받는다. 8 MiB 상한, 인증서 검증은 curl 기본값 그대로다.
/// www.vpngate.net은 TLS 1.2 CBC 암호(ECDHE-RSA-AES256-SHA384)만 받아 rustls(AEAD 전용)로는 연결할 수 없다.
/// PATH 가로채기를 막으려고 System32의 절대 경로만 쓴다.
pub fn http_get_system_curl(url: &str) -> Result<String, String> {
    if !url.starts_with("https://") {
        return Err(format!("https 주소만 받습니다: {url}"));
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let exe = std::path::Path::new(&root).join("System32").join("curl.exe");
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(["-s", "-f", "--proto", "=https", "--max-time", "30", "--max-filesize", "8388608", url]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().map_err(|e| format!("시스템 curl 실행 실패({}): {e}", exe.display()))?;
    if !out.status.success() {
        return Err(format!("시스템 curl 실패: 종료 코드 {:?}", out.status.code()));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("목록이 UTF-8이 아닙니다: {e}"))
}

/// 프록시 없이 rustls와 webpki-roots로 주소 하나를 GET해 200 응답 본문을 돌려준다. https와 http를 모두 받는다.
/// 인증서는 webpki-roots로 검증한다. 프록시 경유 함수가 생기기 전까지 기본 경로로만 쓴다.
pub fn http_get_direct(url: &str) -> Result<String, String> {
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        _ => return Err(format!("지원하지 않는 주소입니다: {url}")),
    };
    let (host, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    let port: u16 = if https { 443 } else { 80 };
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("주소 해석 실패: {e}"))?
        .next()
        .ok_or("주소 해석 결과가 없습니다")?;
    let mut sock = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|e| format!("연결 실패: {e}"))?;
    sock.set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("소켓 설정 실패: {e}"))?;
    sock.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("소켓 설정 실패: {e}"))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: unicorn-https-browser\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    let raw = if https {
        let name = ServerName::try_from(host.to_string()).map_err(|e| format!("호스트 이름 오류: {e}"))?;
        let conn = ClientConnection::new(crate::tls::build_config(), name).map_err(|e| format!("TLS 준비 실패: {e}"))?;
        exchange(&mut rustls::StreamOwned::new(conn, sock), request.as_bytes())?
    } else {
        exchange(&mut sock, request.as_bytes())?
    };
    parse_response(&raw)
}

/// 요청을 보내고 응답을 끝까지 읽는다. close_notify 없이 닫힌 TLS 연결은 받은 만큼 돌려주고, 크기가 상한을 넘으면 Err다.
fn exchange<S: Read + Write>(stream: &mut S, request: &[u8]) -> Result<Vec<u8>, String> {
    stream
        .write_all(request)
        .and_then(|_| stream.flush())
        .map_err(|e| format!("요청 전송 실패: {e}"))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_RESPONSE_BYTES {
                    return Err("응답이 8 MiB 상한을 넘었습니다".into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("응답 읽기 실패: {e}")),
        }
    }
    Ok(raw)
}

/// HTTP 응답 바이트에서 200 본문을 꺼낸다. chunked는 풀고, Content-Length가 있으면 그보다 짧은 본문은 Err다.
fn parse_response(raw: &[u8]) -> Result<String, String> {
    let pos = crate::tls::find_sub(raw, b"\r\n\r\n").ok_or("응답에 헤더가 없습니다")?;
    let head = String::from_utf8_lossy(&raw[..pos]);
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("응답 상태가 200이 아닙니다: {status}"));
    }
    let body = &raw[pos + 4..];
    let chunked = header_value(&head, "transfer-encoding")
        .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")));
    let bytes = if chunked {
        dechunk(body)?
    } else if let Some(len) = header_value(&head, "content-length") {
        let len: usize = len.parse().map_err(|_| "Content-Length 값이 잘못되었습니다")?;
        body.get(..len).ok_or("본문이 Content-Length보다 짧습니다")?.to_vec()
    } else {
        body.to_vec()
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// 응답 헤더에서 이름이 name인 첫 값을 꺼낸다. 이름은 대소문자를 구분하지 않는다.
fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// chunked 본문을 풀어 데이터만 돌려준다. 크기 줄이 깨졌거나 본문이 중간에 끊기면 Err다. 트레일러는 무시한다.
fn dechunk(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut p = 0;
    loop {
        let eol = crate::tls::find_sub(&body[p..], b"\r\n").ok_or("chunked 크기 줄이 잘렸습니다")?;
        let line = std::str::from_utf8(&body[p..p + eol]).map_err(|_| "chunked 크기 줄이 UTF-8이 아닙니다")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| format!("chunked 크기가 잘못되었습니다: {line}"))?;
        p += eol + 2;
        if size == 0 {
            return Ok(out);
        }
        let end = p
            .checked_add(size)
            .filter(|e| e.checked_add(2).is_some_and(|x| x <= body.len()))
            .ok_or("chunked 데이터가 잘렸습니다")?;
        out.extend_from_slice(&body[p..end]);
        if &body[end..end + 2] != b"\r\n" {
            return Err("chunked 데이터 뒤 CRLF가 없습니다".into());
        }
        p = end + 2;
    }
}

/// 캐시 파일 경로다(`<appdata>/vpngate.csv`).
pub fn cache_path(appdata_dir: &Path) -> PathBuf {
    appdata_dir.join(CACHE_FILE)
}

/// 수정 시각이 `max_age` 안이면 신선하다. 수정 시각이 미래면(시계가 바뀐 경우) 신선하지 않다고 본다.
fn is_fresh(modified: SystemTime, now: SystemTime, max_age: Duration) -> bool {
    now.duration_since(modified).is_ok_and(|age| age <= max_age)
}

/// `max_age` 안에 저장된 캐시 내용을 돌려준다. 파일이 없거나 오래되었거나 읽지 못하면 None이다.
pub fn load_cache(path: &Path, max_age: Duration) -> Option<String> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    if !is_fresh(modified, SystemTime::now(), max_age) {
        return None;
    }
    fs::read_to_string(path).ok()
}

/// 목록 텍스트를 캐시에 저장한다. 임시 파일에 먼저 쓰고 이름을 바꿔서, 쓰는 도중 끊겨도 이전 캐시가 깨지지 않는다.
pub fn save_cache(path: &Path, text: &str) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("csv.tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

/// 측정 캐시다. 키는 `ip:port`이고 값은 (평균 ms, 측정한 unix 초)다.
pub type ProbeCache = HashMap<String, (f64, u64)>;

/// 측정 캐시 파일 경로다(`<appdata>/vpngate-probe.csv`).
pub fn probe_cache_path(appdata_dir: &Path) -> PathBuf {
    appdata_dir.join(PROBE_CACHE_FILE)
}

/// 현재 시각을 unix 초로 돌려준다. 시계가 1970년 이전이면 0이다.
pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// 측정 캐시 텍스트를 읽는다. 줄마다 `ip:port,평균ms,측정 unix 초`다.
/// 깨진 줄과 `max_age`를 넘었거나 미래 시각인 항목은 버린다.
pub fn parse_probe_cache(text: &str, now: u64, max_age: Duration) -> ProbeCache {
    let max = max_age.as_secs();
    text.lines()
        .filter_map(|line| {
            let mut cols = line.split(',');
            let key = cols.next()?.trim();
            let ms: f64 = cols.next()?.trim().parse().ok()?;
            let at: u64 = cols.next()?.trim().parse().ok()?;
            let fresh = now >= at && now - at <= max;
            (!key.is_empty() && ms.is_finite() && fresh).then(|| (key.to_string(), (ms, at)))
        })
        .collect()
}

/// 측정 캐시를 줄 형식 텍스트로 만든다. 줄은 키 순서로 나온다.
pub fn format_probe_cache(cache: &ProbeCache) -> String {
    let mut keys: Vec<&String> = cache.keys().collect();
    keys.sort();
    keys.iter()
        .map(|key| {
            let (ms, at) = cache[*key];
            format!("{key},{ms:.3},{at}\n")
        })
        .collect()
}

/// 측정 캐시 파일을 읽는다. 파일이 없거나 읽지 못하면 빈 캐시다.
pub fn load_probe_cache(path: &Path, now: u64, max_age: Duration) -> ProbeCache {
    fs::read_to_string(path)
        .map(|text| parse_probe_cache(&text, now, max_age))
        .unwrap_or_default()
}

/// 측정 캐시를 목록 캐시와 같은 방식(임시 파일 후 이름 바꾸기)으로 저장한다.
pub fn save_probe_cache(path: &Path, cache: &ProbeCache) -> io::Result<()> {
    save_cache(path, &format_probe_cache(cache))
}

/// 목록 전체를 TCP로 잰다. UDP 서버는 건너뛴다. 스레드는 `max_threads`개를 넘지 않게 나눠 돈다.
/// 결과는 서버 순서(`idx`)대로 돌려준다. 한 번 연결할 때마다 `timeout`까지 기다린다.
pub fn probe_all(servers: &[VpnServer], rounds: u32, timeout: Duration, max_threads: usize) -> Vec<Probe> {
    let next = AtomicUsize::new(0);
    let workers = max_threads.clamp(1, servers.len().max(1));
    let mut probes: Vec<Probe> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(server) = servers.get(idx) else {
                            break;
                        };
                        done.push(probe_one(idx, server, rounds, timeout));
                    }
                    done
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    probes.sort_by_key(|p| p.idx);
    probes
}

/// 서버 하나를 `rounds`번 연결해 본다. UDP 서버는 연결하지 않고 건너뛴 결과를 돌려준다.
fn probe_one(idx: usize, server: &VpnServer, rounds: u32, timeout: Duration) -> Probe {
    if server.config.proto == Proto::Udp {
        return Probe { idx, ok: 0, rounds: 0, avg_ms: None, skipped: true };
    }
    let addr = SocketAddr::new(server.ip, server.config.remote_port);
    let mut times = Vec::new();
    for _ in 0..rounds {
        let start = Instant::now();
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let avg_ms = (!times.is_empty()).then(|| times.iter().sum::<f64>() / times.len() as f64);
    Probe { idx, ok: times.len() as u32, rounds, avg_ms, skipped: false }
}

/// 측정 결과로 서버 순서를 정한다. 돌려주는 값은 `servers`의 인덱스 목록이다.
/// 순서: 측정한 TCP 서버가 먼저 → 성공률 내림차순 → 평균 지연 오름차순(없으면 뒤) → VPN Gate 속도 내림차순.
/// `probes`에 빠진 서버는 측정하지 않은 것으로 보고 맨 뒤에 둔다.
pub fn rank(servers: &[VpnServer], probes: &[Probe]) -> Vec<usize> {
    let mut by_idx: Vec<Option<&Probe>> = vec![None; servers.len()];
    for p in probes {
        if let Some(slot) = by_idx.get_mut(p.idx) {
            *slot = Some(p);
        }
    }
    let measured = |i: usize| by_idx[i].is_some_and(|p| !p.skipped);
    let rate = |i: usize| match by_idx[i] {
        Some(p) if p.rounds > 0 => p.ok as f64 / p.rounds as f64,
        _ => 0.0,
    };
    let avg = |i: usize| by_idx[i].and_then(|p| p.avg_ms).unwrap_or(f64::MAX);
    let mut order: Vec<usize> = (0..servers.len()).collect();
    order.sort_by(|&a, &b| {
        measured(b)
            .cmp(&measured(a))
            .then_with(|| rate(b).total_cmp(&rate(a)))
            .then_with(|| avg(a).total_cmp(&avg(b)))
            .then_with(|| servers[b].speed_bps.cmp(&servers[a].speed_bps))
    });
    order
}

/// 국가 코드(`country_short`, 대소문자 무시)가 `short` 중 하나인 서버의 인덱스를 돌려준다.
/// `short`가 비어 있으면 필터를 걸지 않아 전체 인덱스를 돌려준다.
pub fn filter_country(servers: &[VpnServer], short: &[&str]) -> Vec<usize> {
    servers
        .iter()
        .enumerate()
        .filter(|(_, s)| short.is_empty() || short.iter().any(|c| c.eq_ignore_ascii_case(&s.country_short)))
        .map(|(i, _)| i)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    const SAMPLE: &str = include_str!("../tests/fixtures/vpngate_sample.csv");

    fn server(host: &str, ip: &str, short: &str, speed_bps: u64, port: u16, proto: Proto) -> VpnServer {
        VpnServer {
            host: host.into(),
            ip: ip.parse().unwrap(),
            country_long: short.into(),
            country_short: short.into(),
            score: 0,
            ping_ms: 0,
            speed_bps,
            sessions: 0,
            config: OvpnConfig {
                remote_host: ip.into(),
                remote_port: port,
                proto,
                cipher: String::new(),
                auth: String::new(),
                ca_pem: String::new(),
                cert_pem: String::new(),
                key_pem: String::new(),
            },
        }
    }

    #[test]
    fn parses_sample_list_and_skips_broken_base64() {
        let servers = parse_list(SAMPLE);
        assert_eq!(servers.len(), 2, "깨진 base64 행은 건너뛰어야 한다");

        let tcp = &servers[0];
        assert_eq!(tcp.host, "public-vpn-221");
        assert_eq!(tcp.ip, "219.100.37.184".parse::<IpAddr>().unwrap());
        assert_eq!((tcp.country_long.as_str(), tcp.country_short.as_str()), ("Japan", "JP"));
        assert_eq!((tcp.score, tcp.ping_ms, tcp.speed_bps, tcp.sessions), (2921831, 9, 316586046, 71));
        assert_eq!(tcp.config.proto, Proto::Tcp);
        assert_eq!(tcp.config.remote_host, "219.100.37.184");
        assert_eq!(tcp.config.remote_port, 443);
        assert_eq!(tcp.config.cipher, "AES-128-CBC");
        assert_eq!(tcp.config.auth, "SHA1");
        assert!(tcp.config.ca_pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(tcp.config.ca_pem.ends_with("-----END CERTIFICATE-----\n"));
        assert!(tcp.config.cert_pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(tcp.config.cert_pem.ends_with("-----END CERTIFICATE-----\n"));
        assert!(tcp.config.key_pem.starts_with("-----BEGIN RSA PRIVATE KEY-----\n"));
        assert!(tcp.config.key_pem.ends_with("-----END RSA PRIVATE KEY-----\n"));

        let udp = &servers[1];
        assert_eq!(udp.host, "vpn767479473");
        assert_eq!(udp.country_long, "Korea Republic of");
        assert_eq!(udp.country_short, "KR");
        assert_eq!((udp.score, udp.ping_ms, udp.sessions), (1239633, 33, 38));
        assert_eq!(udp.config.proto, Proto::Udp);
        assert_eq!(udp.config.remote_port, 1195);
    }

    #[test]
    fn parse_list_without_header_or_columns_is_empty() {
        assert!(parse_list("*vpn_servers\nhost,1.2.3.4\n").is_empty());
        assert!(parse_list("#HostName,IP\nh,1.2.3.4\n").is_empty());
    }

    #[test]
    fn ovpn_config_reads_crlf_comments_and_fallbacks() {
        let text = "# 주석\r\n; 다른 주석\r\nclient\r\nproto tcp-client\r\nremote 10.0.0.1\r\ndata-ciphers AES-256-GCM:AES-128-GCM\r\n<ca>\r\n-----BEGIN CERTIFICATE-----\r\nCA\r\n-----END CERTIFICATE-----\r\n</ca>\r\n<cert>\r\nC\r\n</cert>\r\n<key>\r\nK\r\n</key>\r\n";
        let c = parse_ovpn_config(text).unwrap();
        assert_eq!((c.remote_host.as_str(), c.remote_port, c.proto), ("10.0.0.1", 1194, Proto::Tcp));
        assert_eq!(c.cipher, "AES-256-GCM:AES-128-GCM", "cipher가 없으면 data-ciphers를 쓴다");
        assert_eq!(c.auth, "");
        assert_eq!(c.ca_pem, "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n");
        assert_eq!(c.cert_pem, "C\n");
        assert_eq!(c.key_pem, "K\n");

        let minimal = parse_ovpn_config("remote a 5000\n<ca>\nx\n</ca>\n<cert>\nx\n</cert>\n<key>\nx\n</key>\n").unwrap();
        assert_eq!((minimal.remote_port, minimal.proto), (5000, Proto::Udp), "proto가 없으면 udp");
    }

    #[test]
    fn ovpn_config_rejects_missing_or_broken_parts() {
        let ok = "remote a 443\n<ca>\nx\n</ca>\n<cert>\nx\n</cert>\n<key>\nx\n</key>\n";
        assert!(parse_ovpn_config(ok).is_ok());
        assert!(parse_ovpn_config(&ok.replace("remote a 443", "")).is_err(), "remote 없음");
        assert!(parse_ovpn_config(&ok.replace("remote a 443", "remote a 99999")).is_err(), "포트 범위 초과");
        assert!(parse_ovpn_config(&ok.replace("proto", "")).is_ok());
        assert!(parse_ovpn_config(&ok.replace("remote a 443", "proto sctp\nremote a 443")).is_err(), "모르는 proto");
        assert!(parse_ovpn_config(&ok.replace("<key>\nx\n</key>\n", "")).is_err(), "key 블록 없음");
        assert!(parse_ovpn_config(&ok.replace("</ca>", "")).is_err(), "닫히지 않은 블록");
    }

    #[test]
    fn base64_decodes_utf8_and_rejects_bad_input() {
        assert_eq!(
            decode_b64("cmVtb3RlIDEuMi4zLjQgMTE5NApwcm90byB1ZHAK").as_deref(),
            Some("remote 1.2.3.4 1194\nproto udp\n")
        );
        assert_eq!(decode_b64("IyMj!!broken"), None, "허용되지 않은 문자");
        assert_eq!(decode_b64("/w=="), None, "0xFF는 UTF-8이 아니다");
    }

    #[test]
    fn fetch_list_falls_back_to_http() {
        let calls = std::cell::RefCell::new(Vec::new());
        let got = fetch_list(|url| {
            calls.borrow_mut().push(url.to_string());
            if url.starts_with("https") {
                Err("TLS 실패".into())
            } else {
                Ok("목록".into())
            }
        });
        assert_eq!(got.unwrap(), "목록");
        assert_eq!(*calls.borrow(), vec![LIST_URL.to_string(), LIST_URL_HTTP.to_string()]);

        let err = fetch_list(|_| Err("막힘".into())).unwrap_err();
        assert!(err.contains(LIST_URL) && err.contains(LIST_URL_HTTP));

        let empty_first = fetch_list(|url| if url == LIST_URL { Ok("  \n".into()) } else { Ok("본문".into()) });
        assert_eq!(empty_first.unwrap(), "본문", "빈 응답은 성공으로 치지 않는다");
    }

    #[test]
    fn response_body_handles_chunked_length_and_errors() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\n";
        assert_eq!(parse_response(chunked).unwrap(), "Wikipedia");
        let sized = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        assert_eq!(parse_response(sized).unwrap(), "hello");
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nab\r\n0\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 404 Not Found\r\n\r\nno").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK").is_err());
    }

    #[test]
    fn cache_age_and_roundtrip() {
        let now = SystemTime::now();
        let hour = Duration::from_secs(3600);
        assert!(is_fresh(now - Duration::from_secs(1800), now, hour));
        assert!(is_fresh(now - hour, now, hour), "정확히 최대 나이면 아직 신선하다");
        assert!(!is_fresh(now - Duration::from_secs(7200), now, hour));
        assert!(!is_fresh(now + Duration::from_secs(60), now, hour), "미래 수정 시각은 신선하지 않다");

        let dir = std::env::temp_dir().join(format!(
            "vpngate-test-{}-{}",
            std::process::id(),
            now.duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let path = cache_path(&dir);
        assert_eq!(path.file_name().unwrap(), "vpngate.csv");
        assert_eq!(load_cache(&path, hour), None, "파일이 없으면 None");
        save_cache(&path, "첫 번째").unwrap();
        assert_eq!(load_cache(&path, hour).as_deref(), Some("첫 번째"));
        save_cache(&path, "두 번째").unwrap();
        assert_eq!(load_cache(&path, hour).as_deref(), Some("두 번째"));
        assert!(!path.with_extension("csv.tmp").exists(), "임시 파일은 남지 않는다");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rank_orders_by_success_latency_speed_and_puts_unmeasured_last() {
        let servers = vec![
            server("a", "10.0.0.1", "JP", 5, 443, Proto::Tcp),
            server("b", "10.0.0.2", "JP", 10, 443, Proto::Tcp),
            server("c", "10.0.0.3", "JP", 1, 443, Proto::Tcp),
            server("d", "10.0.0.4", "JP", 999, 443, Proto::Udp),
            server("e", "10.0.0.5", "JP", 99, 443, Proto::Tcp),
        ];
        let probe = |idx: usize, ok: u32, avg: Option<f64>| Probe { idx, ok, rounds: 3, avg_ms: avg, skipped: false };
        let probes = vec![
            probe(0, 1, Some(5.0)),
            probe(1, 3, Some(50.0)),
            probe(2, 3, Some(20.0)),
            Probe { idx: 3, ok: 0, rounds: 0, avg_ms: None, skipped: true },
            probe(4, 3, Some(20.0)),
        ];
        assert_eq!(rank(&servers, &probes), vec![4, 2, 1, 0, 3]);
    }

    #[test]
    fn filter_country_ignores_case_and_empty_means_all() {
        let servers = vec![
            server("a", "10.0.0.1", "JP", 0, 443, Proto::Tcp),
            server("b", "10.0.0.2", "KR", 0, 443, Proto::Tcp),
            server("c", "10.0.0.3", "US", 0, 443, Proto::Tcp),
        ];
        assert_eq!(filter_country(&servers, &["jp"]), vec![0]);
        assert_eq!(filter_country(&servers, &["KR", "US"]), vec![1, 2]);
        assert_eq!(filter_country(&servers, &[]), vec![0, 1, 2]);
    }

    #[test]
    fn probe_all_measures_tcp_skips_udp_and_keeps_order() {
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open_port = open.local_addr().unwrap().port();
        let closed_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let servers = vec![
            server("tcp-open", "127.0.0.1", "JP", 0, open_port, Proto::Tcp),
            server("udp", "127.0.0.1", "JP", 0, open_port, Proto::Udp),
            server("tcp-closed", "127.0.0.1", "JP", 0, closed_port, Proto::Tcp),
        ];
        let probes = probe_all(&servers, 3, Duration::from_millis(500), 2);
        assert_eq!(probes.iter().map(|p| p.idx).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!((probes[0].ok, probes[0].rounds, probes[0].skipped), (3, 3, false));
        assert!(probes[0].avg_ms.is_some());
        assert_eq!((probes[1].ok, probes[1].rounds, probes[1].skipped), (0, 0, true));
        assert_eq!((probes[2].ok, probes[2].rounds, probes[2].avg_ms), (0, 3, None));
    }

    #[test]
    fn probe_cache_keeps_fresh_entries_and_drops_expired_future_or_broken_lines() {
        let text = "1.2.3.4:443,12.5,1000\n5.6.7.8:443,20.0,100\nbroken\n9.9.9.9:443,x,1000\n10.0.0.1:443,3.0,2000\n";
        let cache = parse_probe_cache(text, 1060, Duration::from_secs(600));
        assert_eq!(cache.len(), 1, "{cache:?}");
        assert_eq!(cache.get("1.2.3.4:443"), Some(&(12.5, 1000)));
    }

    #[test]
    fn probe_cache_roundtrips_through_a_file_and_expires_after_an_hour() {
        let now = unix_now();
        let dir = std::env::temp_dir().join(format!("vpngate-probe-test-{}-{now}", std::process::id()));
        let path = probe_cache_path(&dir);
        assert!(path.ends_with("vpngate-probe.csv"));
        assert!(load_probe_cache(&path, now, PROBE_CACHE_MAX_AGE).is_empty(), "파일이 없으면 빈 캐시");

        let mut cache = ProbeCache::new();
        cache.insert("1.2.3.4:443".to_string(), (12.5, now));
        cache.insert("5.6.7.8:1194".to_string(), (80.25, now - 60));
        save_probe_cache(&path, &cache).unwrap();
        assert!(!path.with_extension("csv.tmp").exists(), "임시 파일은 남지 않는다");
        assert_eq!(load_probe_cache(&path, now, PROBE_CACHE_MAX_AGE), cache);
        assert!(load_probe_cache(&path, now + 3700, PROBE_CACHE_MAX_AGE).is_empty(), "1시간이 지나면 버린다");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// 실제 VPN Gate 목록을 받아 파싱 개수를 본다. 망에 접속하므로 수동으로만 돌린다: cargo test -- --ignored vpngate
    #[test]
    #[ignore]
    fn live_list_parses_over_fifty() {
        let text = fetch_list(http_get_direct).expect("목록 받기 실패");
        let servers = parse_list(&text);
        eprintln!("실제 목록 파싱 {}개", servers.len());
        assert!(servers.len() >= 50, "파싱 {}개", servers.len());
    }

    #[test]
    #[ignore]
    fn live_system_curl_fetches_vpngate_list() {
        let text = http_get_system_curl(LIST_URL).expect("시스템 curl로 목록 받기");
        let n = parse_list(&text).len();
        eprintln!("시스템 curl 목록 파싱 {n}개");
        assert!(n >= 50, "파싱 {n}개");
    }

}
