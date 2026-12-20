//! GitHub 최신 릴리스를 로컬 프록시 경유로 확인하고 설치 파일을 내려받아 SHA256을 검증하는 업데이트 모듈

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::ClientConnection;

/// 최신 릴리스를 묻는 GitHub API 주소다.
pub const RELEASES_API: &str = "https://api.github.com/repos/mikichat/sni-browser/releases/latest";

/// 검사 간격이다. 마지막 검사 뒤 하루가 지나야 다시 검사한다.
const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
/// 릴리스 JSON 조회의 연결·유휴·전체 제한 시간이다.
const TIMEOUT: Duration = Duration::from_secs(5);
/// 응답 전체 크기의 상한(바이트)이다. 릴리스 JSON은 이보다 훨씬 작다.
const MAX_RESPONSE: usize = 1024 * 1024;
/// JSON 중첩 깊이의 상한이다. 악성 입력으로 스택이 넘치지 않게 한다.
const MAX_DEPTH: usize = 64;

/// 다운로드 연결에 거는 제한 시간이다.
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 다운로드 소켓이 이 시간 동안 아무 응답이 없으면 실패한다.
const DOWNLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// 리다이렉트를 포함한 다운로드 전체의 제한 시간이다.
const DOWNLOAD_TOTAL_TIMEOUT: Duration = Duration::from_secs(600);
/// 설치 파일 크기의 상한이다.
const MAX_DOWNLOAD_BYTES: u64 = 200 * 1024 * 1024;
/// 다운로드 응답 헤더의 최대 크기다.
const MAX_HEAD: usize = 64 * 1024;
/// 리다이렉트를 따라가는 최대 횟수다.
const MAX_REDIRECTS: usize = 5;
/// 다운로드 주소의 최대 길이다.
const MAX_URL_LEN: usize = 4096;
/// chunked 크기 줄과 트레일러 한 줄의 최대 길이다.
const MAX_CHUNK_LINE: usize = 1024;
/// 설치 파일 이름의 최대 길이다.
const MAX_FILE_NAME_LEN: usize = 128;
/// GitHub 다운로드 주소의 호스트다.
const GITHUB_HOST: &str = "github.com";
/// 자산 리다이렉트를 받아 주는 호스트 목록이다.
const ASSET_HOSTS: [&str; 2] = ["objects.githubusercontent.com", "release-assets.githubusercontent.com"];
/// 테스트에서 현재 버전과 검사 간격을 바꾸는 환경 변수 이름이다.
const TEST_VERSION_ENV: &str = "SNI_UPDATE_TEST_CURRENT";

/// 업데이트 안내와 설치에 필요한 최신 릴리스 값이다.
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    /// GitHub 태그 원문이다(예: v0.11.0).
    pub tag: String,
    /// 태그에서 읽은 (메이저, 마이너, 패치)다.
    pub version: (u32, u32, u32),
    /// 릴리스 페이지 주소다.
    pub html_url: String,
    /// sni-browser-x.y.z-setup.exe 자산의 다운로드 주소다. 없으면 None이다.
    pub setup_url: Option<String>,
    /// 설치 파일의 기대 SHA256이다. 소문자 64자 hex이고 없거나 형식이 틀리면 None이다.
    pub setup_sha256: Option<String>,
}

/// 최신 릴리스 JSON에서 업데이트 안내에 필요한 값을 찾는다.
/// 태그가 x.y.z(앞의 v 허용) 꼴이 아니거나 태그·페이지 주소가 없으면 None이다.
/// 설치 자산은 태그 버전과 정확히 일치하는 sni-browser-x.y.z-setup.exe만 고르고 해시는 같은 자산의 digest에서 읽는다.
pub fn parse_latest(json: &str) -> Option<Release> {
    let root = parse_json(json)?;
    let tag = root.get("tag_name")?.as_str()?;
    let version = parse_version(tag)?;
    let html_url = root.get("html_url")?.as_str()?.to_string();
    let expected_name = setup_asset_name(version);
    let (setup_url, setup_sha256) = match root.get("assets") {
        Some(Json::Arr(assets)) => assets
            .iter()
            .find_map(|asset| setup_asset(asset, &expected_name))
            .unwrap_or((None, None)),
        _ => (None, None),
    };
    Some(Release {
        tag: tag.to_string(),
        version,
        html_url,
        setup_url,
        setup_sha256,
    })
}

/// 버전으로 기대하는 설치 자산 이름을 만든다.
fn setup_asset_name(version: (u32, u32, u32)) -> String {
    format!("sni-browser-{}.{}.{}-setup.exe", version.0, version.1, version.2)
}

/// 자산 하나가 기대하는 설치 자산 이름과 같으면 (다운로드 주소, 해시)를 돌려준다.
/// 다운로드 주소가 없으면 None이다. 해시가 없거나 형식이 틀리면 해시만 None이다.
fn setup_asset(asset: &Json, expected_name: &str) -> Option<(Option<String>, Option<String>)> {
    let name = asset.get("name")?.as_str()?;
    if !name.eq_ignore_ascii_case(expected_name) {
        return None;
    }
    let url = asset.get("browser_download_url")?.as_str()?.to_string();
    let digest = asset.get("digest").and_then(Json::as_str).and_then(parse_digest);
    Some((Some(url), digest))
}

/// GitHub 자산의 digest 값을 검사해 소문자 64자 hex를 돌려준다.
/// sha256: 접두사 뒤에 정확히 64자 hex가 아니면 None이다.
fn parse_digest(value: &str) -> Option<String> {
    let hex = value.strip_prefix("sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.to_ascii_lowercase())
}

/// 현재 버전(0.10.0이나 v0.10.0)보다 최신이면 true다. 현재 버전을 읽을 수 없으면 false다.
pub fn is_newer(current: &str, latest: (u32, u32, u32)) -> bool {
    parse_version(current).is_some_and(|cur| latest > cur)
}

/// 마지막 검사 시각(유닉스 초)부터 하루가 지났으면 검사한다. 한 번도 안 했으면(0) 검사한다.
/// 마지막 시각이 지금보다 미래면(시계가 뒤로 간 경우) 검사한다.
pub fn should_check(last_unix: u64, now: u64) -> bool {
    now < last_unix || now - last_unix >= CHECK_INTERVAL_SECS
}

/// 현재 버전 문자열이다. SNI_UPDATE_TEST_CURRENT가 설정돼 있으면 그 값, 없으면 패키지 버전이다.
pub fn current_version() -> String {
    std::env::var(TEST_VERSION_ENV).unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string())
}

/// SNI_UPDATE_TEST_CURRENT가 설정돼 있으면 true다. 이때는 하루 1회 간격을 무시하고 검사한다.
pub fn test_override_active() -> bool {
    std::env::var_os(TEST_VERSION_ENV).is_some()
}

/// 무인 설치 인자다. 설치 뒤 앱을 다시 실행하도록 /RELAUNCH=1을 준다.
pub fn installer_args() -> [&'static str; 4] {
    ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/RELAUNCH=1"]
}

/// 설치 프로그램을 무인 인자로 분리 실행하고 기다리지 않는다. 경로는 절대 경로여야 한다.
pub fn launch_installer(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("설치 프로그램 경로가 절대 경로가 아닙니다".into());
    }
    if !path.is_file() {
        return Err("설치 프로그램 파일이 없습니다".into());
    }
    std::process::Command::new(path)
        .args(installer_args())
        .spawn()
        .map(|_child| ())
        .map_err(|e| format!("설치 프로그램 실행 실패: {e}"))
}

/// 제한 시간 안에서 소켓 읽기·쓰기에 거는 대기 시간을 계산한다.
fn bounded_wait(deadline: Instant, idle: Duration) -> io::Result<Duration> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "제한 시간 초과"))?;
    Ok(left.min(idle))
}

/// 프록시 CONNECT 단계에서 소켓에 전체 기한과 유휴 시간을 적용하는 래퍼다.
struct DeadlineIo<'a> {
    sock: &'a mut TcpStream,
    deadline: Instant,
    idle: Duration,
}

impl Read for DeadlineIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let wait = bounded_wait(self.deadline, self.idle)?;
        self.sock.set_read_timeout(Some(wait))?;
        self.sock.read(buf)
    }
}

impl Write for DeadlineIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let wait = bounded_wait(self.deadline, self.idle)?;
        self.sock.set_write_timeout(Some(wait))?;
        self.sock.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// 프록시 터널 위의 TLS 스트림이다. 소켓 읽기·쓰기마다 전체 기한과 유휴 시간을 적용한다.
struct HttpsStream {
    inner: rustls::StreamOwned<ClientConnection, TcpStream>,
    deadline: Instant,
    idle: Duration,
}

impl Read for HttpsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let wait = bounded_wait(self.deadline, self.idle)?;
        self.inner.sock.set_read_timeout(Some(wait))?;
        self.inner.sock.set_write_timeout(Some(wait))?;
        self.inner.read(buf)
    }
}

impl Write for HttpsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let wait = bounded_wait(self.deadline, self.idle)?;
        self.inner.sock.set_read_timeout(Some(wait))?;
        self.inner.sock.set_write_timeout(Some(wait))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// 로컬 프록시에 CONNECT 터널을 열고 rustls로 감싼다. 매번 새 TLS 세션을 만들고 인증서 검증 설정은 tls::build_config를 쓴다.
fn connect_tls(
    proxy_port: u16,
    host: &str,
    deadline: Instant,
    idle: Duration,
    connect_timeout: Duration,
) -> Result<HttpsStream, String> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or("제한 시간이 지났습니다")?;
    let wait = connect_timeout.min(left);
    let proxy = SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let mut sock = TcpStream::connect_timeout(&proxy, wait)
        .map_err(|e| format!("프록시 연결 실패: {e}"))?;
    let reply = {
        let mut io = DeadlineIo {
            sock: &mut sock,
            deadline,
            idle,
        };
        io.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
            .map_err(|e| format!("CONNECT 전송 실패: {e}"))?;
        read_head(&mut io)?
    };
    if !(reply.starts_with("HTTP/1.1 200") || reply.starts_with("HTTP/1.0 200")) {
        return Err(format!("프록시 터널 거부: {}", reply.lines().next().unwrap_or("")));
    }
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("호스트 이름 오류: {e}"))?;
    let conn = ClientConnection::new(crate::tls::build_config(), name)
        .map_err(|e| format!("TLS 준비 실패: {e}"))?;
    Ok(HttpsStream {
        inner: rustls::StreamOwned::new(conn, sock),
        deadline,
        idle,
    })
}

/// 로컬 프록시(127.0.0.1:proxy_port)에 CONNECT 터널을 열고 GitHub API에 HTTPS GET을 보낸다.
/// 응답이 200이면 본문 JSON 문자열을 돌려준다. 요청에는 User-Agent(SNIBrowser/버전)만 담고 사용자 정보는 보내지 않는다.
/// 프록시 연결부터 응답 끝까지 5초를 넘기면 실패한다. 호출하는 쪽은 백그라운드 스레드에서 불러야 한다.
pub fn fetch_latest(proxy_port: u16) -> Result<String, String> {
    fetch_json(proxy_port, RELEASES_API)
}

/// 프록시 경유로 GitHub API 주소 하나를 GET해 200 응답 본문을 문자열로 돌려준다.
fn fetch_json(proxy_port: u16, url: &str) -> Result<String, String> {
    let (host, path) = split_https_url(url).ok_or("업데이트 주소 형식이 잘못되었습니다")?;
    let deadline = Instant::now() + TIMEOUT;
    let mut tls = connect_tls(proxy_port, host, deadline, TIMEOUT, TIMEOUT)?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SNIBrowser/{}\r\nAccept: application/vnd.github+json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    tls.write_all(request.as_bytes())
        .map_err(|e| format!("요청 전송 실패: {e}"))?;
    let raw = read_all(&mut tls)?;

    let pos = crate::tls::find_sub(&raw, b"\r\n\r\n").ok_or("응답에 헤더가 없습니다")?;
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    let status_line = head.lines().next().unwrap_or("");
    if status_line.split_whitespace().nth(1) != Some("200") {
        return Err(format!("GitHub 응답 상태: {status_line}"));
    }
    let body = crate::decode_body(&head, raw[pos + 4..].to_vec());
    String::from_utf8(body).map_err(|_| "응답이 UTF-8이 아닙니다".to_string())
}

/// 프록시 CONNECT 응답 헤더를 한 바이트씩 읽는다. 터널 뒤의 TLS 바이트를 먼저 가져가지 않으려고 줄 단위로 읽지 않는다.
fn read_head(stream: &mut impl Read) -> Result<String, String> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        let n = stream
            .read(&mut byte)
            .map_err(|e| format!("프록시 응답 읽기 실패: {e}"))?;
        if n == 0 {
            return Err("프록시가 응답 없이 연결을 닫았습니다".into());
        }
        raw.push(byte[0]);
        if raw.len() > 8192 {
            return Err("프록시 응답 헤더가 너무 깁니다".into());
        }
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// HTTP 응답 헤더를 한 바이트씩 읽는다. 본문 첫 바이트를 넘어 읽지 않는다.
fn read_response_head(stream: &mut impl Read) -> Result<String, String> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        let n = stream
            .read(&mut byte)
            .map_err(|e| format!("응답 헤더 읽기 실패: {e}"))?;
        if n == 0 {
            return Err("응답이 헤더를 보내기 전에 연결을 닫았습니다".into());
        }
        raw.push(byte[0]);
        if raw.len() > MAX_HEAD {
            return Err("응답 헤더가 너무 큽니다".into());
        }
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// 응답 헤더(head)에서 첫 줄의 상태 코드를 읽는다.
fn status_code(head: &str) -> Option<u16> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// 응답 헤더에서 이름이 name인 첫 값(앞뒤 공백 제거)을 꺼낸다. 이름은 대소문자를 구분하지 않는다.
fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

/// 리다이렉트로 따라갈 상태 코드인지 본다.
fn is_redirect_status(code: u16) -> bool {
    matches!(code, 301 | 302 | 303 | 307 | 308)
}

/// 응답 헤더의 Transfer-Encoding 목록에 chunked가 있는지 본다.
fn is_chunked_head(head: &str) -> bool {
    header_value(head, "transfer-encoding")
        .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")))
}

/// TLS 응답을 끝까지 읽는다. close_notify 없이 닫힌 연결은 받은 만큼 돌려준다.
/// 본문이 잘렸다면 JSON 해석 단계에서 걸러진다.
fn read_all(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_RESPONSE {
                    return Err("응답이 너무 큽니다".into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("응답 읽기 실패: {e}")),
        }
    }
    Ok(raw)
}

/// https://호스트/경로 꼴 주소를 (호스트, /경로)로 나눈다. 릴리스 API 조회에만 쓴다.
fn split_https_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let slash = rest.find('/')?;
    Some((&rest[..slash], &rest[slash..]))
}

/// 검사를 마친 다운로드 주소다. host는 소문자이고 path는 /로 시작한다.
#[derive(Debug, Clone, PartialEq)]
struct HttpsUrl {
    host: String,
    path: String,
}

/// 다운로드 주소를 검사한다. https만 허용하고 포트·사용자 정보·제어 문자·점 세그먼트를 거부한다.
/// 호스트는 github.com(/releases/download/ 경로만)과 GitHub 자산 호스트 목록만 허용한다.
fn validate_download_url(url: &str) -> Result<HttpsUrl, String> {
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return Err("다운로드 주소 길이가 잘못되었습니다".into());
    }
    if url
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b >= 0x80 || b == b'\\')
    {
        return Err("다운로드 주소에 허용되지 않는 문자가 있습니다".into());
    }
    if url.contains('#') {
        return Err("다운로드 주소에 # 조각이 있습니다".into());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or("다운로드 주소는 https만 허용합니다")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("다운로드 주소에 호스트가 없습니다".into());
    }
    if authority.contains('@') {
        return Err("다운로드 주소에 사용자 정보가 있습니다".into());
    }
    if authority.contains(':') {
        return Err("다운로드 주소에 포트가 있습니다".into());
    }
    let host = authority.to_ascii_lowercase();
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err("다운로드 호스트 이름이 잘못되었습니다".into());
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err("다운로드 주소 경로에 점 세그먼트가 있습니다".into());
    }
    if host == GITHUB_HOST {
        if !is_github_release_download_path(path) {
            return Err("GitHub 다운로드 경로가 아닙니다".into());
        }
    } else if !ASSET_HOSTS.contains(&host.as_str()) {
        return Err(format!("허용되지 않는 다운로드 호스트입니다: {host}"));
    }
    Ok(HttpsUrl {
        host,
        path: path.to_string(),
    })
}

/// GitHub 경로가 /<소유자>/<저장소>/releases/download/<파일> 꼴인지 본다.
fn is_github_release_download_path(path: &str) -> bool {
    let path_only = path.split(['?', '#']).next().unwrap_or("");
    let mut segs = path_only.split('/');
    if segs.next() != Some("") {
        return false;
    }
    let owner = segs.next().unwrap_or("");
    let repo = segs.next().unwrap_or("");
    let kind = segs.next().unwrap_or("");
    let action = segs.next().unwrap_or("");
    let file = segs.next().unwrap_or("");
    !owner.is_empty() && !repo.is_empty() && kind == "releases" && action == "download" && !file.is_empty()
}

/// 리다이렉트 Location 값을 풀어 새 주소로 검사한다. 절대·루트 상대·상대 경로와 //호스트 꼴을 처리한다.
fn resolve_location(base: &HttpsUrl, location: &str) -> Result<HttpsUrl, String> {
    if location.is_empty() {
        return Err("Location이 비어 있습니다".into());
    }
    if location
        .bytes()
        .any(|b| b < 0x21 || b == 0x7f || b >= 0x80 || b == b'\\')
    {
        return Err("Location에 허용되지 않는 문자가 있습니다".into());
    }
    if location.starts_with("//") {
        return validate_download_url(&format!("https:{location}"));
    }
    if let Some(i) = location.find(':') {
        let prefix_end = location.find(['/', '?', '#']).unwrap_or(location.len());
        if i < prefix_end {
            if location.starts_with("https://") {
                return validate_download_url(location);
            }
            return Err("리다이렉트 대상은 https만 허용합니다".into());
        }
    }
    if location.starts_with('/') {
        return validate_download_url(&format!("https://{}{}", base.host, location));
    }
    let base_path = base.path.split(['?', '#']).next().unwrap_or("/");
    if location.starts_with('?') {
        return validate_download_url(&format!("https://{}{}{}", base.host, base_path, location));
    }
    let dir = &base_path[..base_path.rfind('/').map_or(0, |i| i + 1)];
    validate_download_url(&format!("https://{}{}{}", base.host, dir, location))
}

/// URL 경로의 마지막 조각을 설치 파일 이름으로 꺼내 검사한다.
fn file_name_from_url(url: &HttpsUrl) -> Result<String, String> {
    let path_only = url.path.split(['?', '#']).next().unwrap_or("");
    let name = path_only.rsplit('/').next().unwrap_or("");
    validate_asset_file_name(name)?;
    Ok(name.to_string())
}

/// 설치 파일 이름이 안전한지 검사한다. 경로 구분자, .., 제어 문자를 거부하고 -setup.exe로 끝나야 한다.
fn validate_asset_file_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_FILE_NAME_LEN {
        return Err("설치 파일 이름이 비었거나 너무 깁니다".into());
    }
    if name == "." || name.contains("..") {
        return Err("설치 파일 이름에 ..가 있습니다".into());
    }
    if name.contains('/') || name.contains('\\') || name.contains(':') {
        return Err("설치 파일 이름에 경로 문자가 있습니다".into());
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
        return Err("설치 파일 이름에 허용되지 않는 문자가 있습니다".into());
    }
    if !name.to_ascii_lowercase().ends_with("-setup.exe") {
        return Err("설치 파일 이름이 -setup.exe로 끝나지 않습니다".into());
    }
    Ok(())
}

/// 64자 hex 문자열인지 본다.
fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 바이트열을 소문자 hex 문자열로 바꾼다.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 파일 전체의 SHA256을 소문자 hex로 계산한다.
fn file_sha256_hex(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        ctx.update(&buf[..n]);
    }
    Ok(hex_encode(ctx.finish().as_ref()))
}

/// chunked 본문을 흘려 읽는 해독기다. 크기 줄·확장·트레일러를 처리하고 깨진 형식은 오류로 돌려준다.
enum ChunkState {
    Size,
    Data,
    DataCrlf,
    Trailer,
    Done,
}

struct ChunkedReader<'a> {
    inner: &'a mut dyn Read,
    state: ChunkState,
    remaining: u64,
    line: Vec<u8>,
}

impl<'a> ChunkedReader<'a> {
    fn new(inner: &'a mut dyn Read) -> Self {
        Self {
            inner,
            state: ChunkState::Size,
            remaining: 0,
            line: Vec::new(),
        }
    }
}

/// 스트림에서 한 바이트를 읽는다. 연결이 닫히면 None이다.
fn read_one(stream: &mut dyn Read) -> io::Result<Option<u8>> {
    let mut buf = [0u8; 1];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(buf[0])),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                ChunkState::Done => return Ok(0),
                ChunkState::Size => {
                    self.line.clear();
                    let line = loop {
                        match read_one(self.inner)? {
                            None => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "chunked 크기 줄이 끝나기 전에 연결이 닫혔습니다",
                                ))
                            }
                            Some(b'\n') => break std::mem::take(&mut self.line),
                            Some(b) => {
                                self.line.push(b);
                                if self.line.len() > MAX_CHUNK_LINE {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "chunked 크기 줄이 너무 깁니다",
                                    ));
                                }
                            }
                        }
                    };
                    let mut line = line;
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    let size_text = line.split(|&c| c == b';').next().unwrap_or(&[]);
                    let size_text = std::str::from_utf8(size_text).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "chunked 크기 줄이 UTF-8이 아닙니다")
                    })?;
                    let size_text = size_text.trim();
                    if size_text.is_empty()
                        || size_text.len() > 16
                        || !size_text.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked 크기 줄이 잘못되었습니다",
                        ));
                    }
                    let size = u64::from_str_radix(size_text, 16).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "chunked 크기 줄이 잘못되었습니다")
                    })?;
                    if size == 0 {
                        self.state = ChunkState::Trailer;
                    } else {
                        self.remaining = size;
                        self.state = ChunkState::Data;
                    }
                }
                ChunkState::Data => {
                    let want = out
                        .len()
                        .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
                    let n = self.inner.read(&mut out[..want])?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunked 데이터가 끝나기 전에 연결이 닫혔습니다",
                        ));
                    }
                    self.remaining -= n as u64;
                    if self.remaining == 0 {
                        self.state = ChunkState::DataCrlf;
                    }
                    return Ok(n);
                }
                ChunkState::DataCrlf => {
                    let first = read_one(self.inner)?.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunked 데이터 뒤 CRLF가 없습니다",
                        )
                    })?;
                    let second = read_one(self.inner)?.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunked 데이터 뒤 CRLF가 없습니다",
                        )
                    })?;
                    if first != b'\r' || second != b'\n' {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked 데이터 뒤 CRLF가 없습니다",
                        ));
                    }
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailer => {
                    self.line.clear();
                    loop {
                        match read_one(self.inner)? {
                            None => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "chunked 마지막 줄이 끝나기 전에 연결이 닫혔습니다",
                                ))
                            }
                            Some(b'\n') => break,
                            Some(b) => {
                                self.line.push(b);
                                if self.line.len() > MAX_CHUNK_LINE {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "chunked 트레일러가 너무 깁니다",
                                    ));
                                }
                            }
                        }
                    }
                    if self.line.last() == Some(&b'\r') {
                        self.line.pop();
                    }
                    if self.line.is_empty() {
                        self.state = ChunkState::Done;
                        return Ok(0);
                    }
                }
            }
        }
    }
}

/// 본문을 흘려 읽어 .part 파일에 쓰고 SHA256을 계산한다. 일치하면 최종 이름으로 바꾸고 경로를 돌려준다.
/// 형식이 틀린 기대 해시, 크기 초과, 읽기 오류, 크기 불일치, 해시 불일치에서는 .part 파일을 지우고 실패한다.
fn store_verified_reader(
    part_path: &Path,
    final_path: &Path,
    expected_sha256: &str,
    reader: &mut dyn Read,
    expected_len: Option<u64>,
    max_bytes: u64,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<PathBuf, String> {
    if !is_sha256_hex(expected_sha256) {
        return Err("기대 SHA256 값의 형식이 잘못되었습니다".into());
    }
    let expected = expected_sha256.to_ascii_lowercase();
    if let Some(len) = expected_len {
        if len > max_bytes {
            return Err(format!("설치 파일이 너무 큽니다({len}바이트)"));
        }
    }
    let result = write_verified(
        part_path,
        final_path,
        &expected,
        reader,
        expected_len,
        max_bytes,
        progress,
    );
    if result.is_err() {
        let _ = fs::remove_file(part_path);
    }
    result
}

/// store_verified_reader의 본체다. 호출자는 실패 시 .part 파일을 정리해야 한다.
fn write_verified(
    part_path: &Path,
    final_path: &Path,
    expected: &str,
    reader: &mut dyn Read,
    expected_len: Option<u64>,
    max_bytes: u64,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<PathBuf, String> {
    match fs::remove_file(part_path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("이전 임시 파일을 지우지 못했습니다: {e}")),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(part_path)
        .map_err(|e| format!("임시 파일을 만들지 못했습니다: {e}"))?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    progress(0, expected_len);
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("설치 파일을 받지 못했습니다: {e}")),
        };
        total = total.checked_add(n as u64).ok_or("설치 파일 크기가 넘칩니다")?;
        if total > max_bytes {
            return Err(format!("설치 파일이 너무 큽니다({max_bytes}바이트 상한 초과)"));
        }
        if let Some(len) = expected_len {
            if total > len {
                return Err("받은 바이트가 Content-Length보다 많습니다".into());
            }
        }
        ctx.update(&buf[..n]);
        file.write_all(&buf[..n])
            .map_err(|e| format!("임시 파일 쓰기 실패: {e}"))?;
        progress(total, expected_len);
    }
    file.flush().map_err(|e| format!("임시 파일 쓰기 실패: {e}"))?;
    drop(file);
    if let Some(len) = expected_len {
        if total != len {
            return Err(format!("받은 크기가 Content-Length와 다릅니다: {total} != {len}"));
        }
    }
    let digest = ctx.finish();
    let actual = hex_encode(digest.as_ref());
    if actual != expected {
        return Err(format!("SHA256 불일치: 기대 {expected}, 실제 {actual}"));
    }
    if final_path.exists() {
        fs::remove_file(final_path).map_err(|e| format!("이전 설치 파일을 지우지 못했습니다: {e}"))?;
    }
    fs::rename(part_path, final_path).map_err(|e| format!("설치 파일 이름을 바꾸지 못했습니다: {e}"))?;
    Ok(final_path.to_path_buf())
}

/// 새 버전의 설치 파일을 로컬 프록시 경유로 내려받아 SHA256을 검증하고 검증된 파일 경로를 돌려준다.
/// setup_url과 setup_sha256이 모두 있어야 한다. 이미 최종 파일이 있고 해시가 맞으면 다시 받지 않는다.
/// 진행 콜백은 (받은 바이트, Content-Length 또는 없으면 None)을 받는다. 호출하는 쪽은 백그라운드 스레드에서 불러야 한다.
pub fn download_setup(
    proxy_port: u16,
    release: &Release,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<PathBuf, String> {
    let setup_url = release.setup_url.as_deref().ok_or("설치 파일 주소가 없습니다")?;
    let expected = release.setup_sha256.as_deref().ok_or("설치 파일 해시가 없습니다")?;
    if !is_sha256_hex(expected) {
        return Err("설치 파일 해시 형식이 잘못되었습니다".into());
    }
    let expected = expected.to_ascii_lowercase();
    let mut url = validate_download_url(setup_url)?;
    let file_name = file_name_from_url(&url)?;
    let dir = std::env::temp_dir().join("sni-browser-update");
    fs::create_dir_all(&dir).map_err(|e| format!("업데이트 폴더를 만들지 못했습니다: {e}"))?;
    let final_path = dir.join(&file_name);
    let part_path = dir.join(format!("{file_name}.part"));
    if final_path.is_file() && file_sha256_hex(&final_path).ok().as_deref() == Some(expected.as_str()) {
        let len = fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);
        progress(len, Some(len));
        return Ok(final_path);
    }

    let deadline = Instant::now() + DOWNLOAD_TOTAL_TIMEOUT;
    let mut redirects = 0usize;
    loop {
        let host = url.host.clone();
        let path = url.path.clone();
        let mut tls = connect_tls(
            proxy_port,
            &host,
            deadline,
            DOWNLOAD_IDLE_TIMEOUT,
            DOWNLOAD_CONNECT_TIMEOUT,
        )?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SNIBrowser/{}\r\nAccept: application/octet-stream\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        );
        tls.write_all(request.as_bytes())
            .map_err(|e| format!("다운로드 요청 전송 실패: {e}"))?;
        let head = read_response_head(&mut tls)?;
        let code = status_code(&head).ok_or("응답 상태 줄을 해석하지 못했습니다")?;
        if is_redirect_status(code) {
            if redirects >= MAX_REDIRECTS {
                return Err(format!("리다이렉트가 너무 많습니다(최대 {MAX_REDIRECTS}회)"));
            }
            let location = header_value(&head, "location")
                .ok_or("리다이렉트 응답에 Location이 없습니다")?
                .to_string();
            url = resolve_location(&url, &location)?;
            redirects += 1;
            continue;
        }
        if code != 200 {
            return Err(format!("설치 파일 응답 상태: {code}"));
        }
        if header_value(&head, "content-encoding")
            .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
        {
            return Err("압축된 설치 파일 응답은 받지 않습니다".into());
        }
        let chunked = is_chunked_head(&head);
        let content_length = match header_value(&head, "content-length") {
            Some(v) => Some(
                v.trim()
                    .parse::<u64>()
                    .map_err(|_| "Content-Length 값이 잘못되었습니다".to_string())?,
            ),
            None => None,
        };
        if chunked {
            if content_length.is_some() {
                return Err("응답에 Content-Length와 chunked가 모두 있습니다".into());
            }
            let mut reader = ChunkedReader::new(&mut tls);
            return store_verified_reader(
                &part_path,
                &final_path,
                &expected,
                &mut reader,
                None,
                MAX_DOWNLOAD_BYTES,
                progress,
            );
        }
        let len = content_length.ok_or("응답에 Content-Length가 없습니다")?;
        if len > MAX_DOWNLOAD_BYTES {
            return Err(format!("설치 파일이 너무 큽니다({len}바이트)"));
        }
        return store_verified_reader(
            &part_path,
            &final_path,
            &expected,
            &mut tls,
            Some(len),
            MAX_DOWNLOAD_BYTES,
            progress,
        );
    }
}

/// x.y.z나 vx.y.z 꼴을 (x, y, z)로 읽는다. 그 밖의 형식은 None이다.
fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let text = text.trim();
    let text = text.strip_prefix('v').or_else(|| text.strip_prefix('V')).unwrap_or(text);
    let mut parts = text.split('.');
    let major = parse_part(parts.next()?)?;
    let minor = parse_part(parts.next()?)?;
    let patch = parse_part(parts.next()?)?;
    parts.next().is_none().then_some((major, minor, patch))
}

/// 숫자만으로 이루어진 구성 요소를 읽는다. 빈 문자열, 부호, 공백은 허용하지 않는다.
fn parse_part(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// 파싱한 JSON 값이다. 숫자와 참·거짓·null은 형식만 확인하고 값은 버린다.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
    Other,
}

impl Json {
    /// 객체에서 키가 처음 나오는 값을 찾는다.
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// JSON 텍스트를 값 트리로 바꾼다. 형식이 틀리거나 뒤에 글자가 남으면 None이다.
fn parse_json(text: &str) -> Option<Json> {
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    let value = p.value(0)?;
    p.skip_ws();
    (p.i == p.s.len()).then_some(value)
}

/// 재귀 하강 JSON 파서다. 바이트 단위로 읽고, 문자열은 UTF-8이 깨지지 않게 ASCII 구분자에서만 끊는다.
struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(Json::Str),
            b't' => self.literal("true"),
            b'f' => self.literal("false"),
            b'n' => self.literal("null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn literal(&mut self, word: &str) -> Option<Json> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Some(Json::Other)
        } else {
            None
        }
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.i;
        while matches!(self.peek(), Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')) {
            self.i += 1;
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).ok()?;
        text.parse::<f64>().ok()?;
        Some(Json::Other)
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.i += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek()? == b']' {
            self.i += 1;
            return Some(Json::Arr(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek()? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Some(Json::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.i += 1;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek()? == b'}' {
            self.i += 1;
            return Some(Json::Obj(fields));
        }
        loop {
            self.skip_ws();
            if self.peek()? != b'"' {
                return None;
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek()? != b':' {
                return None;
            }
            self.i += 1;
            let value = self.value(depth + 1)?;
            fields.push((key, value));
            self.skip_ws();
            match self.peek()? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(Json::Obj(fields));
                }
                _ => return None,
            }
        }
    }

    /// 여는 따옴표에서 시작하는 문자열을 읽는다. 제어 문자는 허용하지 않는다.
    fn string(&mut self) -> Option<String> {
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let b = self.peek()?;
            self.i += 1;
            match b {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let c = self.escape()?;
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                0..=0x1f => return None,
                _ => out.push(b),
            }
        }
    }

    /// 역슬래시 뒤의 이스케이프 하나를 읽는다. 짝 없는 서로게이트는 U+FFFD로 바꾼다.
    fn escape(&mut self) -> Option<char> {
        let b = self.peek()?;
        self.i += 1;
        Some(match b {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let hi = self.hex4()?;
                if (0xD800..0xDC00).contains(&hi) && self.s.get(self.i..self.i + 2) == Some(b"\\u") {
                    let save = self.i;
                    self.i += 2;
                    let lo = self.hex4()?;
                    if (0xDC00..0xE000).contains(&lo) {
                        return char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00));
                    }
                    self.i = save;
                }
                char::from_u32(hi).unwrap_or('\u{FFFD}')
            }
            _ => return None,
        })
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.s.get(self.i..self.i + 4)?;
        if !digits.iter().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.i += 4;
        let text = std::str::from_utf8(digits).ok()?;
        u32::from_str_radix(text, 16).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SAMPLE_DIGEST: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    const SAMPLE: &str = r#"{
  "url": "https://api.github.com/repos/mikichat/sni-browser/releases/1",
  "tag_name": "v0.11.0",
  "name": "0.11.0",
  "draft": false,
  "prerelease": false,
  "html_url": "https://github.com/mikichat/sni-browser/releases/tag/v0.11.0",
  "body": "탭 개선 \"빠른 전환\"\n예: \"tag_name\": \"v9.9.9\"",
  "assets": [
    {"name": "sni-browser-0.11.0-win-x64.zip", "browser_download_url": "https://github.com/x/app.zip", "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    {"name": "sni-browser-0.11.0-setup.exe", "browser_download_url": "https://github.com/x/setup.exe", "digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}
  ]
}"#;

    #[test]
    fn sample_gives_tag_version_page_setup_url_and_digest() {
        let r = parse_latest(SAMPLE).expect("유효한 릴리스");
        assert_eq!(r.tag, "v0.11.0");
        assert_eq!(r.version, (0, 11, 0));
        assert_eq!(r.html_url, "https://github.com/mikichat/sni-browser/releases/tag/v0.11.0");
        assert_eq!(r.setup_url.as_deref(), Some("https://github.com/x/setup.exe"));
        assert_eq!(r.setup_sha256.as_deref(), Some(SAMPLE_DIGEST));
    }

    #[test]
    fn tag_without_v_prefix_is_accepted() {
        let r = parse_latest(&SAMPLE.replace("v0.11.0\"", "0.11.0\"")).expect("v 없는 태그");
        assert_eq!(r.version, (0, 11, 0));
        assert_eq!(r.tag, "0.11.0");
    }

    #[test]
    fn zip_only_release_has_no_setup_url_or_digest() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"app.zip","browser_download_url":"https://x/app.zip","digest":"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url, None);
        assert_eq!(r.setup_sha256, None);
    }

    #[test]
    fn missing_assets_gives_no_setup_url_or_digest() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x"}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url, None);
        assert_eq!(r.setup_sha256, None);
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":null}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url, None);
        assert_eq!(r.setup_sha256, None);
    }

    #[test]
    fn setup_name_match_ignores_case() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"SNI-Browser-1.0.0-SETUP.EXE","browser_download_url":"https://x/s.exe"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url.as_deref(), Some("https://x/s.exe"));
        assert_eq!(r.setup_sha256, None);
    }

    #[test]
    fn setup_asset_without_download_url_is_skipped() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"sni-browser-1.0.0-setup.exe"},{"name":"sni-browser-1.0.0-setup.exe","browser_download_url":"https://x/b.exe"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url.as_deref(), Some("https://x/b.exe"));
    }

    #[test]
    fn different_version_setup_asset_is_not_selected() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"sni-browser-0.9.9-setup.exe","browser_download_url":"https://x/old.exe","digest":"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url, None);
        assert_eq!(r.setup_sha256, None);
    }

    #[test]
    fn setup_name_must_match_exactly() {
        for name in [
            "sni-browser-1.0.0-setup.exe.bak",
            "evil-sni-browser-1.0.0-setup.exe",
            "sni-browser-1.0.0-setup.exe.tmp",
            "sni-browser-1.0.0-setup.exe ",
        ] {
            let json = format!(
                r#"{{"tag_name":"v1.0.0","html_url":"https://x","assets":[{{"name":"{name}","browser_download_url":"https://x/s.exe","digest":"sha256:{SAMPLE_DIGEST}"}}]}}"#
            );
            let r = parse_latest(&json).expect("유효한 릴리스");
            assert_eq!(r.setup_url, None, "이름 {name:?}");
            assert_eq!(r.setup_sha256, None, "이름 {name:?}");
        }
    }

    #[test]
    fn missing_or_invalid_digest_keeps_url_without_hash() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"sni-browser-1.0.0-setup.exe","browser_download_url":"https://x/s.exe"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url.as_deref(), Some("https://x/s.exe"));
        assert_eq!(r.setup_sha256, None);

        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"sni-browser-1.0.0-setup.exe","browser_download_url":"https://x/s.exe","digest":"sha256:1234"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url.as_deref(), Some("https://x/s.exe"));
        assert_eq!(r.setup_sha256, None);
    }

    #[test]
    fn digest_comes_from_the_same_asset() {
        let other = "1111111111111111111111111111111111111111111111111111111111111111";
        let json = format!(
            r#"{{"tag_name":"v1.0.0","html_url":"https://x","assets":[{{"name":"sni-browser-1.0.0-setup.exe","browser_download_url":"https://x/s.exe","digest":"sha256:{SAMPLE_DIGEST}"}},{{"name":"other-setup.exe","browser_download_url":"https://x/o.exe","digest":"sha256:{other}"}}]}}"#
        );
        let r = parse_latest(&json).expect("유효한 릴리스");
        assert_eq!(r.setup_url.as_deref(), Some("https://x/s.exe"));
        assert_eq!(r.setup_sha256.as_deref(), Some(SAMPLE_DIGEST));
    }

    #[test]
    fn digest_valid_lowercase_hex_is_kept() {
        assert_eq!(parse_digest(&format!("sha256:{SAMPLE_DIGEST}")), Some(SAMPLE_DIGEST.to_string()));
    }

    #[test]
    fn digest_uppercase_hex_is_lowercased() {
        let upper = SAMPLE_DIGEST.to_ascii_uppercase();
        assert_eq!(parse_digest(&format!("sha256:{upper}")), Some(SAMPLE_DIGEST.to_string()));
    }

    #[test]
    fn digest_wrong_length_prefix_or_chars_is_rejected() {
        let short = &SAMPLE_DIGEST[..63];
        let long = format!("{SAMPLE_DIGEST}0");
        let bad_chars = format!("sha256:{}", "g".repeat(64));
        for bad in [
            String::new(),
            "sha256:".to_string(),
            format!("sha256:{short}"),
            format!("sha256:{long}"),
            format!("sha512:{SAMPLE_DIGEST}"),
            format!("SHA256:{SAMPLE_DIGEST}"),
            format!(" {SAMPLE_DIGEST}"),
            SAMPLE_DIGEST.to_string(),
            bad_chars,
        ] {
            assert_eq!(parse_digest(&bad), None, "입력 {bad:?}");
        }
    }

    #[test]
    fn missing_tag_name_is_none() {
        assert_eq!(parse_latest(r#"{"html_url":"https://x"}"#), None);
    }

    #[test]
    fn tag_that_is_not_x_y_z_is_none() {
        for tag in ["latest", "v0.11", "v1.2.3.4", "v1.2.3-beta", "1.2.3+build", "v", ""] {
            let json = format!(r#"{{"tag_name":"{tag}","html_url":"https://x"}}"#);
            assert_eq!(parse_latest(&json), None, "태그 {tag:?}");
        }
    }

    #[test]
    fn missing_html_url_is_none() {
        assert_eq!(parse_latest(r#"{"tag_name":"v1.0.0"}"#), None);
    }

    #[test]
    fn truncated_or_empty_json_is_none() {
        assert_eq!(parse_latest(""), None);
        assert_eq!(parse_latest(&SAMPLE[..SAMPLE.len() / 2]), None);
        assert_eq!(parse_latest("<html>rate limit</html>"), None);
    }

    #[test]
    fn trailing_text_after_json_is_none() {
        let json = format!("{SAMPLE} x");
        assert_eq!(parse_latest(&json), None);
    }

    #[test]
    fn tag_text_inside_body_string_does_not_win() {
        // 본문 문자열 안의 tag_name은 최상위 키가 아니다.
        let json = r#"{"body":"\"tag_name\": \"v9.9.9\"","tag_name":"v0.11.0","html_url":"https://x"}"#;
        assert_eq!(parse_latest(json).expect("유효한 릴리스").version, (0, 11, 0));
    }

    #[test]
    fn unicode_escapes_in_names_are_decoded() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https:\/\/x","assets":[{"name":"sni\u002Dbrowser\u002D1.0.0\u002Dsetup.exe","browser_download_url":"https:\/\/x\/s.exe"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.html_url, "https://x");
        assert_eq!(r.setup_url.as_deref(), Some("https://x/s.exe"));
    }

    #[test]
    fn json_strings_keep_non_ascii_and_surrogate_pairs() {
        assert_eq!(parse_json(r#""가 \ud83d\ude00""#), Some(Json::Str("가 😀".into())));
    }

    #[test]
    fn json_lone_surrogate_becomes_replacement_char() {
        assert_eq!(parse_json(r#""\ud800""#), Some(Json::Str("\u{FFFD}".into())));
    }

    #[test]
    fn json_accepts_literals_and_numbers() {
        assert!(parse_json(r#"{"a":[true,false,null,-1.5e3,0]}"#).is_some());
        assert!(parse_json("  [ ]  ").is_some());
    }

    #[test]
    fn json_rejects_bad_syntax() {
        for bad in [r#"[1,]"#, r#"{"a":1,}"#, r#""\x""#, r#"{"a" 1}"#, "[1 2]", "tru", "-", "01x", "\"a\u{1}\""] {
            assert_eq!(parse_json(bad), None, "입력 {bad:?}");
        }
    }

    #[test]
    fn json_nesting_depth_is_limited() {
        let ok = format!("{}{}", "[".repeat(10), "]".repeat(10));
        assert!(parse_json(&ok).is_some());
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert_eq!(parse_json(&deep), None);
    }

    #[test]
    fn version_reads_with_and_without_prefix() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("V10.0.7"), Some((10, 0, 7)));
        assert_eq!(parse_version(" 0.10.0 "), Some((0, 10, 0)));
    }

    #[test]
    fn version_rejects_malformed_text() {
        for bad in ["1.2", "1.2.3.4", "1.2.x", "", "v", "1.-2.3", "+1.2.3", "99999999999.0.0", "1..3"] {
            assert_eq!(parse_version(bad), None, "입력 {bad:?}");
        }
    }

    #[test]
    fn newer_patch_minor_and_major_are_detected() {
        assert!(is_newer("0.10.0", (0, 10, 1)));
        assert!(is_newer("0.10.0", (0, 11, 0)));
        assert!(is_newer("0.10.9", (1, 0, 0)));
    }

    #[test]
    fn same_or_older_latest_is_not_newer() {
        assert!(!is_newer("0.10.0", (0, 10, 0)));
        assert!(!is_newer("0.10.1", (0, 10, 0)));
        assert!(!is_newer("1.0.0", (0, 99, 99)));
    }

    #[test]
    fn version_comparison_is_numeric_not_textual() {
        assert!(is_newer("0.9.9", (0, 10, 0)));
        assert!(!is_newer("0.10.0", (0, 9, 9)));
    }

    #[test]
    fn current_with_v_prefix_is_compared_correctly() {
        assert!(is_newer("v0.10.0", (0, 11, 0)));
        assert!(!is_newer("v0.11.0", (0, 11, 0)));
    }

    #[test]
    fn unreadable_current_version_is_never_newer() {
        assert!(!is_newer("dev", (9, 9, 9)));
        assert!(!is_newer("", (9, 9, 9)));
    }

    #[test]
    fn current_version_without_override_is_package_version() {
        if !test_override_active() {
            assert_eq!(current_version(), env!("CARGO_PKG_VERSION"));
        }
    }

    #[test]
    fn installer_args_are_silent_and_request_relaunch() {
        assert_eq!(
            installer_args(),
            ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/RELAUNCH=1"]
        );
    }

    #[test]
    fn launch_installer_rejects_missing_absolute_file() {
        let missing = std::env::temp_dir().join("sni-browser-update-test-no-such-installer.exe");
        let err = launch_installer(&missing).unwrap_err();
        assert!(err.contains("없습니다"), "{err}");
    }

    #[test]
    fn launch_installer_rejects_relative_path() {
        let err = launch_installer(Path::new("sni-browser-0.12.0-setup.exe")).unwrap_err();
        assert!(err.contains("절대 경로"), "{err}");
    }

    #[test]
    fn never_checked_is_due() {
        assert!(should_check(0, 1_800_000_000));
    }

    #[test]
    fn check_waits_one_full_day() {
        assert!(!should_check(1_000, 1_000 + CHECK_INTERVAL_SECS - 1));
        assert!(should_check(1_000, 1_000 + CHECK_INTERVAL_SECS));
        assert!(should_check(1_000, 1_000 + 2 * CHECK_INTERVAL_SECS));
    }

    #[test]
    fn clock_moved_backwards_is_due() {
        assert!(should_check(2_000, 1_000));
    }

    #[test]
    fn allowed_download_hosts_pass() {
        let gh = validate_download_url(
            "https://github.com/mikichat/sni-browser/releases/download/v0.12.0/sni-browser-0.12.0-setup.exe",
        )
        .unwrap();
        assert_eq!(gh.host, "github.com");
        assert_eq!(
            gh.path,
            "/mikichat/sni-browser/releases/download/v0.12.0/sni-browser-0.12.0-setup.exe"
        );
        let objects = validate_download_url(
            "https://objects.githubusercontent.com/github-production-release-asset/1?X-Amz-Signature=abc",
        )
        .unwrap();
        assert_eq!(objects.host, "objects.githubusercontent.com");
        let assets = validate_download_url("https://release-assets.githubusercontent.com/x/y").unwrap();
        assert_eq!(assets.host, "release-assets.githubusercontent.com");
        let upper = validate_download_url(
            "https://GitHub.com/a/b/releases/download/v1.0.0/x-setup.exe",
        )
        .unwrap();
        assert_eq!(upper.host, "github.com");
    }

    #[test]
    fn disallowed_hosts_and_schemes_are_rejected() {
        for bad in [
            "http://github.com/a/b/releases/download/v1/x-setup.exe",
            "ftp://github.com/a/b/releases/download/v1/x-setup.exe",
            "https://api.github.com/repos/mikichat/sni-browser/releases/latest",
            "https://github.com.evil.com/releases/download/v1/x-setup.exe",
            "https://evil.com/releases/download/v1/x-setup.exe",
            "https://objects.githubusercontent.com.evil.com/x",
            "https://github.com:443/releases/download/v1/x-setup.exe",
            "https://user@github.com/releases/download/v1/x-setup.exe",
            "https://github.com@evil.com/releases/download/v1/x-setup.exe",
            "https://github.com/releases/latest",
            "https://github.com/releases/download",
            "https://github.com/releases/download/../x",
            "https://github.com/releases/download/./x",
            "https:///releases/download/v1/x",
            "https://github.com/releases/download/v1/a b",
            "https://github.com/releases/download/v1/a\r\nX: y",
            "https://github.com/releases/download/v1/a\\b",
            "https://github.com/releases/download/v1/a\x7fb",
            "",
        ] {
            assert!(validate_download_url(bad).is_err(), "주소 {bad:?}");
        }
    }

    fn asset_base() -> HttpsUrl {
        validate_download_url("https://objects.githubusercontent.com/a/b/c").unwrap()
    }

    #[test]
    fn redirect_resolves_absolute_protocol_relative_and_relative_locations() {
        let base = validate_download_url(
            "https://github.com/mikichat/sni-browser/releases/download/v0.12.0/sni-browser-0.12.0-setup.exe",
        )
        .unwrap();
        let abs = resolve_location(
            &base,
            "https://release-assets.githubusercontent.com/github-production-release-asset/1?sig=abc",
        )
        .unwrap();
        assert_eq!(abs.host, "release-assets.githubusercontent.com");
        assert_eq!(abs.path, "/github-production-release-asset/1?sig=abc");

        let base = asset_base();
        let root = resolve_location(&base, "/d/e?x=1").unwrap();
        assert_eq!(root.host, "objects.githubusercontent.com");
        assert_eq!(root.path, "/d/e?x=1");
        let rel = resolve_location(&base, "next.exe").unwrap();
        assert_eq!(rel.path, "/a/b/next.exe");
        let query = resolve_location(&base, "?x=1").unwrap();
        assert_eq!(query.path, "/a/b/c?x=1");
        let proto_rel = resolve_location(&base, "//release-assets.githubusercontent.com/y").unwrap();
        assert_eq!(proto_rel.host, "release-assets.githubusercontent.com");
        assert_eq!(proto_rel.path, "/y");
    }

    #[test]
    fn redirect_rejects_other_schemes_hosts_and_bad_characters() {
        let base = asset_base();
        for bad in [
            "http://objects.githubusercontent.com/x",
            "https://evil.com/x",
            "https://github.com/releases/latest",
            "https://objects.githubusercontent.com/x\r\n",
            "https://objects.githubusercontent.com/a b",
            "",
            "next\r\nX: y",
            "../x.exe",
            "//evil.com/x",
            "//objects.githubusercontent.com/a/../b",
            "javascript:alert(1)",
        ] {
            assert!(resolve_location(&base, bad).is_err(), "Location {bad:?}");
        }
        let github = validate_download_url(
            "https://github.com/mikichat/sni-browser/releases/download/v0.12.0/sni-browser-0.12.0-setup.exe",
        )
        .unwrap();
        assert!(resolve_location(&github, "/other/path").is_err());
    }

    #[test]
    fn asset_file_names_are_validated() {
        assert!(validate_asset_file_name("sni-browser-0.12.0-setup.exe").is_ok());
        assert!(validate_asset_file_name("SNI-Browser-0.12.0-SETUP.EXE").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../x-setup.exe",
            "a/b-setup.exe",
            "a\\b-setup.exe",
            "a:b-setup.exe",
            "a..b-setup.exe",
            "x.exe",
            "foo bar-setup.exe",
            "x-setup.exe%00",
            "x-setup.exe\n",
            "설치-setup.exe",
            &"a".repeat(200),
        ] {
            assert!(validate_asset_file_name(bad).is_err(), "이름 {bad:?}");
        }
        let url = validate_download_url("https://objects.githubusercontent.com/a/sni-browser-0.12.0-setup.exe?x=1").unwrap();
        assert_eq!(file_name_from_url(&url).unwrap(), "sni-browser-0.12.0-setup.exe");
        let bad_url = validate_download_url("https://objects.githubusercontent.com/a/..%2Fx-setup.exe").unwrap();
        assert!(file_name_from_url(&bad_url).is_err());
    }

    #[test]
    fn chunked_body_is_decoded_with_extensions_and_trailers() {
        let input = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cursor = io::Cursor::new(input.as_slice());
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello world");

        let with_trailer = b"3\r\nabc\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let mut cursor = io::Cursor::new(with_trailer.as_slice());
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");

        let empty = b"0\r\n\r\n";
        let mut cursor = io::Cursor::new(empty.as_slice());
        let mut reader = ChunkedReader::new(&mut cursor);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert!(out.is_empty());
    }

    /// 한 바이트씩만 돌려주는 리더다. 작은 출력 버퍼와 함께 chunked 경계를 시험한다.
    struct OneByte<'a>(&'a [u8]);

    impl Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            match self.0.split_first() {
                Some((&first, rest)) => {
                    buf[0] = first;
                    self.0 = rest;
                    Ok(1)
                }
                None => Ok(0),
            }
        }
    }

    #[test]
    fn chunked_body_decodes_across_tiny_reads_and_writes() {
        let input = b"A\r\n0123456789\r\n1\r\nx\r\n0\r\n\r\n";
        let mut inner = OneByte(input);
        let mut reader = ChunkedReader::new(&mut inner);
        let mut out = Vec::new();
        let mut buf = [0u8; 2];
        loop {
            let n = reader.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, b"0123456789x");
    }

    #[test]
    fn chunked_body_rejects_malformed_input() {
        let bad_inputs: [&[u8]; 6] = [
            b"zz\r\nx\r\n0\r\n\r\n",
            b"3\r\nab",
            b"3\r\nabcX\r\n0\r\n\r\n",
            b"0\r\n",
            b"3\r\nabc\r\n0\r\nTrailer",
            b"-1\r\nx",
        ];
        for input in bad_inputs {
            let mut cursor = io::Cursor::new(input);
            let mut reader = ChunkedReader::new(&mut cursor);
            let mut out = Vec::new();
            let result = reader.read_to_end(&mut out);
            assert!(result.is_err(), "입력 {:?}", String::from_utf8_lossy(input));
        }
    }

    #[test]
    fn response_head_parsing_handles_status_and_headers() {
        let head = "HTTP/1.1 302 Found\r\nLocation: https://objects.githubusercontent.com/x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n";
        assert_eq!(status_code(head), Some(302));
        assert!(is_redirect_status(302));
        assert!(!is_redirect_status(200));
        assert_eq!(header_value(head, "location"), Some("https://objects.githubusercontent.com/x"));
        assert_eq!(header_value(head, "LOCATION"), Some("https://objects.githubusercontent.com/x"));
        assert_eq!(header_value(head, "missing"), None);
        assert!(is_chunked_head(head));
        assert!(is_chunked_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, CHUNKED\r\n\r\n"));
        assert!(!is_chunked_head("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"));
        assert_eq!(status_code("garbage"), None);
    }

    #[test]
    fn hex_encoding_and_hash_validation() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert!(is_sha256_hex(&"a".repeat(64)));
        assert!(is_sha256_hex(&"A".repeat(64)));
        assert!(!is_sha256_hex(&"a".repeat(63)));
        assert!(!is_sha256_hex(&"g".repeat(64)));
    }

    fn test_dir(name: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "sni-browser-update-test-{}-{}-{}",
            std::process::id(),
            name,
            n
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn store_verified_writes_part_then_final_and_reports_progress() {
        let dir = test_dir("store-ok");
        let part = dir.join("asset.part");
        let final_path = dir.join("asset.exe");
        let data = b"small installer bytes";
        let expected = hex_encode(ring::digest::digest(&ring::digest::SHA256, data).as_ref());
        let mut cursor = io::Cursor::new(data.as_slice());
        let mut calls: Vec<(u64, Option<u64>)> = Vec::new();
        let mut progress = |got: u64, total: Option<u64>| calls.push((got, total));
        let out = store_verified_reader(
            &part,
            &final_path,
            &expected,
            &mut cursor,
            Some(data.len() as u64),
            MAX_DOWNLOAD_BYTES,
            &mut progress,
        )
        .unwrap();
        assert_eq!(out, final_path);
        assert_eq!(fs::read(&final_path).unwrap(), data);
        assert!(!part.exists());
        assert_eq!(calls.first(), Some(&(0, Some(data.len() as u64))));
        assert_eq!(calls.last(), Some(&(data.len() as u64, Some(data.len() as u64))));
        assert_eq!(file_sha256_hex(&final_path).unwrap(), expected);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn store_verified_deletes_part_on_hash_mismatch() {
        let dir = test_dir("store-mismatch");
        let part = dir.join("asset.part");
        let final_path = dir.join("asset.exe");
        let data = b"tampered bytes";
        let expected = "0".repeat(64);
        let mut cursor = io::Cursor::new(data.as_slice());
        let mut progress = |_got: u64, _total: Option<u64>| {};
        let err = store_verified_reader(
            &part,
            &final_path,
            &expected,
            &mut cursor,
            Some(data.len() as u64),
            MAX_DOWNLOAD_BYTES,
            &mut progress,
        )
        .unwrap_err();
        assert!(err.contains("SHA256 불일치"), "{err}");
        assert!(!part.exists());
        assert!(!final_path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn store_verified_rejects_length_mismatch_and_excess_bytes() {
        let dir = test_dir("store-length");
        let part = dir.join("asset.part");
        let final_path = dir.join("asset.exe");
        let data = b"0123456789";
        let expected = hex_encode(ring::digest::digest(&ring::digest::SHA256, data).as_ref());
        let mut progress = |_got: u64, _total: Option<u64>| {};

        let mut cursor = io::Cursor::new(data.as_slice());
        let err = store_verified_reader(
            &part,
            &final_path,
            &expected,
            &mut cursor,
            Some(11),
            MAX_DOWNLOAD_BYTES,
            &mut progress,
        )
        .unwrap_err();
        assert!(err.contains("Content-Length"), "{err}");
        assert!(!part.exists());
        assert!(!final_path.exists());

        let mut cursor = io::Cursor::new(data.as_slice());
        let err = store_verified_reader(
            &part,
            &final_path,
            &expected,
            &mut cursor,
            None,
            5,
            &mut progress,
        )
        .unwrap_err();
        assert!(err.contains("너무 큽니다"), "{err}");
        assert!(!part.exists());
        assert!(!final_path.exists());

        let mut cursor = io::Cursor::new(data.as_slice());
        let err = store_verified_reader(
            &part,
            &final_path,
            "not-a-hash",
            &mut cursor,
            None,
            MAX_DOWNLOAD_BYTES,
            &mut progress,
        )
        .unwrap_err();
        assert!(err.contains("형식"), "{err}");
        assert!(!part.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn store_verified_accepts_uppercase_expected_hash() {
        let dir = test_dir("store-upper");
        let part = dir.join("asset.part");
        let final_path = dir.join("asset.exe");
        let data = b"upper hash";
        let expected = hex_encode(ring::digest::digest(&ring::digest::SHA256, data).as_ref()).to_ascii_uppercase();
        let mut cursor = io::Cursor::new(data.as_slice());
        let mut progress = |_got: u64, _total: Option<u64>| {};
        let out = store_verified_reader(
            &part,
            &final_path,
            &expected,
            &mut cursor,
            Some(data.len() as u64),
            MAX_DOWNLOAD_BYTES,
            &mut progress,
        )
        .unwrap();
        assert_eq!(out, final_path);
        assert_eq!(fs::read(&final_path).unwrap(), data);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fetch_fails_when_proxy_is_not_listening() {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let err = fetch_latest(port).unwrap_err();
        assert!(err.contains("프록시 연결 실패"), "{err}");
    }

    #[test]
    fn fetch_reports_proxy_refusing_the_tunnel() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
        });
        let err = fetch_latest(port).unwrap_err();
        server.join().unwrap();
        assert!(err.contains("403"), "{err}");
    }

    #[test]
    fn download_setup_rejects_missing_url_or_hash_without_network() {
        let mut progress = |_got: u64, _total: Option<u64>| {};
        let release = Release {
            tag: "v0.12.0".into(),
            version: (0, 12, 0),
            html_url: "https://x".into(),
            setup_url: None,
            setup_sha256: Some(SAMPLE_DIGEST.into()),
        };
        let err = download_setup(1, &release, &mut progress).unwrap_err();
        assert!(err.contains("주소"), "{err}");

        let release = Release {
            tag: "v0.12.0".into(),
            version: (0, 12, 0),
            html_url: "https://x".into(),
            setup_url: Some("https://github.com/a/b/releases/download/v0.12.0/sni-browser-0.12.0-setup.exe".into()),
            setup_sha256: None,
        };
        let err = download_setup(1, &release, &mut progress).unwrap_err();
        assert!(err.contains("해시"), "{err}");

        let release = Release {
            tag: "v0.12.0".into(),
            version: (0, 12, 0),
            html_url: "https://x".into(),
            setup_url: Some("https://evil.com/a-setup.exe".into()),
            setup_sha256: Some(SAMPLE_DIGEST.into()),
        };
        let err = download_setup(1, &release, &mut progress).unwrap_err();
        assert!(err.contains("호스트"), "{err}");
    }

    /// 실행 중인 프록시가 있어야 한다. SNI_PROXY_PORT=<포트> cargo test live_fetch -- --ignored
    #[test]
    #[ignore = "실제 네트워크와 프록시가 필요하다"]
    fn live_fetch_reaches_github_through_proxy() {
        let port: u16 = std::env::var("SNI_PROXY_PORT").unwrap().parse().unwrap();
        let body = fetch_latest(port).unwrap();
        let release = parse_latest(&body).expect("릴리스 JSON");
        println!("태그 {} 설치 프로그램 {:?} 해시 {:?}", release.tag, release.setup_url, release.setup_sha256);
        assert!(!release.tag.is_empty());
    }

    /// 실제 네트워크로 v0.11.2 자산을 내려받아 해시를 확인한다. 평소에는 건너뛴다.
    /// 실행: cargo test live_download_v0_11_2 -- --ignored --nocapture
    #[test]
    #[ignore = "실제 네트워크가 필요하다"]
    fn live_download_v0_11_2_setup_matches_digest() {
        use std::sync::mpsc::channel;
        use std::sync::Arc;

        let settings = Arc::new(crate::proxy::ProxyConfig {
            split_sni: std::sync::atomic::AtomicBool::new(true),
            use_doh: std::sync::atomic::AtomicBool::new(true),
            tls_record_split: std::sync::atomic::AtomicBool::new(true),
            block_ads: std::sync::atomic::AtomicBool::new(false),
            vpn_mode: std::sync::atomic::AtomicBool::new(false),
            vpn: std::sync::Mutex::new(None),
            routes: std::sync::Arc::new(crate::site_route::RouteTable::new(crate::site_route::VpnScope::Auto)),
        });
        let (tx, _rx) = channel::<String>();
        let (port, _handle) =
            crate::proxy::start(0, crate::tls::build_config(), settings, tx).expect("프록시 시작");
        let tag_url = "https://api.github.com/repos/mikichat/sni-browser/releases/tags/v0.11.2";
        let body = fetch_json(port, tag_url).expect("v0.11.2 릴리스 조회");
        let release = parse_latest(&body).expect("v0.11.2 릴리스 해석");
        assert_eq!(release.version, (0, 11, 2));
        let expected = release.setup_sha256.clone().expect("v0.11.2 digest");
        assert!(release.setup_url.is_some());
        let mut last = 0u64;
        let mut progress = |got: u64, _total: Option<u64>| {
            last = got;
        };
        let path = download_setup(port, &release, &mut progress).expect("설치 파일 다운로드");
        let actual = file_sha256_hex(&path).expect("내려받은 파일 해시");
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        println!("내려받은 파일 {} 크기 {} 해시 {}", path.display(), size, actual);
        assert_eq!(actual, expected);
        assert!(size > 0);
        assert_eq!(last, size);
        let _ = fs::remove_file(&path);
    }
}
