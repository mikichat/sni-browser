//! GitHub 최신 릴리스를 로컬 프록시 경유로 확인하는 업데이트 검사 (라운드 16에서 구현, UI 연결은 다음 작업)
#![allow(dead_code)] // UI 연결 전까지 호출하는 곳이 없다.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::ClientConnection;

/// 최신 릴리스를 묻는 GitHub API 주소다.
pub const RELEASES_API: &str = "https://api.github.com/repos/mikichat/sni-browser/releases/latest";

/// 검사 간격이다. 마지막 검사 뒤 하루가 지나야 다시 검사한다.
const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
/// 프록시 연결부터 응답 끝까지의 제한 시간이다.
const TIMEOUT: Duration = Duration::from_secs(5);
/// 응답 전체 크기의 상한(바이트)이다. 릴리스 JSON은 이보다 훨씬 작다.
const MAX_RESPONSE: usize = 1024 * 1024;
/// JSON 중첩 깊이의 상한이다. 악성 입력으로 스택이 넘치지 않게 한다.
const MAX_DEPTH: usize = 64;

/// 업데이트 안내에 필요한 최신 릴리스 값이다.
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    /// GitHub 태그 원문이다(예: `v0.11.0`).
    pub tag: String,
    /// 태그에서 읽은 (메이저, 마이너, 패치)다.
    pub version: (u32, u32, u32),
    /// 릴리스 페이지 주소다.
    pub html_url: String,
    /// `-setup.exe`로 끝나는 첫 자산의 다운로드 주소다. 없으면 None이다.
    pub setup_url: Option<String>,
}

/// 최신 릴리스 JSON에서 업데이트 안내에 필요한 값을 찾는다.
/// 태그가 `x.y.z`(앞의 `v` 허용) 꼴이 아니거나 태그·페이지 주소가 없으면 None이다.
pub fn parse_latest(json: &str) -> Option<Release> {
    let root = parse_json(json)?;
    let tag = root.get("tag_name")?.as_str()?;
    let version = parse_version(tag)?;
    let html_url = root.get("html_url")?.as_str()?.to_string();
    let setup_url = match root.get("assets") {
        Some(Json::Arr(assets)) => assets.iter().find_map(setup_download_url),
        _ => None,
    };
    Some(Release {
        tag: tag.to_string(),
        version,
        html_url,
        setup_url,
    })
}

/// 현재 버전(`0.10.0`이나 `v0.10.0`)보다 최신이면 true다. 현재 버전을 읽을 수 없으면 false다.
pub fn is_newer(current: &str, latest: (u32, u32, u32)) -> bool {
    parse_version(current).is_some_and(|cur| latest > cur)
}

/// 마지막 검사 시각(유닉스 초)부터 하루가 지났으면 검사한다. 한 번도 안 했으면(0) 검사한다.
/// 마지막 시각이 지금보다 미래면(시계가 뒤로 간 경우) 검사한다.
pub fn should_check(last_unix: u64, now: u64) -> bool {
    now < last_unix || now - last_unix >= CHECK_INTERVAL_SECS
}

/// 로컬 프록시(`127.0.0.1:proxy_port`)에 CONNECT 터널을 열고 GitHub API에 HTTPS GET을 보낸다.
/// 응답이 200이면 본문 JSON 문자열을 돌려준다. 요청에는 User-Agent(`SNIBrowser/버전`)만 담고 사용자 정보는 보내지 않는다.
/// 프록시 연결부터 응답 끝까지 5초를 넘기면 실패한다. 호출하는 쪽은 백그라운드 스레드에서 불러야 한다.
pub fn fetch_latest(proxy_port: u16) -> Result<String, String> {
    let (host, path) = split_https_url(RELEASES_API).ok_or("업데이트 주소 형식이 잘못되었습니다")?;
    let deadline = Instant::now() + TIMEOUT;
    let proxy = SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let mut sock = TcpStream::connect_timeout(&proxy, TIMEOUT)
        .map_err(|e| format!("프록시 연결 실패: {e}"))?;
    let mut tunnel = Limited { sock: &mut sock, deadline };

    tunnel
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .map_err(|e| format!("CONNECT 전송 실패: {e}"))?;
    let reply = read_head(&mut tunnel)?;
    if !(reply.starts_with("HTTP/1.1 200") || reply.starts_with("HTTP/1.0 200")) {
        return Err(format!("프록시 터널 거부: {}", reply.lines().next().unwrap_or("")));
    }

    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("호스트 이름 오류: {e}"))?;
    let mut conn = ClientConnection::new(crate::tls::build_config(), name)
        .map_err(|e| format!("TLS 준비 실패: {e}"))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut tunnel);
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

/// 소켓 읽기·쓰기 전체에 하나의 제한 시각을 건다. 호출할 때마다 남은 시간만 기다린다.
struct Limited<'a> {
    sock: &'a mut TcpStream,
    deadline: Instant,
}

impl Limited<'_> {
    fn left(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "업데이트 확인 제한 시간(5초) 초과"))
    }
}

impl Read for Limited<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.sock.set_read_timeout(Some(self.left()?))?;
        self.sock.read(buf)
    }
}

impl Write for Limited<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sock.set_write_timeout(Some(self.left()?))?;
        self.sock.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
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

/// `https://호스트/경로` 꼴 주소를 (호스트, `/경로`)로 나눈다.
fn split_https_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let slash = rest.find('/')?;
    Some((&rest[..slash], &rest[slash..]))
}

/// `x.y.z`나 `vx.y.z` 꼴을 (x, y, z)로 읽는다. 그 밖의 형식은 None이다.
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

/// 자산 하나가 `-setup.exe` 설치 프로그램이면 다운로드 주소를 돌려준다.
fn setup_download_url(asset: &Json) -> Option<String> {
    let name = asset.get("name")?.as_str()?;
    if !name.to_ascii_lowercase().ends_with("-setup.exe") {
        return None;
    }
    asset.get("browser_download_url")?.as_str().map(str::to_string)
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

    const SAMPLE: &str = r#"{
  "url": "https://api.github.com/repos/mikichat/sni-browser/releases/1",
  "tag_name": "v0.11.0",
  "name": "0.11.0",
  "draft": false,
  "prerelease": false,
  "html_url": "https://github.com/mikichat/sni-browser/releases/tag/v0.11.0",
  "body": "탭 개선 \"빠른 전환\"\n예: \"tag_name\": \"v9.9.9\"",
  "assets": [
    {"name": "sni-browser-0.11.0-win-x64.zip", "browser_download_url": "https://github.com/x/app.zip"},
    {"name": "sni-browser-0.11.0-setup.exe", "browser_download_url": "https://github.com/x/setup.exe"}
  ]
}"#;

    #[test]
    fn sample_gives_tag_version_page_and_setup_url() {
        let r = parse_latest(SAMPLE).expect("유효한 릴리스");
        assert_eq!(r.tag, "v0.11.0");
        assert_eq!(r.version, (0, 11, 0));
        assert_eq!(r.html_url, "https://github.com/mikichat/sni-browser/releases/tag/v0.11.0");
        assert_eq!(r.setup_url.as_deref(), Some("https://github.com/x/setup.exe"));
    }

    #[test]
    fn tag_without_v_prefix_is_accepted() {
        let r = parse_latest(&SAMPLE.replace("v0.11.0\"", "0.11.0\"")).expect("v 없는 태그");
        assert_eq!(r.version, (0, 11, 0));
        assert_eq!(r.tag, "0.11.0");
    }

    #[test]
    fn zip_only_release_has_no_setup_url() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"app.zip","browser_download_url":"https://x/app.zip"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url, None);
    }

    #[test]
    fn missing_assets_gives_no_setup_url() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x"}"#;
        assert_eq!(parse_latest(json).expect("유효한 릴리스").setup_url, None);
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":null}"#;
        assert_eq!(parse_latest(json).expect("유효한 릴리스").setup_url, None);
    }

    #[test]
    fn setup_name_match_ignores_case() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"SNI-Browser-1.0.0-SETUP.EXE","browser_download_url":"https://x/s.exe"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url.as_deref(), Some("https://x/s.exe"));
    }

    #[test]
    fn setup_asset_without_download_url_is_skipped() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https://x","assets":[{"name":"a-setup.exe"},{"name":"b-setup.exe","browser_download_url":"https://x/b.exe"}]}"#;
        let r = parse_latest(json).expect("유효한 릴리스");
        assert_eq!(r.setup_url.as_deref(), Some("https://x/b.exe"));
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
        // 본문 문자열 안의 "tag_name"은 최상위 키가 아니다.
        let json = r#"{"body":"\"tag_name\": \"v9.9.9\"","tag_name":"v0.11.0","html_url":"https://x"}"#;
        assert_eq!(parse_latest(json).expect("유효한 릴리스").version, (0, 11, 0));
    }

    #[test]
    fn unicode_escapes_in_names_are_decoded() {
        let json = r#"{"tag_name":"v1.0.0","html_url":"https:\/\/x","assets":[{"name":"sni\u002Dbrowser\u002Dsetup.exe","browser_download_url":"https:\/\/x\/s.exe"}]}"#;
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

    /// 실행 중인 프록시가 있어야 한다: `SNI_PROXY_PORT=<포트> cargo test live_ -- --ignored`
    #[test]
    #[ignore = "실제 네트워크와 프록시가 필요하다"]
    fn live_fetch_reaches_github_through_proxy() {
        let port: u16 = std::env::var("SNI_PROXY_PORT").unwrap().parse().unwrap();
        let body = fetch_latest(port).unwrap();
        let release = parse_latest(&body).expect("릴리스 JSON");
        println!("태그 {} 설치 프로그램 {:?}", release.tag, release.setup_url);
        assert!(!release.tag.is_empty());
    }
}
