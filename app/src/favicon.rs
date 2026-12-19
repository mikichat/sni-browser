//! 파비콘 주소를 골라 가져오고 16×16으로 줄여 디스크에 캐시하는 모듈 (라운드 16에서 구현)
#![allow(dead_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use image::codecs::png::{PngDecoder, PngEncoder};
use image::imageops::{self, FilterType};
use image::{DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, RgbaImage};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::tls;

/// 파비콘 한 변의 길이(px)다. 모든 결과를 이 크기로 줄인다.
const SIZE: u32 = 16;
/// 디코드할 PNG의 최대 한 변 길이다. 이보다 크면 픽셀을 만들기 전에 거절한다.
const MAX_SIDE: u32 = 1024;
/// 캐시에 둘 최대 파일 수다.
pub const MAX_ENTRIES: usize = 500;
/// 받을 응답 본문의 최대 크기다.
const MAX_BODY: usize = 64 * 1024;
/// 응답 헤더까지 포함해 읽을 최대 크기다.
const MAX_RAW: usize = MAX_BODY + 16 * 1024;
/// 한 번 불러오기(리다이렉트 포함)의 제한 시간이다.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// 따라갈 리다이렉트의 최대 횟수다.
const MAX_REDIRECTS: usize = 3;
/// 앱이 받을 파비콘 주소의 최대 길이다.
const MAX_HREF: usize = 2048;
/// 보고 JSON의 중첩 깊이 한도다. 보고 메시지는 깊이 1이면 충분하다.
const MAX_DEPTH: usize = 8;
const PNG_SIG: &[u8] = b"\x89PNG\r\n\x1a\n";

/// 최상위 문서에서 파비콘 주소를 골라 `{"type":"favicon","href":...}`로 앱에 보내는 스크립트를 돌려준다.
/// 16~32px 아이콘을 우선하고 SVG는 건너뛴다. 아이콘이 없으면 `origin/favicon.ico`를 보낸다.
pub fn favicon_script() -> &'static str {
    r#"(function () {
  'use strict';
  if (window.top !== window) return;
  if (location.protocol !== 'http:' && location.protocol !== 'https:') return;
  function sizeScore(el, rels) {
    if (rels.indexOf('apple-touch-icon') >= 0 || rels.indexOf('apple-touch-icon-precomposed') >= 0) return 1;
    var sizes = (el.getAttribute('sizes') || '').toLowerCase().split(/\s+/);
    if (sizes.indexOf('any') >= 0 || sizes[0] === '') return 2;
    for (var i = 0; i < sizes.length; i++) {
      var px = parseInt(sizes[i], 10);
      if (px >= 16 && px <= 32) return 3;
    }
    return 1;
  }
  function pick() {
    var best = '';
    var bestScore = 0;
    var links = document.querySelectorAll('link[rel][href]');
    for (var i = 0; i < links.length; i++) {
      var el = links[i];
      var raw = (el.getAttribute('href') || '').trim();
      var rels = (el.getAttribute('rel') || '').toLowerCase().split(/\s+/);
      var isIcon = rels.indexOf('icon') >= 0 || rels.indexOf('apple-touch-icon') >= 0 || rels.indexOf('apple-touch-icon-precomposed') >= 0;
      if (!raw || !isIcon) continue;
      var url;
      try { url = new URL(raw, document.baseURI); } catch (e) { continue; }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
      if ((el.getAttribute('type') || '').toLowerCase() === 'image/svg+xml' || /\.svg$/i.test(url.pathname)) continue;
      var score = sizeScore(el, rels);
      if (score > bestScore) { bestScore = score; best = url.href; }
    }
    return best || (location.origin + '/favicon.ico');
  }
  function send() {
    if (!window.ipc || !window.ipc.postMessage) return;
    window.ipc.postMessage(JSON.stringify({ type: 'favicon', href: pick() }));
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', send, { once: true });
  } else {
    send();
  }
})();"#
}

/// IPC로 받은 보고 JSON에서 파비콘 주소를 꺼낸다. `type`이 `favicon`이고 `href`가 http(s) 주소일 때만 돌려준다.
pub fn parse_report(json: &str) -> Option<String> {
    let mut r = Reader { s: json.as_bytes(), i: 0, depth: 0 };
    let fields = match r.value()? {
        Val::Obj(fields) => fields,
        _ => return None,
    };
    r.skip_ws();
    if r.i != r.s.len() {
        return None;
    }
    if field_str(&fields, "type")? != "favicon" {
        return None;
    }
    let href = field_str(&fields, "href")?;
    valid_href(&href).then_some(href)
}

/// 보고 JSON의 값이다. 문자열과 객체만 내용을 보관하고, 나머지는 읽기만 한다.
enum Val {
    Str(String),
    Obj(Vec<(String, Val)>),
    Other,
}

/// 보고 JSON을 읽는 최소 파서다. 입력이 잘못되면 None을 돌려준다.
struct Reader<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl Reader<'_> {
    fn skip_ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        self.skip_ws();
        let hit = self.s.get(self.i) == Some(&c);
        if hit {
            self.i += 1;
        }
        hit
    }

    fn value(&mut self) -> Option<Val> {
        self.skip_ws();
        match *self.s.get(self.i)? {
            b'"' => self.string().map(Val::Str),
            b'{' => self.object(),
            b'[' => self.array().map(|()| Val::Other),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn enter(&mut self) -> Option<()> {
        self.depth += 1;
        (self.depth <= MAX_DEPTH).then_some(())
    }

    fn object(&mut self) -> Option<Val> {
        self.enter()?;
        self.i += 1;
        let mut fields = Vec::new();
        if !self.eat(b'}') {
            loop {
                self.skip_ws();
                if self.s.get(self.i) != Some(&b'"') {
                    return None;
                }
                let key = self.string()?;
                if !self.eat(b':') {
                    return None;
                }
                fields.push((key, self.value()?));
                if self.eat(b'}') {
                    break;
                }
                if !self.eat(b',') {
                    return None;
                }
            }
        }
        self.depth -= 1;
        Some(Val::Obj(fields))
    }

    fn array(&mut self) -> Option<()> {
        self.enter()?;
        self.i += 1;
        if !self.eat(b']') {
            loop {
                self.value()?;
                if self.eat(b']') {
                    break;
                }
                if !self.eat(b',') {
                    return None;
                }
            }
        }
        self.depth -= 1;
        Some(())
    }

    fn string(&mut self) -> Option<String> {
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hex = self.s.get(self.i..self.i + 4)?;
                            self.i += 4;
                            let code = u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                            char::from_u32(code)?
                        }
                        _ => return None,
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return None,
                c => out.push(c),
            }
        }
    }

    fn literal(&mut self, word: &[u8]) -> Option<Val> {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            Some(Val::Other)
        } else {
            None
        }
    }

    fn number(&mut self) -> Option<Val> {
        let start = self.i;
        while matches!(self.s.get(self.i), Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
            self.i += 1;
        }
        (self.i > start).then_some(Val::Other)
    }
}

fn field_str(fields: &[(String, Val)], key: &str) -> Option<String> {
    match fields.iter().find(|(k, _)| k == key)? {
        (_, Val::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

/// `http://` 또는 `https://`로 시작하는 짧은 주소만 받는다. 공백과 제어 문자는 거절한다.
fn valid_href(href: &str) -> bool {
    if href.len() > MAX_HREF || href.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let lower = href.to_ascii_lowercase();
    matches!(
        lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://")),
        Some(rest) if !rest.is_empty() && !rest.starts_with('/')
    )
}

/// 이미지 바이트(PNG 또는 ICO)를 16×16 RGBA로 줄여 (너비, 높이, 픽셀)을 돌려준다. 지원하지 않거나 깨진 입력은 None이다.
pub fn decode_to_rgba(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if bytes.starts_with(PNG_SIG) {
        decode_png(bytes)
    } else if bytes.starts_with(&[0, 0, 1, 0]) {
        decode_ico(bytes)
    } else {
        None
    }
}

/// PNG를 디코드해 16×16으로 줄인다. 한 변이 `MAX_SIDE`를 넘으면 픽셀을 만들기 전에 거절한다.
fn decode_png(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let decoder = PngDecoder::new(Cursor::new(bytes)).ok()?;
    let (w, h) = decoder.dimensions();
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE {
        return None;
    }
    let img = DynamicImage::from_decoder(decoder).ok()?.to_rgba8();
    Some(to_icon(img))
}

/// RGBA 이미지를 16×16으로 줄여 (너비, 높이, 픽셀)을 돌려준다.
fn to_icon(img: RgbaImage) -> (u32, u32, Vec<u8>) {
    let out = if img.width() == SIZE && img.height() == SIZE {
        img
    } else {
        imageops::resize(&img, SIZE, SIZE, FilterType::Lanczos3)
    };
    (SIZE, SIZE, out.into_raw())
}

/// ICO를 읽는다. 16px 이상은 작은 것부터, 16px 미만은 큰 것부터 보고, 디코드되는 첫 항목을 쓴다.
fn decode_ico(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let count = u16_le(bytes, 4)? as usize;
    let mut entries: Vec<(u32, &[u8])> = Vec::new();
    for i in 0..count {
        let e = 6 + i * 16;
        let dim = *bytes.get(e)? as u32;
        let width = if dim == 0 { 256 } else { dim };
        let size = u32_le(bytes, e + 8)? as usize;
        let offset = u32_le(bytes, e + 12)? as usize;
        let Some(data) = offset.checked_add(size).and_then(|end| bytes.get(offset..end)) else {
            continue;
        };
        entries.push((width, data));
    }
    entries.sort_by_key(|(w, _)| if *w >= SIZE { (0, *w) } else { (1, u32::MAX - *w) });
    entries.into_iter().find_map(|(_, data)| {
        if data.starts_with(PNG_SIG) {
            decode_png(data)
        } else {
            decode_dib(data)
        }
    })
}

/// ICO 안의 32비트 BMP(DIB) 항목을 디코드한다. 알파가 모두 0이면 AND 마스크(1=투명)로 투명도를 정한다.
fn decode_dib(d: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let header = u32_le(d, 0)? as usize;
    let width = i32_le(d, 4)?;
    // ICO에서는 XOR 비트맵과 AND 마스크의 높이를 합쳐서 적는다.
    let height2 = i32_le(d, 8)?;
    let bpp = u16_le(d, 14)?;
    let compression = u32_le(d, 16)?;
    if header < 40 || bpp != 32 || compression != 0 || width <= 0 || height2 <= 0 || height2 % 2 != 0 {
        return None;
    }
    let (w, h) = (width as usize, (height2 / 2) as usize);
    if w > 256 || h > 256 {
        return None;
    }
    let xor_stride = w * 4;
    let and_stride = w.div_ceil(32) * 4;
    let xor = d.get(header..header + xor_stride * h)?;
    let and = d.get(header + xor_stride * h..header + xor_stride * h + and_stride * h);
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        // BMP는 아래 행부터 저장한다.
        let src = (h - 1 - y) * xor_stride;
        for x in 0..w {
            let s = src + x * 4;
            let dst = (y * w + x) * 4;
            rgba[dst..dst + 4].copy_from_slice(&[xor[s + 2], xor[s + 1], xor[s], xor[s + 3]]);
        }
    }
    if rgba.chunks_exact(4).all(|p| p[3] == 0) {
        for y in 0..h {
            for x in 0..w {
                let transparent = and.is_some_and(|a| ((a[(h - 1 - y) * and_stride + x / 8] >> (7 - x % 8)) & 1) == 1);
                rgba[(y * w + x) * 4 + 3] = if transparent { 0 } else { 255 };
            }
        }
    }
    RgbaImage::from_raw(w as u32, h as u32, rgba).map(to_icon)
}

fn u16_le(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_le(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

fn i32_le(b: &[u8], i: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// 파비콘 디스크 캐시다. 호스트마다 `<해시>.png` 파일 하나를 쓰고, 파일 수가 넘으면 수정 시각이 가장 오래된 것부터 지운다.
pub struct FaviconCache {
    dir: PathBuf,
    max: usize,
}

impl FaviconCache {
    /// `dir` 폴더를 쓰는 캐시를 만든다. 최대 개수는 `MAX_ENTRIES`다.
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, max: MAX_ENTRIES }
    }

    /// 호스트의 파비콘을 16×16 RGBA로 읽는다. 읽으면 파일 수정 시각을 지금으로 바꿔 LRU 순서를 갱신한다.
    pub fn get(&self, host: &str) -> Option<(u32, u32, Vec<u8>)> {
        let path = self.path_for(host);
        let icon = decode_png(&fs::read(&path).ok()?)?;
        touch(&path);
        Some(icon)
    }

    /// 호스트의 16×16 RGBA 파비콘을 PNG로 저장한다. 저장 뒤 파일 수가 넘으면 오래된 파일을 지운다.
    pub fn put(&self, host: &str, rgba: &[u8]) -> io::Result<()> {
        if rgba.len() != (SIZE * SIZE * 4) as usize {
            return Err(io::Error::new(ErrorKind::InvalidInput, "16x16 RGBA 픽셀이 아닙니다"));
        }
        let mut png = Vec::new();
        PngEncoder::new(&mut png)
            .write_image(rgba, SIZE, SIZE, ExtendedColorType::Rgba8)
            .map_err(io::Error::other)?;
        fs::create_dir_all(&self.dir)?;
        let path = self.path_for(host);
        let tmp = path.with_extension("png.tmp");
        fs::write(&tmp, &png)?;
        fs::rename(&tmp, &path)?;
        self.evict(&path);
        Ok(())
    }

    /// 호스트에 대응하는 캐시 파일 경로다. 파일 이름은 호스트 해시이고 호스트 문자열을 드러내지 않는다.
    fn path_for(&self, host: &str) -> PathBuf {
        self.dir.join(format!("{:016x}.png", host_hash(host)))
    }

    /// 파일이 `max`개를 넘으면 수정 시각이 오래된 파일부터 지운다. `keep`(방금 쓴 파일)은 지우지 않는다.
    fn evict(&self, keep: &Path) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut files: Vec<(SystemTime, PathBuf)> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "png"))
            .filter_map(|p| Some((fs::metadata(&p).ok()?.modified().ok()?, p)))
            .collect();
        if files.len() <= self.max {
            return;
        }
        files.sort();
        let mut excess = files.len() - self.max;
        for (_, p) in files {
            if excess == 0 {
                break;
            }
            if p.as_path() != keep && fs::remove_file(&p).is_ok() {
                excess -= 1;
            }
        }
    }
}

/// 호스트 이름(대소문자 무시)의 FNV-1a 64비트 해시다. 빌드와 무관하게 값이 같다.
fn host_hash(host: &str) -> u64 {
    host.bytes()
        .map(|b| b.to_ascii_lowercase())
        .fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3))
}

/// 파일 수정 시각을 지금으로 바꾼다. 실패해도 무시한다(LRU 순서만 어긋난다).
fn touch(path: &Path) {
    if let Ok(file) = OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(SystemTime::now());
    }
}

/// 앱 데이터 폴더(`appdata`) 아래 파비콘 폴더 경로다(`SNI Browser\favicons`).
pub fn cache_dir_in(appdata: &Path) -> PathBuf {
    appdata.join("SNI Browser").join("favicons")
}

/// `%APPDATA%\SNI Browser\favicons`를 돌려준다. `APPDATA`가 없으면 None이다.
pub fn default_cache_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| cache_dir_in(Path::new(&a)))
}

/// 파비콘 주소 `url`을 앱 로컬 프록시(`127.0.0.1:proxy_port`)를 거쳐 GET한다.
/// http는 절대 주소 요청을, https는 CONNECT 뒤 TLS를 맺어 요청한다. 본문은 최대 64KB, 한 번 불러오기는 5초 안에 끝나야 하며, 리다이렉트는 3회까지 따라간다.
pub fn fetch(url: &str, proxy_port: u16) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + FETCH_TIMEOUT;
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let resp = fetch_once(&current, proxy_port, deadline)?;
        match resp.status {
            200 => return Ok(resp.body),
            301 | 302 | 303 | 307 | 308 => {
                let loc = resp.location.ok_or("리다이렉트 위치가 없습니다")?;
                current = resolve_location(&current, &loc)?;
            }
            s => return Err(format!("응답 상태 {s}")),
        }
    }
    Err("리다이렉트가 너무 많습니다".into())
}

/// 응답 한 개의 상태 코드, 리다이렉트 위치, 본문이다.
struct Response {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

fn fetch_once(url: &str, proxy_port: u16, deadline: Instant) -> Result<Response, String> {
    let (scheme, rest) = url.split_once("://").ok_or("주소 형식이 잘못되었습니다")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("지원하지 않는 주소 형식: {scheme}"));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "잘못된 포트입니다")?),
        None => (authority, if scheme == "https" { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err("호스트가 비어 있습니다".into());
    }

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy_port));
    let mut sock = arm(deadline, |t| {
        TcpStream::connect_timeout(&addr, t).map_err(|e| format!("프록시 연결 실패: {e}"))
    })?;
    let target = if scheme == "http" {
        format!("http://{authority}{path}")
    } else {
        path.to_string()
    };
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: SNIBrowser/{}\r\nAccept: image/*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if scheme == "http" {
        // 프록시가 절대 주소 요청을 받아 origin-form으로 바꿔 보낸다.
        send_armed(&mut sock, deadline, request.as_bytes())?;
        let raw = read_limited(&mut sock, deadline, MAX_RAW)?;
        return parse_response(&raw);
    }
    // https: 프록시에 CONNECT로 터널을 열고, 그 위에서 TLS를 맺는다.
    let target_port = format!("{host}:{port}");
    let connect = format!("CONNECT {target_port} HTTP/1.1\r\nHost: {target_port}\r\n\r\n");
    send_armed(&mut sock, deadline, connect.as_bytes())?;
    let head = read_head(&mut sock, deadline)?;
    let status_line = head.lines().next().unwrap_or("");
    if status_line.split_whitespace().nth(1) != Some("200") {
        return Err(format!("프록시 연결 거부: {status_line}"));
    }
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("호스트 이름 오류: {e}"))?;
    let conn = ClientConnection::new(tls_config(), name).map_err(|e| format!("TLS 준비 실패: {e}"))?;
    let mut tls = StreamOwned::new(conn, sock);
    send_armed(&mut tls, deadline, request.as_bytes())?;
    let raw = read_limited(&mut tls, deadline, MAX_RAW)?;
    parse_response(&raw)
}

/// 남은 시간 안에서 `op`을 실행한다. 시간이 다 됐으면 실패한다.
fn arm<T>(deadline: Instant, op: impl FnOnce(Duration) -> Result<T, String>) -> Result<T, String> {
    op(remaining(deadline)?)
}

/// 남은 시간을 돌려준다. 이미 지났으면 실패한다.
fn remaining(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| "제한 시간 5초를 넘었습니다".to_string())
}

/// 읽기·쓰기 제한 시간을 밑바닥 소켓에 걸 수 있는 연결이다. 평문 소켓과 TLS 스트림이 구현한다.
trait Timed: Read + Write {
    fn socket(&self) -> &TcpStream;
}

impl Timed for TcpStream {
    fn socket(&self) -> &TcpStream {
        self
    }
}

impl Timed for StreamOwned<ClientConnection, TcpStream> {
    fn socket(&self) -> &TcpStream {
        &self.sock
    }
}

/// 실제 읽기·쓰기가 일어나는 소켓에 남은 시간을 제한 시간으로 건다. 다른 핸들에 걸면 적용되지 않는다.
fn arm_socket<T: Timed>(conn: &T, deadline: Instant) -> Result<(), String> {
    let left = remaining(deadline)?;
    let sock = conn.socket();
    sock.set_read_timeout(Some(left))
        .and(sock.set_write_timeout(Some(left)))
        .map_err(|e| format!("소켓 설정 실패: {e}"))
}

/// 제한 시간을 건 뒤 바이트를 모두 보낸다.
fn send_armed<T: Timed>(conn: &mut T, deadline: Instant, bytes: &[u8]) -> Result<(), String> {
    arm_socket(&*conn, deadline)?;
    conn.write_all(bytes).map_err(|e| format!("요청 쓰기 실패: {e}"))
}

/// 프록시 응답 헤더를 한 바이트씩 읽는다. 헤더 끝 뒤의 바이트는 읽지 않는다(TLS 데이터가 섞이지 않게).
fn read_head(sock: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        arm_socket(&*sock, deadline)?;
        match sock.read(&mut byte) {
            Ok(0) => return Err("프록시 연결이 닫혔습니다".into()),
            Ok(_) => out.push(byte[0]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("프록시 응답 읽기 실패: {e}")),
        }
        if out.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
        if out.len() > 4096 {
            return Err("프록시 응답 헤더가 너무 깁니다".into());
        }
    }
}

/// 연결이 닫힐 때까지 `limit`바이트까지 읽는다. TLS에서 close_notify 없이 닫혀도 정상으로 본다.
fn read_limited<R: Timed>(r: &mut R, deadline: Instant, limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        arm_socket(&*r, deadline)?;
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > limit {
                    return Err("응답이 너무 큽니다".into());
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("응답 읽기 실패: {e}")),
        }
    }
    Ok(out)
}

/// 원시 응답을 상태 코드, 리다이렉트 위치, 본문으로 나눈다. 청크 인코딩을 풀고 본문을 64KB로 제한한다.
fn parse_response(raw: &[u8]) -> Result<Response, String> {
    let pos = tls::find_sub(raw, b"\r\n\r\n").ok_or("응답 헤더가 없습니다")?;
    let head = String::from_utf8_lossy(&raw[..pos]);
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("상태 줄이 잘못되었습니다")?;
    let location = header_value(&head, "location");
    let chunked = header_value(&head, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let mut body = raw[pos + 4..].to_vec();
    if chunked {
        body = tls::dechunk(&body);
    } else if let Some(len) = header_value(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        if body.len() < len {
            return Err("본문이 잘렸습니다".into());
        }
        body.truncate(len);
    }
    if body.len() > MAX_BODY {
        return Err("본문이 64KB를 넘었습니다".into());
    }
    Ok(Response { status, location, body })
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

/// 리다이렉트 위치를 절대 주소로 바꾼다. 절대 주소, `//`로 시작, `/`로 시작하는 경로만 다룬다.
fn resolve_location(current: &str, loc: &str) -> Result<String, String> {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    let (scheme, rest) = current.split_once("://").ok_or("주소 형식이 잘못되었습니다")?;
    if let Some(tail) = loc.strip_prefix("//") {
        return Ok(format!("{scheme}://{tail}"));
    }
    if loc.starts_with('/') {
        let host = rest.split('/').next().unwrap_or(rest);
        return Ok(format!("{scheme}://{host}{loc}"));
    }
    Err("상대 경로 리다이렉트는 지원하지 않습니다".into())
}

/// 파비콘 요청에 쓰는 TLS 설정이다. 한 번만 만든다.
fn tls_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(tls::build_config).clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::UNIX_EPOCH;

    // 픽스처: 파이썬 표준 라이브러리로 만든 PNG·ICO 바이트다. 빨강·초록·파랑 단색이다.
    const PNG_RED_1X1: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00,
        0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xf0,
        0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x89, 0x99, 0x3d, 0x1d, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    const GREEN_PNG_16X16: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0xf3, 0xff, 0x61, 0x00, 0x00, 0x00,
        0x16, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0xf8, 0x4f, 0x21,
        0x1c, 0x35, 0x60, 0xd4, 0x80, 0x51, 0x03, 0x86, 0x8b, 0x01, 0x00, 0x31,
        0xb5, 0xfe, 0x10, 0x30, 0xd4, 0x88, 0x6a, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    const BLUE_PNG_32X32: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x20,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x73, 0x7a, 0x7a, 0xf4, 0x00, 0x00, 0x00,
        0x2a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0xed, 0xce, 0x21, 0x01, 0x00,
        0x00, 0x00, 0x02, 0x20, 0xff, 0x9f, 0xd6, 0x19, 0x16, 0x02, 0x9d, 0x24,
        0xed, 0x97, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
        0x80, 0x80, 0x80, 0x80, 0xc0, 0x39, 0x30, 0x5b, 0x95, 0xf8, 0x6a, 0xdd,
        0x52, 0xc7, 0x6c, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
        0x42, 0x60, 0x82,
    ];
    const ICO_PNG16: &[u8] = &[
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x00, 0x00, 0x01, 0x00,
        0x20, 0x00, 0x4f, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x89, 0x50,
        0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
        0x44, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x08, 0x06,
        0x00, 0x00, 0x00, 0x1f, 0xf3, 0xff, 0x61, 0x00, 0x00, 0x00, 0x16, 0x49,
        0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0xf8, 0x4f, 0x21, 0x1c, 0x35,
        0x60, 0xd4, 0x80, 0x51, 0x03, 0x86, 0x8b, 0x01, 0x00, 0x31, 0xb5, 0xfe,
        0x10, 0x30, 0xd4, 0x88, 0x6a, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
        0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    const ICO_BMP_RED4: &[u8] = &[
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x04, 0x04, 0x00, 0x00, 0x01, 0x00,
        0x20, 0x00, 0x78, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x28, 0x00,
        0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00,
        0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00,
        0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00,
        0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00,
        0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00,
        0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    const ICO_BMP_ZERO_ALPHA: &[u8] = &[
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x04, 0x04, 0x00, 0x00, 0x01, 0x00,
        0x20, 0x00, 0x78, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x28, 0x00,
        0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00,
        0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00,
        0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00,
        0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00,
        0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00,
        0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    const ICO_MULTI: &[u8] = &[
        0x00, 0x00, 0x01, 0x00, 0x03, 0x00, 0x20, 0x20, 0x00, 0x00, 0x01, 0x00,
        0x20, 0x00, 0x63, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00, 0x10, 0x10,
        0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x4f, 0x00, 0x00, 0x00, 0x99, 0x00,
        0x00, 0x00, 0x04, 0x04, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x78, 0x00,
        0x00, 0x00, 0xe8, 0x00, 0x00, 0x00, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a,
        0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00,
        0x00, 0x20, 0x00, 0x00, 0x00, 0x20, 0x08, 0x06, 0x00, 0x00, 0x00, 0x73,
        0x7a, 0x7a, 0xf4, 0x00, 0x00, 0x00, 0x2a, 0x49, 0x44, 0x41, 0x54, 0x78,
        0x9c, 0xed, 0xce, 0x21, 0x01, 0x00, 0x00, 0x00, 0x02, 0x20, 0xff, 0x9f,
        0xd6, 0x19, 0x16, 0x02, 0x9d, 0x24, 0xed, 0x97, 0x80, 0x80, 0x80, 0x80,
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0xc0, 0x39,
        0x30, 0x5b, 0x95, 0xf8, 0x6a, 0xdd, 0x52, 0xc7, 0x6c, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82, 0x89, 0x50, 0x4e,
        0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x08, 0x06, 0x00,
        0x00, 0x00, 0x1f, 0xf3, 0xff, 0x61, 0x00, 0x00, 0x00, 0x16, 0x49, 0x44,
        0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0xf8, 0x4f, 0x21, 0x1c, 0x35, 0x60,
        0xd4, 0x80, 0x51, 0x03, 0x86, 0x8b, 0x01, 0x00, 0x31, 0xb5, 0xfe, 0x10,
        0x30, 0xd4, 0x88, 0x6a, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44,
        0xae, 0x42, 0x60, 0x82, 0x28, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    const ICO_8BIT_THEN_PNG: &[u8] = &[
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x10, 0x10, 0x00, 0x00, 0x01, 0x00,
        0x20, 0x00, 0x28, 0x01, 0x00, 0x00, 0x26, 0x00, 0x00, 0x00, 0x10, 0x10,
        0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x4f, 0x00, 0x00, 0x00, 0x4e, 0x01,
        0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x20, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x89, 0x50,
        0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
        0x44, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x08, 0x06,
        0x00, 0x00, 0x00, 0x1f, 0xf3, 0xff, 0x61, 0x00, 0x00, 0x00, 0x16, 0x49,
        0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0xf8, 0x4f, 0x21, 0x1c, 0x35,
        0x60, 0xd4, 0x80, 0x51, 0x03, 0x86, 0x8b, 0x01, 0x00, 0x31, 0xb5, 0xfe,
        0x10, 0x30, 0xd4, 0x88, 0x6a, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
        0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    const ICO_TRUNC: &[u8] = &[
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x04, 0x04, 0x00, 0x00, 0x01, 0x00,
        0x20, 0x00, 0x78, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x28, 0x00,
        0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    ];
    const PNG_TRUNC: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
    ];
    /// IHDR이 20000×20000을 주장하는 PNG다. 디코드 전에 거절되어야 한다.
    const PNG_BOMB: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x4e, 0x20, 0x00, 0x00, 0x4e, 0x20,
        0x08, 0x06, 0x00, 0x00, 0x00, 0xe3, 0x70, 0x46, 0x39, 0x00, 0x00, 0x00,
        0x08, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x48, 0x06, 0x89, 0xd2, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
        0x44, 0xae, 0x42, 0x60, 0x82,
    ];

    /// 테스트마다 따로 쓰는 임시 폴더다. 끝나면 지운다. 실제 APPDATA는 건드리지 않는다.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("sni-favicon-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn cache_in(dir: &TempDir, max: usize) -> FaviconCache {
        FaviconCache { dir: dir.path().to_path_buf(), max }
    }

    /// 빨강 `v`, 나머지 0, 불투명한 16×16 RGBA다.
    fn icon(v: u8) -> Vec<u8> {
        [v, 0, 0, 255].repeat(256)
    }

    /// 파일 수정 시각을 1970년 기준 `secs` 초 뒤로 바꾼다. LRU 순서를 정하는 데 쓴다.
    fn set_age(cache: &FaviconCache, host: &str, secs: u64) {
        let file = OpenOptions::new().write(true).open(cache.path_for(host)).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(1_000_000 + secs)).unwrap();
    }

    fn png_files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn ok_body(body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// 요청 헤더를 끝까지 읽는다.
    fn read_request_head(sock: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            match sock.read(&mut b) {
                Ok(1) => buf.push(b[0]),
                _ => break,
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// 연결을 `n`번 받는 가짜 프록시다. 받은 요청 줄은 채널로 보내고, `handler`가 준 응답을 보낸 뒤 닫는다.
    fn fake_proxy<F>(n: usize, handler: F) -> (u16, mpsc::Receiver<String>)
    where
        F: Fn(&str) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for _ in 0..n {
                let Ok((mut sock, _)) = listener.accept() else {
                    return;
                };
                let head = read_request_head(&mut sock);
                let line = head.lines().next().unwrap_or("").to_string();
                let _ = tx.send(line.clone());
                let _ = sock.write_all(&handler(&line));
            }
        });
        (port, rx)
    }

    // ---- 디코드 ----

    #[test]
    fn png_1x1_is_upscaled_to_16x16() {
        let (w, h, px) = decode_to_rgba(PNG_RED_1X1).unwrap();
        assert_eq!((w, h, px.len()), (16, 16, 1024));
        assert!(px.chunks_exact(4).all(|p| p == [255, 0, 0, 255]));
    }

    #[test]
    fn png_16x16_is_copied_unchanged() {
        let (_, _, px) = decode_to_rgba(GREEN_PNG_16X16).unwrap();
        assert!(px.chunks_exact(4).all(|p| p == [0, 255, 0, 255]));
    }

    #[test]
    fn png_32x32_is_downscaled_to_16x16() {
        let (w, h, px) = decode_to_rgba(BLUE_PNG_32X32).unwrap();
        assert_eq!((w, h, px.len()), (16, 16, 1024));
        assert!(px.chunks_exact(4).all(|p| p == [0, 0, 255, 255]));
    }

    #[test]
    fn decode_rejects_unknown_formats_and_empty_input() {
        assert!(decode_to_rgba(b"not an image at all").is_none());
        assert!(decode_to_rgba(b"GIF89a\x01\x00\x01\x00").is_none());
        assert!(decode_to_rgba(&[]).is_none());
    }

    #[test]
    fn decode_rejects_truncated_png() {
        assert!(decode_to_rgba(PNG_TRUNC).is_none());
    }

    #[test]
    fn decode_rejects_png_header_claiming_huge_size() {
        assert!(decode_to_rgba(PNG_BOMB).is_none());
    }

    #[test]
    fn ico_with_embedded_png_is_decoded() {
        let (w, h, px) = decode_to_rgba(ICO_PNG16).unwrap();
        assert_eq!((w, h, px.len()), (16, 16, 1024));
        assert!(px.chunks_exact(4).all(|p| p == [0, 255, 0, 255]));
    }

    #[test]
    fn ico_with_32bit_bmp_is_decoded_as_opaque_red() {
        let (_, _, px) = decode_to_rgba(ICO_BMP_RED4).unwrap();
        assert!(px.chunks_exact(4).all(|p| p == [255, 0, 0, 255]));
    }

    #[test]
    fn ico_bmp_with_zero_alpha_uses_and_mask() {
        // 알파가 모두 0이고 AND 마스크도 0(불투명)이므로 알파는 255가 되어야 한다.
        let (_, _, px) = decode_to_rgba(ICO_BMP_ZERO_ALPHA).unwrap();
        assert!(px.chunks_exact(4).all(|p| p == [255, 0, 0, 255]));
    }

    #[test]
    fn ico_picks_smallest_entry_at_least_16px() {
        // 항목은 32px 파랑, 16px 초록, 4px 빨강이다. 16px 이상 가운데 가장 작은 초록을 골라야 한다.
        let (_, _, px) = decode_to_rgba(ICO_MULTI).unwrap();
        assert!(px.chunks_exact(4).all(|p| p == [0, 255, 0, 255]));
    }

    #[test]
    fn ico_skips_unsupported_entry_and_uses_next() {
        // 첫 항목은 8비트 BMP라 지원하지 않는다. 같은 크기의 다음 PNG 항목을 써야 한다.
        let (_, _, px) = decode_to_rgba(ICO_8BIT_THEN_PNG).unwrap();
        assert!(px.chunks_exact(4).all(|p| p == [0, 255, 0, 255]));
    }

    #[test]
    fn ico_rejects_truncated_file_and_zero_entries() {
        assert!(decode_to_rgba(ICO_TRUNC).is_none());
        assert!(decode_to_rgba(&[0, 0, 1, 0, 0, 0]).is_none());
    }

    // ---- 캐시 ----

    #[test]
    fn cache_round_trips_16x16_pixels() {
        let dir = TempDir::new("roundtrip");
        let cache = cache_in(&dir, MAX_ENTRIES);
        cache.put("example.com", &icon(200)).unwrap();
        let (w, h, px) = cache.get("example.com").unwrap();
        assert_eq!((w, h), (16, 16));
        assert_eq!(px, icon(200));
    }

    #[test]
    fn cache_get_missing_host_is_none() {
        let dir = TempDir::new("missing");
        assert!(cache_in(&dir, MAX_ENTRIES).get("nowhere.test").is_none());
    }

    #[test]
    fn cache_put_rejects_wrong_pixel_length() {
        let dir = TempDir::new("badlen");
        assert!(cache_in(&dir, MAX_ENTRIES).put("a.test", &[0u8; 4]).is_err());
    }

    #[test]
    fn cache_file_is_named_by_host_hash_not_host() {
        let dir = TempDir::new("hashname");
        let cache = cache_in(&dir, MAX_ENTRIES);
        cache.put("Example.com", &icon(1)).unwrap();
        assert_eq!(png_files(dir.path()), vec![format!("{:016x}.png", host_hash("example.com"))]);
    }

    #[test]
    fn cache_evicts_oldest_when_over_max() {
        let dir = TempDir::new("evict");
        let cache = cache_in(&dir, 2);
        cache.put("a.test", &icon(1)).unwrap();
        set_age(&cache, "a.test", 1);
        cache.put("b.test", &icon(2)).unwrap();
        set_age(&cache, "b.test", 2);
        cache.put("c.test", &icon(3)).unwrap();
        let expected = {
            let mut v = vec![
                format!("{:016x}.png", host_hash("b.test")),
                format!("{:016x}.png", host_hash("c.test")),
            ];
            v.sort();
            v
        };
        assert_eq!(png_files(dir.path()), expected);
        assert!(cache.get("a.test").is_none());
    }

    #[test]
    fn cache_get_refreshes_lru_order() {
        let dir = TempDir::new("lru");
        let cache = cache_in(&dir, 2);
        cache.put("a.test", &icon(1)).unwrap();
        set_age(&cache, "a.test", 1);
        cache.put("b.test", &icon(2)).unwrap();
        set_age(&cache, "b.test", 2);
        // a를 읽으면 수정 시각이 지금이 되어, 가장 오래된 파일은 b가 된다.
        assert!(cache.get("a.test").is_some());
        cache.put("c.test", &icon(3)).unwrap();
        assert!(cache.get("b.test").is_none());
        assert!(cache.get("a.test").is_some());
        assert!(cache.get("c.test").is_some());
    }

    #[test]
    fn cache_never_exceeds_max_entries() {
        let dir = TempDir::new("many");
        let cache = cache_in(&dir, 5);
        for i in 0..12 {
            cache.put(&format!("host{i}.test"), &icon(i as u8)).unwrap();
        }
        assert_eq!(png_files(dir.path()).len(), 5);
        // 방금 쓴 파일은 남아야 한다.
        assert!(cache.get("host11.test").is_some());
    }

    #[test]
    fn cache_corrupt_file_reads_as_none() {
        let dir = TempDir::new("corrupt");
        let cache = cache_in(&dir, MAX_ENTRIES);
        fs::create_dir_all(dir.path()).unwrap();
        fs::write(cache.path_for("broken.test"), b"garbage bytes").unwrap();
        assert!(cache.get("broken.test").is_none());
    }

    #[test]
    fn host_hash_is_case_insensitive_and_pinned() {
        assert_eq!(format!("{:016x}", host_hash("Example.COM")), "576846634e2714c6");
        assert_eq!(host_hash("Example.COM"), host_hash("example.com"));
    }

    #[test]
    fn cache_dir_lives_under_sni_browser_favicons() {
        let base = Path::new(r"C:\Users\x\AppData\Roaming");
        assert_eq!(cache_dir_in(base), base.join("SNI Browser").join("favicons"));
    }

    // ---- 보고 JSON과 스크립트 ----

    #[test]
    fn parse_report_reads_href() {
        let got = parse_report(r#"{"type":"favicon","href":"https://a.test/icon.png"}"#);
        assert_eq!(got.as_deref(), Some("https://a.test/icon.png"));
    }

    #[test]
    fn parse_report_rejects_other_type() {
        assert_eq!(parse_report(r#"{"type":"url","href":"https://a.test/"}"#), None);
    }

    #[test]
    fn parse_report_rejects_non_http_schemes() {
        assert_eq!(parse_report(r#"{"type":"favicon","href":"javascript:alert(1)"}"#), None);
        assert_eq!(parse_report(r#"{"type":"favicon","href":"data:image/png;base64,AAAA"}"#), None);
        assert_eq!(parse_report(r#"{"type":"favicon","href":"https://"}"#), None);
    }

    #[test]
    fn parse_report_rejects_missing_href() {
        assert_eq!(parse_report(r#"{"type":"favicon"}"#), None);
    }

    #[test]
    fn parse_report_rejects_trailing_garbage_and_broken_json() {
        assert_eq!(parse_report(r#"{"type":"favicon","href":"https://a.test/i.png"} x"#), None);
        assert_eq!(parse_report(r#"{"type":"favicon","href":"https://a.test/i.png""#), None);
        assert_eq!(parse_report("not json"), None);
        assert_eq!(parse_report(""), None);
    }

    #[test]
    fn parse_report_unescapes_strings_and_ignores_other_fields() {
        let got = parse_report(r#"{"x":[1,true,null,{"y":"z"}],"type":"favicon","href":"https:\/\/a.test\/i.png"}"#);
        assert_eq!(got.as_deref(), Some("https://a.test/i.png"));
    }

    #[test]
    fn parse_report_rejects_overlong_href() {
        let long = format!("https://a.test/{}", "x".repeat(MAX_HREF));
        let json = format!(r#"{{"type":"favicon","href":"{long}"}}"#);
        assert_eq!(parse_report(&json), None);
    }

    #[test]
    fn favicon_script_reports_from_top_frame_with_type_key() {
        let s = favicon_script();
        assert!(s.contains("window.top !== window"));
        assert!(s.contains("type: 'favicon'"));
        assert!(s.contains("window.ipc.postMessage"));
        assert!(s.contains("/favicon.ico"));
    }

    // ---- 불러오기 (가짜 프록시) ----

    #[test]
    fn fetch_plain_http_goes_through_proxy_with_absolute_target() {
        let (port, lines) = fake_proxy(1, |_| ok_body(b"ICON"));
        let got = fetch("http://icons.test/favicon.ico", port).unwrap();
        assert_eq!(got, b"ICON");
        let line = lines.recv().unwrap();
        assert_eq!(line, "GET http://icons.test/favicon.ico HTTP/1.1");
    }

    #[test]
    fn fetch_follows_one_redirect() {
        let (port, _lines) = fake_proxy(2, |line| {
            if line.contains("/favicon.ico") {
                b"HTTP/1.1 302 Found\r\nLocation: http://icons.test/real.png\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                ok_body(b"REAL")
            }
        });
        assert_eq!(fetch("http://icons.test/favicon.ico", port).unwrap(), b"REAL");
    }

    #[test]
    fn fetch_rejects_non_200_status() {
        let (port, _lines) = fake_proxy(1, |_| b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec());
        let err = fetch("http://icons.test/favicon.ico", port).unwrap_err();
        assert!(err.contains("404"), "{err}");
    }

    #[test]
    fn fetch_rejects_body_over_64kb() {
        let big = vec![7u8; 65 * 1024];
        let (port, _lines) = fake_proxy(1, move |_| ok_body(&big));
        assert!(fetch("http://icons.test/favicon.ico", port).is_err());
    }

    #[test]
    fn fetch_https_fails_when_proxy_refuses_connect() {
        let (port, _lines) = fake_proxy(1, |_| b"HTTP/1.1 502 Bad Gateway\r\n\r\n".to_vec());
        assert!(fetch("https://icons.test/favicon.ico", port).is_err());
    }

    #[test]
    fn fetch_rejects_non_http_scheme_without_connecting() {
        assert!(fetch("ftp://icons.test/favicon.ico", 1).is_err());
    }

    #[test]
    fn fetch_gives_up_after_five_seconds() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let Ok((_sock, _)) = listener.accept() else {
                return;
            };
            // 응답을 보내지 않고 오래 붙잡는다.
            thread::sleep(Duration::from_secs(8));
        });
        let started = Instant::now();
        assert!(fetch("http://icons.test/favicon.ico", port).is_err());
        let took = started.elapsed();
        assert!(took >= Duration::from_secs(4) && took < Duration::from_secs(7), "{took:?}");
    }

    /// 실제 네트워크 필요. 앱 프록시를 거쳐 HTTPS 왕복을 본다. 404 같은 상태 코드도 왕복 성공으로 친다.
    /// 실행 전 `APPDATA`를 임시 폴더로 지정한다(프록시가 `strategy.json`을 쓴다).
    #[test]
    #[ignore = "실제 네트워크 필요: APPDATA를 임시 폴더로 두고 cargo test -- --ignored"]
    fn real_https_round_trip_through_app_proxy() {
        let settings = Arc::new(crate::proxy::ProxyConfig {
            split_sni: AtomicBool::new(true),
            use_doh: AtomicBool::new(true),
            tls_record_split: AtomicBool::new(true),
            block_ads: AtomicBool::new(false),
        });
        let (tx, _rx) = mpsc::channel();
        let (port, _h) = crate::proxy::start(0, tls::build_config(), settings, tx).unwrap();
        match fetch("https://example.com/favicon.ico", port) {
            Ok(body) => assert!(!body.is_empty()),
            Err(e) => assert!(e.starts_with("응답 상태"), "{e}"),
        }
    }

    #[test]
    fn parse_response_dechunks_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nICON\r\n0\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ICON");
    }

    #[test]
    fn resolve_location_handles_absolute_protocol_relative_and_root_relative() {
        assert_eq!(
            resolve_location("https://a.test/x/y.ico", "https://b.test/z.png").unwrap(),
            "https://b.test/z.png"
        );
        assert_eq!(resolve_location("https://a.test/x/y.ico", "/z.png").unwrap(), "https://a.test/z.png");
        assert_eq!(resolve_location("https://a.test/x", "//cdn.test/z.png").unwrap(), "https://cdn.test/z.png");
        assert!(resolve_location("https://a.test/x", "z.png").is_err());
    }
}
