//! 북마크를 저장·불러오는 저장소 (라운드 10에서 구현)
#![allow(dead_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// 저장할 수 있는 북마크 최대 개수다.
pub const MAX_BOOKMARKS: usize = 1000;

/// JSON 중첩 깊이 상한이다. 이보다 깊은 파일은 손상으로 보고 스택 넘침을 막는다.
const MAX_DEPTH: usize = 32;

/// 북마크 한 건이다. `url`은 `normalize_url`로 정규화해 저장한다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bookmark {
    pub title: String,
    pub url: String,
    pub added_unix: u64,
}

/// 북마크 목록과 저장 경로다. `save`는 `load`에 준 경로에 쓴다.
#[derive(Debug, Clone)]
pub struct Bookmarks {
    path: PathBuf,
    items: Vec<Bookmark>,
}

/// 파일에서 북마크를 불러온다. 파일이 없거나 읽지 못하면 빈 목록을 준다.
/// 내용이 북마크 JSON 배열이 아니면 빈 목록을 주고, 원본은 `<이름>.bak`으로 복사해 보존한다.
pub fn load(path: &Path) -> Bookmarks {
    let mut bm = Bookmarks { path: path.to_path_buf(), items: Vec::new() };
    let Ok(bytes) = fs::read(path) else {
        return bm;
    };
    let parsed = String::from_utf8(bytes).ok().and_then(|text| parse_file(&text));
    match parsed {
        Some(items) => bm.items = items,
        None => {
            let _ = fs::copy(path, suffixed(path, ".bak"));
        }
    }
    bm
}

/// 주소를 비교용 키로 정규화한다. 방문 기록과 북마크가 이 규칙을 같이 쓴다.
/// 앞뒤 공백과 `#` 뒤의 프래그먼트를 떼고, 스킴과 호스트를 소문자로 바꾸고, 스킴의 기본 포트(https 443, http 80)를 뺀다.
/// 경로 끝의 `/`는 모두 지운다(경로가 `/`뿐이면 빈 경로가 된다). 쿼리(`?` 뒤)는 그대로 두되 빈 `?`는 지운다.
pub fn normalize_url(url: &str) -> String {
    let without_fragment = url.trim().split('#').next().unwrap_or("");
    let Some((scheme, rest)) = without_fragment.split_once("://") else {
        // 스킴이 없는 값(about:blank 등)은 끝 슬래시만 지운다.
        return without_fragment.trim_end_matches('/').to_string();
    };
    let scheme = scheme.to_ascii_lowercase();
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (path, query) = match tail.find('?') {
        Some(i) => tail.split_at(i),
        None => (tail, ""),
    };
    // 빈 쿼리(`?`만 남은 경우)는 경로와 같은 페이지로 본다. 쿼리 안의 글자와 `/`는 그대로 둔다.
    let query = if query == "?" { "" } else { query };
    format!(
        "{scheme}://{}{}{query}",
        normalize_authority(&scheme, authority),
        path.trim_end_matches('/')
    )
}

/// 권한부(`사용자@호스트:포트`)를 정규화한다. 호스트는 소문자로 바꾸고, 스킴의 기본 포트는 뺀다.
fn normalize_authority(scheme: &str, authority: &str) -> String {
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => authority.split_at(i + 1),
        None => ("", authority),
    };
    // IPv6 리터럴(`[::1]:443`)은 닫는 대괄호 뒤에서 포트를 찾는다.
    let (host, port) = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(i) => {
                let (host, rest) = hostport.split_at(i + 1);
                (host, rest.strip_prefix(':'))
            }
            None => (hostport, None),
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (hostport, None),
        }
    };
    let host = host.to_ascii_lowercase();
    match port {
        Some(port) if !port.is_empty() && !is_default_port(scheme, port) => format!("{userinfo}{host}:{port}"),
        _ => format!("{userinfo}{host}"),
    }
}

/// 스킴의 기본 포트인지 본다. https는 443, http는 80이다. `scheme`은 소문자여야 한다.
fn is_default_port(scheme: &str, port: &str) -> bool {
    matches!((scheme, port), ("https", "443") | ("http", "80"))
}

impl Bookmarks {
    /// 제목과 주소를 더한다. 같은 주소가 있으면 제목만 바꾸고 `false`를 준다.
    /// 주소가 비었거나 목록이 가득 찼으면 아무것도 바꾸지 않고 `false`를 준다.
    pub fn add(&mut self, title: &str, url: &str) -> bool {
        self.add_at(title, url, now_unix())
    }

    fn add_at(&mut self, title: &str, url: &str, now: u64) -> bool {
        let key = normalize_url(url);
        if key.is_empty() {
            return false;
        }
        if let Some(found) = self.items.iter_mut().find(|b| b.url == key) {
            found.title = title.trim().to_string();
            return false;
        }
        if self.is_full() {
            return false;
        }
        self.items.push(Bookmark { title: title.trim().to_string(), url: key, added_unix: now });
        true
    }

    /// 주소가 같은 북마크를 지운다. 지웠으면 `true`다.
    pub fn remove(&mut self, url: &str) -> bool {
        let key = normalize_url(url);
        let before = self.items.len();
        self.items.retain(|b| b.url != key);
        self.items.len() != before
    }

    /// 주소가 목록에 있는지 본다. 비교 전에 정규화한다.
    pub fn contains(&self, url: &str) -> bool {
        let key = normalize_url(url);
        self.items.iter().any(|b| b.url == key)
    }

    /// 저장 순서대로 전체 목록을 준다.
    pub fn list(&self) -> &[Bookmark] {
        &self.items
    }

    /// 제목이나 주소에 `q`가 대소문자 무시로 들어 있는 북마크를 저장 순서대로 준다. 빈 검색어는 전체를 준다.
    pub fn search(&self, q: &str) -> Vec<&Bookmark> {
        let q = q.trim().to_lowercase();
        self.items
            .iter()
            .filter(|b| q.is_empty() || b.title.to_lowercase().contains(q.as_str()) || b.url.to_lowercase().contains(q.as_str()))
            .collect()
    }

    /// 목록이 `MAX_BOOKMARKS`개에 찼는지 본다.
    pub fn is_full(&self) -> bool {
        self.items.len() >= MAX_BOOKMARKS
    }

    /// 목록을 임시 파일에 쓴 뒤 최종 파일로 바꾼다. 상위 폴더가 없으면 만든다.
    pub fn save(&self) -> io::Result<()> {
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let tmp = suffixed(&self.path, ".tmp");
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(format_file(&self.items).as_bytes())?;
            file.sync_all()?;
        }
        if let Err(e) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

/// 경로 끝에 접미사를 붙인다(`bookmarks.json` → `bookmarks.json.bak`).
fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 북마크 목록을 JSON 배열 텍스트로 만든다. 항목마다 한 줄이다.
fn format_file(items: &[Bookmark]) -> String {
    if items.is_empty() {
        return "[]\n".to_string();
    }
    let mut out = String::from("[\n");
    for (i, b) in items.iter().enumerate() {
        let comma = if i + 1 < items.len() { "," } else { "" };
        out.push_str(&format!(
            "  {{\"title\": \"{}\", \"url\": \"{}\", \"added_unix\": {}}}{}\n",
            escape(&b.title),
            escape(&b.url),
            b.added_unix,
            comma
        ));
    }
    out.push_str("]\n");
    out
}

/// JSON 문자열 안에 넣을 수 있게 이스케이프한다. 한글 같은 비ASCII 문자는 그대로 둔다.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// 파일 본문을 북마크 목록으로 읽는다. 배열이 아니거나 항목 형식이 어긋나면 `None`이다.
/// 주소는 정규화하고, 정규화한 뒤 빈 주소와 같은 주소의 뒤 항목은 버린다.
fn parse_file(text: &str) -> Option<Vec<Bookmark>> {
    let mut p = Parser { src: text.trim_start_matches('\u{feff}'), pos: 0 };
    let root = p.value(0)?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return None;
    }
    let Json::Arr(entries) = root else {
        return None;
    };
    let mut seen = HashSet::new();
    let mut items = Vec::with_capacity(entries.len());
    for entry in &entries {
        let Json::Obj(fields) = entry else {
            return None;
        };
        let title = field_str(fields, "title")?;
        let url = normalize_url(&field_str(fields, "url")?);
        let added_unix = field_u64(fields, "added_unix")?;
        if url.is_empty() || !seen.insert(url.clone()) {
            continue;
        }
        items.push(Bookmark { title: title.trim().to_string(), url, added_unix });
    }
    Some(items)
}

fn field<'a>(fields: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn field_str(fields: &[(String, Json)], key: &str) -> Option<String> {
    match field(fields, key)? {
        Json::Str(s) => Some(s.clone()),
        _ => None,
    }
}

fn field_u64(fields: &[(String, Json)], key: &str) -> Option<u64> {
    match field(fields, key)? {
        // 정수 값만 받는다. 2^53 이하이면 `1.0`이나 `1e3`처럼 정수와 같은 수도 받는다.
        Json::Num(n) if n.fract() == 0.0 && *n >= 0.0 && *n <= 9_007_199_254_740_992.0 => Some(*n as u64),
        _ => None,
    }
}

/// 북마크 파일을 읽는 데 필요한 JSON 값이다.
#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

/// 손으로 쓴 JSON 읽기 도구다. 북마크 파일 형식에 필요한 문법만 받는다.
struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.bump();
        }
    }

    fn eat(&mut self, want: char) -> Option<()> {
        (self.bump()? == want).then_some(())
    }

    fn eat_word(&mut self, word: &str) -> Option<()> {
        if self.src[self.pos..].starts_with(word) {
            self.pos += word.len();
            Some(())
        } else {
            None
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            '{' => self.object(depth),
            '[' => self.array(depth),
            '"' => self.string().map(Json::Str),
            't' => self.eat_word("true").map(|_| Json::Bool(true)),
            'f' => self.eat_word("false").map(|_| Json::Bool(false)),
            'n' => self.eat_word("null").map(|_| Json::Null),
            '-' | '0'..='9' => self.number(),
            _ => None,
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.eat('{')?;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.bump();
            return Some(Json::Obj(fields));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            self.eat(':')?;
            let value = self.value(depth + 1)?;
            fields.push((key, value));
            self.skip_ws();
            match self.bump()? {
                ',' => {}
                '}' => return Some(Json::Obj(fields)),
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.eat('[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.bump();
            return Some(Json::Arr(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.bump()? {
                ',' => {}
                ']' => return Some(Json::Arr(items)),
                _ => return None,
            }
        }
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        while matches!(self.peek(), Some('0'..='9' | '-' | '+' | '.' | 'e' | 'E')) {
            self.bump();
        }
        self.src[start..self.pos].parse::<f64>().ok().map(Json::Num)
    }

    fn string(&mut self) -> Option<String> {
        self.eat('"')?;
        let mut out = String::new();
        loop {
            match self.bump()? {
                '"' => return Some(out),
                '\\' => out.push(self.read_escape()?),
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
        }
    }

    /// 역슬래시 뒤의 문자 하나를 읽는다. `\uXXXX`가 대리쌍이면 두 개를 합쳐 한 문자로 만든다.
    fn read_escape(&mut self) -> Option<char> {
        Some(match self.bump()? {
            '"' => '"',
            '\\' => '\\',
            '/' => '/',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                let hi = self.hex4()?;
                if (0xD800..0xDC00).contains(&hi) {
                    self.eat_word("\\u")?;
                    let lo = self.hex4()?;
                    if !(0xDC00..0xE000).contains(&lo) {
                        return None;
                    }
                    char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))?
                } else {
                    // 짝 없는 하위 대리 문자는 `from_u32`가 None을 돌려 손상으로 본다.
                    char::from_u32(hi)?
                }
            }
            _ => return None,
        })
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.src.get(self.pos..self.pos + 4)?;
        if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        self.pos += 4;
        u32::from_str_radix(digits, 16).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 테스트마다 따로 쓰는 임시 폴더다. 끝나면 지운다. 실제 APPDATA는 건드리지 않는다.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let dir = std::env::temp_dir().join(format!("sni-bookmarks-{}-{}", std::process::id(), name));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn empty() -> Bookmarks {
        Bookmarks { path: PathBuf::new(), items: Vec::new() }
    }

    /// 제목 JSON 토큰과 added_unix JSON 토큰으로 항목 하나짜리 배열 텍스트를 만든다.
    fn entry(title: &str, added: &str) -> String {
        format!("[{{\"title\": {title}, \"url\": \"https://a.com\", \"added_unix\": {added}}}]")
    }

    #[test]
    fn normalize_removes_trailing_slash_and_fragment() {
        assert_eq!(normalize_url("https://a.com/"), "https://a.com");
        assert_eq!(normalize_url("https://a.com/x/#top"), "https://a.com/x");
        assert_eq!(normalize_url("https://a.com/x//"), "https://a.com/x");
        assert_eq!(normalize_url("  https://a.com/x  "), "https://a.com/x");
        assert_eq!(normalize_url("https://a.com/x?q=1"), "https://a.com/x?q=1");
    }

    #[test]
    fn normalize_gives_empty_for_blank_or_fragment_only() {
        assert_eq!(normalize_url(""), "");
        assert_eq!(normalize_url("   "), "");
        assert_eq!(normalize_url("#only"), "");
        assert_eq!(normalize_url("/"), "");
    }

    #[test]
    fn normalize_same_page_for_slash_case_fragment_and_default_port() {
        assert_eq!(normalize_url("example.com/"), normalize_url("example.com"));
        assert_eq!(normalize_url("https://example.com/"), normalize_url("https://example.com"));
        assert_eq!(normalize_url("HTTPS://Example.COM/"), "https://example.com");
        assert_eq!(normalize_url("https://example.com/#a"), "https://example.com");
        assert_eq!(normalize_url("https://example.com:443/"), "https://example.com");
        assert_eq!(normalize_url("http://example.com:80/x/"), "http://example.com/x");
        assert_eq!(normalize_url("https://[::1]:443"), "https://[::1]");
        assert_eq!(normalize_url("http://[::1]:80/"), "http://[::1]");
        assert_eq!(normalize_url("https://User@Host.com:443/"), "https://User@host.com");
    }

    #[test]
    fn normalize_drops_empty_query_and_keeps_slashes_inside_query() {
        // 빈 `?`는 없는 것과 같은 페이지다.
        assert_eq!(normalize_url("https://example.com/?"), normalize_url("https://example.com/"));
        assert_eq!(normalize_url("https://example.com/?#top"), "https://example.com");
        assert_eq!(normalize_url("https://a.com/path/?"), "https://a.com/path");
        // 쿼리 안의 `/`는 끝 슬래시로 지우지 않는다.
        assert_eq!(normalize_url("https://a.com/?q=1/"), "https://a.com?q=1/");
        assert_ne!(normalize_url("https://a.com/?q=1/"), normalize_url("https://a.com/?q=1"));
        // 경로의 끝 슬래시는 쿼리 앞에서만 지운다.
        assert_eq!(normalize_url("https://a.com/dir/?q=1"), "https://a.com/dir?q=1");
    }

    #[test]
    fn normalize_keeps_path_case_query_and_non_default_port_distinct() {
        assert_eq!(normalize_url("https://a.com/Path"), "https://a.com/Path");
        assert_ne!(normalize_url("https://a.com/Path"), normalize_url("https://a.com/path"));
        assert_ne!(normalize_url("https://example.com/?a=1"), normalize_url("https://example.com/?a=2"));
        assert_ne!(normalize_url("https://example.com/?a=1"), normalize_url("https://example.com/"));
        assert_eq!(normalize_url("https://a.com/?q=1/"), "https://a.com?q=1/");
        assert_ne!(normalize_url("http://example.com:443"), normalize_url("http://example.com"));
        assert_eq!(normalize_url("https://example.com:8443/"), "https://example.com:8443");
    }

    #[test]
    fn add_stores_normalized_url_trimmed_title_and_time() {
        let mut bm = empty();
        assert!(bm.add_at("  제목  ", "https://a.com/x/#f", 42));
        assert_eq!(bm.list()[0].title, "제목");
        assert_eq!(bm.list()[0].url, "https://a.com/x");
        assert_eq!(bm.list()[0].added_unix, 42);
        assert!(bm.add("t", "https://b.com"));
        assert!(bm.list()[1].added_unix > 0);
    }

    #[test]
    fn add_same_url_updates_title_only() {
        let mut bm = empty();
        assert!(bm.add_at("A", "https://a.com/", 10));
        assert!(!bm.add_at("B", "https://a.com#frag", 99));
        assert_eq!(bm.list().len(), 1);
        assert_eq!(bm.list()[0].title, "B");
        assert_eq!(bm.list()[0].added_unix, 10);
    }

    #[test]
    fn add_rejects_empty_url() {
        let mut bm = empty();
        assert!(!bm.add_at("t", "  ", 1));
        assert!(!bm.add_at("t", "#x", 1));
        assert!(bm.list().is_empty());
    }

    #[test]
    fn add_stops_at_capacity_but_still_updates_existing() {
        let mut bm = empty();
        for i in 0..MAX_BOOKMARKS {
            assert!(bm.add_at("t", &format!("https://e.com/{i}"), 0));
        }
        assert!(bm.is_full());
        assert!(!bm.add_at("new", "https://new.com", 0));
        assert_eq!(bm.list().len(), MAX_BOOKMARKS);
        assert!(!bm.add_at("renamed", "https://e.com/0", 0));
        assert_eq!(bm.list()[0].title, "renamed");
    }

    #[test]
    fn remove_and_contains_use_normalized_url() {
        let mut bm = empty();
        bm.add_at("A", "https://a.com/x", 1);
        bm.add_at("B", "https://b.com", 2);
        assert!(bm.contains("https://a.com/x/#frag"));
        assert!(!bm.contains("https://a.com"));
        assert!(bm.remove("https://a.com/x/"));
        assert!(!bm.remove("https://a.com/x"));
        assert!(!bm.remove(""));
        assert_eq!(bm.list().len(), 1);
        assert_eq!(bm.list()[0].url, "https://b.com");
    }

    #[test]
    fn search_matches_title_and_url_ignoring_case() {
        let mut bm = empty();
        bm.add_at("Rust 블로그", "https://blog.example.org/post", 1);
        bm.add_at("Dog Pics", "https://PICS.example.net/dogs", 2);
        let titles = |q: &str| -> Vec<String> { bm.search(q).iter().map(|b| b.title.clone()).collect() };
        assert_eq!(titles("rust"), vec!["Rust 블로그"]);
        assert_eq!(titles("블로"), vec!["Rust 블로그"]);
        assert_eq!(titles("pics"), vec!["Dog Pics"]);
        assert_eq!(titles("DOGS"), vec!["Dog Pics"]);
        assert_eq!(titles("  "), vec!["Rust 블로그", "Dog Pics"]);
        assert!(titles("없음").is_empty());
    }

    #[test]
    fn missing_file_loads_empty_without_backup() {
        let dir = TempDir::new("missing");
        let bm = load(&dir.file("bookmarks.json"));
        assert!(bm.list().is_empty());
        assert!(!dir.file("bookmarks.json.bak").exists());
    }

    #[test]
    fn save_then_load_round_trips_special_text() {
        let dir = TempDir::new("roundtrip");
        let path = dir.file("sub/bookmarks.json");
        let mut bm = load(&path);
        bm.add_at("따옴표 \"q\" \\ 백슬래시\n줄바꿈\t탭 \u{1} 😀", "https://a.com/한글?x=1&y=2", 7);
        bm.add_at("둘째", "https://b.com/", 8);
        bm.save().unwrap();
        assert!(!suffixed(&path, ".tmp").exists());
        assert_eq!(load(&path).list(), bm.list());
    }

    #[test]
    fn save_overwrites_existing_file() {
        let dir = TempDir::new("overwrite");
        let path = dir.file("bookmarks.json");
        let mut bm = load(&path);
        bm.add_at("A", "https://a.com", 1);
        bm.save().unwrap();
        bm.remove("https://a.com");
        bm.save().unwrap();
        assert!(load(&path).list().is_empty());
    }

    #[test]
    fn corrupt_file_is_kept_as_backup_and_loads_empty() {
        let dir = TempDir::new("corrupt");
        let path = dir.file("bookmarks.json");
        fs::write(&path, "[{\"title\": \"a\", \"url\": ").unwrap();
        assert!(load(&path).list().is_empty());
        assert_eq!(fs::read_to_string(dir.file("bookmarks.json.bak")).unwrap(), "[{\"title\": \"a\", \"url\": ");
    }

    #[test]
    fn invalid_utf8_file_is_backed_up() {
        let dir = TempDir::new("badutf8");
        let path = dir.file("bookmarks.json");
        fs::write(&path, [0xff, 0xfe, b'[', b']']).unwrap();
        assert!(load(&path).list().is_empty());
        assert!(dir.file("bookmarks.json.bak").exists());
    }

    #[test]
    fn load_normalizes_and_drops_duplicates_and_blank_urls() {
        let dir = TempDir::new("normalize");
        let path = dir.file("bookmarks.json");
        fs::write(
            &path,
            r##"[
              {"title": "first", "url": "https://a.com/", "added_unix": 1},
              {"title": "dup", "url": "https://a.com#x", "added_unix": 2},
              {"title": "blank", "url": "#", "added_unix": 3},
              {"title": "b", "url": "https://b.com/#f", "added_unix": 4}
            ]"##,
        )
        .unwrap();
        let bm = load(&path);
        let urls: Vec<&str> = bm.list().iter().map(|b| b.url.as_str()).collect();
        assert_eq!(urls, ["https://a.com", "https://b.com"]);
        assert_eq!(bm.list()[0].title, "first");
    }

    #[test]
    fn parse_rejects_empty_and_blank_text() {
        assert_eq!(parse_file(""), None);
        assert_eq!(parse_file("   \n"), None);
        assert_eq!(parse_file("[]  \n"), Some(Vec::new()));
    }

    #[test]
    fn parse_rejects_wrong_shape() {
        assert_eq!(parse_file("{\"title\": \"a\"}"), None);
        assert_eq!(parse_file(r#"[{"title": "a"}]"#), None);
        assert_eq!(parse_file(&entry("1", "1")), None);
        assert_eq!(parse_file(&entry("\"a\"", "-1")), None);
        assert_eq!(parse_file(&entry("\"a\"", "1.5")), None);
        assert_eq!(parse_file(&entry("\"a\"", "1e400")), None);
        assert_eq!(parse_file("[] x"), None);
        assert_eq!(parse_file("[1,]"), None);
        assert_eq!(parse_file(r#"[{"title": "a" "url": "https://a.com", "added_unix": 1}]"#), None);
        assert_eq!(parse_file("[1"), None);
    }

    #[test]
    fn parse_accepts_whole_number_forms() {
        assert_eq!(parse_file(&entry("\"a\"", "1.0")).unwrap()[0].added_unix, 1);
        assert_eq!(parse_file(&entry("\"a\"", "1e3")).unwrap()[0].added_unix, 1000);
    }

    #[test]
    fn parse_accepts_escapes_and_ignores_unknown_keys() {
        let text = r#"[{"title": "A\u0041\uD83D\uDE00\/\b\"\\", "url": "https://a.com", "added_unix": 5, "memo": {"k": [1, true, null, -2.5e3, "s"]}}]"#;
        let items = parse_file(text).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "AA😀/\u{8}\"\\");
        assert_eq!(items[0].added_unix, 5);
    }

    #[test]
    fn parse_rejects_bad_escapes_and_lone_surrogates() {
        assert_eq!(parse_file(&entry("\"\\uD83D\"", "1")), None);
        assert_eq!(parse_file(&entry("\"\\uDE00\"", "1")), None);
        assert_eq!(parse_file(&entry("\"\\uD83D\\u0041\"", "1")), None);
        assert_eq!(parse_file(&entry("\"\\x\"", "1")), None);
        assert_eq!(parse_file(&entry("\"\\u12G4\"", "1")), None);
        assert_eq!(parse_file(&entry("\"raw\u{1}control\"", "1")), None);
    }

    #[test]
    fn parse_rejects_too_deep_nesting_without_overflow() {
        let deep = "[".repeat(10_000) + &"]".repeat(10_000);
        assert_eq!(parse_file(&deep), None);
    }
}
