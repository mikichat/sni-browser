//! 탭 세션을 `session.json`에 저장하고 다시 읽는 저장소 (라운드 14에서 구현)
#![allow(dead_code)]

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// 세션 파일 이름이다. 앱 데이터 폴더 아래 이 이름으로 둔다.
pub const FILE_NAME: &str = "session.json";

/// 복원할 탭 최대 개수다. 이보다 많은 파일은 앞의 50개만 남긴다.
const MAX_TABS: usize = 50;

/// JSON 중첩 깊이 상한이다. 이보다 깊은 파일은 손상으로 보고 스택 넘침을 막는다.
const MAX_DEPTH: usize = 32;

/// 저장된 탭 한 개다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTab {
    pub url: String,
    pub title: String,
    pub pinned: bool,
}

/// 탭 목록과 활성 탭 번호다. `active`는 `tabs`의 인덱스다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub tabs: Vec<SessionTab>,
    pub active: usize,
}

/// 세션을 `path`에 쓴다. 임시 파일(`<이름>.tmp`)에 쓴 뒤 최종 파일로 바꾼다. 상위 폴더가 없으면 만든다.
pub fn save(path: &Path, s: &Session) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let tmp = suffixed(path, ".tmp");
    let result = write_tmp(&tmp, s).and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// `path`에서 세션을 읽는다.
/// 파일이 없거나 읽지 못하면 `None`이다. 내용이 세션 형식이 아니면 원본을 `<이름>.bak`으로 복사해 보존하고 `None`이다.
/// `about:`과 `data:` 주소, 빈 주소는 뺀다. 남는 탭이 없으면 `None`이다. 탭은 최대 50개까지만 남긴다.
pub fn load(path: &Path) -> Option<Session> {
    let bytes = fs::read(path).ok()?;
    let parsed = String::from_utf8(bytes).ok().and_then(|text| parse_file(&text));
    match parsed {
        Some(raw) => normalize(raw),
        None => {
            let _ = fs::copy(path, suffixed(path, ".bak"));
            None
        }
    }
}

fn write_tmp(tmp: &Path, s: &Session) -> io::Result<()> {
    let mut file = fs::File::create(tmp)?;
    file.write_all(format_file(s).as_bytes())?;
    file.sync_all()
}

/// 읽은 세션에서 복원할 수 없는 탭을 빼고, 최대 개수로 자르고, 활성 번호를 남은 탭에 맞춘다.
/// 활성 탭이 빠지면 그 뒤에 남는 첫 탭을 가리키고, 범위를 벗어나면 마지막 탭을 가리킨다.
fn normalize(raw: Session) -> Option<Session> {
    // 활성 번호보다 앞에 있는 복원 가능한 탭 수가 새 활성 번호가 된다.
    let active = raw.tabs.iter().take(raw.active).filter(|t| is_restorable(&t.url)).count();
    let tabs: Vec<SessionTab> = raw
        .tabs
        .into_iter()
        .filter(|t| is_restorable(&t.url))
        .take(MAX_TABS)
        .map(|t| SessionTab { url: t.url.trim().to_string(), title: t.title, pinned: t.pinned })
        .collect();
    if tabs.is_empty() {
        return None;
    }
    Some(Session { active: active.min(tabs.len() - 1), tabs })
}

/// 복원할 주소인지 본다. 빈 주소와 `about:`, `data:` 주소는 복원하지 않는다.
fn is_restorable(url: &str) -> bool {
    let url = url.trim().to_ascii_lowercase();
    !url.is_empty() && !url.starts_with("about:") && !url.starts_with("data:")
}

/// 경로 끝에 접미사를 붙인다(`session.json` → `session.json.bak`).
fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// 세션을 JSON 텍스트로 만든다. 탭마다 한 줄이다.
fn format_file(s: &Session) -> String {
    let mut out = format!("{{\"active\": {}, \"tabs\": [\n", s.active);
    for (i, t) in s.tabs.iter().enumerate() {
        let comma = if i + 1 < s.tabs.len() { "," } else { "" };
        out.push_str(&format!(
            "  {{\"url\": \"{}\", \"title\": \"{}\", \"pinned\": {}}}{}\n",
            escape(&t.url),
            escape(&t.title),
            t.pinned,
            comma
        ));
    }
    out.push_str("]}\n");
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

/// 파일 본문을 세션으로 읽는다. 거르기 전 값이다. 형식이 어긋나면 `None`이다.
fn parse_file(text: &str) -> Option<Session> {
    let mut p = Parser { src: text.trim_start_matches('\u{feff}'), pos: 0 };
    let root = p.value(0)?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return None;
    }
    let Json::Obj(fields) = root else {
        return None;
    };
    let active = field_index(&fields, "active")?;
    let Json::Arr(entries) = field(&fields, "tabs")? else {
        return None;
    };
    let mut tabs = Vec::with_capacity(entries.len());
    for entry in entries {
        let Json::Obj(f) = entry else {
            return None;
        };
        tabs.push(SessionTab {
            url: field_str(f, "url")?,
            title: field_str(f, "title")?,
            pinned: field_bool(f, "pinned")?,
        });
    }
    Some(Session { tabs, active })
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

fn field_bool(fields: &[(String, Json)], key: &str) -> Option<bool> {
    match field(fields, key)? {
        Json::Bool(b) => Some(*b),
        _ => None,
    }
}

fn field_index(fields: &[(String, Json)], key: &str) -> Option<usize> {
    match field(fields, key)? {
        // 정수 값만 받는다. 2^53 이하이면 `1.0`이나 `1e0`처럼 정수와 같은 수도 받는다.
        Json::Num(n) if n.fract() == 0.0 && *n >= 0.0 && *n <= 9_007_199_254_740_992.0 => Some(*n as usize),
        _ => None,
    }
}

/// 세션 파일을 읽는 데 필요한 JSON 값이다.
#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

/// 손으로 쓴 JSON 읽기 도구다. 세션 파일 형식에 필요한 문법만 받는다.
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
            let dir = std::env::temp_dir().join(format!("sni-session-{}-{}", std::process::id(), name));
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

    fn tab(url: &str, title: &str, pinned: bool) -> SessionTab {
        SessionTab { url: url.to_string(), title: title.to_string(), pinned }
    }

    fn session(tabs: Vec<SessionTab>, active: usize) -> Session {
        Session { tabs, active }
    }

    /// 주소 목록으로 탭 목록을 만든다. 제목은 주소와 같고 고정은 꺼짐이다.
    fn urls(list: &[&str]) -> Vec<SessionTab> {
        list.iter().map(|u| tab(u, u, false)).collect()
    }

    /// 주소 목록으로 세션 파일 텍스트를 만든다. 탭 제목은 "t", 고정은 false다.
    fn doc(active: usize, list: &[&str]) -> String {
        let tabs: Vec<String> = list
            .iter()
            .map(|u| format!("{{\"url\": \"{u}\", \"title\": \"t\", \"pinned\": false}}"))
            .collect();
        format!("{{\"active\": {active}, \"tabs\": [{}]}}", tabs.join(", "))
    }

    fn write_text(path: &Path, text: &str) {
        fs::write(path, text).unwrap();
    }

    #[test]
    fn missing_file_loads_none_without_backup() {
        let dir = TempDir::new("missing");
        let path = dir.file(FILE_NAME);
        assert_eq!(load(&path), None);
        assert!(!suffixed(&path, ".bak").exists());
    }

    #[test]
    fn save_then_load_round_trips_tabs_and_active() {
        let dir = TempDir::new("roundtrip");
        let path = dir.file(FILE_NAME);
        let s = session(vec![tab("https://a.com/x", "A", true), tab("https://b.com", "B", false)], 1);
        save(&path, &s).unwrap();
        assert_eq!(load(&path), Some(s));
    }

    #[test]
    fn save_creates_parent_folder_and_removes_tmp_file() {
        let dir = TempDir::new("parent");
        let path = dir.file("sub/deep/session.json");
        save(&path, &session(urls(&["https://a.com"]), 0)).unwrap();
        assert!(path.exists());
        assert!(!suffixed(&path, ".tmp").exists());
    }

    #[test]
    fn save_returns_error_when_parent_is_a_file() {
        let dir = TempDir::new("badparent");
        write_text(&dir.file("blocker"), "x");
        let path = dir.file("blocker/session.json");
        assert!(save(&path, &session(urls(&["https://a.com"]), 0)).is_err());
        assert!(!suffixed(&path, ".tmp").exists());
    }

    #[test]
    fn save_overwrites_existing_file() {
        let dir = TempDir::new("overwrite");
        let path = dir.file(FILE_NAME);
        save(&path, &session(urls(&["https://a.com", "https://b.com"]), 1)).unwrap();
        let second = session(vec![tab("https://c.com", "C", true)], 0);
        save(&path, &second).unwrap();
        assert_eq!(load(&path), Some(second));
    }

    #[test]
    fn special_text_round_trips() {
        let dir = TempDir::new("special");
        let path = dir.file(FILE_NAME);
        let s = session(
            vec![tab("https://a.com/한글?q=\"x\"&y=\\z", "따옴표 \" 백슬래시 \\ 줄바꿈\n탭\t제어\u{1} 😀", false)],
            0,
        );
        save(&path, &s).unwrap();
        assert_eq!(load(&path), Some(s));
    }

    #[test]
    fn saved_empty_session_loads_none_without_backup() {
        let dir = TempDir::new("emptysave");
        let path = dir.file(FILE_NAME);
        save(&path, &session(Vec::new(), 0)).unwrap();
        assert_eq!(load(&path), None);
        assert!(!suffixed(&path, ".bak").exists());
    }

    #[test]
    fn truncated_file_is_kept_as_backup_and_loads_none() {
        let dir = TempDir::new("truncated");
        let path = dir.file(FILE_NAME);
        let text = "{\"active\": 0, \"tabs\": [{\"url\": ";
        write_text(&path, text);
        assert_eq!(load(&path), None);
        assert_eq!(fs::read_to_string(suffixed(&path, ".bak")).unwrap(), text);
    }

    #[test]
    fn invalid_utf8_file_is_backed_up() {
        let dir = TempDir::new("badutf8");
        let path = dir.file(FILE_NAME);
        fs::write(&path, [0xff, 0xfe, b'{', b'}']).unwrap();
        assert_eq!(load(&path), None);
        assert!(suffixed(&path, ".bak").exists());
    }

    #[test]
    fn top_level_array_is_backed_up_and_loads_none() {
        let dir = TempDir::new("toparray");
        let path = dir.file(FILE_NAME);
        write_text(&path, "[]");
        assert_eq!(load(&path), None);
        assert_eq!(fs::read_to_string(suffixed(&path, ".bak")).unwrap(), "[]");
    }

    #[test]
    fn wrong_shape_is_rejected_by_parser() {
        for text in [
            "[]",
            "{\"tabs\": []}",
            "{\"active\": -1, \"tabs\": []}",
            "{\"active\": 0.5, \"tabs\": []}",
            "{\"active\": 0, \"tabs\": [1]}",
            "{\"active\": 0, \"tabs\": [{\"url\": \"https://a.com\", \"title\": \"t\"}]}",
            "{\"active\": 0, \"tabs\": {}}",
            "{\"active\": 0, \"tabs\": []} x",
        ] {
            assert_eq!(parse_file(text), None, "{text}");
        }
    }

    #[test]
    fn parse_accepts_whole_number_active_forms() {
        assert_eq!(parse_file(&doc(0, &["https://a.com", "https://b.com"]).replace("\"active\": 0", "\"active\": 1.0")).unwrap().active, 1);
        assert_eq!(parse_file(&doc(0, &["https://a.com", "https://b.com"]).replace("\"active\": 0", "\"active\": 1e0")).unwrap().active, 1);
    }

    #[test]
    fn empty_tab_list_loads_none_without_backup() {
        let dir = TempDir::new("emptylist");
        let path = dir.file(FILE_NAME);
        write_text(&path, &doc(0, &[]));
        assert_eq!(load(&path), None);
        assert!(!suffixed(&path, ".bak").exists());
    }

    #[test]
    fn load_drops_about_data_and_blank_urls_ignoring_case_and_space() {
        let dir = TempDir::new("dropurls");
        let path = dir.file(FILE_NAME);
        write_text(
            &path,
            &doc(0, &["about:blank", " DATA:text/html,hi", "https://a.com", "about:newtab", "Data:x", "", "   ", "https://b.com"]),
        );
        let s = load(&path).unwrap();
        let kept: Vec<&str> = s.tabs.iter().map(|t| t.url.as_str()).collect();
        assert_eq!(kept, ["https://a.com", "https://b.com"]);
        assert_eq!(s.active, 0);
    }

    #[test]
    fn active_on_dropped_tab_moves_to_next_kept_tab() {
        let dir = TempDir::new("activedropped");
        let path = dir.file(FILE_NAME);
        write_text(&path, &doc(1, &["https://a.com", "about:blank", "https://b.com", "https://c.com"]));
        let s = load(&path).unwrap();
        assert_eq!(s.tabs.len(), 3);
        assert_eq!(s.tabs[s.active].url, "https://b.com");
    }

    #[test]
    fn active_index_shifts_past_dropped_tabs_before_it() {
        let dir = TempDir::new("activeshift");
        let path = dir.file(FILE_NAME);
        write_text(&path, &doc(2, &["about:blank", "https://a.com", "https://b.com"]));
        let s = load(&path).unwrap();
        assert_eq!(s.active, 1);
        assert_eq!(s.tabs[s.active].url, "https://b.com");
    }

    #[test]
    fn active_past_end_points_to_last_tab() {
        let dir = TempDir::new("activepast");
        let path = dir.file(FILE_NAME);
        write_text(&path, &doc(9, &["https://a.com", "https://b.com"]));
        assert_eq!(load(&path).unwrap().active, 1);
    }

    #[test]
    fn active_on_trailing_dropped_tab_points_to_last_kept_tab() {
        let dir = TempDir::new("activetrail");
        let path = dir.file(FILE_NAME);
        write_text(&path, &doc(2, &["https://a.com", "https://b.com", "about:blank"]));
        let s = load(&path).unwrap();
        assert_eq!(s.active, 1);
        assert_eq!(s.tabs[s.active].url, "https://b.com");
    }

    #[test]
    fn only_dropped_tabs_loads_none_without_backup() {
        let dir = TempDir::new("onlydropped");
        let path = dir.file(FILE_NAME);
        write_text(&path, &doc(0, &["about:blank", "data:text/plain,x"]));
        assert_eq!(load(&path), None);
        assert!(!suffixed(&path, ".bak").exists());
    }

    #[test]
    fn caps_at_fifty_tabs_and_clamps_active() {
        let dir = TempDir::new("cap");
        let path = dir.file(FILE_NAME);
        let list: Vec<String> = (0..60).map(|i| format!("https://e{i}.com")).collect();
        let refs: Vec<&str> = list.iter().map(String::as_str).collect();
        write_text(&path, &doc(55, &refs));
        let s = load(&path).unwrap();
        assert_eq!(s.tabs.len(), 50);
        assert_eq!(s.active, 49);
        assert_eq!(s.tabs[49].url, "https://e49.com");

        write_text(&path, &doc(10, &refs));
        let s = load(&path).unwrap();
        assert_eq!(s.tabs.len(), 50);
        assert_eq!(s.active, 10);
    }

    #[test]
    fn keeps_pinned_flag_and_title_but_trims_url() {
        let dir = TempDir::new("fields");
        let path = dir.file(FILE_NAME);
        write_text(
            &path,
            r#"{"active": 0, "tabs": [{"url": "  https://a.com  ", "title": " 제목 ", "pinned": true}]}"#,
        );
        let s = load(&path).unwrap();
        assert_eq!(s.tabs[0], tab("https://a.com", " 제목 ", true));
    }

    #[test]
    fn unknown_keys_are_ignored() {
        let text = r#"{"version": 2, "active": 0, "tabs": [{"url": "https://a.com", "title": "t", "pinned": false, "memo": {"k": [1, true, null, -2.5e3, "s"]}}]}"#;
        let raw = parse_file(text).unwrap();
        assert_eq!(raw.tabs, vec![tab("https://a.com", "t", false)]);
        assert_eq!(raw.active, 0);
    }

    #[test]
    fn bom_prefix_is_accepted() {
        let text = format!("\u{feff}{}", doc(0, &["https://a.com"]));
        assert_eq!(parse_file(&text).unwrap().tabs.len(), 1);
    }

    #[test]
    fn surrogate_pair_escape_decodes_to_one_char() {
        let text = r#"{"active": 0, "tabs": [{"url": "https://a.com/\uD83D\uDE00", "title": "t", "pinned": false}]}"#;
        assert_eq!(parse_file(text).unwrap().tabs[0].url, "https://a.com/😀");
    }

    #[test]
    fn parse_rejects_bad_escapes_lone_surrogates_and_raw_controls() {
        for url in ["\\uD83D", "\\uDE00", "\\uD83D\\u0041", "\\x", "\\u12G4", "raw\u{1}control"] {
            let text = format!("{{\"active\": 0, \"tabs\": [{{\"url\": \"{url}\", \"title\": \"t\", \"pinned\": false}}]}}");
            assert_eq!(parse_file(&text), None, "{url}");
        }
    }

    #[test]
    fn parse_rejects_too_deep_nesting_without_overflow() {
        let deep = "[".repeat(10_000) + &"]".repeat(10_000);
        assert_eq!(parse_file(&deep), None);
    }

    #[test]
    fn control_characters_in_titles_round_trip_as_escapes() {
        let dir = TempDir::new("controls");
        let path = dir.file(FILE_NAME);
        let s = session(vec![tab("https://a.com", "a\u{0}b\u{1f}c", false)], 0);
        save(&path, &s).unwrap();
        assert_eq!(load(&path), Some(s));
    }
}
