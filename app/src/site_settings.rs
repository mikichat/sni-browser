//! 사이트(등록 도메인)별 설정 저장소 (라운드 10에서 구현). R24에서 사이트별 경로(`route`)도 담는다.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::site_route::{RouteTable, SiteRoute};

/// 사이트 하나의 설정 규칙이다. `None`은 설정 없음이며 전역 설정을 따른다는 뜻이다.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SiteRule {
    /// 정규화된 도메인(소문자, 앞뒤 점과 대괄호 없음).
    pub domain: String,
    /// 가림막·레이어 광고 제거 켜기·끄기.
    pub remove_overlays: Option<bool>,
    /// 팝업 정책(`background`, `tab`, `fake`, `block`, `same` 중 하나).
    pub popup_policy: Option<String>,
    /// 자동재생 켜기·끄기.
    pub autoplay: Option<bool>,
    /// 사이트 경로(`direct` 또는 `vpn`). 자동(`auto`)은 저장하지 않으므로 None이다.
    pub route: Option<String>,
    /// VPN 출구 나라 약자(대문자 두 글자). 경로가 VPN으로 갈 때만 쓴다. 직접·자동으로 바꿔도 남긴다.
    pub country: Option<String>,
}

/// 사이트별 설정 모음과 저장 위치다. 저장은 `save`를 명시적으로 불러야 한다.
#[derive(Debug, Clone, Default)]
pub struct SiteSettings {
    path: PathBuf,
    rules: BTreeMap<String, SiteRule>,
}

impl SiteRule {
    /// 가림막·팝업·자동재생 가운데 하나라도 있으면 true다. 경로만 있는 규칙은 사이트 설정이 아니다.
    pub fn has_site_settings(&self) -> bool {
        self.remove_overlays.is_some() || self.popup_policy.is_some() || self.autoplay.is_some()
    }

    /// 설정 값이 하나도 없으면 true다. 이런 규칙은 저장하지 않는다.
    fn is_empty(&self) -> bool {
        !self.has_site_settings() && self.route.is_none() && self.country.is_none()
    }

    /// 허용되지 않은 팝업 정책과 경로 문자열, 잘못된 나라 약자를 지운다.
    fn sanitize(&mut self) {
        if self.popup_policy.as_deref().is_some_and(|p| !is_valid_popup_policy(p)) {
            self.popup_policy = None;
        }
        if self.route.as_deref().is_some_and(|r| !is_valid_route(r)) {
            self.route = None;
        }
        self.country = self.country.take().and_then(|c| normalize_country(&c));
    }
}

/// VPN 출구 나라 약자를 정규화한다. 앞뒤 공백을 떼고 대문자로 바꾼 뒤 영문 두 글자일 때만 남긴다. 아니면 None이다.
pub fn normalize_country(raw: &str) -> Option<String> {
    let code = raw.trim().to_ascii_uppercase();
    (code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())).then_some(code)
}

/// 팝업 정책 문자열이 허용된 값(`background`, `tab`, `fake`, `block`, `same`)인지 본다.
pub fn is_valid_popup_policy(value: &str) -> bool {
    matches!(value, "background" | "tab" | "fake" | "block" | "same")
}

/// 사이트 경로 문자열이 저장해도 되는 값(`direct`, `vpn`)인지 본다. `auto`는 저장하지 않으므로 허용하지 않는다.
pub fn is_valid_route(value: &str) -> bool {
    matches!(value, "direct" | "vpn")
}

/// 사이트 경로를 바꾼다. `Auto`면 규칙의 경로를 지우고, 나머지는 `route` 값으로 남긴다.
/// 경로 표(`routes`)도 같은 값으로 맞춘다. 파일에는 `save`를 불러야 쓴다. 빈 도메인이면 아무 일도 하지 않는다.
pub fn set_site_route(sites: &mut SiteSettings, routes: &RouteTable, domain: &str, route: SiteRoute) {
    let key = normalize_domain(domain);
    if key.is_empty() {
        return;
    }
    sites.set(&key, |rule| {
        rule.route = match route {
            SiteRoute::Auto => None,
            other => Some(other.as_str().to_owned()),
        };
    });
    routes.set_override(&key, route);
}

/// 사이트 설정(가림막·팝업·자동재생)만 지운다. 사이트 경로는 남긴다.
pub fn clear_site_settings(sites: &mut SiteSettings, domain: &str) {
    sites.set(domain, |rule| {
        rule.remove_overlays = None;
        rule.popup_policy = None;
        rule.autoplay = None;
    });
}

/// 사이트의 VPN 출구 나라를 바꾼다. `None`이면 지운다(아무 나라). 잘못된 약자도 `None`으로 본다.
/// 규칙과 표를 함께 갱신한다. 파일에는 `save`를 불러야 쓴다. 빈 도메인이면 아무 일도 하지 않는다.
pub fn set_site_country(sites: &mut SiteSettings, routes: &RouteTable, domain: &str, country: Option<&str>) {
    let key = normalize_domain(domain);
    if key.is_empty() {
        return;
    }
    let country = country.and_then(normalize_country);
    sites.set(&key, |rule| rule.country = country.clone());
    routes.set_country(&key, country.as_deref());
}

/// 저장된 모든 사이트 경로와 출구 나라를 경로 표에 넣는다. 시작할 때 한 번 부른다.
pub fn apply_site_routes(sites: &SiteSettings, routes: &RouteTable) {
    for rule in sites.list() {
        if let Some(route) = rule.route.as_deref().and_then(SiteRoute::parse) {
            routes.set_override(&rule.domain, route);
        }
        if let Some(country) = rule.country.as_deref() {
            routes.set_country(&rule.domain, Some(country));
        }
    }
}

/// 설정 파일 기본 경로(`%APPDATA%\SNI Browser\sites.json`)다. `APPDATA`가 없으면 None이다.
pub fn default_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(|appdata| Path::new(&appdata).join("SNI Browser").join("sites.json"))
}

/// 도메인을 비교용 형태로 바꾼다. 앞뒤 공백, 점, 대괄호를 떼고 소문자로 만든다.
fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c: char| matches!(c, '.' | '[' | ']'))
        .to_ascii_lowercase()
}

impl SiteSettings {
    /// 파일을 읽어 설정을 만든다. 파일이 없거나 JSON 최상위가 깨졌으면 빈 설정이다.
    /// 항목 하나가 잘못되면 그 항목만 건너뛰고, 필드 하나가 잘못되면 그 필드만 없앤다.
    pub fn load(path: &Path) -> Self {
        let mut settings = SiteSettings { path: path.to_path_buf(), rules: BTreeMap::new() };
        let Ok(text) = fs::read_to_string(path) else {
            return settings;
        };
        let Some(Json::Obj(top)) = parse_json(text.trim_start_matches('\u{feff}')) else {
            return settings;
        };
        let Some(Json::Arr(items)) = get(&top, "sites") else {
            return settings;
        };
        for rule in items.iter().filter_map(rule_from_json) {
            settings.rules.insert(rule.domain.clone(), rule);
        }
        settings
    }

    /// 설정을 `path`에 JSON으로 쓴다. 임시 파일에 먼저 쓰고 이름을 바꿔 덮어쓴다.
    pub fn save(&self) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, self.to_json())?;
        fs::rename(&tmp, &self.path)
    }

    /// 호스트에 맞는 규칙을 찾는다. 하위 도메인은 상위 규칙을 받으며, 가장 긴 일치를 쓴다.
    /// IP 주소는 정확히 같은 항목만 맞는다.
    pub fn rule_for_host(&self, host: &str) -> Option<&SiteRule> {
        let host = normalize_domain(host);
        if host.is_empty() {
            return None;
        }
        if host.parse::<IpAddr>().is_ok() {
            return self.rules.get(&host);
        }
        let mut rest = host.as_str();
        loop {
            if let Some(rule) = self.rules.get(rest) {
                return Some(rule);
            }
            rest = &rest[rest.find('.')? + 1..];
        }
    }

    /// 도메인의 규칙을 `f`로 고친다. 기존 규칙이 없으면 빈 규칙에서 시작한다.
    /// 허용되지 않은 팝업 정책은 지운다. 고친 뒤 값이 하나도 없으면 규칙을 지운다.
    /// 빈 도메인이면 아무 일도 하지 않는다. 파일에는 `save`를 불러야 쓴다.
    pub fn set(&mut self, domain: &str, f: impl FnOnce(&mut SiteRule)) {
        let key = normalize_domain(domain);
        if key.is_empty() {
            return;
        }
        let mut rule = self
            .rules
            .remove(&key)
            .unwrap_or_else(|| SiteRule { domain: key.clone(), ..SiteRule::default() });
        f(&mut rule);
        rule.domain = key.clone();
        rule.sanitize();
        if !rule.is_empty() {
            self.rules.insert(key, rule);
        }
    }

    /// 도메인의 규칙을 지운다. 규칙이 있었으면 true다.
    pub fn remove(&mut self, domain: &str) -> bool {
        self.rules.remove(&normalize_domain(domain)).is_some()
    }

    /// 모든 규칙을 도메인 순서로 돌려준다.
    pub fn list(&self) -> Vec<&SiteRule> {
        self.rules.values().collect()
    }

    /// 설정을 JSON 문자열로 만든다. 값이 없는 필드는 쓰지 않는다.
    fn to_json(&self) -> String {
        if self.rules.is_empty() {
            return "{\n  \"sites\": []\n}\n".to_string();
        }
        let entries: Vec<String> = self.rules.values().map(|r| format!("    {}", rule_to_json(r))).collect();
        format!("{{\n  \"sites\": [\n{}\n  ]\n}}\n", entries.join(",\n"))
    }
}

/// 규칙 하나를 JSON 객체 문자열로 만든다.
fn rule_to_json(rule: &SiteRule) -> String {
    let mut out = format!("{{\"domain\": {}", json_str(&rule.domain));
    if let Some(v) = rule.remove_overlays {
        out.push_str(&format!(", \"remove_overlays\": {v}"));
    }
    if let Some(p) = &rule.popup_policy {
        out.push_str(&format!(", \"popup_policy\": {}", json_str(p)));
    }
    if let Some(v) = rule.autoplay {
        out.push_str(&format!(", \"autoplay\": {v}"));
    }
    if let Some(r) = &rule.route {
        out.push_str(&format!(", \"route\": {}", json_str(r)));
    }
    if let Some(c) = &rule.country {
        out.push_str(&format!(", \"country\": {}", json_str(c)));
    }
    out.push('}');
    out
}

/// 문자열을 JSON 문자열 리터럴로 만든다. 큰따옴표, 역슬래시, 제어 문자를 이스케이프한다.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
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
    out.push('"');
    out
}

/// JSON 객체 항목에서 규칙 하나를 읽는다. 도메인이 없거나 값이 하나도 남지 않으면 None이다.
fn rule_from_json(item: &Json) -> Option<SiteRule> {
    let Json::Obj(fields) = item else {
        return None;
    };
    let domain = normalize_domain(get(fields, "domain")?.as_str()?);
    if domain.is_empty() {
        return None;
    }
    let mut rule = SiteRule {
        domain,
        remove_overlays: get(fields, "remove_overlays").and_then(Json::as_bool),
        popup_policy: get(fields, "popup_policy").and_then(Json::as_str).map(str::to_string),
        autoplay: get(fields, "autoplay").and_then(Json::as_bool),
        route: get(fields, "route").and_then(Json::as_str).map(str::to_string),
        country: get(fields, "country").and_then(Json::as_str).map(str::to_string),
    };
    rule.sanitize();
    (!rule.is_empty()).then_some(rule)
}

/// 객체 필드를 키로 찾는다. 같은 키가 여러 번 있으면 첫 번째를 쓴다.
fn get<'a>(fields: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    fields.iter().find(|(k, _)| k.as_str() == key).map(|(_, v)| v)
}

/// 손으로 읽는 JSON 값이다. 숫자와 null은 종류만 남기고 값은 쓰지 않는다.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num,
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self {
            Some(s)
        } else {
            None
        }
    }

    fn as_bool(&self) -> Option<bool> {
        if let Json::Bool(b) = self {
            Some(*b)
        } else {
            None
        }
    }
}

/// 중첩 깊이 한도다. 설정 파일 구조는 깊이 3이면 충분하므로, 깊은 입력은 스택을 쓰기 전에 거절한다.
const MAX_DEPTH: usize = 16;

/// 텍스트 전체를 JSON 값 하나로 읽는다. 뒤에 다른 글자가 있으면 실패한다.
fn parse_json(text: &str) -> Option<Json> {
    let mut p = Parser { src: text, pos: 0, depth: 0 };
    let value = p.value()?;
    p.skip_ws();
    (p.pos == text.len()).then_some(value)
}

/// 재귀 하강 JSON 파서다. `pos`는 항상 문자 경계에 있다.
struct Parser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, want: u8) -> Option<()> {
        if self.peek() == Some(want) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Option<Json> {
        if self.src[self.pos..].starts_with(word) {
            self.pos += word.len();
            Some(value)
        } else {
            None
        }
    }

    fn enter(&mut self) -> Option<()> {
        self.depth += 1;
        (self.depth <= MAX_DEPTH).then_some(())
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn value(&mut self) -> Option<Json> {
        self.skip_ws();
        match self.peek()? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string().map(Json::Str),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
            self.pos += 1;
        }
        self.src[start..self.pos].parse::<f64>().ok().map(|_| Json::Num)
    }

    fn object(&mut self) -> Option<Json> {
        self.enter()?;
        self.eat(b'{')?;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.eat(b'}').is_none() {
            loop {
                self.skip_ws();
                let key = self.string()?;
                self.skip_ws();
                self.eat(b':')?;
                let value = self.value()?;
                fields.push((key, value));
                self.skip_ws();
                if self.eat(b',').is_some() {
                    continue;
                }
                self.eat(b'}')?;
                break;
            }
        }
        self.leave();
        Some(Json::Obj(fields))
    }

    fn array(&mut self) -> Option<Json> {
        self.enter()?;
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.eat(b']').is_none() {
            loop {
                items.push(self.value()?);
                self.skip_ws();
                if self.eat(b',').is_some() {
                    continue;
                }
                self.eat(b']')?;
                break;
            }
        }
        self.leave();
        Some(Json::Arr(items))
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let c = self.src[self.pos..].chars().next()?;
            self.pos += c.len_utf8();
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = self.src[self.pos..].chars().next()?;
                    self.pos += e.len_utf8();
                    out.push(match e {
                        '"' => '"',
                        '\\' => '\\',
                        '/' => '/',
                        'b' => '\u{8}',
                        'f' => '\u{c}',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'u' => self.unicode_escape()?,
                        _ => return None,
                    });
                }
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
        }
    }

    /// `\uXXXX` 뒤를 읽는다. 대리 문자 쌍이면 합치고, 짝이 맞지 않으면 U+FFFD를 쓴다.
    fn unicode_escape(&mut self) -> Option<char> {
        let hi = self.hex4()?;
        if (0xD800..0xDC00).contains(&hi) {
            if !self.src[self.pos..].starts_with("\\u") {
                return Some('\u{FFFD}');
            }
            self.pos += 2;
            let lo = self.hex4()?;
            if !(0xDC00..0xE000).contains(&lo) {
                return Some('\u{FFFD}');
            }
            return char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00));
        }
        Some(char::from_u32(hi).unwrap_or('\u{FFFD}'))
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.src.get(self.pos..self.pos + 4)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let value = u32::from_str_radix(digits, 16).ok()?;
        self.pos += 4;
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site_route::{Decision, VpnScope};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// 테스트마다 다른 임시 폴더를 만들고 끝나면 지운다. 실제 APPDATA는 건드리지 않는다.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir()
                .join(format!("sni-site-settings-test-{}-{}-{}", std::process::id(), tag, n));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("임시 폴더 생성");
            TempDir(dir)
        }

        fn file(&self) -> PathBuf {
            self.0.join("site_settings.json")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_text(path: &Path, text: &str) {
        fs::write(path, text).expect("테스트 파일 쓰기");
    }

    fn domains(s: &SiteSettings) -> Vec<String> {
        s.list().into_iter().map(|r| r.domain.clone()).collect()
    }

    #[test]
    fn normalize_domain_trims_dots_brackets_and_case() {
        assert_eq!(normalize_domain("  Example.COM. "), "example.com");
        assert_eq!(normalize_domain("[::1]"), "::1");
        assert_eq!(normalize_domain("..."), "");
        assert_eq!(normalize_domain(""), "");
    }

    #[test]
    fn valid_popup_policy_accepts_only_five_values() {
        for ok in ["background", "tab", "fake", "block", "same"] {
            assert!(is_valid_popup_policy(ok), "{ok}");
        }
        for bad in ["", "Fake", "same ", "popup_block", "true", "fake_open"] {
            assert!(!is_valid_popup_policy(bad), "{bad}");
        }
    }

    #[test]
    fn rule_for_host_matches_exact_and_subdomains() {
        let mut s = SiteSettings::default();
        s.set("example.com", |r| r.autoplay = Some(true));
        for host in ["example.com", "www.example.com", "a.b.example.com", "EXAMPLE.com."] {
            let rule = s.rule_for_host(host).unwrap_or_else(|| panic!("{host}"));
            assert_eq!(rule.domain, "example.com");
            assert_eq!(rule.autoplay, Some(true));
        }
    }

    #[test]
    fn rule_for_host_rejects_unrelated_and_lookalike_hosts() {
        let mut s = SiteSettings::default();
        s.set("example.com", |r| r.autoplay = Some(true));
        for host in ["badexample.com", "example.com.evil.net", "com", "", "   "] {
            assert!(s.rule_for_host(host).is_none(), "{host}");
        }
    }

    #[test]
    fn rule_for_host_prefers_longest_match() {
        let mut s = SiteSettings::default();
        s.set("example.com", |r| r.remove_overlays = Some(true));
        s.set("video.example.com", |r| r.remove_overlays = Some(false));
        assert_eq!(s.rule_for_host("www.example.com").unwrap().remove_overlays, Some(true));
        assert_eq!(s.rule_for_host("video.example.com").unwrap().remove_overlays, Some(false));
        assert_eq!(s.rule_for_host("a.video.example.com").unwrap().remove_overlays, Some(false));
    }

    #[test]
    fn rule_for_host_ip_literal_matches_only_exactly() {
        let mut s = SiteSettings::default();
        s.set("0.0.1", |r| r.autoplay = Some(true));
        assert!(s.rule_for_host("127.0.0.1").is_none());
        s.set("127.0.0.1", |r| r.autoplay = Some(false));
        assert_eq!(s.rule_for_host("127.0.0.1").unwrap().autoplay, Some(false));
        s.set("::1", |r| r.autoplay = Some(true));
        assert_eq!(s.rule_for_host("[::1]").unwrap().autoplay, Some(true));
    }

    #[test]
    fn set_creates_updates_and_removes_empty_rule() {
        let mut s = SiteSettings::default();
        s.set("Example.com.", |r| r.autoplay = Some(true));
        assert_eq!(domains(&s), ["example.com"]);

        s.set("example.com", |r| r.remove_overlays = Some(false));
        let rule = s.rule_for_host("example.com").unwrap();
        assert_eq!(rule.autoplay, Some(true));
        assert_eq!(rule.remove_overlays, Some(false));

        s.set("example.com", |r| {
            r.autoplay = None;
            r.remove_overlays = None;
        });
        assert!(s.list().is_empty());
    }

    #[test]
    fn set_with_empty_domain_does_nothing() {
        let mut s = SiteSettings::default();
        s.set("   ", |r| r.autoplay = Some(true));
        s.set("..", |r| r.autoplay = Some(true));
        assert!(s.list().is_empty());
    }

    #[test]
    fn set_forces_domain_field_to_key() {
        let mut s = SiteSettings::default();
        s.set("a.com", |r| {
            r.domain = "other.com".to_string();
            r.autoplay = Some(true);
        });
        assert_eq!(domains(&s), ["a.com"]);
        assert_eq!(s.rule_for_host("a.com").unwrap().domain, "a.com");
        assert!(s.rule_for_host("other.com").is_none());
    }

    #[test]
    fn set_accepts_valid_popup_policies_and_drops_invalid_ones() {
        let mut s = SiteSettings::default();
        for p in ["background", "tab", "fake", "block", "same"] {
            s.set("a.com", |r| r.popup_policy = Some(p.to_string()));
            assert_eq!(s.rule_for_host("a.com").unwrap().popup_policy.as_deref(), Some(p));
        }
        s.set("a.com", |r| r.popup_policy = Some("bogus".to_string()));
        assert!(s.list().is_empty(), "잘못된 정책만 있으면 규칙도 남지 않는다");

        s.set("b.com", |r| {
            r.popup_policy = Some("bogus".to_string());
            r.autoplay = Some(false);
        });
        let rule = s.rule_for_host("b.com").unwrap();
        assert_eq!(rule.popup_policy, None);
        assert_eq!(rule.autoplay, Some(false));
    }

    #[test]
    fn remove_reports_whether_rule_existed() {
        let mut s = SiteSettings::default();
        s.set("example.com", |r| r.autoplay = Some(true));
        assert!(s.remove("EXAMPLE.com."));
        assert!(!s.remove("example.com"));
        assert!(!s.remove(""));
        assert!(s.list().is_empty());
    }

    #[test]
    fn list_is_sorted_by_domain() {
        let mut s = SiteSettings::default();
        for d in ["b.com", "c.com", "a.com"] {
            s.set(d, |r| r.autoplay = Some(true));
        }
        assert_eq!(domains(&s), ["a.com", "b.com", "c.com"]);
    }

    #[test]
    fn save_and_load_round_trip_keeps_all_fields() {
        let dir = TempDir::new("roundtrip");
        let mut s = SiteSettings::load(&dir.file());
        assert!(s.list().is_empty());
        s.set("example.com", |r| {
            r.remove_overlays = Some(false);
            r.popup_policy = Some("fake".to_string());
            r.autoplay = Some(true);
        });
        s.set("x.example.org", |r| r.autoplay = Some(false));
        s.set("tab\tname.com", |r| r.remove_overlays = Some(true));
        s.set("한국.kr", |r| r.popup_policy = Some("same".to_string()));
        s.save().expect("저장");

        let loaded = SiteSettings::load(&dir.file());
        let before: Vec<SiteRule> = s.list().into_iter().cloned().collect();
        let after: Vec<SiteRule> = loaded.list().into_iter().cloned().collect();
        assert_eq!(before, after);
        assert_eq!(after.len(), 4);
    }

    #[test]
    fn save_omits_unset_fields() {
        let dir = TempDir::new("omit");
        let mut s = SiteSettings::load(&dir.file());
        s.set("example.com", |r| r.autoplay = Some(true));
        s.save().expect("저장");
        let text = fs::read_to_string(dir.file()).expect("읽기");
        assert!(text.contains("\"autoplay\": true"));
        assert!(!text.contains("remove_overlays"));
        assert!(!text.contains("popup_policy"));
    }

    #[test]
    fn save_creates_parent_dirs_and_leaves_no_tmp_file() {
        let dir = TempDir::new("nested");
        let path = dir.0.join("nested").join("deeper").join("site_settings.json");
        let mut s = SiteSettings::load(&path);
        s.set("example.com", |r| r.autoplay = Some(true));
        s.save().expect("상위 폴더까지 만들고 저장");
        assert!(path.exists());
        assert!(!path.with_extension("json.tmp").exists());
    }

    #[test]
    fn save_overwrites_previous_content() {
        let dir = TempDir::new("overwrite");
        let mut s = SiteSettings::load(&dir.file());
        s.set("old.com", |r| r.autoplay = Some(true));
        s.save().expect("첫 저장");

        let mut s = SiteSettings::load(&dir.file());
        assert_eq!(domains(&s), ["old.com"]);
        s.remove("old.com");
        s.set("new.com", |r| r.autoplay = Some(false));
        s.save().expect("둘째 저장");

        let loaded = SiteSettings::load(&dir.file());
        assert_eq!(domains(&loaded), ["new.com"]);
    }

    #[test]
    fn load_missing_file_gives_empty_settings() {
        let dir = TempDir::new("missing");
        let s = SiteSettings::load(&dir.file());
        assert!(s.list().is_empty());
        assert!(!dir.file().exists(), "load는 파일을 만들지 않는다");
    }

    #[test]
    fn load_empty_or_broken_files_give_empty_settings() {
        let dir = TempDir::new("broken");
        let cases: &[&str] = &[
            "",
            "   ",
            "{",
            "not json",
            "{\"sites\": [",
            "[1,2",
            "{\"sites\":[]} trailing",
            "null",
            "[]",
            "{}",
            "{\"sites\": 5}",
            "{\"sites\":[{\"domain\":\"a\\x.com\",\"autoplay\":true}]}",
            "{\"sites\":[{\"domain\":\"a.com\",\"autoplay\":true,}]}",
            "{\"sites\":[{\"domain\":\"a.com\\u12\"}]}",
        ];
        for text in cases {
            write_text(&dir.file(), text);
            let s = SiteSettings::load(&dir.file());
            assert!(s.list().is_empty(), "입력 {text:?}");
        }
    }

    #[test]
    fn load_rejects_non_utf8_file() {
        let dir = TempDir::new("nonutf8");
        fs::write(dir.file(), [0xff, 0xfe, 0x00, 0x41]).expect("쓰기");
        assert!(SiteSettings::load(&dir.file()).list().is_empty());
    }

    #[test]
    fn load_skips_bad_entries_and_keeps_good_ones() {
        let dir = TempDir::new("badentries");
        write_text(
            &dir.file(),
            r#"{"sites": [
                {"autoplay": true},
                "example.com",
                {"domain": "  ", "autoplay": true},
                {"domain": "Good.COM", "autoplay": "yes", "remove_overlays": false, "popup_policy": "bogus"},
                {"domain": "onlyflag.com", "autoplay": null},
                {"domain": "dup.com", "autoplay": true},
                {"domain": "dup.com", "autoplay": false}
            ]}"#,
        );
        let s = SiteSettings::load(&dir.file());
        assert_eq!(domains(&s), ["dup.com", "good.com"]);
        assert_eq!(s.rule_for_host("dup.com").unwrap().autoplay, Some(false));
        let good = s.rule_for_host("good.com").unwrap();
        assert_eq!(good.autoplay, None, "잘못된 타입은 그 필드만 없앤다");
        assert_eq!(good.popup_policy, None, "허용되지 않은 정책은 없앤다");
        assert_eq!(good.remove_overlays, Some(false));
    }

    #[test]
    fn load_ignores_numbers_and_decodes_escapes_and_bom() {
        let dir = TempDir::new("escapes");
        write_text(
            &dir.file(),
            "\u{feff}{\"sites\":[\
             {\"domain\":\"\\u0061bc.com\",\"popup_policy\":\"\\u0066ake\"},\
             {\"domain\":\"emoji\\ud83d\\ude00.kr\",\"autoplay\":true},\
             {\"domain\":\"n.com\",\"autoplay\":1e5,\"popup_policy\":\"same\",\"remove_overlays\":-0.5},\
             {\"domain\":\"slash\\/x.com\",\"autoplay\":false}\
             ]}",
        );
        let s = SiteSettings::load(&dir.file());
        assert_eq!(s.rule_for_host("abc.com").unwrap().popup_policy.as_deref(), Some("fake"));
        assert_eq!(s.rule_for_host("emoji\u{1F600}.kr").unwrap().autoplay, Some(true));
        let n = s.rule_for_host("n.com").unwrap();
        assert_eq!(n.autoplay, None);
        assert_eq!(n.popup_policy.as_deref(), Some("same"));
        assert_eq!(n.remove_overlays, None);
        assert_eq!(s.rule_for_host("slash/x.com").unwrap().autoplay, Some(false));
    }

    #[test]
    fn load_rejects_deep_nesting_without_overflowing() {
        let dir = TempDir::new("deep");
        let text = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        write_text(&dir.file(), &text);
        assert!(SiteSettings::load(&dir.file()).list().is_empty());
    }

    #[test]
    fn json_string_escapes_round_trip_through_parser() {
        let original = "a\"b\\c\nd\te\u{1}f 한글";
        let encoded = json_str(original);
        assert_eq!(parse_json(&encoded), Some(Json::Str(original.to_string())));
    }

    #[test]
    fn route_round_trips_through_save_and_load() {
        let dir = TempDir::new("route");
        let mut s = SiteSettings::load(&dir.file());
        s.set("vpn.com", |r| r.route = Some("vpn".to_string()));
        s.set("direct.com", |r| r.route = Some("direct".to_string()));
        s.set("both.com", |r| {
            r.route = Some("vpn".to_string());
            r.autoplay = Some(false);
        });
        s.save().expect("저장");
        let text = fs::read_to_string(dir.file()).expect("읽기");
        assert!(text.contains("\"route\": \"vpn\""));
        assert!(text.contains("\"route\": \"direct\""));

        let loaded = SiteSettings::load(&dir.file());
        let before: Vec<SiteRule> = s.list().into_iter().cloned().collect();
        let after: Vec<SiteRule> = loaded.list().into_iter().cloned().collect();
        assert_eq!(before, after);
        assert_eq!(loaded.rule_for_host("both.com").unwrap().autoplay, Some(false));
    }

    #[test]
    fn auto_route_is_never_stored() {
        let mut s = SiteSettings::default();
        s.set("a.com", |r| r.route = Some("auto".to_string()));
        assert!(s.list().is_empty(), "auto만 있으면 규칙도 남지 않는다");

        let dir = TempDir::new("auto-route");
        write_text(&dir.file(), r#"{"sites": [{"domain": "a.com", "route": "auto"}]}"#);
        assert!(SiteSettings::load(&dir.file()).list().is_empty());
    }

    #[test]
    fn route_ignores_invalid_values_and_keeps_other_fields() {
        let dir = TempDir::new("route-bad");
        write_text(
            &dir.file(),
            r#"{"sites": [
                {"domain": "bogus.com", "route": "proxy"},
                {"domain": "number.com", "route": 1},
                {"domain": "upper.com", "route": "VPN"},
                {"domain": "kept.com", "route": "vpn", "popup_policy": "bogus"}
            ]}"#,
        );
        let s = SiteSettings::load(&dir.file());
        assert_eq!(domains(&s), ["kept.com"]);
        let rule = s.rule_for_host("kept.com").unwrap();
        assert_eq!(rule.route.as_deref(), Some("vpn"));
        assert_eq!(rule.popup_policy, None, "잘못된 정책만 없앤다");
    }

    #[test]
    fn route_only_rule_is_not_a_site_setting() {
        let mut s = SiteSettings::default();
        s.set("a.com", |r| r.route = Some("direct".to_string()));
        assert!(!s.rule_for_host("a.com").unwrap().has_site_settings());
        s.set("a.com", |r| r.autoplay = Some(true));
        assert!(s.rule_for_host("a.com").unwrap().has_site_settings());
    }

    #[test]
    fn set_site_route_updates_rule_and_table_together() {
        let routes = RouteTable::new(VpnScope::Auto);
        let mut s = SiteSettings::default();

        set_site_route(&mut s, &routes, "EXAMPLE.com.", SiteRoute::Vpn);
        assert_eq!(routes.override_for("example.com"), SiteRoute::Vpn);
        assert_eq!(s.rule_for_host("example.com").unwrap().route.as_deref(), Some("vpn"));
        assert_eq!(routes.decide("www.example.com"), Decision::Vpn);

        set_site_route(&mut s, &routes, "example.com", SiteRoute::Direct);
        assert_eq!(routes.override_for("example.com"), SiteRoute::Direct);
        assert_eq!(routes.decide("example.com"), Decision::Direct);
        assert_eq!(s.rule_for_host("example.com").unwrap().route.as_deref(), Some("direct"));

        // 자동은 규칙과 표 둘 다에서 지운다.
        set_site_route(&mut s, &routes, "example.com", SiteRoute::Auto);
        assert_eq!(routes.override_for("example.com"), SiteRoute::Auto);
        assert!(s.list().is_empty());
        assert_eq!(routes.decide("example.com"), Decision::DirectThenVpn);
    }

    #[test]
    fn set_site_route_keeps_other_fields_and_ignores_empty_domain() {
        let routes = RouteTable::new(VpnScope::Auto);
        let mut s = SiteSettings::default();
        s.set("example.com", |r| r.autoplay = Some(true));
        set_site_route(&mut s, &routes, "example.com", SiteRoute::Vpn);
        let rule = s.rule_for_host("example.com").unwrap();
        assert_eq!(rule.autoplay, Some(true));
        assert_eq!(rule.route.as_deref(), Some("vpn"));

        set_site_route(&mut s, &routes, "  .  ", SiteRoute::Direct);
        assert_eq!(domains(&s), ["example.com"]);
        assert_eq!(routes.override_for(""), SiteRoute::Auto);
    }

    #[test]
    fn clear_site_settings_keeps_route() {
        let mut s = SiteSettings::default();
        s.set("example.com", |r| {
            r.autoplay = Some(true);
            r.popup_policy = Some("tab".to_string());
            r.route = Some("vpn".to_string());
        });
        clear_site_settings(&mut s, "example.com");
        let rule = s.rule_for_host("example.com").unwrap();
        assert!(!rule.has_site_settings());
        assert_eq!(rule.route.as_deref(), Some("vpn"));

        s.set("b.com", |r| r.autoplay = Some(false));
        clear_site_settings(&mut s, "b.com");
        assert_eq!(domains(&s), ["example.com"], "경로도 없던 규칙은 지운다");
    }

    #[test]
    fn apply_site_routes_loads_saved_routes_into_table() {
        let dir = TempDir::new("apply-routes");
        write_text(
            &dir.file(),
            r#"{"sites": [
                {"domain": "vpn.com", "route": "vpn"},
                {"domain": "direct.com", "route": "direct", "autoplay": true}
            ]}"#,
        );
        let s = SiteSettings::load(&dir.file());
        let routes = RouteTable::new(VpnScope::All);
        apply_site_routes(&s, &routes);
        assert_eq!(routes.override_for("vpn.com"), SiteRoute::Vpn);
        assert_eq!(routes.override_for("direct.com"), SiteRoute::Direct);
        assert_eq!(routes.decide("www.direct.com"), Decision::Direct);
        assert_eq!(routes.decide("other.org"), Decision::Vpn, "전체 범위의 기본 경로");
    }

    #[test]
    fn normalize_country_keeps_only_two_ascii_letters_uppercased() {
        assert_eq!(normalize_country(" jp "), Some("JP".to_string()));
        assert_eq!(normalize_country("Us"), Some("US".to_string()));
        for bad in ["", " ", "J", "JPN", "J1", "K-", "한국"] {
            assert_eq!(normalize_country(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn country_round_trips_through_save_and_load() {
        let dir = TempDir::new("country");
        let mut s = SiteSettings::load(&dir.file());
        s.set("vpn.com", |r| {
            r.route = Some("vpn".to_string());
            r.country = Some("jp".to_string());
        });
        s.set("only-country.com", |r| r.country = Some("KR".to_string()));
        s.save().expect("저장");
        let text = fs::read_to_string(dir.file()).expect("읽기");
        assert!(text.contains("\"country\": \"JP\""));

        let loaded = SiteSettings::load(&dir.file());
        let before: Vec<SiteRule> = s.list().into_iter().cloned().collect();
        let after: Vec<SiteRule> = loaded.list().into_iter().cloned().collect();
        assert_eq!(before, after);
        assert_eq!(loaded.rule_for_host("only-country.com").unwrap().country.as_deref(), Some("KR"));
    }

    #[test]
    fn invalid_country_is_ignored_on_set_and_on_load() {
        let mut s = SiteSettings::default();
        s.set("bad.com", |r| r.country = Some("JPN".to_string()));
        assert!(s.list().is_empty(), "잘못된 나라만 있으면 규칙도 남지 않는다");

        let dir = TempDir::new("country-bad");
        write_text(
            &dir.file(),
            r#"{"sites": [
                {"domain": "a.com", "country": "jp"},
                {"domain": "b.com", "country": "JPN", "autoplay": true},
                {"domain": "c.com", "country": 7, "route": "vpn"},
                {"domain": "d.com", "country": "  "}
            ]}"#,
        );
        let s = SiteSettings::load(&dir.file());
        assert_eq!(s.rule_for_host("a.com").unwrap().country.as_deref(), Some("JP"));
        let b = s.rule_for_host("b.com").unwrap();
        assert_eq!(b.country, None);
        assert_eq!(b.autoplay, Some(true));
        let c = s.rule_for_host("c.com").unwrap();
        assert_eq!(c.country, None);
        assert_eq!(c.route.as_deref(), Some("vpn"));
        assert!(s.rule_for_host("d.com").is_none());
    }

    #[test]
    fn set_site_country_updates_rule_and_table_together() {
        let routes = RouteTable::new(VpnScope::Auto);
        let mut s = SiteSettings::default();
        set_site_route(&mut s, &routes, "example.com", SiteRoute::Vpn);
        set_site_country(&mut s, &routes, "example.com", Some(" jp "));
        assert_eq!(s.rule_for_host("example.com").unwrap().country.as_deref(), Some("JP"));
        assert_eq!(routes.country_for("www.example.com").as_deref(), Some("JP"));

        // 경로를 직접으로 바꿔도 나라 지정은 남고, 다시 VPN으로 바꾸면 그대로 복원된다.
        set_site_route(&mut s, &routes, "example.com", SiteRoute::Direct);
        assert_eq!(s.rule_for_host("example.com").unwrap().country.as_deref(), Some("JP"));
        assert_eq!(routes.country_for("example.com").as_deref(), Some("JP"));
        set_site_route(&mut s, &routes, "example.com", SiteRoute::Vpn);
        assert_eq!(routes.country_for("example.com").as_deref(), Some("JP"));

        // 아무 나라는 규칙과 표 둘 다에서 지운다. 경로는 남는다.
        set_site_country(&mut s, &routes, "example.com", None);
        assert_eq!(s.rule_for_host("example.com").unwrap().country, None);
        assert_eq!(routes.country_for("example.com"), None);
        assert_eq!(s.rule_for_host("example.com").unwrap().route.as_deref(), Some("vpn"));

        // 잘못된 약자는 아무 나라와 같다. 빈 도메인은 아무 일도 하지 않는다.
        set_site_country(&mut s, &routes, "example.com", Some("XYZ"));
        assert_eq!(routes.country_for("example.com"), None);
        set_site_country(&mut s, &routes, "  .  ", Some("US"));
        assert_eq!(domains(&s), ["example.com"]);
    }

    #[test]
    fn apply_site_routes_also_loads_countries() {
        let dir = TempDir::new("apply-country");
        write_text(
            &dir.file(),
            r#"{"sites": [
                {"domain": "vpn.com", "route": "vpn", "country": "jp"},
                {"domain": "kr.com", "country": "KR"}
            ]}"#,
        );
        let s = SiteSettings::load(&dir.file());
        let routes = RouteTable::new(VpnScope::Auto);
        apply_site_routes(&s, &routes);
        assert_eq!(routes.country_for("www.vpn.com").as_deref(), Some("JP"));
        assert_eq!(routes.country_for("kr.com").as_deref(), Some("KR"));
        assert_eq!(routes.country_for("other.org"), None);
        assert_eq!(routes.override_for("kr.com"), SiteRoute::Auto, "나라만 있는 규칙은 경로를 정하지 않는다");
    }

    #[test]
    fn clear_site_settings_keeps_country() {
        let mut s = SiteSettings::default();
        s.set("example.com", |r| {
            r.autoplay = Some(true);
            r.country = Some("JP".to_string());
        });
        clear_site_settings(&mut s, "example.com");
        let rule = s.rule_for_host("example.com").unwrap();
        assert!(!rule.has_site_settings());
        assert_eq!(rule.country.as_deref(), Some("JP"));
    }
}
