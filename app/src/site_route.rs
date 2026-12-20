//! 사이트별 연결 경로(직접·VPN·자동) 표. UI가 사용자 지정을 넣고, 프록시가 연결마다 경로를 묻고, 직접 연결 실패를 배운다.
#![allow(dead_code)] // R24 UI 통합에서 연결

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// 직접 연결이 막혀 VPN으로 넘어간 기억의 유효 기간(초). 7일이다.
const LEARN_TTL_SECS: u64 = 7 * 24 * 3600;

/// 사이트 하나에 대한 사용자 지정. `sites.json`의 `route` 값과 같다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteRoute {
    /// 범위 설정을 따른다(기본).
    Auto,
    Direct,
    Vpn,
}

impl SiteRoute {
    pub fn as_str(self) -> &'static str {
        match self {
            SiteRoute::Auto => "auto",
            SiteRoute::Direct => "direct",
            SiteRoute::Vpn => "vpn",
        }
    }

    pub fn parse(s: &str) -> Option<SiteRoute> {
        match s {
            "auto" => Some(SiteRoute::Auto),
            "direct" => Some(SiteRoute::Direct),
            "vpn" => Some(SiteRoute::Vpn),
            _ => None,
        }
    }
}

/// VPN 모드가 켜져 있을 때 어떤 연결을 VPN으로 보낼지. `settings.json`의 `vpn_scope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnScope {
    /// 직접 먼저, 막힌 사이트만 VPN(배운 사이트와 사용자가 VPN으로 지정한 사이트).
    Auto,
    /// 모든 연결을 VPN으로. 직접 연결로 새지 않는다(사용자가 직접으로 지정한 사이트만 예외).
    All,
}

impl VpnScope {
    pub fn as_str(self) -> &'static str {
        match self {
            VpnScope::Auto => "auto",
            VpnScope::All => "all",
        }
    }

    pub fn parse(s: &str) -> Option<VpnScope> {
        match s {
            "auto" => Some(VpnScope::Auto),
            "all" => Some(VpnScope::All),
            _ => None,
        }
    }
}

/// 연결 하나에 대한 프록시의 결정.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// 직접 연결만. 실패해도 VPN으로 넘기지 않는다.
    Direct,
    /// VPN 출구만. 실패해도 직접으로 넘기지 않는다.
    Vpn,
    /// 직접 연결을 먼저 하고, 모든 우회 전략이 실패하면 같은 연결 안에서 VPN으로 넘긴다.
    DirectThenVpn,
}

/// 직접 연결이 막혀 VPN으로 배운 사이트 하나의 기억.
#[derive(Debug, Clone)]
struct Learned {
    /// 배운 시각(유닉스 초).
    at: u64,
    /// 직접 연결이 실패한 이유. UI 표시용.
    reason: String,
}

/// UI와 프록시가 `Arc`로 함께 드는 경로 표. 키는 등록 도메인(`dns::registrable_domain`)이다.
pub struct RouteTable {
    scope: AtomicU8,
    overrides: Mutex<HashMap<String, SiteRoute>>,
    /// 사이트(등록 도메인) → VPN 출구 국가(대문자 약자). 경로가 VPN으로 갈 때만 쓴다.
    countries: Mutex<HashMap<String, String>>,
    /// 직접이 막혀 VPN으로 배운 사이트. 키는 등록 도메인이다.
    learned: Mutex<HashMap<String, Learned>>,
    /// 학습 결과를 저장하고 읽을 파일. `attach_file`로 정한다.
    file: Mutex<Option<PathBuf>>,
}

impl RouteTable {
    pub fn new(scope: VpnScope) -> Self {
        RouteTable {
            scope: AtomicU8::new(scope as u8),
            overrides: Mutex::new(HashMap::new()),
            countries: Mutex::new(HashMap::new()),
            learned: Mutex::new(HashMap::new()),
            file: Mutex::new(None),
        }
    }

    pub fn scope(&self) -> VpnScope {
        if self.scope.load(Ordering::Relaxed) == VpnScope::All as u8 {
            VpnScope::All
        } else {
            VpnScope::Auto
        }
    }

    pub fn set_scope(&self, scope: VpnScope) {
        self.scope.store(scope as u8, Ordering::Relaxed);
    }

    /// 사용자 지정을 바꾼다. `Auto`면 지정을 지운다. `domain`은 등록 도메인이어야 한다.
    pub fn set_override(&self, domain: &str, route: SiteRoute) {
        let mut map = self.overrides.lock().unwrap_or_else(|e| e.into_inner());
        if route == SiteRoute::Auto {
            map.remove(domain);
        } else {
            map.insert(domain.to_owned(), route);
        }
    }

    /// 사이트의 VPN 출구 국가를 정한다. `None`이면 지운다(아무 나라 출구). 약자는 대문자로 바꾼다.
    pub fn set_country(&self, domain: &str, country: Option<&str>) {
        let mut map = self.countries.lock().unwrap_or_else(|e| e.into_inner());
        match country.map(|c| c.trim().to_ascii_uppercase()).filter(|c| !c.is_empty()) {
            Some(c) => {
                map.insert(domain.to_owned(), c);
            }
            None => {
                map.remove(domain);
            }
        }
    }

    /// `host`가 VPN으로 갈 때 쓸 출구 국가. 등록 도메인 기준이고, 없으면 `None`.
    pub fn country_for(&self, host: &str) -> Option<String> {
        let domain = crate::dns::registrable_domain(host);
        let map = self.countries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&domain).cloned()
    }

    /// 등록 도메인의 사용자 지정. 없으면 `Auto`.
    pub fn override_for(&self, domain: &str) -> SiteRoute {
        let map = self.overrides.lock().unwrap_or_else(|e| e.into_inner());
        map.get(domain).copied().unwrap_or(SiteRoute::Auto)
    }

    /// VPN 모드가 켜져 있을 때 `host`로 가는 연결의 경로. VPN 모드가 꺼져 있으면 프록시는 이 함수를 부르지 않고 직접 연결한다.
    pub fn decide(&self, host: &str) -> Decision {
        let domain = crate::dns::registrable_domain(host);
        match self.override_for(&domain) {
            SiteRoute::Direct => Decision::Direct,
            SiteRoute::Vpn => Decision::Vpn,
            SiteRoute::Auto => match self.scope() {
                VpnScope::All => Decision::Vpn,
                VpnScope::Auto => {
                    if self.is_learned(&domain, now_secs()) {
                        Decision::Vpn
                    } else {
                        Decision::DirectThenVpn
                    }
                }
            },
        }
    }

    /// 학습 결과 파일을 연결하고 그 파일을 읽어 지금 기억을 바꾼다. 읽은 유효 항목 수를 돌려준다.
    /// 파일이 없거나 형식이 깨졌으면 빈 기억이 된다. 이후 `learn`·`forget`이 이 파일에 저장한다.
    pub fn attach_file(&self, path: &Path) -> usize {
        *self.file.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.to_path_buf());
        self.load_file(path)
    }

    /// `host`가 직접 연결에 실패하고 VPN으로 성공했음을 기억한다. 파일이 연결되어 있으면 바로 저장한다.
    /// 사용자가 직접(Direct)으로 지정한 사이트는 배우지 않는다.
    pub fn learn(&self, host: &str, reason: &str) {
        self.learn_at(host, reason, now_secs());
    }

    /// 배운 시각을 정해 기억한다. 테스트가 만료를 확인할 때 쓴다.
    fn learn_at(&self, host: &str, reason: &str, at: u64) {
        let domain = crate::dns::registrable_domain(host);
        if domain.is_empty() || self.override_for(&domain) == SiteRoute::Direct {
            return;
        }
        {
            let mut map = self.learned.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, e| is_fresh(e.at, at, LEARN_TTL_SECS));
            map.insert(
                domain,
                Learned {
                    at,
                    reason: reason.to_string(),
                },
            );
        }
        self.save_attached();
    }

    /// UI 표시용: 만료되지 않은 학습 사이트 (도메인, 이유)를 도메인 순서로 돌려준다.
    pub fn learned(&self) -> Vec<(String, String)> {
        let now = now_secs();
        let map = self.learned.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows: Vec<(String, String)> = map
            .iter()
            .filter(|(_, e)| is_fresh(e.at, now, LEARN_TTL_SECS))
            .map(|(d, e)| (d.clone(), e.reason.clone()))
            .collect();
        rows.sort();
        rows
    }

    /// `domain`의 학습을 지운다. 파일이 연결되어 있으면 바로 저장한다. 지울 항목이 있었으면 true다.
    pub fn forget(&self, domain: &str) -> bool {
        let domain = crate::dns::registrable_domain(domain);
        if domain.is_empty() {
            return false;
        }
        let removed = self
            .learned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&domain)
            .is_some();
        if removed {
            self.save_attached();
        }
        removed
    }

    /// 등록 도메인이 만료되지 않은 학습 항목으로 기억되어 있는지 본다.
    fn is_learned(&self, domain: &str, now: u64) -> bool {
        let map = self.learned.lock().unwrap_or_else(|e| e.into_inner());
        map.get(domain).is_some_and(|e| is_fresh(e.at, now, LEARN_TTL_SECS))
    }

    fn load_file(&self, path: &Path) -> usize {
        let now = now_secs();
        let mut map = HashMap::new();
        if let Ok(bytes) = fs::read(path) {
            let text = crate::dns::decode_text(&bytes);
            for (domain, entry) in parse_doc(text.trim_start_matches('\u{feff}')) {
                if is_fresh(entry.at, now, LEARN_TTL_SECS) {
                    map.insert(domain, entry);
                }
            }
        }
        let n = map.len();
        *self.learned.lock().unwrap_or_else(|e| e.into_inner()) = map;
        n
    }

    fn save_attached(&self) {
        let Some(path) = self.file.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return;
        };
        let _ = self.save_to(&path);
    }

    /// 학습 결과를 JSON으로 써서 임시 파일을 거쳐 이름을 바꾼다. 만료된 항목은 쓰지 않는다.
    fn save_to(&self, path: &Path) -> io::Result<()> {
        let now = now_secs();
        let text = {
            let mut map = self.learned.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, e| is_fresh(e.at, now, LEARN_TTL_SECS));
            let mut rows: Vec<(&String, &Learned)> = map.iter().collect();
            rows.sort_by(|a, b| a.0.cmp(b.0));
            to_json(&rows)
        };
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
            }
        }
        let mut tmp_os = path.as_os_str().to_owned();
        tmp_os.push(".tmp");
        let tmp = PathBuf::from(tmp_os);
        fs::write(&tmp, text.as_bytes())?;
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e
        })
    }
}

/// 배운 시각 `at`이 `now`에서 `ttl`초 안에 있으면 참. 미래 시각은 시계가 뒤로 간 것으로 보고 믿지 않는다.
fn is_fresh(at: u64, now: u64, ttl: u64) -> bool {
    at <= now && now - at < ttl
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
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

/// 학습 결과 목록을 파일에 쓸 JSON 문자열로 만든다.
fn to_json(rows: &[(&String, &Learned)]) -> String {
    if rows.is_empty() {
        return "{\n  \"learned\": []\n}\n".to_string();
    }
    let items: Vec<String> = rows
        .iter()
        .map(|(domain, e)| {
            format!(
                "    {{\"domain\": {}, \"at\": {}, \"reason\": {}}}",
                json_str(domain),
                e.at,
                json_str(&e.reason)
            )
        })
        .collect();
    format!("{{\n  \"learned\": [\n{}\n  ]\n}}\n", items.join(",\n"))
}

/// 저장 파일 텍스트를 (도메인, 기억) 목록으로 읽는다. 최상위 구조가 틀리면 빈 목록이고, 항목 하나가 틀리면 그 항목만 건너뛴다.
fn parse_doc(text: &str) -> Vec<(String, Learned)> {
    let Some(Json::Obj(fields)) = parse_json(text) else {
        return Vec::new();
    };
    let Some(Json::Arr(items)) = get(&fields, "learned") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        if let Some((domain, entry)) = entry_from_json(item) {
            out.push((domain, entry));
        }
    }
    out
}

/// JSON 객체 하나에서 (도메인, 기억)을 읽는다. 도메인이나 배운 시각이 없으면 None이다.
fn entry_from_json(item: &Json) -> Option<(String, Learned)> {
    let Json::Obj(fields) = item else {
        return None;
    };
    let domain = get(fields, "domain")?.as_str()?;
    let domain = crate::dns::registrable_domain(domain);
    if domain.is_empty() {
        return None;
    }
    let at = get(fields, "at")?.as_u64()?;
    let reason = get(fields, "reason")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    Some((domain, Learned { at, reason }))
}

/// 객체 필드를 키로 찾는다. 같은 키가 여러 번 있으면 첫 번째를 쓴다.
fn get<'a>(fields: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// 손으로 읽는 JSON 값이다. 문자열·정수·배열·객체만 쓰고 나머지는 종류만 남긴다.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Str(String),
    Num(u64),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
    Other,
}

impl Json {
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }
}

/// 중첩 깊이 한도다. 이 파일 구조는 깊이 3이면 충분하므로, 깊은 입력은 스택을 쓰기 전에 거절한다.
const MAX_DEPTH: usize = 16;

/// 텍스트 전체를 JSON 값 하나로 읽는다. 뒤에 다른 글자가 있으면 실패한다.
fn parse_json(text: &str) -> Option<Json> {
    let mut p = Parser {
        src: text,
        pos: 0,
        depth: 0,
    };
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

    fn enter(&mut self) -> Option<()> {
        self.depth += 1;
        (self.depth <= MAX_DEPTH).then_some(())
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn literal(&mut self, word: &str, value: Json) -> Option<Json> {
        if self.src[self.pos..].starts_with(word) {
            self.pos += word.len();
            Some(value)
        } else {
            None
        }
    }

    fn value(&mut self) -> Option<Json> {
        self.skip_ws();
        match self.peek()? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string().map(Json::Str),
            b't' => self.literal("true", Json::Other),
            b'f' => self.literal("false", Json::Other),
            b'n' => self.literal("null", Json::Other),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    /// 정수만 값으로 읽는다. 소수·지수·음수는 이 파일에서 쓰지 않으므로 `Other`로 둔다.
    fn number(&mut self) -> Option<Json> {
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        let digits = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits {
            return None;
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            while matches!(
                self.peek(),
                Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
            ) {
                self.pos += 1;
            }
            return Some(Json::Other);
        }
        if negative {
            return Some(Json::Other);
        }
        self.src[digits..self.pos].parse::<u64>().ok().map(Json::Num)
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
    use std::sync::atomic::AtomicUsize;

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// 테스트마다 다른 임시 폴더를 만들고 끝나면 지운다. 실제 APPDATA는 건드리지 않는다.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "sni-site-route-test-{}-{}-{}",
                std::process::id(),
                tag,
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("임시 폴더 생성");
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn auto_scope_starts_direct_then_vpn() {
        let t = RouteTable::new(VpnScope::Auto);
        assert_eq!(t.decide("www.example.com"), Decision::DirectThenVpn);
        assert_eq!(t.decide("sub.example.co.kr"), Decision::DirectThenVpn);
        assert!(t.learned().is_empty());
    }

    #[test]
    fn all_scope_goes_vpn_except_user_direct() {
        let t = RouteTable::new(VpnScope::All);
        assert_eq!(t.decide("www.example.com"), Decision::Vpn);
        t.set_override("example.com", SiteRoute::Direct);
        assert_eq!(t.decide("www.example.com"), Decision::Direct);
        assert!(t.learned().is_empty());
    }

    #[test]
    fn user_override_wins_over_learned() {
        let t = RouteTable::new(VpnScope::Auto);
        t.learn("www.example.com", "연결 거부");
        assert_eq!(t.decide("www.example.com"), Decision::Vpn);
        t.set_override("example.com", SiteRoute::Direct);
        assert_eq!(t.decide("www.example.com"), Decision::Direct);
        t.set_override("example.com", SiteRoute::Vpn);
        assert_eq!(t.decide("www.example.com"), Decision::Vpn);
        t.set_override("example.com", SiteRoute::Auto);
        assert_eq!(t.decide("www.example.com"), Decision::Vpn);
    }

    #[test]
    fn learned_site_is_vpn_for_subdomains_too() {
        let t = RouteTable::new(VpnScope::Auto);
        t.learn("www.example.com", "연결 거부");
        assert_eq!(
            t.learned(),
            vec![("example.com".to_string(), "연결 거부".to_string())]
        );
        assert_eq!(t.decide("cdn.example.com"), Decision::Vpn);
        assert_eq!(t.decide("other.example.org"), Decision::DirectThenVpn);
    }

    #[test]
    fn direct_override_site_is_never_learned() {
        let t = RouteTable::new(VpnScope::Auto);
        t.set_override("example.com", SiteRoute::Direct);
        t.learn("www.example.com", "연결 거부");
        assert!(t.learned().is_empty());
        assert_eq!(t.decide("www.example.com"), Decision::Direct);
    }

    #[test]
    fn expired_learning_is_ignored() {
        let t = RouteTable::new(VpnScope::Auto);
        let now = now_secs();
        t.learn_at("old.example", "연결 거부", now.saturating_sub(LEARN_TTL_SECS + 1));
        assert_eq!(t.decide("old.example"), Decision::DirectThenVpn);
        assert!(t.learned().is_empty());
        t.learn_at(
            "fresh.example",
            "시간 초과",
            now.saturating_sub(LEARN_TTL_SECS - 60),
        );
        assert_eq!(t.decide("fresh.example"), Decision::Vpn);
        assert_eq!(
            t.learned(),
            vec![("fresh.example".to_string(), "시간 초과".to_string())]
        );
    }

    #[test]
    fn future_learning_time_is_not_trusted() {
        let t = RouteTable::new(VpnScope::Auto);
        let now = now_secs();
        t.learn_at("a.example.com", "연결 거부", now + 3600);
        assert_eq!(t.decide("a.example.com"), Decision::DirectThenVpn);
        assert!(t.learned().is_empty());
    }

    #[test]
    fn file_roundtrip_and_forget() {
        let dir = TempDir::new("roundtrip");
        let path = dir.0.join("vpn_routes.json");
        let a = RouteTable::new(VpnScope::Auto);
        assert_eq!(a.attach_file(&path), 0);
        a.learn("www.example.com", "연결 거부");
        a.learn("video.example.co.kr", "차단 안내(warning.or.kr)");
        assert!(path.exists(), "파일이 저장되어야 한다");
        assert!(
            !dir.0.join("vpn_routes.json.tmp").exists(),
            "임시 파일이 남으면 안 된다"
        );
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"learned\""), "{text}");
        assert!(text.contains("example.co.kr"), "{text}");

        let b = RouteTable::new(VpnScope::Auto);
        assert_eq!(b.attach_file(&path), 2);
        assert_eq!(b.decide("cdn.example.com"), Decision::Vpn);
        assert_eq!(b.decide("www.example.co.kr"), Decision::Vpn);
        let rows = b.learned();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .any(|(d, r)| d == "example.com" && r == "연결 거부"),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|(d, r)| d == "example.co.kr" && r == "차단 안내(warning.or.kr)"),
            "{rows:?}"
        );

        assert!(b.forget("www.example.com"));
        assert!(!b.forget("example.com"), "이미 지운 도메인");
        assert_eq!(b.decide("cdn.example.com"), Decision::DirectThenVpn);
        let c = RouteTable::new(VpnScope::Auto);
        assert_eq!(c.attach_file(&path), 1);
        assert_eq!(
            c.learned(),
            vec![(
                "example.co.kr".to_string(),
                "차단 안내(warning.or.kr)".to_string()
            )]
        );
    }

    #[test]
    fn missing_or_corrupt_file_loads_empty() {
        let dir = TempDir::new("corrupt");
        let missing = dir.0.join("none.json");
        let t = RouteTable::new(VpnScope::Auto);
        t.learn("keep.example.com", "연결 거부");
        assert_eq!(t.attach_file(&missing), 0);
        assert!(t.learned().is_empty());

        let bad = dir.0.join("bad.json");
        for case in [
            "garbage",
            "{\"learned\": 5}",
            "[1,2]",
            "{\"learned\": [",
            "{}",
        ] {
            fs::write(&bad, case).unwrap();
            let t = RouteTable::new(VpnScope::Auto);
            assert_eq!(t.attach_file(&bad), 0, "case {case}");
            assert!(t.learned().is_empty(), "case {case}");
        }
    }

    #[test]
    fn load_skips_expired_and_bad_entries() {
        let dir = TempDir::new("expired-file");
        let path = dir.0.join("vpn_routes.json");
        let now = now_secs();
        let old = now.saturating_sub(LEARN_TTL_SECS + 10);
        let text = format!(
            "{{\n  \"learned\": [\n    {{\"domain\": \"old.example\", \"at\": {old}, \"reason\": \"연결 거부\"}},\n    {{\"domain\": \"good.example\", \"at\": {now}, \"reason\": \"시간 \\\"초과\\\"\"}},\n    {{\"domain\": \"\", \"at\": {now}, \"reason\": \"무시\"}},\n    {{\"domain\": \"noat.example.com\", \"reason\": \"무시\"}},\n    {{\"reason\": \"도메인 없음\"}}\n  ]\n}}\n"
        );
        fs::write(&path, text).unwrap();
        let t = RouteTable::new(VpnScope::Auto);
        assert_eq!(t.attach_file(&path), 1);
        assert_eq!(t.decide("old.example"), Decision::DirectThenVpn);
        assert_eq!(t.decide("good.example"), Decision::Vpn);
        assert_eq!(
            t.learned(),
            vec![("good.example".to_string(), "시간 \"초과\"".to_string())]
        );
    }

    #[test]
    fn site_country_is_per_registrable_domain_and_uppercased() {
        let t = RouteTable::new(VpnScope::Auto);
        t.set_country("example.com", Some(" jp "));
        assert_eq!(t.country_for("www.example.com").as_deref(), Some("JP"));
        assert_eq!(t.country_for("other.org"), None);
        t.set_country("example.com", None);
        assert_eq!(t.country_for("example.com"), None);
    }

}
