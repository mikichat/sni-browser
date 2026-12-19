//! 확대·축소 단계와 페이지 내 찾기 스크립트 생성 (라운드 10에서 구현)
#![allow(dead_code)]

/// 확대·축소 단계. 오름차순이며 기본 배율 1.0을 포함한다.
pub const ZOOM_STEPS: &[f64] = &[
    0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0, 4.0, 5.0,
];

/// 배율 비교 허용 오차. 부동소수 오차 때문에 단계 위의 값을 한 단계 건너뛰지 않게 한다.
const ZOOM_EPS: f64 = 1e-6;

/// 찾기 일치 개수의 상한. 스크립트는 이 값에서 세기를 멈추고, 보고 해석도 이 값을 넘으면 거부한다.
pub const FIND_COUNT_LIMIT: u32 = 999;

/// 기본 배율(100%).
pub fn zoom_reset() -> f64 {
    1.0
}

/// 배율을 쓸 수 있는지 본다. 무한대, NaN, 0 이하는 쓸 수 없다.
fn zoom_valid(cur: f64) -> bool {
    cur.is_finite() && cur > 0.0
}

/// 현재 배율보다 한 단계 큰 배율을 돌려준다. 가장 큰 단계 이상이면 그대로 둔다.
pub fn zoom_in(cur: f64) -> f64 {
    if !zoom_valid(cur) {
        return zoom_reset();
    }
    ZOOM_STEPS
        .iter()
        .copied()
        .find(|&s| s > cur + ZOOM_EPS)
        .unwrap_or(cur)
}

/// 현재 배율보다 한 단계 작은 배율을 돌려준다. 가장 작은 단계 이하이면 그대로 둔다.
pub fn zoom_out(cur: f64) -> f64 {
    if !zoom_valid(cur) {
        return zoom_reset();
    }
    ZOOM_STEPS
        .iter()
        .rev()
        .copied()
        .find(|&s| s < cur - ZOOM_EPS)
        .unwrap_or(cur)
}

/// 배율을 "125%" 형태로 바꾼다. 백분율을 정수로 반올림하고, 쓸 수 없는 값은 100%로 본다.
pub fn zoom_label(z: f64) -> String {
    let z = if zoom_valid(z) { z } else { zoom_reset() };
    format!("{}%", (z * 100.0).round() as u32)
}

/// 문자열을 JSON 문자열 리터럴(따옴표 포함)로 바꾼다.
/// JS 리터럴로도 안전하도록 `<`·`>`는 `\u003c`·`\u003e`로, U+2028·U+2029도 이스케이프한다.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || matches!(c, '<' | '>' | '\u{2028}' | '\u{2029}') => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 찾기 스크립트 본문. 앞에서 `q`, `cs`, `fwd`, `limit`을 선언한 뒤 이어 붙인다.
/// 일치 개수는 텍스트 노드를 TreeWalker로 훑어 센다. 요소 경계에 걸친 일치는 세지 않는다.
const FIND_BODY: &str = r#"
function countMatches() {
  var root = document.body || document.documentElement;
  if (!root) { return 0; }
  var needle = cs ? q : q.toLowerCase();
  var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
  var total = 0;
  var node = walker.nextNode();
  while (node) {
    var parent = node.parentNode;
    var tag = parent ? parent.nodeName : '';
    if (tag !== 'SCRIPT' && tag !== 'STYLE' && tag !== 'NOSCRIPT') {
      var text = cs ? node.nodeValue : node.nodeValue.toLowerCase();
      var at = text.indexOf(needle);
      while (at !== -1) {
        total += 1;
        if (total >= limit) { return limit; }
        at = text.indexOf(needle, at + needle.length);
      }
    }
    node = walker.nextNode();
  }
  return total;
}
var found = false;
var count = 0;
try {
  if (q.length > 0) {
    found = window.find(q, cs, !fwd, true, false, true, false);
    count = countMatches();
  }
} catch (e) {
  found = false;
  count = 0;
}
var report = JSON.stringify({ type: 'find', query: q, found: found, count: count });
if (window.ipc && window.ipc.postMessage) {
  window.ipc.postMessage(report);
}
"#;

/// 페이지에서 `query`를 찾는 JS를 만든다. `forward`가 false면 뒤로 찾고, `case_sensitive`면 대소문자를 구분한다.
/// 결과는 `window.ipc.postMessage`로 `{"type":"find","query":..,"found":..,"count":..}` JSON을 보낸다.
pub fn find_script(query: &str, forward: bool, case_sensitive: bool) -> String {
    let head = format!(
        "var q = {}; var cs = {}; var fwd = {}; var limit = {};",
        json_string(query),
        case_sensitive,
        forward,
        FIND_COUNT_LIMIT,
    );
    format!("(function () {{ {} {} }})();", head, FIND_BODY)
}

/// 페이지의 선택 영역을 해제한다. 찾기 창을 닫을 때 쓴다. 보고는 보내지 않는다.
pub fn clear_find_script() -> String {
    "(function () { try { var s = window.getSelection(); if (s) { s.removeAllRanges(); } } catch (e) {} })();"
        .to_string()
}

/// 찾기 보고 JSON을 풀어 (질의, 찾았는지, 일치 개수)를 돌려준다.
/// `type`이 `find`가 아니거나 필드가 없거나 형식이 틀리면 None이다. 페이지가 보낸 입력이므로 패닉하지 않는다.
pub fn parse_find_report(json: &str) -> Option<(String, bool, u32)> {
    let mut reader = JsonReader::new(json);
    let members = reader.object(0)?;
    if !reader.at_end() {
        return None;
    }
    let get = |key: &str| {
        members
            .iter()
            .rev()
            .find(|(k, _)| k.as_str() == key)
            .map(|(_, v)| v)
    };
    match get("type")? {
        Json::Str(t) if t.as_str() == "find" => {}
        _ => return None,
    }
    let query = match get("query")? {
        Json::Str(q) => q.clone(),
        _ => return None,
    };
    let found = match get("found")? {
        Json::Bool(b) => *b,
        _ => return None,
    };
    let count = match get("count")? {
        Json::Num(n) => count_from(*n)?,
        _ => return None,
    };
    Some((query, found, count))
}

/// JSON 숫자를 찾기 일치 개수로 바꾼다. 음수, 소수, 상한 초과는 형식 오류로 본다.
fn count_from(n: f64) -> Option<u32> {
    if n.is_finite() && n >= 0.0 && n.fract() == 0.0 && n <= FIND_COUNT_LIMIT as f64 {
        Some(n as u32)
    } else {
        None
    }
}

/// JSON 중첩 깊이의 상한. 넘는 입력은 형식 오류로 보고 재귀를 멈춘다.
const JSON_MAX_DEPTH: usize = 16;

/// 읽은 JSON 값. 객체와 배열은 내용을 쓰지 않으므로 `Other`로만 남긴다.
enum Json {
    Str(String),
    Num(f64),
    Bool(bool),
    Other,
}

/// 찾기 보고만 읽는 최소 JSON 파서. 객체·배열·문자열·숫자·불리언·null을 다룬다.
struct JsonReader<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> JsonReader<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, want: u8) -> Option<()> {
        self.skip_ws();
        if self.peek()? == want {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn at_end(&mut self) -> bool {
        self.skip_ws();
        self.pos == self.src.len()
    }

    fn literal(&mut self, word: &str) -> Option<()> {
        let rest = self.src.as_bytes().get(self.pos..)?;
        if rest.starts_with(word.as_bytes()) {
            self.pos += word.len();
            Some(())
        } else {
            None
        }
    }

    fn number(&mut self) -> Option<f64> {
        let start = self.pos;
        while matches!(
            self.peek(),
            Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
        ) {
            self.pos += 1;
        }
        self.src.get(start..self.pos)?.parse::<f64>().ok()
    }

    /// `\u` 뒤의 16진 네 자리를 읽는다.
    fn hex4(&mut self) -> Option<u32> {
        let mut v = 0;
        for _ in 0..4 {
            let d = (self.peek()? as char).to_digit(16)?;
            v = v * 16 + d;
            self.pos += 1;
        }
        Some(v)
    }

    /// `\u` 이스케이프 하나를 문자로 바꾼다. 대리 쌍은 합치고, 짝이 없는 대리 값은 U+FFFD로 바꾼다.
    fn unicode_escape(&mut self) -> Option<char> {
        let hi = self.hex4()?;
        if !(0xD800..0xDC00).contains(&hi) {
            return Some(char::from_u32(hi).unwrap_or('\u{FFFD}'));
        }
        let rest = self.src.as_bytes().get(self.pos..).unwrap_or_default();
        if rest.starts_with(b"\\u") {
            let save = self.pos;
            self.pos += 2;
            match self.hex4() {
                Some(lo) if (0xDC00..0xE000).contains(&lo) => {
                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    return Some(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                }
                _ => self.pos = save,
            }
        }
        Some('\u{FFFD}')
    }

    fn string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.peek()? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        // 아직 복사하지 않은 구간의 시작. 자르는 위치는 ASCII 문자 위라서 항상 글자 경계다.
        let mut seg = self.pos;
        loop {
            match self.peek()? {
                b'"' => {
                    out.push_str(self.src.get(seg..self.pos)?);
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    out.push_str(self.src.get(seg..self.pos)?);
                    self.pos += 1;
                    let esc = self.peek()?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return None,
                    }
                    seg = self.pos;
                }
                0..=0x1f => return None,
                _ => self.pos += 1,
            }
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        self.skip_ws();
        match self.peek()? {
            b'"' => self.string().map(Json::Str),
            b'{' => self.object(depth + 1).map(|_| Json::Other),
            b'[' => self.array(depth + 1).map(|_| Json::Other),
            b't' => self.literal("true").map(|_| Json::Bool(true)),
            b'f' => self.literal("false").map(|_| Json::Bool(false)),
            b'n' => self.literal("null").map(|_| Json::Other),
            b'-' | b'0'..=b'9' => self.number().map(Json::Num),
            _ => None,
        }
    }

    fn object(&mut self, depth: usize) -> Option<Vec<(String, Json)>> {
        if depth > JSON_MAX_DEPTH {
            return None;
        }
        self.eat(b'{')?;
        let mut members = Vec::new();
        self.skip_ws();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some(members);
        }
        loop {
            let key = self.string()?;
            self.eat(b':')?;
            let val = self.value(depth)?;
            members.push((key, val));
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(members);
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<()> {
        if depth > JSON_MAX_DEPTH {
            return None;
        }
        self.eat(b'[')?;
        self.skip_ws();
        if self.peek()? == b']' {
            self.pos += 1;
            return Some(());
        }
        loop {
            self.value(depth)?;
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 이스케이프와 보고 해석 검사에 쓰는 까다로운 문자열 모음.
    const TRICKY: &[&str] = &[
        "",
        "plain",
        "say \"hi\"",
        "back\\slash",
        "line\nbreak\r\n\ttab",
        "</script><script>alert(1)</script>",
        "\u{1}\u{1f}\u{7f}",
        "\u{2028}\u{2029}",
        "한글 찾기 😀",
        "\\\"\\",
    ];

    #[test]
    fn zoom_steps_are_ascending_and_include_reset() {
        assert_eq!(ZOOM_STEPS.len(), 17);
        assert!(ZOOM_STEPS.windows(2).all(|w| w[0] < w[1]));
        assert!(ZOOM_STEPS.contains(&zoom_reset()));
    }

    #[test]
    fn zoom_in_moves_one_step_up() {
        for w in ZOOM_STEPS.windows(2) {
            assert_eq!(zoom_in(w[0]), w[1]);
        }
    }

    #[test]
    fn zoom_out_moves_one_step_down() {
        for w in ZOOM_STEPS.windows(2) {
            assert_eq!(zoom_out(w[1]), w[0]);
        }
    }

    #[test]
    fn zoom_at_edges_stays() {
        assert_eq!(zoom_in(5.0), 5.0);
        assert_eq!(zoom_out(0.25), 0.25);
    }

    #[test]
    fn zoom_between_steps_snaps_to_neighbor() {
        assert_eq!(zoom_in(1.2), 1.25);
        assert_eq!(zoom_out(1.2), 1.1);
        assert_eq!(zoom_in(0.6), 0.67);
        assert_eq!(zoom_out(0.6), 0.5);
    }

    #[test]
    fn zoom_tolerates_float_error() {
        assert_eq!(zoom_in(0.9999999999999999), 1.1);
        assert_eq!(zoom_out(1.0000000000000002), 0.9);
    }

    #[test]
    fn zoom_invalid_input_resets_to_one() {
        for v in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -1.0] {
            assert_eq!(zoom_in(v), 1.0, "zoom_in({v})");
            assert_eq!(zoom_out(v), 1.0, "zoom_out({v})");
        }
    }

    #[test]
    fn zoom_beyond_table_keeps_value() {
        assert_eq!(zoom_in(6.0), 6.0);
        assert_eq!(zoom_out(0.1), 0.1);
    }

    #[test]
    fn zoom_label_formats_whole_percent() {
        assert_eq!(zoom_label(1.25), "125%");
        assert_eq!(zoom_label(0.25), "25%");
        assert_eq!(zoom_label(0.33), "33%");
        assert_eq!(zoom_label(0.67), "67%");
        assert_eq!(zoom_label(1.0), "100%");
        assert_eq!(zoom_label(1.75), "175%");
        assert_eq!(zoom_label(5.0), "500%");
    }

    #[test]
    fn zoom_label_rounds_to_whole_percent() {
        assert_eq!(zoom_label(1.004), "100%");
        assert_eq!(zoom_label(1.006), "101%");
    }

    #[test]
    fn zoom_label_invalid_is_100_percent() {
        assert_eq!(zoom_label(f64::NAN), "100%");
        assert_eq!(zoom_label(-1.0), "100%");
    }

    #[test]
    fn json_string_escapes_quote_backslash_and_newline() {
        assert_eq!(json_string("a\"b\\c\nd"), r#""a\"b\\c\nd""#);
    }

    #[test]
    fn json_string_escapes_script_close_tag() {
        let lit = json_string("</script>");
        assert_eq!(lit, "\"\\u003c/script\\u003e\"");
        assert!(!lit.contains('<'));
        assert!(!lit.contains('>'));
    }

    #[test]
    fn json_string_escapes_controls_and_line_separators() {
        assert_eq!(
            json_string("\u{1}\u{2028}\u{2029}"),
            "\"\\u0001\\u2028\\u2029\""
        );
    }

    #[test]
    fn json_string_round_trips_through_reader() {
        for s in TRICKY {
            let lit = json_string(s);
            assert_eq!(JsonReader::new(&lit).string().as_deref(), Some(*s), "{s:?}");
        }
    }

    #[test]
    fn find_script_keeps_hostile_query_inside_literal() {
        let q = "a\"b\\c\n</script><script>x()</script>\u{2028}";
        let js = find_script(q, true, false);
        assert!(!js.to_ascii_lowercase().contains("</script"));
        assert!(!js.contains(q));
        assert!(js.contains(&json_string(q)));
        assert_eq!(js.matches("var q = ").count(), 1);
    }

    #[test]
    fn find_script_embeds_every_tricky_query_as_json_literal() {
        for q in TRICKY {
            let js = find_script(q, true, true);
            assert!(!js.to_ascii_lowercase().contains("</script"), "{q:?}");
            assert!(js.contains(&json_string(q)), "{q:?}");
        }
    }

    #[test]
    fn find_script_sets_direction_and_case_flags() {
        let back = find_script("x", false, true);
        assert!(back.contains("var q = \"x\"; var cs = true; var fwd = false; var limit = 999;"));
        assert!(back.contains("window.find(q, cs, !fwd, true, false, true, false)"));

        let fwd = find_script("x", true, false);
        assert!(fwd.contains("var cs = false; var fwd = true;"));
        assert!(fwd.contains("window.ipc.postMessage(report)"));
    }

    #[test]
    fn find_script_empty_query_skips_search() {
        let js = find_script("", true, false);
        assert!(js.contains("var q = \"\";"));
        assert!(js.contains("if (q.length > 0)"));
    }

    #[test]
    fn clear_find_script_only_clears_selection() {
        let js = clear_find_script();
        assert!(js.contains("removeAllRanges()"));
        assert!(!js.contains("postMessage"));
        assert!(!js.to_ascii_lowercase().contains("</script"));
    }

    #[test]
    fn parse_find_report_reads_all_fields() {
        let r = parse_find_report(r#"{"type":"find","query":"abc","found":true,"count":3}"#);
        assert_eq!(r, Some(("abc".to_string(), true, 3)));
    }

    #[test]
    fn parse_find_report_round_trips_tricky_queries() {
        for q in TRICKY {
            let json = format!(
                "{{\"type\":\"find\",\"query\":{},\"found\":false,\"count\":0}}",
                json_string(q)
            );
            assert_eq!(
                parse_find_report(&json),
                Some((q.to_string(), false, 0)),
                "{q:?}"
            );
        }
    }

    #[test]
    fn parse_find_report_decodes_unicode_escapes() {
        let json = r#"{"type":"find","query":"A\u00e9\ud83d\ude00","found":true,"count":1}"#;
        assert_eq!(parse_find_report(json), Some(("Aé😀".to_string(), true, 1)));
    }

    #[test]
    fn parse_find_report_replaces_lone_surrogates() {
        let json = r#"{"type":"find","query":"\ud800x\udc00","found":false,"count":0}"#;
        assert_eq!(
            parse_find_report(json),
            Some(("\u{FFFD}x\u{FFFD}".to_string(), false, 0))
        );
    }

    #[test]
    fn parse_find_report_reads_js_stringify_output() {
        // node의 JSON.stringify 출력 그대로다. U+2028은 이스케이프되지 않고 문자 그대로 들어 있다.
        let json = "{\"type\":\"find\",\"query\":\"a\\\"b\\\\c\\n</script>\u{2028} 한\",\"found\":true,\"count\":2}";
        assert_eq!(
            parse_find_report(json),
            Some(("a\"b\\c\n</script>\u{2028} 한".to_string(), true, 2))
        );
    }

    #[test]
    fn parse_find_report_rejects_other_messages() {
        assert_eq!(
            parse_find_report(r#"{"type":"popup","query":"a","found":true,"count":1}"#),
            None
        );
        assert_eq!(
            parse_find_report(r#"{"query":"a","found":true,"count":1}"#),
            None
        );
        assert_eq!(
            parse_find_report(r#"{"type":"find","found":true,"count":1}"#),
            None
        );
        assert_eq!(
            parse_find_report(r#"{"type":"find","query":"a","count":1}"#),
            None
        );
        assert_eq!(
            parse_find_report(r#"{"type":"find","query":"a","found":true}"#),
            None
        );
    }

    #[test]
    fn parse_find_report_rejects_wrong_field_types_and_counts() {
        for bad in [
            r#"{"type":"find","query":1,"found":true,"count":1}"#,
            r#"{"type":"find","query":"a","found":"yes","count":1}"#,
            r#"{"type":"find","query":"a","found":true,"count":"1"}"#,
            r#"{"type":"find","query":"a","found":true,"count":-1}"#,
            r#"{"type":"find","query":"a","found":true,"count":1.5}"#,
            r#"{"type":"find","query":"a","found":true,"count":1000}"#,
            r#"{"type":"find","query":"a","found":true,"count":1e400}"#,
        ] {
            assert_eq!(parse_find_report(bad), None, "{bad}");
        }
    }

    #[test]
    fn parse_find_report_accepts_count_bounds() {
        let at = |n: &str| {
            parse_find_report(&format!(
                "{{\"type\":\"find\",\"query\":\"a\",\"found\":true,\"count\":{n}}}"
            ))
        };
        assert_eq!(at("0"), Some(("a".to_string(), true, 0)));
        assert_eq!(at("999"), Some(("a".to_string(), true, 999)));
        assert_eq!(at("1000"), None);
    }

    #[test]
    fn parse_find_report_rejects_malformed_json() {
        for bad in [
            "",
            "   ",
            "[]",
            "null",
            "{",
            r#"{"type":"find""#,
            r#"{"type":"find",}"#,
            r#"{"type":"find"}}"#,
            r#"{"type":"find","query":"a\x","found":true,"count":1}"#,
            r#"{"type":"find","query":"a","found":true,"count":1"#,
            "{\"type\":\"find\",\"query\":\"a\u{1}\",\"found\":true,\"count\":1}",
            r#"{"type":"find","query":"\ud83"#,
            r#"{"type":"find","query":"a","found":tru,"count":1}"#,
            r#"{"type":"find","query":"a","found":true,"count":5é}"#,
            r#"{"type":"find","query":"\uZZZZ","found":true,"count":1}"#,
        ] {
            assert_eq!(parse_find_report(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn parse_find_report_rejects_deep_nesting_without_overflow() {
        let deep = "[".repeat(10_000);
        let json = format!("{{\"type\":\"find\",\"x\":{deep}");
        assert_eq!(parse_find_report(&json), None);

        let ok = r#"{"type":"find","x":[[[]]],"query":"q","found":false,"count":0}"#;
        assert_eq!(parse_find_report(ok), Some(("q".to_string(), false, 0)));
    }

    #[test]
    fn parse_find_report_skips_unknown_nested_values() {
        let json = r#"{ "type" : "find", "x": {"a":[1,{"b":null,"c":true}], "d":"e"}, "query":"q", "found":false, "count":0 }"#;
        assert_eq!(parse_find_report(json), Some(("q".to_string(), false, 0)));
    }
}
