//! 주소창 입력을 주소 또는 검색어로 해석 (라운드 10에서 구현)
#![allow(dead_code)]

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

/// 검색 엔진. 설정 파일에는 `key()` 문자열로 저장한다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchEngine {
    Google,
    DuckDuckGo,
    Bing,
    Naver,
}

impl SearchEngine {
    /// 화면 콤보박스에 나열할 순서대로 모든 엔진.
    pub const ALL: [SearchEngine; 4] = [
        SearchEngine::Google,
        SearchEngine::DuckDuckGo,
        SearchEngine::Bing,
        SearchEngine::Naver,
    ];

    /// 설정 값 문자열을 엔진으로 바꾼다. 앞뒤 공백과 대소문자는 무시하고, 모르는 값이면 Google을 쓴다.
    pub fn from_key(key: &str) -> SearchEngine {
        match key.trim().to_ascii_lowercase().as_str() {
            "duckduckgo" => SearchEngine::DuckDuckGo,
            "bing" => SearchEngine::Bing,
            "naver" => SearchEngine::Naver,
            _ => SearchEngine::Google,
        }
    }

    /// 설정 파일에 저장하는 문자열.
    pub fn key(self) -> &'static str {
        match self {
            SearchEngine::Google => "google",
            SearchEngine::DuckDuckGo => "duckduckgo",
            SearchEngine::Bing => "bing",
            SearchEngine::Naver => "naver",
        }
    }

    /// 화면에 보이는 이름.
    pub fn label(self) -> &'static str {
        match self {
            SearchEngine::Google => "Google",
            SearchEngine::DuckDuckGo => "DuckDuckGo",
            SearchEngine::Bing => "Bing",
            SearchEngine::Naver => "네이버",
        }
    }

    /// 검색어가 붙기 전의 검색 주소.
    fn query_prefix(self) -> &'static str {
        match self {
            SearchEngine::Google => "https://www.google.com/search?q=",
            SearchEngine::DuckDuckGo => "https://duckduckgo.com/?q=",
            SearchEngine::Bing => "https://www.bing.com/search?q=",
            SearchEngine::Naver => "https://search.naver.com/search.naver?query=",
        }
    }
}

/// 주소창 입력을 해석한 결과. 두 경우 모두 그대로 이동할 주소다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Interpretation {
    /// 바로 열 완성 주소(스킴이 붙어 있다).
    Url(String),
    /// 엔진의 검색 결과 주소(검색어는 percent-encoding 되어 있다).
    Search(String),
}

/// 검색어를 엔진의 검색 주소로 만든다. 검색어는 UTF-8 바이트 단위로 percent-encoding 한다.
pub fn search_url(engine: SearchEngine, query: &str) -> String {
    let mut url = String::from(engine.query_prefix());
    url.push_str(&percent_encode(query));
    url
}

/// 주소창 입력을 주소 또는 검색어로 해석한다.
///
/// 순서는 다음과 같다. 앞뒤 공백을 지운다. 앞이 `?`이면 항상 검색한다. `http://`·`https://`·`about:`·`file:///`이면 그대로 주소로 쓴다. 공백이 있으면 검색한다. `localhost`·IPv4·`[IPv6]`(선택 포트 포함)이면 `http://`를 붙인다. 점이 있고 마지막 라벨이 알파벳 2자 이상이거나 `xn--`이면 `https://`를 붙인다. 그 밖의 입력은 검색한다.
pub fn interpret(input: &str, engine: SearchEngine) -> Interpretation {
    let text = input.trim();
    if let Some(query) = text.strip_prefix('?') {
        return Interpretation::Search(search_url(engine, query.trim()));
    }
    if has_explicit_scheme(text) {
        return Interpretation::Url(text.to_string());
    }
    if text.chars().any(char::is_whitespace) {
        return Interpretation::Search(search_url(engine, text));
    }
    if is_local_or_ip_host(text) {
        return Interpretation::Url(format!("http://{text}"));
    }
    if is_domain_host(text) {
        return Interpretation::Url(format!("https://{text}"));
    }
    Interpretation::Search(search_url(engine, text))
}

/// 그대로 주소로 쓰는 스킴 접두사. 대소문자를 구분하지 않는다.
const EXPLICIT_PREFIXES: [&str; 4] = ["http://", "https://", "about:", "file:///"];

fn has_explicit_scheme(text: &str) -> bool {
    EXPLICIT_PREFIXES
        .iter()
        .any(|prefix| starts_with_ignore_case(text, prefix))
}

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// 공백과 스킴이 없는 입력이 `localhost`, IPv4, `[IPv6]` 중 하나이고 포트가 맞으면 참이다.
fn is_local_or_ip_host(text: &str) -> bool {
    let Some((host, port)) = split_host_port(text) else {
        return false;
    };
    if port.is_some_and(|p| !is_valid_port(p)) {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[') {
        return inner
            .strip_suffix(']')
            .is_some_and(|addr| addr.parse::<Ipv6Addr>().is_ok());
    }
    host.eq_ignore_ascii_case("localhost") || host.parse::<Ipv4Addr>().is_ok()
}

/// 점이 있는 도메인 이름이고 마지막 라벨이 알파벳 2자 이상(또는 `xn--`)이면 참이다.
fn is_domain_host(text: &str) -> bool {
    let Some((host, port)) = split_host_port(text) else {
        return false;
    };
    if port.is_some_and(|p| !is_valid_port(p)) || host.starts_with('[') || !host.contains('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let Some((last, others)) = labels.split_last() else {
        return false;
    };
    others.iter().all(|label| is_plain_label(label)) && is_top_label(last)
}

/// 권한부(호스트[:포트])를 호스트와 포트로 나눈다. 경로·쿼리·조각은 무시한다.
/// 대괄호 IPv6는 호스트에 `[`와 `]`를 그대로 남긴다.
fn split_host_port(text: &str) -> Option<(&str, Option<&str>)> {
    let authority_end = text
        .find(|c: char| matches!(c, '/' | '?' | '#'))
        .unwrap_or(text.len());
    let authority = &text[..authority_end];
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        return match &authority[close + 1..] {
            "" => Some((host, None)),
            rest => Some((host, Some(rest.strip_prefix(':')?))),
        };
    }
    match authority.split_once(':') {
        Some((host, port)) => Some((host, Some(port))),
        None => Some((authority, None)),
    }
}

/// 숫자만 있고 1~65535 범위인 포트인지 본다. `+`나 빈 문자열은 거부한다.
fn is_valid_port(port: &str) -> bool {
    port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|n| n != 0)
}

/// 중간 라벨 규칙. 글자·숫자·`-`만 쓰고 `-`로 시작하거나 끝나지 않는다. 한글 같은 유니코드 글자도 허용한다.
fn is_plain_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|c| c.is_alphanumeric() || c == '-')
}

/// 마지막 라벨 규칙. `xn--` 뒤에 ASCII 글자·숫자·`-`가 있거나, ASCII 알파벳 2자 이상이어야 한다.
fn is_top_label(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    if let Some(punycode) = lower.strip_prefix("xn--") {
        return !punycode.is_empty()
            && punycode
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    }
    label.len() >= 2 && label.bytes().all(|b| b.is_ascii_alphabetic())
}

/// 쿼리 문자열용 percent-encoding. 비예약 문자(영숫자, `-` `.` `_` `~`)만 그대로 두고 나머지는 UTF-8 바이트를 `%XX`로 적는다.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn google(query: &str) -> Interpretation {
        Interpretation::Search(format!("https://www.google.com/search?q={query}"))
    }

    fn direct(text: &str) -> Interpretation {
        Interpretation::Url(text.to_string())
    }

    // 엔진 변환

    #[test]
    fn engine_key_round_trips_for_every_engine() {
        for engine in SearchEngine::ALL {
            assert_eq!(SearchEngine::from_key(engine.key()), engine);
        }
    }

    #[test]
    fn engine_keys_and_labels_are_fixed() {
        assert_eq!(SearchEngine::Google.key(), "google");
        assert_eq!(SearchEngine::DuckDuckGo.key(), "duckduckgo");
        assert_eq!(SearchEngine::Bing.key(), "bing");
        assert_eq!(SearchEngine::Naver.key(), "naver");
        assert_eq!(SearchEngine::Naver.label(), "네이버");
        assert_eq!(SearchEngine::DuckDuckGo.label(), "DuckDuckGo");
    }

    #[test]
    fn engine_from_key_ignores_case_and_outer_spaces() {
        assert_eq!(SearchEngine::from_key(" Bing "), SearchEngine::Bing);
        assert_eq!(SearchEngine::from_key("DUCKDUCKGO"), SearchEngine::DuckDuckGo);
    }

    #[test]
    fn engine_from_key_unknown_or_empty_falls_back_to_google() {
        assert_eq!(SearchEngine::from_key("yahoo"), SearchEngine::Google);
        assert_eq!(SearchEngine::from_key(""), SearchEngine::Google);
    }

    // 검색 주소 percent-encoding

    #[test]
    fn search_url_encodes_space_as_percent20() {
        assert_eq!(
            search_url(SearchEngine::Google, "rust lang"),
            "https://www.google.com/search?q=rust%20lang"
        );
    }

    #[test]
    fn search_url_encodes_hangul_as_utf8_bytes() {
        assert_eq!(
            search_url(SearchEngine::Google, "한글"),
            "https://www.google.com/search?q=%ED%95%9C%EA%B8%80"
        );
    }

    #[test]
    fn search_url_encodes_reserved_characters() {
        assert_eq!(
            search_url(SearchEngine::Google, "a&b=c+d/e?f#g"),
            "https://www.google.com/search?q=a%26b%3Dc%2Bd%2Fe%3Ff%23g"
        );
    }

    #[test]
    fn search_url_keeps_unreserved_characters() {
        assert_eq!(
            search_url(SearchEngine::Google, "A-z_0.~"),
            "https://www.google.com/search?q=A-z_0.~"
        );
    }

    #[test]
    fn search_url_encodes_percent_sign() {
        assert_eq!(
            search_url(SearchEngine::Bing, "100%"),
            "https://www.bing.com/search?q=100%25"
        );
    }

    #[test]
    fn search_url_uses_each_engine_query_parameter() {
        assert_eq!(
            search_url(SearchEngine::DuckDuckGo, "a"),
            "https://duckduckgo.com/?q=a"
        );
        assert_eq!(
            search_url(SearchEngine::Bing, "a"),
            "https://www.bing.com/search?q=a"
        );
        assert_eq!(
            search_url(SearchEngine::Naver, "테스트"),
            "https://search.naver.com/search.naver?query=%ED%85%8C%EC%8A%A4%ED%8A%B8"
        );
    }

    #[test]
    fn search_url_with_empty_query_has_empty_parameter() {
        assert_eq!(
            search_url(SearchEngine::Google, ""),
            "https://www.google.com/search?q="
        );
    }

    // 그대로 주소로 쓰는 스킴

    #[test]
    fn http_and_https_urls_are_kept_verbatim() {
        assert_eq!(
            interpret("http://example.com/a?b=1", SearchEngine::Google),
            direct("http://example.com/a?b=1")
        );
    }

    #[test]
    fn scheme_match_ignores_case() {
        assert_eq!(
            interpret("HTTPS://Example.com", SearchEngine::Google),
            direct("HTTPS://Example.com")
        );
    }

    #[test]
    fn about_scheme_is_kept_verbatim() {
        assert_eq!(
            interpret("about:blank", SearchEngine::Google),
            direct("about:blank")
        );
    }

    #[test]
    fn file_triple_slash_is_kept_verbatim() {
        assert_eq!(
            interpret("file:///C:/Users/a.html", SearchEngine::Google),
            direct("file:///C:/Users/a.html")
        );
    }

    #[test]
    fn file_with_two_slashes_is_not_an_explicit_scheme() {
        assert_eq!(
            interpret("file://x", SearchEngine::Google),
            google("file%3A%2F%2Fx")
        );
    }

    #[test]
    fn scheme_is_trimmed_and_kept_even_with_inner_space() {
        assert_eq!(
            interpret("  https://a.com/x y  ", SearchEngine::Google),
            direct("https://a.com/x y")
        );
    }

    // 앞의 ?는 항상 검색

    #[test]
    fn question_mark_forces_search_for_domain() {
        assert_eq!(
            interpret("?example.com", SearchEngine::Google),
            google("example.com")
        );
    }

    #[test]
    fn question_mark_forces_search_even_for_scheme() {
        assert_eq!(
            interpret("?https://a.com", SearchEngine::Google),
            google("https%3A%2F%2Fa.com")
        );
    }

    #[test]
    fn question_mark_query_is_trimmed() {
        assert_eq!(interpret("?  rust ", SearchEngine::Google), google("rust"));
    }

    #[test]
    fn question_mark_alone_is_empty_search() {
        assert_eq!(interpret("?", SearchEngine::Google), google(""));
    }

    #[test]
    fn question_mark_search_uses_selected_engine() {
        assert_eq!(
            interpret("?테스트", SearchEngine::Naver),
            Interpretation::Search(
                "https://search.naver.com/search.naver?query=%ED%85%8C%EC%8A%A4%ED%8A%B8"
                    .to_string()
            )
        );
    }

    // 공백은 검색

    #[test]
    fn inner_space_makes_search() {
        assert_eq!(
            interpret("rust lang", SearchEngine::Google),
            google("rust%20lang")
        );
    }

    #[test]
    fn tab_counts_as_whitespace() {
        assert_eq!(interpret("a\tb.com", SearchEngine::Google), google("a%09b.com"));
    }

    #[test]
    fn domain_with_inner_space_is_search_not_url() {
        assert_eq!(
            interpret("example .com", SearchEngine::Google),
            google("example%20.com")
        );
    }

    // localhost, IPv4, IPv6

    #[test]
    fn bare_localhost_gets_http() {
        assert_eq!(
            interpret("localhost", SearchEngine::Google),
            direct("http://localhost")
        );
    }

    #[test]
    fn localhost_with_port_gets_http() {
        assert_eq!(
            interpret("localhost:3000", SearchEngine::Google),
            direct("http://localhost:3000")
        );
    }

    #[test]
    fn localhost_with_port_and_path_keeps_path() {
        assert_eq!(
            interpret("localhost:8080/api?x=1", SearchEngine::Google),
            direct("http://localhost:8080/api?x=1")
        );
    }

    #[test]
    fn localhost_match_ignores_case() {
        assert_eq!(
            interpret("LocalHost", SearchEngine::Google),
            direct("http://LocalHost")
        );
    }

    #[test]
    fn localhost_port_boundaries() {
        assert_eq!(
            interpret("localhost:65535", SearchEngine::Google),
            direct("http://localhost:65535")
        );
        assert_eq!(
            interpret("localhost:0", SearchEngine::Google),
            google("localhost%3A0")
        );
        assert_eq!(
            interpret("localhost:65536", SearchEngine::Google),
            google("localhost%3A65536")
        );
    }

    #[test]
    fn localhost_with_empty_or_non_digit_port_is_search() {
        assert_eq!(
            interpret("localhost:", SearchEngine::Google),
            google("localhost%3A")
        );
        assert_eq!(
            interpret("localhost:abc", SearchEngine::Google),
            google("localhost%3Aabc")
        );
        assert_eq!(
            interpret("localhost:+80", SearchEngine::Google),
            google("localhost%3A%2B80")
        );
    }

    #[test]
    fn bare_ipv4_gets_http() {
        assert_eq!(
            interpret("192.168.0.1", SearchEngine::Google),
            direct("http://192.168.0.1")
        );
    }

    #[test]
    fn ipv4_with_port_gets_http() {
        assert_eq!(
            interpret("192.168.0.1:8080", SearchEngine::Google),
            direct("http://192.168.0.1:8080")
        );
    }

    #[test]
    fn ipv4_with_path_keeps_path() {
        assert_eq!(
            interpret("127.0.0.1/index.html", SearchEngine::Google),
            direct("http://127.0.0.1/index.html")
        );
    }

    #[test]
    fn ipv4_octet_out_of_range_is_search() {
        assert_eq!(
            interpret("256.1.1.1", SearchEngine::Google),
            google("256.1.1.1")
        );
    }

    #[test]
    fn ipv4_port_out_of_range_is_search() {
        assert_eq!(
            interpret("10.0.0.1:70000", SearchEngine::Google),
            google("10.0.0.1%3A70000")
        );
    }

    #[test]
    fn three_part_or_decimal_numbers_are_search() {
        assert_eq!(interpret("1.2.3", SearchEngine::Google), google("1.2.3"));
        assert_eq!(interpret("3.14", SearchEngine::Google), google("3.14"));
    }

    #[test]
    fn bracketed_ipv6_gets_http() {
        assert_eq!(
            interpret("[::1]", SearchEngine::Google),
            direct("http://[::1]")
        );
    }

    #[test]
    fn bracketed_ipv6_with_port_and_path() {
        assert_eq!(
            interpret("[::1]:8080/x", SearchEngine::Google),
            direct("http://[::1]:8080/x")
        );
    }

    #[test]
    fn broken_bracketed_ipv6_is_search() {
        assert_eq!(interpret("[::1", SearchEngine::Google), google("%5B%3A%3A1"));
        assert_eq!(interpret("[zz::1]", SearchEngine::Google), google("%5Bzz%3A%3A1%5D"));
        assert_eq!(interpret("[::1]x", SearchEngine::Google), google("%5B%3A%3A1%5Dx"));
    }

    #[test]
    fn unbracketed_ipv6_is_search() {
        assert_eq!(interpret("::1", SearchEngine::Google), google("%3A%3A1"));
    }

    // 도메인 이름

    #[test]
    fn bare_domain_gets_https() {
        assert_eq!(
            interpret("example.com", SearchEngine::Google),
            direct("https://example.com")
        );
    }

    #[test]
    fn domain_keeps_path_query_and_fragment() {
        assert_eq!(
            interpret("example.com/a/b?c=d#e", SearchEngine::Google),
            direct("https://example.com/a/b?c=d#e")
        );
    }

    #[test]
    fn domain_with_query_only_keeps_query() {
        assert_eq!(
            interpret("example.com?q=1", SearchEngine::Google),
            direct("https://example.com?q=1")
        );
    }

    #[test]
    fn domain_with_port_gets_https_and_port() {
        assert_eq!(
            interpret("example.com:8443", SearchEngine::Google),
            direct("https://example.com:8443")
        );
    }

    #[test]
    fn domain_with_invalid_port_is_search() {
        assert_eq!(
            interpret("example.com:abc", SearchEngine::Google),
            google("example.com%3Aabc")
        );
        assert_eq!(
            interpret("example.com:", SearchEngine::Google),
            google("example.com%3A")
        );
    }

    #[test]
    fn multi_level_domain_gets_https() {
        assert_eq!(
            interpret("www.example.co.kr", SearchEngine::Google),
            direct("https://www.example.co.kr")
        );
    }

    #[test]
    fn domain_mixed_case_is_kept() {
        assert_eq!(
            interpret("Example.COM", SearchEngine::Google),
            direct("https://Example.COM")
        );
    }

    #[test]
    fn punycode_top_label_gets_https() {
        assert_eq!(
            interpret("example.xn--p1ai", SearchEngine::Google),
            direct("https://example.xn--p1ai")
        );
    }

    #[test]
    fn bare_xn_prefix_top_label_is_search() {
        assert_eq!(
            interpret("example.xn--", SearchEngine::Google),
            google("example.xn--")
        );
    }

    #[test]
    fn single_letter_top_label_is_search() {
        assert_eq!(interpret("a.b", SearchEngine::Google), google("a.b"));
    }

    #[test]
    fn top_label_with_digit_is_search() {
        assert_eq!(
            interpret("example.c0m", SearchEngine::Google),
            google("example.c0m")
        );
    }

    #[test]
    fn domain_with_empty_label_is_search() {
        assert_eq!(interpret(".com", SearchEngine::Google), google(".com"));
        assert_eq!(interpret("a..com", SearchEngine::Google), google("a..com"));
        assert_eq!(
            interpret("example.com.", SearchEngine::Google),
            google("example.com.")
        );
    }

    #[test]
    fn domain_label_edge_hyphens_are_search() {
        assert_eq!(interpret("-a.com", SearchEngine::Google), google("-a.com"));
        assert_eq!(interpret("a-.com", SearchEngine::Google), google("a-.com"));
        assert_eq!(
            interpret("my-site.com", SearchEngine::Google),
            direct("https://my-site.com")
        );
    }

    #[test]
    fn underscore_in_domain_is_search() {
        assert_eq!(
            interpret("my_site.com", SearchEngine::Google),
            google("my_site.com")
        );
    }

    #[test]
    fn user_info_at_sign_is_search() {
        assert_eq!(
            interpret("user@example.com", SearchEngine::Google),
            google("user%40example.com")
        );
    }

    #[test]
    fn hangul_non_top_label_is_allowed_but_hangul_top_label_is_search() {
        assert_eq!(
            interpret("한글.com", SearchEngine::Google),
            direct("https://한글.com")
        );
        assert_eq!(
            interpret("example.한국", SearchEngine::Google),
            google("example.%ED%95%9C%EA%B5%AD")
        );
    }

    // 검색으로 빠지는 나머지

    #[test]
    fn empty_and_whitespace_only_input_is_empty_search() {
        assert_eq!(interpret("", SearchEngine::Google), google(""));
        assert_eq!(interpret("   ", SearchEngine::Google), google(""));
    }

    #[test]
    fn single_word_is_search() {
        assert_eq!(interpret("rust", SearchEngine::Google), google("rust"));
        assert_eq!(interpret("my-site", SearchEngine::Google), google("my-site"));
    }

    #[test]
    fn colon_words_without_valid_port_are_search() {
        assert_eq!(
            interpret("javascript:alert(1)", SearchEngine::Google),
            google("javascript%3Aalert%281%29")
        );
        assert_eq!(
            interpret("mailto:a@b.com", SearchEngine::Google),
            google("mailto%3Aa%40b.com")
        );
    }

    #[test]
    fn selected_engine_is_used_for_search_fallback() {
        assert_eq!(
            interpret("rust", SearchEngine::DuckDuckGo),
            Interpretation::Search("https://duckduckgo.com/?q=rust".to_string())
        );
    }
}
