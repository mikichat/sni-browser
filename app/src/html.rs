//! HTML 바이트를 간단한 보기용 평문으로 바꾼다.

use encoding_rs::{Encoding, EUC_KR, UTF_8};

/// 제목을 뽑는다. 태그를 버리고 엔티티를 해석한다.
pub fn extract_title(bytes: &[u8], charset_hint: Option<&str>) -> Option<String> {
    let s = decode(bytes, charset_hint);
    let lower = s.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after = lower[start..].find('>')? + start + 1;
    let end = lower[after..].find("</title>")? + after;
    let t = collapse(&decode_entities(&strip_tags(&s[after..end])));
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

/// 본문을 평문으로 바꾼다. 블록 태그는 줄바꿈이 되어 문단이 나뉜다.
pub fn html_to_text(bytes: &[u8], charset_hint: Option<&str>) -> String {
    let s = decode(bytes, charset_hint);
    let text = strip_markup(&s);
    collapse(&decode_entities(&text))
}

/// 레이블로 인코딩을 고른다. 모르는 레이블은 UTF-8로 읽는다.
fn decode(bytes: &[u8], charset_hint: Option<&str>) -> String {
    let label = charset_hint.unwrap_or("").trim().to_ascii_lowercase();
    // WHATWG 레이블 목록에 없는 cp949, ks_c_5601 표기도 EUC-KR로 본다. 나머지는 encoding_rs가 판별한다.
    let enc: &'static Encoding = if label.contains("ks_c_5601") || label.contains("cp949") {
        EUC_KR
    } else {
        Encoding::for_label(label.as_bytes()).unwrap_or(UTF_8)
    };
    enc.decode(bytes).0.into_owned()
}

/// 주석과 script/style을 버리고, 태그는 블록이면 줄바꿈, 아니면 공백으로 바꾼다. 엔티티는 아직 그대로 둔다.
fn strip_markup(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(lt) = rest.find('<') {
        out.push_str(&rest[..lt].replace(['\r', '\n'], " "));
        let tail = &rest[lt..];
        if tail.starts_with("<!--") {
            // 주석은 '-->'까지 버린다. 닫는 표시가 없으면 나머지 전부를 버린다.
            rest = tail.find("-->").map_or("", |j| &tail[j + 3..]);
            continue;
        }
        let next = tail.as_bytes().get(1).copied().unwrap_or(b' ');
        if !(next.is_ascii_alphabetic() || next == b'/' || next == b'!') {
            // "a < b"처럼 태그가 아닌 '<'는 글자로 둔다.
            out.push('<');
            rest = &tail[1..];
            continue;
        }
        let Some(gt) = tail.find('>') else {
            // '>'가 없는 미완성 태그는 나머지를 버린다.
            rest = "";
            break;
        };
        let inner = &tail[1..gt];
        let name = tag_name(inner);
        rest = &tail[gt + 1..];
        if !inner.starts_with('/') && (name == "script" || name == "style") {
            // 닫는 태그까지 코드를 버린다. 닫는 태그가 없으면 여는 태그만 버리고 뒤 본문은 유지한다.
            let close = format!("</{name}");
            if let Some(j) = rest.to_ascii_lowercase().find(close.as_str()) {
                rest = match rest[j..].find('>') {
                    Some(k) => &rest[j + k + 1..],
                    None => "",
                };
            }
            out.push(' ');
            continue;
        }
        out.push(if is_block(&name) { '\n' } else { ' ' });
    }
    out.push_str(&rest.replace(['\r', '\n'], " "));
    out
}

/// 태그 안쪽 글에서 태그 이름을 소문자로 뽑는다. 닫는 태그의 '/'는 무시한다.
fn tag_name(inner: &str) -> String {
    inner
        .trim_start_matches('/')
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_block(name: &str) -> bool {
    matches!(
        name,
        "p" | "br"
            | "div"
            | "li"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "tr"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "ul"
            | "ol"
            | "table"
            | "hr"
    )
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

/// 엔티티를 왼쪽에서 오른쪽으로 한 번만 해석한다. 해석 결과는 다시 해석하지 않으므로 `&amp;lt;`는 `&lt;`가 된다.
fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        match parse_entity(after) {
            Some((ch, used)) => {
                out.push(ch);
                rest = &after[used..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `s` 맨 앞의 `name;`, `#123;`, `#x1F;`를 읽는다. 해석한 문자와 소비한 바이트 수(';' 포함)를 돌려준다.
fn parse_entity(s: &str) -> Option<(char, usize)> {
    // 세미콜론은 앞 33바이트 안에서만 찾는다. '&'마다 문서 끝까지 뒤지지 않도록 한다.
    let window = &s.as_bytes()[..s.len().min(33)];
    let end = window.iter().position(|&b| b == b';')?;
    let body = &s[..end];
    let ch = match body.strip_prefix('#') {
        Some(num) => {
            let num_val = |digits: &str, radix: u32| -> Option<u32> {
                if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                    return None;
                }
                u32::from_str_radix(digits, radix).ok()
            };
            let n = match num.strip_prefix(['x', 'X']) {
                Some(hex) => num_val(hex, 16)?,
                None => num_val(num, 10)?,
            };
            if n == 0 {
                '\u{FFFD}'
            } else {
                char::from_u32(n).unwrap_or('\u{FFFD}')
            }
        }
        None => {
            if body.is_empty() || !body.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            named_entity(body)?
        }
    };
    Some((ch, end + 1))
}

/// 흔히 쓰는 이름 엔티티만 담는다. 목록에 없으면 원문 그대로 둔다.
fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        "copy" => '©',
        "reg" => '®',
        "trade" => '™',
        "hellip" => '…',
        "mdash" => '—',
        "ndash" => '–',
        "lsquo" => '‘',
        "rsquo" => '’',
        "ldquo" => '“',
        "rdquo" => '”',
        "middot" => '·',
        "laquo" => '«',
        "raquo" => '»',
        "times" => '×',
        "euro" => '€',
        "bull" => '•',
        "cent" => '¢',
        "pound" => '£',
        "yen" => '¥',
        "sect" => '§',
        "deg" => '°',
        "plusmn" => '±',
        "para" => '¶',
        "larr" => '←',
        "rarr" => '→',
        _ => return None,
    })
}

fn collapse(s: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for raw in s.split('\n') {
        let t: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if !t.is_empty() {
            lines.push(t);
        }
    }
    lines.join("\n")
}

/// Content-Type 헤더 값이나 본문 앞부분의 `<meta charset>`에서 문자셋 이름을 찾는다.
pub fn charset_from(headers: &str, body: &[u8]) -> Option<String> {
    let hl = headers.to_ascii_lowercase();
    if let Some(i) = hl.find("charset=") {
        if let Some(v) = charset_value(&headers[i + 8..]) {
            return Some(v);
        }
    }
    let head = String::from_utf8_lossy(&body[..body.len().min(2048)]).to_ascii_lowercase();
    let i = head.find("charset=")?;
    charset_value(&head[i + 8..])
}

/// `charset=` 뒤의 값을 읽는다. 앞의 따옴표는 벗기고, 이름에 쓰이지 않는 문자에서 끊는다.
fn charset_value(rest: &str) -> Option<String> {
    let v: String = rest
        .trim_start_matches(['"', '\''])
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        .collect();
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entities_are_decoded_only_once() {
        // 한 번만 해석하므로 &amp;lt;는 &lt;로 남는다.
        assert_eq!(html_to_text(b"&amp;lt;", None), "&lt;");
        assert_eq!(decode_entities("&amp;amp;"), "&amp;");
        assert_eq!(decode_entities("&a&amp;"), "&a&");
    }

    #[test]
    fn named_and_numeric_entities_are_decoded() {
        let s = "&copy;&reg;&trade;&hellip;&mdash;&ndash;&lsquo;&rsquo;&ldquo;&rdquo;&middot;&laquo;&raquo;&times;&euro;&bull;";
        assert_eq!(decode_entities(s), "©®™…—–‘’“”·«»×€•");
        assert_eq!(decode_entities("a&nbsp;b"), "a b");
        assert_eq!(decode_entities("&#65;&#x42;&#X43;"), "ABC");
        assert_eq!(decode_entities("&#xAC00;&#44033;"), "가각");
        // 모르는 이름이나 잘못된 숫자는 원문 그대로 둔다.
        assert_eq!(decode_entities("&unknown; &#; &#xZZ;"), "&unknown; &#; &#xZZ;");
    }

    #[test]
    fn charset_quoted_values_are_read() {
        assert_eq!(
            charset_from("text/html; charset=\"euc-kr\"", b"").as_deref(),
            Some("euc-kr")
        );
        assert_eq!(
            charset_from("text/html; charset='UTF-8'", b"").as_deref(),
            Some("UTF-8")
        );
        assert_eq!(
            charset_from("text/html; charset=utf-8; x=1", b"").as_deref(),
            Some("utf-8")
        );
        assert_eq!(
            charset_from("", b"<meta charset='utf-8'>").as_deref(),
            Some("utf-8")
        );
        assert_eq!(
            charset_from(
                "",
                b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=EUC-KR\">"
            )
            .as_deref(),
            Some("euc-kr")
        );
        assert_eq!(
            charset_from("", b"<meta charset=\"euc-kr\">").as_deref(),
            Some("euc-kr")
        );
        assert_eq!(charset_from("text/html", b"<p>no charset</p>"), None);
    }

    #[test]
    fn unclosed_script_and_style_keep_following_body() {
        let t = html_to_text("<p>앞</p><script>var x = 1;<p>본문 뒤</p>".as_bytes(), None);
        assert!(t.contains("앞"));
        assert!(t.contains("본문 뒤"));
        assert!(!t.contains("<script"));

        let t = html_to_text("<style>p{color:red}<p>끝</p>".as_bytes(), None);
        assert!(t.contains("끝"));
        assert!(!t.contains("<style"));

        // 닫는 태그가 있으면 안쪽 코드를 전부 버린다.
        assert_eq!(
            html_to_text("<script>a<b</script>본문".as_bytes(), None),
            "본문"
        );
    }

    #[test]
    fn block_tags_split_lines_and_comments_are_removed() {
        let html = "<p>첫 문단</p><p>둘째</p>line<br>break<div>d</div><ul><li>a</li><li>b</li></ul><h1>T</h1><hr>";
        assert_eq!(
            html_to_text(html.as_bytes(), None)
                .lines()
                .collect::<Vec<_>>(),
            ["첫 문단", "둘째", "line", "break", "d", "a", "b", "T"]
        );
        let html2 = "<table><tr>셀</tr></table><section>S</section><article>A</article><header>H</header><footer>F</footer><ol><li>o</li></ol>";
        assert_eq!(
            html_to_text(html2.as_bytes(), None)
                .lines()
                .collect::<Vec<_>>(),
            ["셀", "S", "A", "H", "F", "o"]
        );
        // 주석은 내용까지 버린다.
        assert_eq!(html_to_text("A<!-- 주석 <p>x</p> -->B".as_bytes(), None), "AB");
        // 원문의 줄바꿈은 문단 구분이 아니라 공백이다.
        assert_eq!(html_to_text("<p>가\n나</p>".as_bytes(), None), "가 나");
    }

    #[test]
    fn euc_kr_bytes_decode_to_hangul() {
        // "한글"의 EUC-KR 바이트. cp949와 ks_c_5601 표기도 같은 방식으로 읽는다.
        assert_eq!(
            html_to_text(b"<p>\xc7\xd1\xb1\xdb</p>", Some("euc-kr")),
            "한글"
        );
        assert_eq!(
            html_to_text(b"<p>\xc7\xd1\xb1\xdb</p>", Some("cp949")),
            "한글"
        );
        assert_eq!(
            html_to_text(b"<p>\xc7\xd1\xb1\xdb</p>", Some("ks_c_5601-1987")),
            "한글"
        );
        let (bytes, _, _) = encoding_rs::EUC_KR.encode("안녕하세요, 세계");
        assert_eq!(
            html_to_text(&bytes, Some("euc-kr")),
            "안녕하세요, 세계"
        );
        assert_eq!(
            extract_title(b"<title>\xb0\xa1</title>", Some("euc-kr")).as_deref(),
            Some("가")
        );
    }

    #[test]
    fn title_entities_are_decoded() {
        assert_eq!(
            extract_title(b"<title>A &amp; B &lt;C&gt;</title>", None).as_deref(),
            Some("A & B <C>")
        );
        assert_eq!(
            extract_title(b"<title>&amp;lt;</title>", None).as_deref(),
            Some("&lt;")
        );
    }
}
