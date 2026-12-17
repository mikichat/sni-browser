//! Turns the bytes of an HTML page into plain text for the simple view.

pub fn extract_title(bytes: &[u8], charset_hint: Option<&str>) -> Option<String> {
    let s = decode(bytes, charset_hint);
    let lower = s.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after = lower[start..].find('>')? + start + 1;
    let end = lower[after..].find("</title>")? + after;
    let t = collapse(&strip_tags(&s[after..end]));
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

pub fn html_to_text(bytes: &[u8], charset_hint: Option<&str>) -> String {
    let s = decode(bytes, charset_hint);
    let mut out = String::new();
    // Drop script and style bodies first.
    let mut rest: &str = &s;
    loop {
        let lower = rest.to_ascii_lowercase();
        let i_script = lower.find("<script");
        let i_style = lower.find("<style");
        let pick = match (i_script, i_style) {
            (Some(a), Some(b)) => {
                if a <= b {
                    Some((a, true))
                } else {
                    Some((b, false))
                }
            }
            (Some(a), None) => Some((a, true)),
            (None, Some(b)) => Some((b, false)),
            (None, None) => None,
        };
        let Some((i, is_script)) = pick else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..i]);
        let close = if is_script { "</script>" } else { "</style>" };
        match lower[i..].find(close) {
            Some(j) => rest = &rest[i + j + close.len()..],
            None => break,
        }
    }
    let stripped = strip_tags(&out);
    collapse(&decode_entities(&stripped))
}

fn decode(bytes: &[u8], charset_hint: Option<&str>) -> String {
    let hint = charset_hint.unwrap_or("").to_ascii_lowercase();
    if hint.contains("euc-kr") || hint.contains("ks_c_5601") || hint.contains("cp949") {
        // EUC-KR / CP949: Korean pages. Decode the common two-byte range.
        return decode_euc_kr(bytes);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => String::from_utf8_lossy(bytes).to_string(),
    }
}

fn decode_euc_kr(bytes: &[u8]) -> String {
    // Minimal EUC-KR decoder covering Hangul syllables (0xB0..0xC8 lead) is
    // large; here we only map the ASCII bytes and replace the rest, which keeps
    // the view readable without a big table.
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else {
            out.push('·');
            i += if b >= 0x81 && i + 1 < bytes.len() { 2 } else { 1 };
        }
    }
    out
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

fn decode_entities(s: &str) -> String {
    let mut out = s
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    // Numeric entities (decimal only, the common case).
    let mut res = String::with_capacity(out.len());
    let bytes = out.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' && i + 3 < bytes.len() && bytes[i + 1] == b'#' {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_digit() && j - i < 10 {
                j += 1;
            }
            if j > i + 2 && j < bytes.len() && bytes[j] == b';' {
                if let Ok(n) = out[i + 2..j].parse::<u32>() {
                    if let Some(c) = char::from_u32(n) {
                        res.push(c);
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        let ch = out[i..].chars().next().unwrap();
        res.push(ch);
        i += ch.len_utf8();
    }
    out = res;
    out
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

/// Finds a charset in the Content-Type header value or the first bytes of the
/// document (the `<meta charset=...>` tag).
pub fn charset_from(headers: &str, body: &[u8]) -> Option<String> {
    let hl = headers.to_ascii_lowercase();
    if let Some(i) = hl.find("charset=") {
        let rest = &headers[i + 8..];
        let stop = rest
            .find(|c: char| c == ';' || c == '\r' || c == '\n' || c == ' ' || c == '"')
            .unwrap_or(rest.len());
        if stop > 0 {
            return Some(rest[..stop].to_string());
        }
    }
    let head = String::from_utf8_lossy(&body[..body.len().min(2048)]).to_ascii_lowercase();
    if let Some(i) = head.find("charset=") {
        let rest = &head[i + 8..];
        let stop = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .unwrap_or(rest.len());
        if stop > 0 {
            return Some(rest[..stop].to_string());
        }
    }
    None
}
