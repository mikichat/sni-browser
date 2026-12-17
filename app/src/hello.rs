//! Finds the server name (SNI) inside a TLS ClientHello so the handshake bytes
//! can be split in the middle of the host name.
//!
//! The original engine's HTTPS filter (WinDivert, see MECHANICS.md) matches:
//! payload[0] == 22 (0x16 handshake), payload[1] == 3 (SSL/TLS major version),
//! payload[2] in 0..=3 (record version minor), payload[5] == 1 (ClientHello).
//! `find_sni` applies the same checks to the buffer it is given.

/// Returns (byte offset of the host name inside `buf`, length of the host name).
pub fn find_sni(buf: &[u8]) -> Option<(usize, usize)> {
    // Record header: type(1) version(2) length(2)
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x03 {
        return None;
    }
    let hs = 5; // handshake header starts after the record header
    if buf.len() < hs + 4 || buf[hs] != 0x01 {
        return None; // not a ClientHello
    }
    let mut p = hs + 4;
    // client_version(2) + random(32)
    p = p.checked_add(34)?;
    if p >= buf.len() {
        return None;
    }
    // session_id
    let sid = *buf.get(p)? as usize;
    p = p.checked_add(1 + sid)?;
    // cipher suites
    let cs = u16::from_be_bytes([*buf.get(p)?, *buf.get(p + 1)?]) as usize;
    p = p.checked_add(2 + cs)?;
    // compression methods
    let comp = *buf.get(p)? as usize;
    p = p.checked_add(1 + comp)?;
    if p + 2 > buf.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2;
    let end = (p + ext_total).min(buf.len());
    while p + 4 <= end {
        let etype = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let elen = u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize;
        p += 4;
        if p + elen > buf.len() {
            return None;
        }
        if etype == 0x0000 {
            // server_name list: list_len(2) then name_type(1) name_len(2) name
            if elen < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
            if list_len < 3 {
                return None;
            }
            let name_type = buf[p + 2];
            let name_len = u16::from_be_bytes([buf[p + 3], buf[p + 4]]) as usize;
            let start = p + 5;
            if name_type == 0 && name_len > 0 && start + name_len <= buf.len() {
                return Some((start, name_len));
            }
            return None;
        }
        p += elen;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::build_config;
    use rustls::pki_types::ServerName;
    use rustls::ClientConnection;

    /// rustls로 실제 ClientHello 바이트를 만든다. 서버에 연결하지 않고 write_tls로 꺼낸다.
    fn client_hello(host: &str) -> Vec<u8> {
        let name = ServerName::try_from(host.to_string()).unwrap();
        let mut conn = ClientConnection::new(build_config(), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    #[test]
    fn finds_offset_and_length_of_host_name() {
        let hello = client_hello("www.youtube.com");
        let (at, len) = find_sni(&hello).expect("SNI가 있어야 합니다");
        assert_eq!(hello[0], 0x16);
        assert_eq!(len, "www.youtube.com".len());
        assert_eq!(&hello[at..at + len], b"www.youtube.com");
        assert_eq!(crate::tls::find_sub(&hello, b"www.youtube.com"), Some(at));
        // 확장 구조: type(0000) len(2) list_len(2) name_type(00) name_len(2) name
        assert_eq!(&hello[at - 9..at - 7], &[0x00, 0x00]); // extension type
        assert_eq!(&hello[at - 7..at - 5], &[0x00, 0x14]); // extension data length = 20
        assert_eq!(&hello[at - 5..at - 3], &[0x00, 0x12]); // server name list length = 18
        assert_eq!(hello[at - 3], 0x00); // name_type = host_name
        assert_eq!(&hello[at - 2..at], &[0x00, 0x0f]); // name_len = 15
    }

    #[test]
    fn truncated_buffers_return_none_until_name_is_complete() {
        let hello = client_hello("www.youtube.com");
        let (at, len) = find_sni(&hello).unwrap();
        for n in 0..hello.len() {
            let got = find_sni(&hello[..n]);
            if n < at + len {
                assert_eq!(got, None, "버퍼 길이 {n}");
            } else {
                assert_eq!(got, Some((at, len)), "버퍼 길이 {n}");
            }
        }
    }

    #[test]
    fn rejects_other_record_types_and_versions() {
        let hello = client_hello("www.youtube.com");
        let mut app_data = hello.clone();
        app_data[0] = 0x17; // application data record
        assert_eq!(find_sni(&app_data), None);
        let mut server_hello = hello.clone();
        server_hello[5] = 0x02; // ServerHello handshake message
        assert_eq!(find_sni(&server_hello), None);
        let mut bad_major = hello.clone();
        bad_major[1] = 0x02;
        assert_eq!(find_sni(&bad_major), None);
        let mut bad_minor = hello.clone();
        bad_minor[2] = 0x04;
        assert_eq!(find_sni(&bad_minor), None);
    }

    #[test]
    fn none_without_sni() {
        // IP 주소로 연결하면 rustls는 SNI 확장을 넣지 않는다.
        let hello = client_hello("1.1.1.1");
        assert_eq!(find_sni(&hello), None);
    }
}
