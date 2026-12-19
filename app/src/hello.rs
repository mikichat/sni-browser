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
            // 이름 길이가 SNI 확장 데이터(elen바이트) 안에 들어와야 한다. 확장 경계를 넘어 뒤 확장의 바이트를 이름으로 읽지 않는다.
            if name_type == 0 && name_len > 0 && 5 + name_len <= elen && start + name_len <= buf.len() {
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

    /// 확장 하나를 만든다: 타입(2바이트) + 데이터 길이(2바이트) + 데이터.
    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut v = kind.to_be_bytes().to_vec();
        v.extend_from_slice(&(data.len() as u16).to_be_bytes());
        v.extend_from_slice(data);
        v
    }

    /// server_name 확장을 만든다: 목록 길이(2) + 이름 타입 0(1) + 이름 길이(2) + 이름.
    fn sni_ext(host: &str) -> Vec<u8> {
        let mut data = ((host.len() + 3) as u16).to_be_bytes().to_vec();
        data.push(0);
        data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        data.extend_from_slice(host.as_bytes());
        ext(0x0000, &data)
    }

    /// rustls 없이 ClientHello 레코드를 손으로 만든다. 세션 ID는 `sid_len`바이트, 암호 스위트는 하나다.
    /// `ext_block`이 None이면 확장 블록 자체를 빼고, 있으면 그 바이트를 확장 블록으로 넣는다.
    fn hand_hello(sid_len: usize, ext_block: Option<&[u8]>) -> Vec<u8> {
        let mut body = vec![0x03, 0x03]; // client_version
        body.extend_from_slice(&[0x5a; 32]); // random
        body.push(sid_len as u8);
        body.extend(std::iter::repeat(0xee).take(sid_len)); // session_id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites: 하나
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null 하나
        if let Some(exts) = ext_block {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(exts);
        }
        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// 길이 253자(DNS 이름 최대)인 호스트 이름. 라벨은 63자 이하다.
    fn host_253() -> String {
        format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61))
    }

    #[test]
    fn empty_and_header_only_buffers_are_none() {
        assert_eq!(find_sni(&[]), None);
        assert_eq!(find_sni(&[0x16, 0x03, 0x01]), None);
        assert_eq!(find_sni(&[0x16, 0x03, 0x01, 0x00, 0x00]), None, "레코드 헤더만 있음");
        assert_eq!(find_sni(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00]), None, "핸드셰이크 헤더만 있음");
    }

    #[test]
    fn finds_253_byte_host_name() {
        let host = host_253();
        let hello = hand_hello(0, Some(&sni_ext(&host)));
        let at = crate::tls::find_sub(&hello, host.as_bytes()).unwrap();
        assert_eq!(find_sni(&hello), Some((at, 253)));
        assert_eq!(&hello[at..at + 253], host.as_bytes());
    }

    #[test]
    fn long_name_is_none_until_its_last_byte_arrives() {
        let host = host_253();
        let block = [ext(0x002b, &[0x02, 0x03, 0x04]), sni_ext(&host)].concat();
        let hello = hand_hello(32, Some(&block));
        let at = crate::tls::find_sub(&hello, host.as_bytes()).unwrap();
        for n in 0..=hello.len() {
            let want = (n >= at + 253).then_some((at, 253));
            assert_eq!(find_sni(&hello[..n]), want, "버퍼 길이 {n}");
        }
    }

    #[test]
    fn finds_sni_among_several_extensions_in_any_position() {
        let host = "test.example";
        let before = [ext(0x002b, &[0x02, 0x03, 0x04]), ext(0x0010, &[0x00, 0x03, 0x02, b'h', b'2'])].concat();
        let after = [ext(0x000d, &[0x00, 0x02, 0x04, 0x03]), ext(0x0017, &[]), ext(0x0015, &[0u8; 20])].concat();
        let sni = sni_ext(host);
        let layouts = [
            [before.clone(), sni.clone(), after.clone()].concat(),
            [sni.clone(), after.clone()].concat(),
            [before.clone(), sni.clone()].concat(),
        ];
        for block in layouts {
            let hello = hand_hello(0, Some(&block));
            let at = crate::tls::find_sub(&hello, host.as_bytes()).unwrap();
            assert_eq!(find_sni(&hello), Some((at, host.len())));
        }
    }

    #[test]
    fn none_without_sni_extension_or_extension_block() {
        let others = [ext(0x002b, &[0x02, 0x03, 0x04]), ext(0x0015, &[0u8; 8])].concat();
        assert_eq!(find_sni(&hand_hello(0, Some(&others))), None, "SNI 확장 없음");
        assert_eq!(find_sni(&hand_hello(0, Some(&[]))), None, "빈 확장 블록");
        assert_eq!(find_sni(&hand_hello(0, None)), None, "확장 블록 없음");
    }

    #[test]
    fn rejects_empty_non_host_and_short_sni_extensions() {
        assert_eq!(find_sni(&hand_hello(0, Some(&sni_ext("")))), None, "이름 길이 0");
        let mut other_type = vec![0x00, 0x0f, 0x01]; // list_len 15, name_type 1(host_name 아님)
        other_type.extend_from_slice(&12u16.to_be_bytes());
        other_type.extend_from_slice(b"test.example");
        assert_eq!(find_sni(&hand_hello(0, Some(&ext(0x0000, &other_type)))), None, "이름 타입이 host_name이 아님");
        assert_eq!(find_sni(&hand_hello(0, Some(&ext(0x0000, &[0x00, 0x03, 0x00])))), None, "SNI 확장이 5바이트보다 짧음");
    }

    #[test]
    fn name_longer_than_its_extension_is_rejected() {
        // 확장 데이터는 8바이트뿐인데 이름 길이를 20이라고 적었다. 뒤 패딩 확장까지 이름으로 읽히면 버그다.
        let mut data = vec![0x00, 0x08, 0x00, 0x00, 0x14];
        data.extend_from_slice(b"abc");
        let block = [ext(0x0000, &data), ext(0x0015, &[0u8; 20])].concat();
        assert_eq!(find_sni(&hand_hello(0, Some(&block))), None);
    }

    #[test]
    fn sni_found_when_record_length_is_near_maximum() {
        let host = "test.example";
        for target in [0x3fffusize, 0x4000, 0x4001, 0xffff] {
            // SNI 뒤에 패딩 확장을 붙여 레코드 길이 필드를 목표 값에 맞춘다.
            let base = hand_hello(0, Some(&sni_ext(host)));
            let pad = target - (base.len() - 5) - 4;
            let block = [sni_ext(host), ext(0x0015, &vec![0u8; pad])].concat();
            let hello = hand_hello(0, Some(&block));
            assert_eq!(u16::from_be_bytes([hello[3], hello[4]]) as usize, target, "레코드 길이 필드");
            let at = crate::tls::find_sub(&hello, host.as_bytes()).unwrap();
            assert_eq!(find_sni(&hello), Some((at, host.len())), "레코드 길이 {target}");
        }
    }

    #[test]
    fn sni_found_after_a_very_long_extension() {
        // 확장 블록이 65000바이트를 넘는 패딩 뒤에 SNI가 있어도 찾는다.
        let host = "test.example";
        let block = [ext(0x0015, &vec![0u8; 65000]), sni_ext(host)].concat();
        let hello = hand_hello(0, Some(&block));
        let at = crate::tls::find_sub(&hello, host.as_bytes()).unwrap();
        assert_eq!(find_sni(&hello), Some((at, host.len())));
    }
}
