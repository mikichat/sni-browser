//! The DNS message bytes for a DNS-over-HTTPS lookup (RFC 8484 wire format).

use std::net::Ipv4Addr;

/// Builds a standard query for an A record.
pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // standard query, recursion desired
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0u8; 6]); // ANCOUNT, NSCOUNT, ARCOUNT
    for label in name.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            continue;
        }
        q.push(b.len() as u8);
        q.extend_from_slice(b);
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    q
}

/// DNS 응답에서 A 레코드의 IPv4 주소를 응답 순서대로 모아 돌려준다.
///
/// - 헤더가 맞지 않으면(짧음, id 다름, 응답이 아님, RCODE가 0이 아님) Err다.
/// - 질의 섹션이 잘렸으면 Err다.
/// - 답변 섹션이 ANCOUNT만큼 다 읽히기 전에 버퍼가 끝나면 두 경우로 나뉜다.
///   모은 A 레코드가 없으면 Err("DNS 답변이 잘렸습니다")이고, 있으면 그때까지 모은 주소를 Ok로 돌려준다.
/// - 답변 섹션을 끝까지 읽었으면 A 레코드가 없어도 Ok(빈 목록)다.
pub fn parse_answers(buf: &[u8], expect_id: u16) -> Result<Vec<Ipv4Addr>, String> {
    if buf.len() < 12 {
        return Err("DNS 응답이 너무 짧습니다".into());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != expect_id {
        return Err("DNS 응답 id가 다릅니다".into());
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS 메시지가 응답이 아닙니다".into());
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(format!("DNS 오류 코드 {rcode}"));
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        p = skip_name(buf, p)?;
        p += 4;
        if p > buf.len() {
            return Err("DNS 질의 부분이 잘렸습니다".into());
        }
    }
    let mut out = Vec::new();
    let mut cut = false;
    for _ in 0..an {
        let Ok(next) = skip_name(buf, p) else {
            cut = true;
            break;
        };
        p = next;
        if p + 10 > buf.len() {
            cut = true;
            break;
        }
        let rtype = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let rdlen = u16::from_be_bytes([buf[p + 8], buf[p + 9]]) as usize;
        p += 10;
        if p + rdlen > buf.len() {
            cut = true;
            break;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(buf[p], buf[p + 1], buf[p + 2], buf[p + 3]));
        }
        p += rdlen;
    }
    if cut && out.is_empty() {
        return Err("DNS 답변이 잘렸습니다".into());
    }
    Ok(out)
}

fn skip_name(buf: &[u8], mut p: usize) -> Result<usize, String> {
    loop {
        if p >= buf.len() {
            return Err("DNS 이름이 잘렸습니다".into());
        }
        let b = buf[p];
        if b & 0xC0 == 0xC0 {
            return Ok(p + 2); // compression pointer ends the name
        }
        if b == 0 {
            return Ok(p + 1);
        }
        p += 1 + b as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 테스트용 응답을 만든다. 질의 섹션은 build_query 결과를 쓰고, 답변 이름은 오프셋 12를 가리키는 압축 포인터다.
    fn response(id: u16, rcode: u8, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&(0x8180 | rcode as u16).to_be_bytes()); // QR, RD, RA + RCODE
        m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        m.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        m.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        m.extend_from_slice(&build_query(id, "www.youtube.com")[12..]);
        for (rtype, rdata) in answers {
            m.extend_from_slice(&[0xC0, 0x0C]); // 이름: 질의 이름 압축 포인터
            m.extend_from_slice(&rtype.to_be_bytes());
            m.extend_from_slice(&[0, 1]); // CLASS IN
            m.extend_from_slice(&300u32.to_be_bytes()); // TTL
            m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            m.extend_from_slice(rdata);
        }
        m
    }

    #[test]
    fn build_query_encodes_header_and_question() {
        let q = build_query(0xBEEF, "www.youtube.com.");
        assert_eq!(&q[0..2], &[0xBE, 0xEF]); // ID
        assert_eq!(&q[2..4], &[0x01, 0x00]); // 표준 질의, RD
        assert_eq!(&q[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1, AN/NS/AR=0
        assert_eq!(&q[12..], b"\x03www\x07youtube\x03com\x00\x00\x01\x00\x01");
    }

    #[test]
    fn returns_all_a_records_in_order() {
        let msg = response(7, 0, &[(1, vec![1, 2, 3, 4]), (1, vec![5, 6, 7, 8]), (1, vec![9, 9, 9, 9])]);
        assert_eq!(
            parse_answers(&msg, 7).unwrap(),
            vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8), Ipv4Addr::new(9, 9, 9, 9)]
        );
    }

    #[test]
    fn skips_cname_and_aaaa_records() {
        // CNAME rdata는 압축 포인터를 포함한다(www.youtube.com의 오프셋 12를 가리킴).
        let cname = vec![4, b'e', b'd', b'g', b'e', 0xC0, 0x0C];
        let aaaa = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let msg = response(
            9,
            0,
            &[(5, cname), (1, vec![93, 184, 216, 34]), (28, aaaa), (1, vec![10, 0, 0, 1])],
        );
        assert_eq!(
            parse_answers(&msg, 9).unwrap(),
            vec![Ipv4Addr::new(93, 184, 216, 34), Ipv4Addr::new(10, 0, 0, 1)]
        );
    }

    #[test]
    fn empty_answer_section_is_ok_and_empty() {
        let msg = response(3, 0, &[]);
        assert_eq!(parse_answers(&msg, 3).unwrap(), Vec::<Ipv4Addr>::new());
    }

    #[test]
    fn rejects_id_mismatch() {
        let msg = response(7, 0, &[(1, vec![1, 2, 3, 4])]);
        let err = parse_answers(&msg, 8).unwrap_err();
        assert!(err.contains("id"), "{err}");
    }

    #[test]
    fn rejects_non_response_message() {
        let mut msg = response(7, 0, &[(1, vec![1, 2, 3, 4])]);
        msg[2] &= 0x7f; // QR bit 해제
        assert!(parse_answers(&msg, 7).unwrap_err().contains("응답이 아닙니다"));
    }

    #[test]
    fn rejects_error_rcode() {
        let nxdomain = response(7, 3, &[]);
        assert_eq!(parse_answers(&nxdomain, 7).unwrap_err(), "DNS 오류 코드 3");
        let servfail = response(7, 2, &[]);
        assert_eq!(parse_answers(&servfail, 7).unwrap_err(), "DNS 오류 코드 2");
    }

    #[test]
    fn truncated_buffers_never_panic_and_give_a_prefix() {
        let msg = response(5, 0, &[(5, vec![4, b'e', b'd', b'g', b'e', 0xC0, 0x0C]), (1, vec![1, 2, 3, 4])]);
        let full = parse_answers(&msg, 5).unwrap();
        for n in 0..msg.len() {
            let r = parse_answers(&msg[..n], 5);
            if n < 12 {
                assert!(r.is_err(), "길이 {n}은 헤더가 없어 실패해야 합니다");
            }
            if let Ok(list) = r {
                assert!(full.starts_with(&list), "길이 {n}의 결과가 완전한 결과의 앞부분이 아닙니다");
            }
        }
    }

    #[test]
    fn truncated_question_is_error() {
        let msg = response(5, 0, &[(1, vec![1, 2, 3, 4])]);
        // 질의 이름 중간(12 + 5 = 17)에서 잘라낸다.
        assert_eq!(parse_answers(&msg[..17], 5).unwrap_err(), "DNS 이름이 잘렸습니다");
    }

    #[test]
    fn complete_answers_without_a_are_ok_and_empty() {
        let msg = response(5, 0, &[(5, vec![4, b'e', b'd', b'g', b'e', 0xC0, 0x0C])]);
        assert_eq!(parse_answers(&msg, 5).unwrap(), Vec::<Ipv4Addr>::new());
    }

    #[test]
    fn answers_cut_before_any_a_record_is_error() {
        let cname = vec![4, b'e', b'd', b'g', b'e', 0xC0, 0x0C];
        let msg = response(5, 0, &[(5, cname), (1, vec![1, 2, 3, 4])]);
        let a_record_len = 16; // 이름 포인터 2 + 고정 필드 10 + rdata 4
        // A 레코드 경계에서 끊긴 경우와 A 레코드 중간에서 끊긴 경우 모두 Err다.
        assert_eq!(
            parse_answers(&msg[..msg.len() - a_record_len], 5).unwrap_err(),
            "DNS 답변이 잘렸습니다"
        );
        assert_eq!(
            parse_answers(&msg[..msg.len() - 1], 5).unwrap_err(),
            "DNS 답변이 잘렸습니다"
        );
    }

    #[test]
    fn answers_cut_after_some_a_records_keep_what_was_read() {
        let msg = response(5, 0, &[(1, vec![1, 2, 3, 4]), (1, vec![5, 6, 7, 8])]);
        let a_record_len = 16; // 이름 포인터 2 + 고정 필드 10 + rdata 4
        // 두 번째 A 레코드가 통째로 없거나 중간에서 잘려도 첫 번째 주소는 Ok로 남는다.
        assert_eq!(
            parse_answers(&msg[..msg.len() - a_record_len], 5).unwrap(),
            vec![Ipv4Addr::new(1, 2, 3, 4)]
        );
        assert_eq!(
            parse_answers(&msg[..msg.len() - 1], 5).unwrap(),
            vec![Ipv4Addr::new(1, 2, 3, 4)]
        );
    }
}
