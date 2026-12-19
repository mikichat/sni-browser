//! The DNS message bytes for a DNS-over-HTTPS lookup (RFC 8484 wire format).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

/// A 레코드 타입 번호.
pub const TYPE_A: u16 = 1;
/// AAAA 레코드 타입 번호.
pub const TYPE_AAAA: u16 = 28;

/// 질의 타입 `qtype`으로 질의를 만든다. `build_query`는 A 레코드 질의다.
pub fn build_query_type(id: u16, name: &str, qtype: u16) -> Vec<u8> {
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
    q.extend_from_slice(&qtype.to_be_bytes()); // QTYPE
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    q
}

/// Builds a standard query for an A record.
#[allow(dead_code)]
pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    build_query_type(id, name, TYPE_A)
}

/// DNS 응답에서 A 레코드의 IPv4 주소를 응답 순서대로 모아 돌려준다. 규칙은 `parse_records`와 같다.
#[allow(dead_code)]
pub fn parse_answers(buf: &[u8], expect_id: u16) -> Result<Vec<Ipv4Addr>, String> {
    Ok(parse_records(buf, expect_id, TYPE_A)?
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect())
}

/// DNS 응답에서 `want` 타입(A 또는 AAAA) 레코드의 주소를 응답 순서대로 모아 돌려준다.
///
/// - 헤더가 맞지 않으면(짧음, id 다름, 응답이 아님, RCODE가 0이 아님) Err다.
/// - 질의 섹션이 잘렸으면 Err다.
/// - 답변 섹션이 ANCOUNT만큼 다 읽히기 전에 버퍼가 끝나면 두 경우로 나뉜다.
///   모은 주소가 없으면 Err("DNS 답변이 잘렸습니다")이고, 있으면 그때까지 모은 주소를 Ok로 돌려준다.
/// - 답변 섹션을 끝까지 읽었으면 해당 타입이 없어도 Ok(빈 목록)다.
pub fn parse_records(buf: &[u8], expect_id: u16, want: u16) -> Result<Vec<IpAddr>, String> {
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
        if rtype == want {
            match (want, rdlen) {
                (TYPE_A, 4) => out.push(IpAddr::V4(Ipv4Addr::new(buf[p], buf[p + 1], buf[p + 2], buf[p + 3]))),
                (TYPE_AAAA, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&buf[p..p + 16]);
                    out.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
        p += rdlen;
    }
    if cut && out.is_empty() {
        return Err("DNS 답변이 잘렸습니다".into());
    }
    Ok(out)
}

/// 서버 하나에 질의하는 함수. 서버 주소, 질의 바이트, 로그를 받아 응답 바이트를 돌려준다.
pub type ServerQuery = dyn Fn(Ipv4Addr, &[u8], &mut Vec<String>) -> Result<Vec<u8>, String> + Send + Sync;

/// 앞 서버가 이 시간 안에 답하지 않으면 다음 서버에도 동시에 질의한다(happy-eyeballs 방식).
#[allow(dead_code)]
pub const HAPPY_DELAY: Duration = Duration::from_millis(300);

/// 시도 하나의 결과: 서버 주소, 응답 또는 오류, 그 시도가 쌓은 로그.
type Attempt = (Ipv4Addr, Result<Vec<u8>, String>, Vec<String>);

/// 서버들에 차례로 질의하되, `delay` 안에 답이 없거나 앞 서버가 실패하면 다음 서버를 더 보낸다.
/// 먼저 온 성공 응답을 돌려주고, 늦게 온 응답은 버린다. 모두 실패하면 서버별 오류를 모아 Err를 돌려준다.
/// `query`는 스레드로 옮겨 쓰므로 `Arc`로 받는다.
#[allow(dead_code)]
pub fn race_servers(
    servers: &[Ipv4Addr],
    query: Arc<ServerQuery>,
    q: &[u8],
    delay: Duration,
    logs: &mut Vec<String>,
) -> Result<Vec<u8>, String> {
    if servers.is_empty() {
        return Err("DoH 서버가 없습니다".into());
    }
    let (tx, rx) = mpsc::channel::<Attempt>();
    let launch = |ip: Ipv4Addr| {
        let tx = tx.clone();
        let query = query.clone();
        let q = q.to_vec();
        thread::spawn(move || {
            let mut attempt_logs = Vec::new();
            let result = query(ip, &q, &mut attempt_logs);
            // 받는 쪽이 이미 결과를 얻고 떠났으면 보내지 못해도 된다.
            let _ = tx.send((ip, result, attempt_logs));
        });
    };
    launch(servers[0]);
    let mut next = 1;
    let mut pending = 1;
    let mut failures = Vec::new();
    loop {
        if pending == 0 && next == servers.len() {
            break;
        }
        // 아직 보내지 않은 서버가 있으면 `delay`만 기다리고, 없으면 남은 응답을 기다린다.
        let got = if next < servers.len() {
            rx.recv_timeout(delay)
        } else {
            rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        };
        match got {
            Ok((ip, result, mut attempt_logs)) => {
                pending -= 1;
                logs.append(&mut attempt_logs);
                match result {
                    Ok(answer) => {
                        logs.push(format!("DoH {ip} 먼저 응답"));
                        return Ok(answer);
                    }
                    Err(e) => {
                        logs.push(format!("DoH {ip} 실패: {e}"));
                        failures.push(format!("{ip} {e}"));
                        if next < servers.len() {
                            launch(servers[next]);
                            next += 1;
                            pending += 1;
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                logs.push(format!("{}ms 안에 응답이 없어 {}에도 질의", delay.as_millis(), servers[next]));
                launch(servers[next]);
                next += 1;
                pending += 1;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Err(format!("모든 DoH 서버 실패 — {}", failures.join(" / ")))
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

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

    #[test]
    fn build_query_type_sets_qtype_and_build_query_is_a() {
        let q = build_query_type(0xBEEF, "example.com", TYPE_AAAA);
        assert_eq!(&q[q.len() - 4..], &[0x00, 0x1c, 0x00, 0x01]); // QTYPE 28, QCLASS IN
        assert_eq!(build_query(0xBEEF, "example.com"), build_query_type(0xBEEF, "example.com", TYPE_A));
    }

    #[test]
    fn aaaa_records_are_read_as_ipv6_and_a_records_are_ignored() {
        let v6 = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let msg = response(4, 0, &[(1, vec![1, 2, 3, 4]), (28, v6.to_vec()), (1, vec![5, 6, 7, 8])]);
        assert_eq!(parse_records(&msg, 4, TYPE_AAAA).unwrap(), vec![IpAddr::V6("2001:db8::1".parse().unwrap())]);
        assert_eq!(
            parse_records(&msg, 4, TYPE_A).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))]
        );
    }

    #[test]
    fn aaaa_with_wrong_length_is_skipped() {
        let msg = response(6, 0, &[(28, vec![1, 2, 3, 4])]);
        assert_eq!(parse_records(&msg, 6, TYPE_AAAA).unwrap(), Vec::<IpAddr>::new());
    }

    #[test]
    fn truncated_aaaa_keeps_prefix_and_never_panics() {
        let v6 = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let msg = response(8, 0, &[(28, v6.to_vec()), (28, v6.to_vec())]);
        let full = parse_records(&msg, 8, TYPE_AAAA).unwrap();
        assert_eq!(full.len(), 2);
        for n in 0..msg.len() {
            if let Ok(list) = parse_records(&msg[..n], 8, TYPE_AAAA) {
                assert!(full.starts_with(&list), "길이 {n}의 결과가 완전한 결과의 앞부분이 아닙니다");
            }
        }
    }

    fn addr(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, n)
    }

    #[test]
    fn race_returns_at_once_when_first_server_answers_fast() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let query: Arc<ServerQuery> = Arc::new(move |_ip: Ipv4Addr, q: &[u8], _logs: &mut Vec<String>| -> Result<Vec<u8>, String> {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(q.to_vec())
        });
        let mut logs = Vec::new();
        let got = race_servers(&[addr(1), addr(2), addr(3)], query, b"query", Duration::from_secs(10), &mut logs).unwrap();
        assert_eq!(got, b"query");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "첫 서버가 답했으니 더 보내면 안 됩니다");
    }

    #[test]
    fn race_takes_second_answer_when_first_server_is_slow() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let query: Arc<ServerQuery> = Arc::new(move |ip: Ipv4Addr, _q: &[u8], _logs: &mut Vec<String>| -> Result<Vec<u8>, String> {
            c.fetch_add(1, Ordering::SeqCst);
            if ip == addr(1) {
                thread::sleep(Duration::from_millis(2000));
                Ok(b"slow".to_vec())
            } else {
                Ok(b"fast".to_vec())
            }
        });
        let mut logs = Vec::new();
        let started = Instant::now();
        let got = race_servers(&[addr(1), addr(2)], query, b"q", Duration::from_millis(20), &mut logs).unwrap();
        assert_eq!(got, b"fast");
        assert!(started.elapsed() < Duration::from_millis(1000), "{:?}", started.elapsed());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(logs.iter().any(|l| l.contains("10.0.0.2 먼저 응답")), "{logs:?}");
    }

    #[test]
    fn race_sends_next_server_at_once_when_one_fails() {
        let query: Arc<ServerQuery> = Arc::new(move |ip: Ipv4Addr, _q: &[u8], _logs: &mut Vec<String>| -> Result<Vec<u8>, String> {
            if ip == addr(1) {
                Err("거절".into())
            } else {
                Ok(b"second".to_vec())
            }
        });
        let mut logs = Vec::new();
        let started = Instant::now();
        let got = race_servers(&[addr(1), addr(2)], query, b"q", Duration::from_secs(10), &mut logs).unwrap();
        assert_eq!(got, b"second");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn race_reports_every_failure_when_all_servers_fail() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let query: Arc<ServerQuery> = Arc::new(move |ip: Ipv4Addr, _q: &[u8], _logs: &mut Vec<String>| -> Result<Vec<u8>, String> {
            c.fetch_add(1, Ordering::SeqCst);
            Err(format!("{ip} 거절"))
        });
        let mut logs = Vec::new();
        let err = race_servers(&[addr(1), addr(2), addr(3)], query, b"q", Duration::from_secs(10), &mut logs).unwrap_err();
        assert!(err.starts_with("모든 DoH 서버 실패"), "{err}");
        for n in 1..=3 {
            assert!(err.contains(&format!("{} 거절", addr(n))), "{err}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn race_with_no_servers_is_error_without_querying() {
        let query: Arc<ServerQuery> = Arc::new(|_ip: Ipv4Addr, _q: &[u8], _logs: &mut Vec<String>| -> Result<Vec<u8>, String> {
            panic!("서버가 없으면 질의하면 안 됩니다")
        });
        let mut logs = Vec::new();
        let err = race_servers(&[], query, b"q", HAPPY_DELAY, &mut logs).unwrap_err();
        assert_eq!(err, "DoH 서버가 없습니다");
    }
}
