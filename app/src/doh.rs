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

/// Pulls the IPv4 addresses out of a DNS response.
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
    for _ in 0..an {
        p = skip_name(buf, p)?;
        if p + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let rdlen = u16::from_be_bytes([buf[p + 8], buf[p + 9]]) as usize;
        p += 10;
        if p + rdlen > buf.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(buf[p], buf[p + 1], buf[p + 2], buf[p + 3]));
        }
        p += rdlen;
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
