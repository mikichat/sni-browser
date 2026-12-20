// VPN Gate OpenVPN TCP 서버에 차례로 접속해 터널 IP와 PUSH_REPLY를 보고, 터널 안으로 DNS 질의를 보내 응답을 확인한다.
//
// 사용법: ovpn_probe <list.csv 경로> [개수]
//   list.csv와 같은 폴더의 ranking.csv에서 protocol=tcp, success=3인 행을 순위대로 고르고, list.csv의 마지막 컬럼(base64) OpenVPN 설정으로 접속한다.
//   터널 안 DNS 질의는 1.1.1.1:53에 example.com A를 보낸다. 응답이 오면 DNS 결과가 OK다.

#[allow(dead_code)]
#[path = "../src/ovpn/mod.rs"]
mod ovpn;

use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use ovpn::session::{OvpnLink, Session};

/// TCP 연결 제한 시간.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// 하드 리셋부터 PUSH_REPLY까지 전체 제한 시간.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
/// 터널 안 DNS 응답을 기다리는 시간.
const DNS_TIMEOUT: Duration = Duration::from_secs(8);
/// DNS 질의를 한 번 다시 보내는 시점.
const DNS_RESEND_AFTER: Duration = Duration::from_secs(3);
/// 터널 안 DNS 서버.
const DNS_SERVER: [u8; 4] = [1, 1, 1, 1];
/// 로컬 UDP 출발 포트.
const DNS_SRC_PORT: u16 = 50053;

/// ranking.csv 한 행.
struct Rank {
    rank: u32,
    host: String,
    ip: String,
    port: u16,
    protocol: String,
    success: u32,
}

/// 서버 한 곳의 프로브 결과.
struct Outcome {
    rank: u32,
    remote: String,
    tcp_ms: Option<u128>,
    hs_ms: Option<u128>,
    tunnel: Option<String>,
    mask: Option<String>,
    dns: Result<Vec<String>, String>,
    note: String,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(list_arg) = args.get(1) else {
        eprintln!("사용법: ovpn_probe <list.csv 경로> [개수]");
        std::process::exit(2);
    };
    let count: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);
    let list_path = PathBuf::from(list_arg);
    let configs = match load_configs(&list_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("list.csv 읽기 실패: {e}");
            std::process::exit(1);
        }
    };
    let ranking = match load_ranking(&list_path.with_file_name("ranking.csv")) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ranking.csv 읽기 실패: {e}");
            std::process::exit(1);
        }
    };
    let picked: Vec<&Rank> = ranking
        .iter()
        .filter(|r| r.protocol == "tcp" && r.success == 3)
        .take(count)
        .collect();
    println!("대상 {}곳(ranking.csv의 tcp·success=3 상위, 설정 {}개 로드)", picked.len(), configs.len());

    let mut outcomes = Vec::new();
    for row in picked {
        println!("--- 순위 {} {} ({}:{})", row.rank, row.host, row.ip, row.port);
        let o = probe_one(row, configs.get(&row.ip));
        match &o.dns {
            Ok(answers) => println!("  DNS 응답 A: {}", answers.join(", ")),
            Err(e) => println!("  DNS 실패: {e}"),
        }
        outcomes.push(o);
    }

    println!();
    println!("| 순위 | 서버 | 연결 ms | 핸드셰이크 ms | 터널 IP | 마스크 | DNS | 비고 |");
    println!("|---|---|---|---|---|---|---|---|");
    for o in &outcomes {
        let dns = match &o.dns {
            Ok(a) if !a.is_empty() => format!("OK {}", a.join(",")),
            Ok(_) => "응답 없음".to_string(),
            Err(_) => "실패".to_string(),
        };
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            o.rank,
            o.remote,
            fmt_ms(o.tcp_ms),
            fmt_ms(o.hs_ms),
            o.tunnel.as_deref().unwrap_or("-"),
            o.mask.as_deref().unwrap_or("-"),
            dns,
            o.note.replace('|', "/")
        );
    }
    let handshakes = outcomes.iter().filter(|o| o.hs_ms.is_some()).count();
    let dns_ok = outcomes.iter().filter(|o| matches!(&o.dns, Ok(a) if !a.is_empty())).count();
    println!("핸드셰이크 성공 {}/{}, 터널 안 DNS 응답 {}/{}", handshakes, outcomes.len(), dns_ok, outcomes.len());
}

fn fmt_ms(ms: Option<u128>) -> String {
    ms.map_or("-".to_string(), |v| v.to_string())
}

/// list.csv에서 IP → 디코드한 OpenVPN 설정 텍스트를 모은다. 헤더(`#`)와 `*` 줄은 건너뛴다.
fn load_configs(path: &Path) -> Result<HashMap<String, String>, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') || line.starts_with('*') {
            continue;
        }
        let Some(ip) = line.split(',').nth(1) else {
            continue;
        };
        let Some((_, b64)) = line.rsplit_once(',') else {
            continue;
        };
        if b64.is_empty() {
            continue;
        }
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64.trim().as_bytes())
            .map_err(|e| format!("{ip} 설정 base64 해독 실패: {e}"))?;
        map.insert(ip.to_string(), String::from_utf8_lossy(&raw).into_owned());
    }
    Ok(map)
}

/// ranking.csv를 읽는다. 헤더 줄은 숫자 순위가 없으므로 건너뛴다.
fn load_ranking(path: &Path) -> Result<Vec<Rank>, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() < 9 {
            continue;
        }
        let Ok(rank) = cols[0].parse::<u32>() else {
            continue;
        };
        out.push(Rank {
            rank,
            host: cols[1].to_string(),
            ip: cols[2].to_string(),
            port: cols[4].parse().unwrap_or(0),
            protocol: cols[5].to_string(),
            success: cols[6].parse().unwrap_or(0),
        });
    }
    Ok(out)
}

/// 블록 태그(`<ca>...</ca>`)의 안쪽 텍스트를 꺼낸다.
fn inline_block(text: &str, tag: &str) -> Result<String, String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open).ok_or_else(|| format!("<{tag}> 블록이 없습니다"))? + open.len();
    let end = text[start..].find(&close).ok_or_else(|| format!("</{tag}> 블록이 없습니다"))? + start;
    Ok(text[start..end].trim().to_string())
}

/// VPN Gate OpenVPN 설정에서 접속 정보를 뽑는다. TCP가 아니거나 이번 범위 밖의 옵션이면 오류다.
fn parse_config(text: &str) -> Result<OvpnLink, String> {
    let mut remote: Option<SocketAddr> = None;
    let mut proto_ok = false;
    let mut cipher = "AES-128-CBC".to_string();
    let mut auth = "SHA1".to_string();
    for line in text.lines().map(str::trim) {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("remote") => {
                let (Some(ip), Some(port)) = (it.next(), it.next()) else {
                    return Err(format!("remote 줄이 잘렸습니다: {line}"));
                };
                remote = Some(format!("{ip}:{port}").parse().map_err(|e| format!("remote 주소 해석 실패: {e}"))?);
            }
            Some("proto") => match it.next() {
                Some("tcp") | Some("tcp-client") => proto_ok = true,
                other => return Err(format!("TCP가 아닌 proto입니다: {}", other.unwrap_or("(없음)"))),
            },
            Some("cipher") => cipher = it.next().unwrap_or(&cipher).to_string(),
            Some("auth") => auth = it.next().unwrap_or(&auth).to_string(),
            Some(opt @ ("tls-auth" | "tls-crypt" | "auth-user-pass" | "comp-lzo")) => {
                return Err(format!("이번 범위에서 지원하지 않는 옵션입니다: {opt}"));
            }
            _ => {}
        }
    }
    let remote = remote.ok_or_else(|| "remote 줄이 없습니다".to_string())?;
    if !proto_ok {
        return Err("proto 줄이 없습니다".to_string());
    }
    let mut link = OvpnLink::new(remote);
    link.ca_pem = inline_block(text, "ca")?;
    link.cert_pem = inline_block(text, "cert")?;
    link.key_pem = inline_block(text, "key")?;
    link.cipher = cipher;
    link.auth = auth;
    Ok(link)
}

fn probe_one(row: &Rank, cfg: Option<&String>) -> Outcome {
    let mut o = Outcome {
        rank: row.rank,
        remote: format!("{}:{}", row.ip, row.port),
        tcp_ms: None,
        hs_ms: None,
        tunnel: None,
        mask: None,
        dns: Err("실행 안 함".to_string()),
        note: String::new(),
    };
    let Some(text) = cfg else {
        o.note = "list.csv에 설정이 없습니다".to_string();
        return o;
    };
    let link = match parse_config(text) {
        Ok(l) => l,
        Err(e) => {
            o.note = e;
            return o;
        }
    };
    o.remote = link.remote.to_string();

    let t0 = Instant::now();
    let tcp = match TcpStream::connect_timeout(&link.remote, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            o.note = format!("TCP 연결 실패: {e}");
            return o;
        }
    };
    o.tcp_ms = Some(t0.elapsed().as_millis());

    let t1 = Instant::now();
    let mut session = match Session::connect(&link, tcp, HANDSHAKE_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            o.note = e;
            return o;
        }
    };
    o.hs_ms = Some(t1.elapsed().as_millis());

    let Some(push) = session.push_reply().cloned() else {
        o.note = "PUSH_REPLY 없음".to_string();
        return o;
    };
    println!("  PUSH_REPLY: {}", push.raw);
    o.tunnel = push.tunnel_ip().map(str::to_string);
    o.mask = push.tunnel_mask().map(str::to_string);
    let Some(tunnel_ip) = push.tunnel_ip().and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
        o.note = "PUSH_REPLY에 IPv4 ifconfig가 없습니다(ARP·DHCP 필요 여부 확인 필요)".to_string();
        return o;
    };
    o.dns = dns_probe(&mut session, tunnel_ip.octets());
    o.note = format!(
        "복호화 실패 {}건{}",
        session.data_decrypt_errors(),
        session.last_data_error().map_or(String::new(), |e| format!(", 마지막 데이터 오류: {e}"))
    );
    o
}

/// 터널 안 주소 tunnel_ip에서 1.1.1.1:53으로 example.com A 질의를 보내고 응답을 기다린다.
fn dns_probe(session: &mut Session, tunnel_ip: [u8; 4]) -> Result<Vec<String>, String> {
    let id: u16 = 0x5a5a;
    let query = dns_query_a("example.com", id);
    let pkt = udp_ipv4(tunnel_ip, DNS_SERVER, DNS_SRC_PORT, 53, &query);
    session.send_ip(&pkt)?;
    let start = Instant::now();
    let deadline = start + DNS_TIMEOUT;
    let mut resent = false;
    let mut seen = 0usize;
    while Instant::now() < deadline {
        if !resent && start.elapsed() >= DNS_RESEND_AFTER {
            session.send_ip(&pkt)?;
            resent = true;
        }
        let Some(ip_pkt) = session.recv_ip(Duration::from_millis(200)) else {
            if let Some(e) = session.last_error() {
                return Err(format!("연결 끊김: {e}"));
            }
            continue;
        };
        seen += 1;
        if let Some(payload) = match_udp_reply(&ip_pkt, DNS_SRC_PORT) {
            return parse_dns_a(payload, id);
        }
    }
    Err(format!(
        "DNS 응답 없음({}초, 받은 IP 패킷 {seen}개, 복호화 실패 {}건)",
        DNS_TIMEOUT.as_secs(),
        session.data_decrypt_errors()
    ))
}

/// IPv4 헤더 체크섬.
fn ip_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for ch in hdr.chunks(2) {
        let hi = ch[0] as u32;
        let lo = ch.get(1).copied().unwrap_or(0) as u32;
        sum += (hi << 8) | lo;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 + UDP 패킷을 손으로 만든다. UDP 체크섬은 0(IPv4에서 선택 사항)으로 둔다.
fn udp_ipv4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0x00]);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&[0x12, 0x34, 0x40, 0x00]);
    p.extend_from_slice(&[64, 17, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    let csum = ip_checksum(&p[..20]);
    p[10..12].copy_from_slice(&csum.to_be_bytes());
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

/// DNS 질의 메시지(재귀 요청, A 레코드, IN 클래스).
fn dns_query_a(name: &str, id: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]);
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]);
    q
}

/// 받은 IPv4 패킷이 1.1.1.1:53 → 우리 포트 UDP 응답이면 UDP 페이로드를 돌려준다.
fn match_udp_reply(p: &[u8], dport: u16) -> Option<&[u8]> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = (p[0] & 0x0f) as usize * 4;
    if p[9] != 17 || p.len() < ihl + 8 || p[12..16] != DNS_SERVER {
        return None;
    }
    let sport = u16::from_be_bytes([p[ihl], p[ihl + 1]]);
    let got_dport = u16::from_be_bytes([p[ihl + 2], p[ihl + 3]]);
    if sport != 53 || got_dport != dport {
        return None;
    }
    Some(&p[ihl + 8..])
}

/// 이름 하나를 건너뛴 다음 위치를 돌려준다(압축 포인터 포함).
fn skip_name(msg: &[u8], mut pos: usize) -> Result<usize, String> {
    loop {
        let len = *msg.get(pos).ok_or("DNS 이름이 잘렸습니다")?;
        if len & 0xc0 == 0xc0 {
            return Ok(pos + 2);
        }
        if len == 0 {
            return Ok(pos + 1);
        }
        pos += 1 + len as usize;
    }
}

/// DNS 응답에서 A 레코드 주소를 꺼낸다. 오류 응답 코드면 Err다.
fn parse_dns_a(msg: &[u8], id: u16) -> Result<Vec<String>, String> {
    if msg.len() < 12 {
        return Err("DNS 응답이 짧습니다".to_string());
    }
    if u16::from_be_bytes([msg[0], msg[1]]) != id {
        return Err("DNS ID가 맞지 않습니다".to_string());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS 응답 비트가 없습니다".to_string());
    }
    let rcode = flags & 0x0f;
    if rcode != 0 {
        return Err(format!("DNS 응답 코드 {rcode}"));
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(msg, pos)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(msg, pos)?;
        if pos + 10 > msg.len() {
            return Err("DNS 응답 레코드가 잘렸습니다".to_string());
        }
        let typ = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            return Err("DNS 응답 데이터가 잘렸습니다".to_string());
        }
        if typ == 1 && rdlen == 4 {
            out.push(format!("{}.{}.{}.{}", msg[pos], msg[pos + 1], msg[pos + 2], msg[pos + 3]));
        }
        pos += rdlen;
    }
    Ok(out)
}
