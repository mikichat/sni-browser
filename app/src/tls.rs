//! TLS connections made by the browser.
//!
//! The interesting part is `handshake`: the TLS ClientHello (the first message
//! of a TLS connection, which carries the server name in the clear) is written
//! to the socket in several separate pieces with `TCP_NODELAY`, so the server
//! name is split across TCP segments. The original engine
//! (UnicornHTTPS-core.dll) does the same job at the packet level by diverting
//! the packet with the WinDivert driver; here the browser splits its own
//! handshake instead.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls::pki_types::ServerName;

use crate::hello::find_sni;

/// How many bytes of the host name stay in the first segment (our own choice).
pub const SNI_HEAD_BYTES: usize = 1;
/// Size of the following pieces.
pub const CHUNK: usize = 64;

/// DoH 서버는 1.1.1.1, 1.0.0.1, 8.8.8.8 순서로 시도한다. 서버 이름을 IP로 검증하므로 인증서에 IP SAN이 있어야 한다.
const DOH_SERVERS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
];

/// rustls 0.23.48부터 `ring::default_provider`는 deprecated다(포스트 양자 키 교환을 지원하지 않는다는 이유).
/// 대체 제공자 `aws_lc_rs`는 Cargo.toml의 rustls 기능 전환이 필요해서 이번 작업 범위 밖이다. 그래서 이 함수에서만 경고를 끈다.
#[allow(deprecated)]
pub fn build_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("기본 TLS 버전")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

fn flush_tls(conn: &mut ClientConnection, stream: &mut TcpStream) -> Result<usize, String> {
    let mut out = Vec::new();
    conn.write_tls(&mut out).map_err(|e| format!("TLS 쓰기 실패: {e}"))?;
    if !out.is_empty() {
        stream
            .write_all(&out)
            .map_err(|e| format!("소켓 쓰기 실패: {e}"))?;
    }
    Ok(out.len())
}

/// 첫 레코드를 보낼 조각 구간 목록을 만든다. 네트워크를 쓰지 않는 순수 함수다.
/// `sni`가 있고 `split`이면 서버 이름 시작에서 `SNI_HEAD_BYTES`(이름보다 길면 이름 길이)만큼 첫 조각에 두고,
/// 나머지는 `CHUNK` 단위로 나눈다. 그 밖의 경우는 한 조각이다. 빈 버퍼는 빈 목록이다.
/// 한 TLS 레코드(ClientHello)를 호스트 이름 안에서 끊어 여러 TLS 레코드로 다시 쓴다.
/// `sni`는 `hello` 기준 호스트 이름의 (오프셋, 길이)다. 아직 구현 전이라 입력을 그대로 돌려준다.
#[allow(dead_code)]
pub fn fragment_hello_records(hello: &[u8], sni: Option<(usize, usize)>) -> Vec<u8> {
    let _ = sni;
    hello.to_vec()
}

pub fn split_plan(hello: &[u8], sni: Option<(usize, usize)>, split: bool) -> Vec<std::ops::Range<usize>> {
    if hello.is_empty() {
        return Vec::new();
    }
    let Some((at, len)) = sni.filter(|_| split) else {
        return vec![0..hello.len()];
    };
    let cut = at.saturating_add(SNI_HEAD_BYTES.min(len)).min(hello.len());
    let mut plan = vec![0..cut];
    let mut p = cut;
    while p < hello.len() {
        let e = (p + CHUNK).min(hello.len());
        plan.push(p..e);
        p = e;
    }
    plan
}

/// Sends the first TLS flight. With `split`, the bytes are written in pieces so
/// the host name is cut across TCP segments.
fn send_first_flight(
    conn: &mut ClientConnection,
    stream: &mut TcpStream,
    split: bool,
    logs: &mut Vec<String>,
) -> Result<(), String> {
    let mut hello = Vec::new();
    loop {
        let n = conn
            .write_tls(&mut hello)
            .map_err(|e| format!("ClientHello 생성 실패: {e}"))?;
        if n == 0 {
            break;
        }
    }
    if hello.is_empty() {
        return Ok(());
    }
    let sni = find_sni(&hello);
    let plan = split_plan(&hello, sni, split);
    for (i, piece) in plan.iter().enumerate() {
        stream
            .write_all(&hello[piece.clone()])
            .map_err(|e| format!("소켓 쓰기 실패: {e}"))?;
        let _ = stream.flush();
        if i + 1 < plan.len() {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    match (split, sni) {
        (false, _) => logs.push(format!("ClientHello {}바이트를 한 번에 보냄", hello.len())),
        (true, Some((at, _))) => logs.push(format!(
            "ClientHello {}바이트를 {}조각으로 나눠 보냄 — 서버 이름은 {at}번 위치, 첫 조각에서 {}바이트만 노출",
            hello.len(),
            plan.len(),
            plan[0].end.saturating_sub(at)
        )),
        (true, None) => logs.push("ClientHello에서 서버 이름을 찾지 못해 나누지 않음".into()),
    }
    Ok(())
}

fn finish_handshake(conn: &mut ClientConnection, stream: &mut TcpStream) -> Result<(), String> {
    for _ in 0..8 {
        if !conn.is_handshaking() {
            flush_tls(conn, stream)?;
            return Ok(());
        }
        let n = conn
            .read_tls(stream)
            .map_err(|e| format!("TLS 읽기 실패: {e}"))?;
        if n == 0 {
            return Err("서버가 연결을 닫았습니다".into());
        }
        conn.process_new_packets()
            .map_err(|e| format!("TLS 처리 실패: {e}"))?;
        flush_tls(conn, stream)?;
    }
    if conn.is_handshaking() {
        return Err("핸드셰이크가 끝나지 않았습니다".into());
    }
    Ok(())
}

/// Opens a TLS connection to `ip:port`, presenting `host` as the server name.
pub fn connect_tls(
    cfg: &Arc<ClientConfig>,
    host: &str,
    ip: Ipv4Addr,
    port: u16,
    split: bool,
    logs: &mut Vec<String>,
) -> Result<(ClientConnection, TcpStream), String> {
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| format!("연결 실패 {ip}:{port} — {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("호스트 이름 오류: {e}"))?;
    let mut conn = ClientConnection::new(cfg.clone(), name).map_err(|e| format!("TLS 준비 실패: {e}"))?;
    logs.push(format!("{}:{} 로 TCP 연결, 서버 이름 {host}", ip, port));
    send_first_flight(&mut conn, &mut stream, split, logs)?;
    finish_handshake(&mut conn, &mut stream)?;
    logs.push("TLS 핸드셰이크 완료".into());
    Ok((conn, stream))
}

/// Sends one HTTP/1.1 request over an established TLS connection and reads the
/// whole response (headers and body).
pub fn http_over_tls(
    conn: &mut ClientConnection,
    stream: &mut TcpStream,
    host: &str,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let mut req = Vec::new();
    req.extend_from_slice(request);
    conn.writer()
        .write_all(&req)
        .map_err(|e| format!("요청 쓰기 실패: {e}"))?;
    flush_tls(conn, stream)?;
    let mut raw = Vec::new();
    loop {
        let n = match conn.read_tls(stream) {
            Ok(n) => n,
            Err(e) => {
                if raw.is_empty() {
                    return Err(format!("응답 읽기 실패: {e}"));
                }
                break;
            }
        };
        if n == 0 {
            break;
        }
        if let Err(e) = conn.process_new_packets() {
            if raw.is_empty() {
                return Err(format!("응답 처리 실패: {e}"));
            }
            break;
        }
        let mut plain = Vec::new();
        let _ = conn.reader().read_to_end(&mut plain);
        raw.extend_from_slice(&plain);
        if raw.len() > 8 * 1024 * 1024 {
            break;
        }
        let _ = host;
        if response_complete(&raw) {
            break;
        }
    }
    Ok(raw)
}

/// True when the response headers arrived and the body is complete: by the
/// chunked terminator, or by Content-Length.
fn response_complete(raw: &[u8]) -> bool {
    let Some(pos) = find_sub(raw, b"\r\n\r\n") else {
        return false;
    };
    let (content_len, chunked) = framing(&raw[..pos]);
    let body = &raw[pos + 4..];
    if chunked {
        walk_chunks(body, |_| {}).is_some()
    } else if let Some(len) = content_len {
        body.len() >= len
    } else {
        // No length: the server must close the connection to end the body.
        // (Connection: close is sent, so EOF ends the loop.)
        false
    }
}

/// 응답 헤더에서 Content-Length 값과 chunked 여부를 찾는다. 헤더 이름은 대소문자를 가리지 않는다.
fn framing(head: &[u8]) -> (Option<usize>, bool) {
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    for line in head.split(|&b| b == b'\n') {
        let line = trim_cr(line);
        if let Some(rest) = starts_with_ci(line, b"content-length:") {
            let s = String::from_utf8_lossy(rest).trim().to_string();
            content_len = s.parse::<usize>().ok();
        } else if starts_with_ci(line, b"transfer-encoding:").is_some() {
            let s = String::from_utf8_lossy(line).to_ascii_lowercase();
            if s.contains("chunked") {
                chunked = true;
            }
        }
    }
    (content_len, chunked)
}

/// chunked 본문을 한 청크씩 읽어 데이터를 `sink`에 넘긴다.
/// 0 길이 청크와 그 뒤 빈 줄까지 와야 Some이다. 덜 왔거나 형식이 잘못되었으면 None이다.
fn walk_chunks(body: &[u8], mut sink: impl FnMut(&[u8])) -> Option<()> {
    let mut p = 0;
    loop {
        let (size, line_len) = chunk_size_line(&body[p..])?;
        p += line_len;
        if size == 0 {
            // 트레일러 헤더 줄이 있을 수 있다. 빈 줄이 와야 끝이다.
            loop {
                let eol = find_sub(&body[p..], b"\r\n")?;
                p += eol + 2;
                if eol == 0 {
                    return Some(());
                }
            }
        }
        let end = p.checked_add(size)?;
        if !body.get(end..)?.starts_with(b"\r\n") {
            return None;
        }
        sink(&body[p..end]);
        p = end + 2;
    }
}

/// 청크 전송 인코딩 본문을 풀어 데이터만 돌려준다.
/// 끝나지 않은 마지막 청크는 받은 만큼만 붙이고, 첫 청크 줄을 읽지 못하면 본문을 그대로 돌려준다.
/// 응답 헤더에 chunked가 있는지는 호출하는 쪽이 먼저 확인해야 한다.
/// `walk_chunks`와 달리 깨진 본문에서도 값을 돌려주는 느슨한 버전이다. main.rs의 `dechunk`를 대체할 함수다.
#[allow(dead_code)] // 다음 라운드에 main.rs 중복을 이 함수로 바꾸기 전까지는 테스트에서만 쓴다.
pub fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < body.len() {
        let Some((size, line_len)) = chunk_size_line(&body[p..]) else {
            return if p == 0 { body.to_vec() } else { out };
        };
        p += line_len;
        if size == 0 {
            break;
        }
        let end = p.saturating_add(size);
        if end > body.len() {
            out.extend_from_slice(&body[p..]);
            break;
        }
        out.extend_from_slice(&body[p..end]);
        p = end + 2;
    }
    out
}

/// 청크 크기 줄(`16진수[;확장]\r\n`)을 읽는다. (크기, CRLF를 포함한 줄 길이)를 돌려준다.
fn chunk_size_line(data: &[u8]) -> Option<(usize, usize)> {
    let eol = find_sub(data, b"\r\n")?;
    let line = std::str::from_utf8(&data[..eol]).ok()?;
    let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
    Some((size, eol + 2))
}

fn trim_cr(b: &[u8]) -> &[u8] {
    if b.ends_with(b"\r") {
        &b[..b.len() - 1]
    } else {
        b
    }
}

fn starts_with_ci<'a>(hay: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if hay.len() >= prefix.len() && hay[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&hay[prefix.len()..])
    } else {
        None
    }
}

pub fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Plain (unencrypted) HTTP fetch, used for http:// addresses.
pub fn http_plain(ip: Ipv4Addr, port: u16, request: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect((ip, port)).map_err(|e| format!("연결 실패 {ip}:{port} — {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    stream
        .write_all(request)
        .map_err(|e| format!("요청 쓰기 실패: {e}"))?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    Ok(raw)
}

/// DNS over HTTPS: POSTs the wire-format query to DOH_SERVERS in order and
/// returns the first answer. Every failed server is logged.
pub fn doh_query(cfg: &Arc<ClientConfig>, query: &[u8], logs: &mut Vec<String>) -> Result<Vec<u8>, String> {
    let mut failures = Vec::new();
    for ip in DOH_SERVERS {
        match doh_query_at(cfg, ip, query, logs) {
            Ok(answer) => {
                logs.push(format!("DoH {ip} 응답: {}바이트", answer.len()));
                return Ok(answer);
            }
            Err(e) => {
                logs.push(format!("DoH {ip} 실패: {e}"));
                failures.push(format!("{ip} {e}"));
            }
        }
    }
    Err(format!("모든 DoH 서버 실패 — {}", failures.join(" / ")))
}

/// DoH 연결 풀의 최대 크기. 쉬고 있는 연결을 이만큼만 둔다.
const DOH_POOL_MAX: usize = 4;

/// 재사용할 수 있는 DoH 연결 하나와 그 서버 주소.
struct DohConn {
    ip: Ipv4Addr,
    conn: ClientConnection,
    stream: TcpStream,
}

/// 쉬고 있는 DoH 연결들. 꺼낸 연결은 풀에 없는 동안 한 요청만 쓴다.
static DOH_POOL: Mutex<Vec<DohConn>> = Mutex::new(Vec::new());

/// 지금까지 새로 맺은 DoH TLS 연결 수. 재사용 실측 테스트가 읽는다.
static DOH_NEW_CONNS: AtomicUsize = AtomicUsize::new(0);

/// 네트워크를 쓰는 테스트끼리 DoH 풀과 계측 카운터를 함께 쓰므로, 이 잠금을 잡고 직렬로 돌린다.
#[cfg(test)]
pub(crate) static DOH_TEST_LOCK: Mutex<()> = Mutex::new(());

/// 풀에서 `ip`로 가는 연결 하나를 꺼낸다.
fn pool_take(ip: Ipv4Addr) -> Option<DohConn> {
    let mut pool = DOH_POOL.lock().unwrap_or_else(|e| e.into_inner());
    let i = pool.iter().position(|c| c.ip == ip)?;
    Some(pool.swap_remove(i))
}

/// 재사용할 수 있는 연결을 풀에 돌려준다. 풀이 찼으면 버려서 소켓을 닫는다.
fn pool_put(c: DohConn) {
    let mut pool = DOH_POOL.lock().unwrap_or_else(|e| e.into_inner());
    if pool.len() < DOH_POOL_MAX {
        pool.push(c);
    }
}

/// HTTP/1.1 keep-alive 요청 바이트를 만든다.
fn doh_request(host: &str, query: &[u8]) -> Vec<u8> {
    let mut req = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        query.len()
    )
    .into_bytes();
    req.extend_from_slice(query);
    req
}

/// 응답이 온전히 끝났고 연결을 다음 요청에 써도 되는지 본다.
/// HTTP/1.1이고, `Connection: close`가 없고, 길이가 Content-Length 또는 chunked로 정해져 있어야 한다.
fn keep_alive_ok(raw: &[u8]) -> bool {
    let Some(pos) = find_sub(raw, b"\r\n\r\n") else {
        return false;
    };
    let head = &raw[..pos];
    if !head.starts_with(b"HTTP/1.1 ") || !response_complete(raw) {
        return false;
    }
    let closes = head.split(|&b| b == b'\n').any(|line| {
        let l = String::from_utf8_lossy(trim_cr(line)).to_ascii_lowercase();
        l.starts_with("connection:") && l.contains("close")
    });
    let (content_len, chunked) = framing(head);
    !closes && (chunked || content_len == Some(raw.len() - pos - 4))
}

/// 연결 하나로 DoH 요청을 보내고 응답 전체를 받는다. 응답이 비었으면(서버가 닫은 유휴 연결) 실패다.
/// 두 번째 값은 연결을 풀에 돌려줘도 되는지다.
fn doh_exchange(conn: &mut ClientConnection, stream: &mut TcpStream, host: &str, req: &[u8]) -> Result<(Vec<u8>, bool), String> {
    let raw = http_over_tls(conn, stream, host, req)?;
    if raw.is_empty() {
        return Err("서버가 응답 없이 연결을 닫았습니다".into());
    }
    let reusable = keep_alive_ok(&raw);
    Ok((raw, reusable))
}

/// One DoH request to a single server. The connection is not split.
/// 풀의 연결을 먼저 쓰고, 실패하면 새 연결로 한 번 다시 한다. 그래도 실패하면 Err다. 다음 서버로 넘기는 일은 호출하는 쪽이 한다.
fn doh_query_at(cfg: &Arc<ClientConfig>, ip: Ipv4Addr, query: &[u8], logs: &mut Vec<String>) -> Result<Vec<u8>, String> {
    let host = ip.to_string();
    let req = doh_request(&host, query);
    if let Some(mut pooled) = pool_take(ip) {
        let started = Instant::now();
        match doh_exchange(&mut pooled.conn, &mut pooled.stream, &host, &req) {
            Ok((raw, reusable)) => {
                logs.push(format!("DoH {ip} 질의 {}ms, 연결 재사용", started.elapsed().as_millis()));
                if reusable {
                    pool_put(pooled);
                }
                return doh_body(&raw);
            }
            Err(e) => logs.push(format!("DoH {ip} 재사용 연결 실패({e}), 새 연결로 재시도")),
        }
    }
    let started = Instant::now();
    let (mut conn, mut stream) = connect_tls(cfg, &host, ip, 443, false, logs)?;
    DOH_NEW_CONNS.fetch_add(1, Ordering::Relaxed);
    let (raw, reusable) = doh_exchange(&mut conn, &mut stream, &host, &req)?;
    logs.push(format!("DoH {ip} 질의 {}ms, 새 연결", started.elapsed().as_millis()));
    if reusable {
        pool_put(DohConn { ip, conn, stream });
    }
    doh_body(&raw)
}

/// DoH 응답 전체에서 DNS 메시지(본문)만 꺼낸다. 200이 아니거나 본문이 덜 왔으면 Err다.
fn doh_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let Some(pos) = find_sub(raw, b"\r\n\r\n") else {
        return Err("DoH 응답에 헤더가 없습니다".into());
    };
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        let first = head.lines().next().unwrap_or("").to_string();
        return Err(format!("DoH 서버 응답: {first}"));
    }
    let body = &raw[pos + 4..];
    let (content_len, chunked) = framing(&raw[..pos]);
    if chunked {
        let mut out = Vec::new();
        walk_chunks(body, |data| out.extend_from_slice(data))
            .ok_or_else(|| "DoH chunked 본문이 끝나지 않았거나 잘못되었습니다".to_string())?;
        return Ok(out);
    }
    match content_len {
        Some(n) if body.len() < n => Err(format!(
            "DoH 본문이 Content-Length {n}보다 짧습니다 ({}바이트)",
            body.len()
        )),
        Some(n) => Ok(body[..n].to_vec()),
        None => Ok(body.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doh;

    fn resp(head: &str, body: &[u8]) -> Vec<u8> {
        let mut v = head.as_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn split_plan_cuts_one_byte_into_sni_then_chunks() {
        let hello: Vec<u8> = (0..200).map(|i| i as u8).collect();
        let plan = split_plan(&hello, Some((100, 15)), true);
        assert_eq!(plan, vec![0..101, 101..165, 165..200]);
    }

    #[test]
    fn split_plan_is_one_piece_without_split_or_sni() {
        let hello = vec![0u8; 50];
        assert_eq!(split_plan(&hello, Some((10, 5)), false), vec![0..50]);
        assert_eq!(split_plan(&hello, None, true), vec![0..50]);
        assert!(split_plan(&[], None, true).is_empty());
    }

    #[test]
    fn split_plan_covers_buffer_in_order_without_gaps() {
        for len in [1usize, 2, 63, 64, 65, 300] {
            let hello = vec![0u8; len];
            let plan = split_plan(&hello, Some((0, 1)), true);
            let mut next = 0;
            for r in &plan {
                assert_eq!(r.start, next, "길이 {len}");
                next = r.end;
            }
            assert_eq!(next, len, "길이 {len}");
        }
    }

    #[test]
    fn response_complete_by_content_length() {
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        assert!(!response_complete(&resp(head, b"abcd")));
        assert!(response_complete(&resp(head, b"abcde")));
        assert!(response_complete(&resp(head, b"abcdeXYZ")));
        assert!(!response_complete(&resp("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n", b"abcde")));
    }

    #[test]
    fn response_complete_by_chunked_terminator() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(!response_complete(&resp(head, b"4\r\nWiki\r\n")));
        assert!(!response_complete(&resp(head, b"4\r\nWiki\r\n0\r\n")));
        assert!(response_complete(&resp(head, b"4\r\nWiki\r\n0\r\n\r\n")));
        assert!(response_complete(&resp(head, b"4\r\nWiki\r\n0\r\nX-Trailer: 1\r\n\r\n")));
        assert!(!response_complete(&resp(head, b"4\r\nWiki\r\n0\r\nX-Trailer: 1\r\n")));
    }

    #[test]
    fn chunk_data_that_looks_like_terminator_is_not_complete() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        // 데이터 안의 "0\r\n\r\n"을 끝으로 오인하면 안 된다.
        assert!(!response_complete(&resp(head, b"5\r\n0\r\n\r\n")));
        assert!(response_complete(&resp(head, b"5\r\n0\r\n\r\n\r\n0\r\n\r\n")));
    }

    #[test]
    fn response_complete_headers_are_case_insensitive() {
        assert!(response_complete(&resp("HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\n", b"abc")));
        assert!(response_complete(&resp("HTTP/1.1 200 OK\r\nCONTENT-LENGTH:3\r\n\r\n", b"abc")));
        assert!(response_complete(&resp("HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: CHUNKED\r\n\r\n", b"0\r\n\r\n")));
        assert!(response_complete(&resp("HTTP/1.1 200 OK\r\nTransfer-encoding: Chunked\r\n\r\n", b"0\r\n\r\n")));
    }

    #[test]
    fn response_without_length_waits_for_close() {
        assert!(!response_complete(&resp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", b"anything")));
    }

    #[test]
    fn walk_chunks_decodes_and_rejects_bad_input() {
        let mut out = Vec::new();
        walk_chunks(b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n", |d| out.extend_from_slice(d)).unwrap();
        assert_eq!(out, b"Wikipedia");
        assert!(walk_chunks(b"zz\r\nabc\r\n0\r\n\r\n", |_| {}).is_none());
        assert!(walk_chunks(b"ffffffffffffffff\r\nabc", |_| {}).is_none());
        assert!(walk_chunks(b"", |_| {}).is_none());
    }

    #[test]
    fn dechunk_joins_chunks_and_skips_extensions() {
        assert_eq!(dechunk(b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"), b"hello world");
    }

    #[test]
    fn dechunk_stops_at_zero_chunk_and_ignores_trailer() {
        assert_eq!(dechunk(b"3\r\nabc\r\n0\r\nX-Trailer: 1\r\n\r\ntail"), b"abc");
    }

    #[test]
    fn dechunk_keeps_received_part_of_unfinished_chunk() {
        assert_eq!(dechunk(b"3\r\nabc\r\n5\r\nde"), b"abcde");
    }

    #[test]
    fn dechunk_keeps_data_so_far_when_later_size_line_is_broken() {
        assert_eq!(dechunk(b"3\r\nabc\r\nzz\r\nxyz"), b"abc");
    }

    #[test]
    fn dechunk_keeps_body_when_first_line_is_not_hex() {
        let body = b"<html>not framed</html>";
        assert_eq!(dechunk(body), body.to_vec());
    }

    #[test]
    fn dechunk_huge_size_does_not_overflow() {
        assert_eq!(dechunk(b"ffffffffffffffff\r\nabc"), b"abc");
    }

    #[test]
    fn dechunk_empty_body_is_empty() {
        assert!(dechunk(b"").is_empty());
    }

    #[test]
    fn doh_body_uses_content_length_only() {
        let raw = resp("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", b"abcTRAIL");
        assert_eq!(doh_body(&raw).unwrap(), b"abc");
    }

    #[test]
    fn doh_body_decodes_chunked() {
        let raw = resp("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"3\r\nabc\r\n0\r\n\r\n");
        assert_eq!(doh_body(&raw).unwrap(), b"abc");
    }

    #[test]
    fn doh_body_without_length_takes_rest() {
        let raw = resp("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", b"xyz");
        assert_eq!(doh_body(&raw).unwrap(), b"xyz");
    }

    #[test]
    fn doh_body_errors() {
        let short = resp("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", b"abc");
        assert!(doh_body(&short).unwrap_err().contains("짧습니다"));
        let unfinished = resp("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"3\r\nabc\r\n");
        assert!(doh_body(&unfinished).is_err());
        let bad_status = resp("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", b"");
        assert_eq!(doh_body(&bad_status).unwrap_err(), "DoH 서버 응답: HTTP/1.1 403 Forbidden");
        assert!(doh_body(b"HTTP/1.1 200 OK").is_err());
    }

    #[test]
    fn doh_request_asks_for_keep_alive() {
        let req = doh_request("1.1.1.1", b"abc");
        let text = String::from_utf8_lossy(&req);
        assert!(text.contains("Connection: keep-alive\r\n"), "{text}");
        assert!(text.contains("Content-Length: 3\r\n"), "{text}");
        assert!(req.ends_with(b"abc"));
    }

    #[test]
    fn keep_alive_needs_exact_length_and_no_close() {
        let ok = resp("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", b"abc");
        assert!(keep_alive_ok(&ok));
        let chunked = resp("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"3\r\nabc\r\n0\r\n\r\n");
        assert!(keep_alive_ok(&chunked));
        let closes = resp("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n", b"abc");
        assert!(!keep_alive_ok(&closes));
        let no_length = resp("HTTP/1.1 200 OK\r\n\r\n", b"abc");
        assert!(!keep_alive_ok(&no_length));
        let http10 = resp("HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\n", b"abc");
        assert!(!keep_alive_ok(&http10));
        let incomplete = resp("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", b"abc");
        assert!(!keep_alive_ok(&incomplete));
    }

    /// 실제 네트워크로 DoH 서버 각각에 질의한다. 기본 실행에서는 건너뛴다(`cargo test -- --ignored`).
    #[test]
    #[ignore]
    fn doh_servers_answer_over_network() {
        let _guard = DOH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = build_config();
        for ip in DOH_SERVERS {
            let q = doh::build_query(0x1234, "www.youtube.com");
            let mut logs = Vec::new();
            let answer = doh_query_at(&cfg, ip, &q, &mut logs)
                .unwrap_or_else(|e| panic!("{ip}: {e}\n{logs:?}"));
            let addrs = doh::parse_answers(&answer, 0x1234).unwrap();
            assert!(!addrs.is_empty(), "{ip}: A 레코드가 없습니다");
        }
    }

    /// 서로 다른 호스트 10개를 연속 질의할 때 DoH TLS 연결이 1개만 맺어지는지 본다. 총 소요 시간도 출력한다.
    /// 실행: `cargo test doh_reuses_one_connection -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn doh_reuses_one_connection_for_ten_hosts() {
        let _guard = DOH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = build_config();
        DOH_POOL.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let hosts = [
            "www.youtube.com",
            "i.ytimg.com",
            "s.ytimg.com",
            "yt3.ggpht.com",
            "fonts.gstatic.com",
            "www.gstatic.com",
            "accounts.google.com",
            "play.google.com",
            "www.google.com",
            "apis.google.com",
        ];
        let before = DOH_NEW_CONNS.load(Ordering::Relaxed);
        let started = Instant::now();
        for host in hosts {
            let q = doh::build_query(0x4321, host);
            let mut logs = Vec::new();
            let answer = doh_query(&cfg, &q, &mut logs).unwrap_or_else(|e| panic!("{host}: {e}\n{logs:?}"));
            let addrs = doh::parse_answers(&answer, 0x4321).unwrap_or_else(|e| panic!("{host}: {e}"));
            assert!(!addrs.is_empty(), "{host}: A 레코드가 없습니다");
            println!("{host}: {logs:?}");
        }
        let total = started.elapsed();
        let new_conns = DOH_NEW_CONNS.load(Ordering::Relaxed) - before;
        println!("10개 질의 총 {}ms, 새 TLS 연결 {new_conns}개", total.as_millis());
        assert_eq!(new_conns, 1, "연결 재사용이 깨졌습니다");
    }
}
