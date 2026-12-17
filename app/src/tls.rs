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
use std::net::{Ipv4Addr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls::pki_types::ServerName;

use crate::hello::find_sni;

/// How many bytes of the host name stay in the first segment (our own choice).
pub const SNI_HEAD_BYTES: usize = 1;
/// Size of the following pieces.
pub const CHUNK: usize = 64;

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
    if !split {
        stream
            .write_all(&hello)
            .map_err(|e| format!("소켓 쓰기 실패: {e}"))?;
        logs.push(format!("ClientHello {}바이트를 한 번에 보냄", hello.len()));
        return Ok(());
    }
    match find_sni(&hello) {
        Some((at, len)) => {
            let cut = (at + SNI_HEAD_BYTES.min(len)).min(hello.len());
            let mut pieces: Vec<&[u8]> = Vec::new();
            pieces.push(&hello[..cut]);
            let mut p = cut;
            while p < hello.len() {
                let e = (p + CHUNK).min(hello.len());
                pieces.push(&hello[p..e]);
                p = e;
            }
            for (i, piece) in pieces.iter().enumerate() {
                stream
                    .write_all(piece)
                    .map_err(|e| format!("소켓 쓰기 실패: {e}"))?;
                let _ = stream.flush();
                if i + 1 < pieces.len() {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            logs.push(format!(
                "ClientHello {}바이트를 {}조각으로 나눠 보냄 — 서버 이름은 {at}번 위치, 첫 조각에서 {}바이트만 노출",
                hello.len(),
                pieces.len(),
                cut.saturating_sub(at)
            ));
        }
        None => {
            stream
                .write_all(&hello)
                .map_err(|e| format!("소켓 쓰기 실패: {e}"))?;
            logs.push("ClientHello에서 서버 이름을 찾지 못해 나누지 않음".into());
        }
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
    let addr = (ip, port);
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("연결 실패 {ip}:{port} — {e}"))?;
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

/// True when the response headers arrived and the body length is known.
fn response_complete(raw: &[u8]) -> bool {
    let Some(pos) = find_sub(raw, b"\r\n\r\n") else {
        return false;
    };
    let head = &raw[..pos];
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
    let body = &raw[pos + 4..];
    if chunked {
        body.ends_with(b"0\r\n\r\n")
    } else if let Some(len) = content_len {
        body.len() >= len
    } else {
        // No length: the server must close the connection to end the body.
        // (Connection: close is sent, so EOF ends the loop.)
        false
    }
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

/// DNS over HTTPS: POSTs the wire-format query to 1.1.1.1 and returns the answer.
pub fn doh_query(cfg: &Arc<ClientConfig>, query: &[u8], logs: &mut Vec<String>) -> Result<Vec<u8>, String> {
    let ip = Ipv4Addr::new(1, 1, 1, 1);
    let (mut conn, mut stream) = connect_tls(cfg, "1.1.1.1", ip, 443, false, logs)?;
    let mut req = Vec::new();
    req.extend_from_slice(b"POST /dns-query HTTP/1.1\r\nHost: 1.1.1.1\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: ");
    req.extend_from_slice(query.len().to_string().as_bytes());
    req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    req.extend_from_slice(query);
    let raw = http_over_tls(&mut conn, &mut stream, "1.1.1.1", &req)?;
    let Some(pos) = find_sub(&raw, b"\r\n\r\n") else {
        return Err("DoH 응답에 헤더가 없습니다".into());
    };
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        let first = head.lines().next().unwrap_or("").to_string();
        return Err(format!("DoH 서버 응답: {first}"));
    }
    Ok(raw[pos + 4..].to_vec())
}
