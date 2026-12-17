//! 로컬 HTTP 프록시. CONNECT는 첫 TLS 레코드(ClientHello)를 SNI 근처에서 나눠 보내고, 평문 HTTP는 absolute-form을 origin-form으로 바꿔 중계한다.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::ClientConfig;

use crate::dns::{self, Source};
use crate::hello::find_sni;
use crate::tls::{find_sub, CHUNK, SNI_HEAD_BYTES};

/// 요청 헤더의 최대 크기.
const HEAD_LIMIT: usize = 16 * 1024;
/// 클라이언트가 헤더와 첫 레코드를 보내기까지 기다리는 시간.
const CLIENT_WAIT: Duration = Duration::from_secs(15);
/// 업스트림 연결 대기 시간.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 조각 사이 간격. tls.rs와 같은 값이다.
const PIECE_GAP: Duration = Duration::from_millis(2);

/// 호스트를 IPv4 주소로 바꾸는 함수. (호스트, DoH 사용 여부, 로그 버퍼) → (주소, 출처).
type Resolver =
    dyn Fn(&str, bool, &mut Vec<String>) -> Result<(Ipv4Addr, Source), String> + Send + Sync;

/// 실행 중에도 바꿀 수 있는 설정. UI와 프록시가 `Arc`로 함께 든다.
#[allow(dead_code)]
pub struct ProxyConfig {
    pub split_sni: AtomicBool,
    pub use_doh: AtomicBool,
}

/// 127.0.0.1의 `port`(0이면 자동)에서 프록시를 시작한다. 실제 포트와 수락 스레드 핸들을 돌려준다.
#[allow(dead_code)]
pub fn start(
    port: u16,
    cfg: Arc<ClientConfig>,
    settings: Arc<ProxyConfig>,
    log: Sender<String>,
) -> Result<(u16, JoinHandle<()>), String> {
    let resolver: Arc<Resolver> =
        Arc::new(move |host: &str, use_doh: bool, logs: &mut Vec<String>| {
            dns::resolve_cached(&cfg, host, use_doh, logs)
        });
    start_with_resolver(port, resolver, settings, log)
}

/// `start`와 같지만 해석기를 바꿔 넣을 수 있다. 테스트가 가짜 해석기로 쓴다.
fn start_with_resolver(
    port: u16,
    resolver: Arc<Resolver>,
    settings: Arc<ProxyConfig>,
    log: Sender<String>,
) -> Result<(u16, JoinHandle<()>), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("프록시 바인드 실패 127.0.0.1:{port} — {e}"))?;
    let actual = listener
        .local_addr()
        .map_err(|e| format!("프록시 주소 확인 실패: {e}"))?
        .port();
    let _ = log.send(format!("프록시 대기 중 127.0.0.1:{actual}"));
    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let (resolver, settings, log) =
                        (resolver.clone(), settings.clone(), log.clone());
                    thread::spawn(move || {
                        let tag = stream
                            .peer_addr()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|_| "?".into());
                        let ctx = Ctx {
                            tag,
                            log: &log,
                            resolver: &*resolver,
                            settings: &*settings,
                        };
                        handle_client(stream, &ctx);
                    });
                }
                Err(e) => {
                    let _ = log.send(format!("연결 수락 실패: {e}"));
                }
            }
        }
    });
    Ok((actual, handle))
}

/// 연결 하나의 문맥. 로그 줄마다 연결 주소를 붙인다.
struct Ctx<'a> {
    tag: String,
    log: &'a Sender<String>,
    resolver: &'a Resolver,
    settings: &'a ProxyConfig,
}

impl Ctx<'_> {
    fn say(&self, msg: impl std::fmt::Display) {
        let _ = self.log.send(format!("[{}] {msg}", self.tag));
    }
}

/// 연결 하나를 처리한다. CONNECT면 터널, 그 밖이면 평문 HTTP로 넘긴다.
fn handle_client(mut client: TcpStream, ctx: &Ctx) {
    let _ = client.set_read_timeout(Some(CLIENT_WAIT));
    let _ = client.set_nodelay(true);
    let (head, rest) = match read_head(&mut client) {
        Ok(v) => v,
        Err(e) => return ctx.say(format!("요청 읽기 실패: {e}")),
    };
    let text = String::from_utf8_lossy(&head);
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        return reply(&mut client, ctx, "400 Bad Request", "요청 줄 형식이 잘못되었습니다");
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        tunnel(client, target, rest, ctx);
    } else {
        forward_http(client, &head, rest, ctx);
    }
}

/// CONNECT 터널: 해석과 연결 → 200 응답 → 첫 TLS 레코드를 나눠 보냄 → 양방향 중계.
fn tunnel(mut client: TcpStream, target: &str, rest: Vec<u8>, ctx: &Ctx) {
    let parsed = target
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h, p.parse::<u16>().ok()?)))
        .filter(|(h, _)| !h.is_empty());
    let Some((host, port)) = parsed else {
        return reply(&mut client, ctx, "400 Bad Request", "CONNECT 대상은 host:port 형식이어야 합니다");
    };
    let (mut upstream, ip, src) = match open_upstream(host, port, ctx) {
        Ok(v) => v,
        Err(e) => return reply(&mut client, ctx, "502 Bad Gateway", &e),
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return ctx.say("200 응답 전송 실패");
    }
    let (hello, extra, is_tls) = match read_first_record(&mut client, rest) {
        Ok(v) => v,
        Err(e) => return ctx.say(format!("첫 TLS 레코드 읽기 실패: {e}")),
    };
    let split_on = ctx.settings.split_sni.load(Ordering::Relaxed);
    let (ranges, reason) = plan_split(&hello, is_tls, split_on);
    if let Err(e) = write_pieces(&mut upstream, &hello, &ranges) {
        return ctx.say(format!("업스트림 쓰기 실패: {e}"));
    }
    if !extra.is_empty() {
        if let Err(e) = upstream.write_all(&extra) {
            return ctx.say(format!("업스트림 쓰기 실패: {e}"));
        }
    }
    ctx.say(format!(
        "{host}:{port} → {ip} ({}), 첫 전송 {}바이트 · {reason} · {}조각",
        src.label(),
        hello.len(),
        ranges.len()
    ));
    relay_and_log(client, upstream, ctx);
}

/// 평문 HTTP: absolute-form 요청을 origin-form으로 바꿔 업스트림에 보내고 중계한다.
fn forward_http(mut client: TcpStream, head: &[u8], rest: Vec<u8>, ctx: &Ctx) {
    let (host, port, new_head) = match to_origin_form(head) {
        Ok(v) => v,
        Err(e) => return reply(&mut client, ctx, "400 Bad Request", &e),
    };
    let (mut upstream, ip, src) = match open_upstream(&host, port, ctx) {
        Ok(v) => v,
        Err(e) => return reply(&mut client, ctx, "502 Bad Gateway", &e),
    };
    if let Err(e) = upstream.write_all(&new_head) {
        return reply(&mut client, ctx, "502 Bad Gateway", &format!("요청 전송 실패: {e}"));
    }
    if let Err(e) = upstream.write_all(&rest) {
        return reply(&mut client, ctx, "502 Bad Gateway", &format!("요청 전송 실패: {e}"));
    }
    ctx.say(format!(
        "{host}:{port} → {ip} ({}), 평문 HTTP라 분할 안 함",
        src.label()
    ));
    relay_and_log(client, upstream, ctx);
}

/// 호스트를 해석하고 업스트림에 TCP로 연결한다. 해석 과정의 로그는 연결 로그로 옮긴다.
fn open_upstream(host: &str, port: u16, ctx: &Ctx) -> Result<(TcpStream, Ipv4Addr, Source), String> {
    let use_doh = ctx.settings.use_doh.load(Ordering::Relaxed);
    let mut logs = Vec::new();
    let resolved = (ctx.resolver)(host, use_doh, &mut logs);
    for line in &logs {
        ctx.say(line);
    }
    let (ip, src) = resolved.map_err(|e| format!("이름 해석 실패 {host}: {e}"))?;
    let addr = SocketAddr::from((ip, port));
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|e| format!("연결 실패 {addr} — {e}"))?;
    let _ = stream.set_nodelay(true);
    Ok((stream, ip, src))
}

/// 클라이언트에 오류 응답을 보내고 연결을 닫는다. 같은 내용을 로그에도 남긴다.
fn reply(client: &mut TcpStream, ctx: &Ctx, status: &str, msg: &str) {
    ctx.say(format!("오류 {status}: {msg}"));
    let body = msg.as_bytes();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = client.write_all(head.as_bytes());
    let _ = client.write_all(body);
    let _ = client.shutdown(Shutdown::Both);
}

/// 요청 헤더(\r\n\r\n까지)를 읽는다. 헤더 뒤에 같이 받은 바이트는 두 번째 값으로 돌려준다.
fn read_head(client: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find_sub(&buf, b"\r\n\r\n") {
            let rest = buf.split_off(pos + 4);
            return Ok((buf, rest));
        }
        if buf.len() > HEAD_LIMIT {
            return Err("요청 헤더가 너무 깁니다".into());
        }
        let k = client
            .read(&mut tmp)
            .map_err(|e| format!("클라이언트 읽기 실패: {e}"))?;
        if k == 0 {
            return Err("헤더를 끝내기 전에 연결을 닫았습니다".into());
        }
        buf.extend_from_slice(&tmp[..k]);
    }
}

/// 클라이언트의 첫 TLS 레코드(헤더 5바이트 + 길이)를 끝까지 읽는다.
/// 반환값은 (레코드 바이트, 레코드 뒤에 받은 바이트, TLS 레코드 여부)다.
/// TLS 레코드가 아니면 지금까지 받은 바이트를 그대로 돌려준다.
fn read_first_record(
    client: &mut TcpStream,
    mut buf: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>, bool), String> {
    fill(client, &mut buf, 5)?;
    if buf[0] != 0x16 {
        return Ok((buf, Vec::new(), false));
    }
    let total = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
    fill(client, &mut buf, total)?;
    let extra = buf.split_off(total);
    Ok((buf, extra, true))
}

/// `buf`가 `n`바이트 이상이 될 때까지 클라이언트에서 읽어 채운다.
fn fill(client: &mut TcpStream, buf: &mut Vec<u8>, n: usize) -> Result<(), String> {
    let mut tmp = [0u8; 4096];
    while buf.len() < n {
        let k = client
            .read(&mut tmp)
            .map_err(|e| format!("클라이언트 읽기 실패: {e}"))?;
        if k == 0 {
            return Err("레코드를 끝내기 전에 클라이언트가 연결을 닫았습니다".into());
        }
        buf.extend_from_slice(&tmp[..k]);
    }
    Ok(())
}

/// 보낼 조각의 구간 목록과 분할 사유(로그용)를 정한다.
/// SNI가 있으면 SNI 시작 위치에서 `SNI_HEAD_BYTES`만큼 첫 조각에 두고, 나머지는 `CHUNK` 단위로 나눈다.
fn plan_split(hello: &[u8], is_tls: bool, split_on: bool) -> (Vec<Range<usize>>, String) {
    let whole = vec![0..hello.len()];
    if !is_tls {
        return (whole, "TLS 레코드가 아니어서 나누지 않음".into());
    }
    if !split_on {
        return (whole, "분할 설정이 꺼져 있음".into());
    }
    match find_sni(hello) {
        Some((at, n)) => {
            let cut = (at + SNI_HEAD_BYTES.min(n)).min(hello.len());
            let mut ranges = vec![0..cut];
            let mut p = cut;
            while p < hello.len() {
                let e = (p + CHUNK).min(hello.len());
                ranges.push(p..e);
                p = e;
            }
            let msg = format!(
                "서버 이름 {at}번 위치, 첫 조각에 SNI {}바이트 노출",
                cut.saturating_sub(at)
            );
            (ranges, msg)
        }
        None => (whole, "서버 이름을 찾지 못해 나누지 않음".into()),
    }
}

/// 구간마다 따로 쓴다. 조각 사이에 `PIECE_GAP`을 쉬어 별도 TCP 세그먼트가 되게 한다.
fn write_pieces(up: &mut TcpStream, hello: &[u8], ranges: &[Range<usize>]) -> Result<(), String> {
    for (i, r) in ranges.iter().enumerate() {
        up.write_all(&hello[r.start..r.end])
            .map_err(|e| format!("업스트림 쓰기 실패: {e}"))?;
        if i + 1 < ranges.len() {
            thread::sleep(PIECE_GAP);
        }
    }
    Ok(())
}

/// 평문 HTTP 요청 머리를 origin-form으로 바꾸고 (호스트, 포트, 새 머리)를 돌려준다.
/// Proxy-Connection과 Connection 헤더는 지우고 `Connection: close`를 붙인다.
/// 한 소켓은 한 업스트림에만 묶이므로, 응답 뒤 연결을 닫게 해야 다음 요청이 엉뚱한 호스트로 가지 않는다.
fn to_origin_form(head: &[u8]) -> Result<(String, u16, Vec<u8>), String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err("요청 줄 형식이 잘못되었습니다".into());
    };
    let Some(abs) = target.strip_prefix("http://") else {
        return Err("프록시 요청은 http:// 절대 주소여야 합니다".into());
    };
    let cut = abs.find(|c| c == '/' || c == '?').unwrap_or(abs.len());
    let (authority, tail) = abs.split_at(cut);
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            (h, p.parse::<u16>().map_err(|_| format!("잘못된 포트 {p}"))?)
        }
        _ => (authority, 80),
    };
    if host.is_empty() {
        return Err("호스트가 비어 있습니다".into());
    }
    let mut out = format!("{method} {path} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            break;
        }
        let name = line.split_once(':').map(|(n, _)| n.trim()).unwrap_or("");
        if name.eq_ignore_ascii_case("proxy-connection") || name.eq_ignore_ascii_case("connection") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    Ok((host.to_string(), port, out.into_bytes()))
}

/// 두 소켓을 양방향으로 중계한다. 한쪽 방향이 끝나면 두 소켓을 모두 닫아 반대 방향도 끝나게 한다.
/// 반환값은 (클라이언트→서버, 서버→클라이언트) 바이트 수다.
fn relay(mut client: TcpStream, mut upstream: TcpStream) -> (u64, u64) {
    let (Ok(mut c_in), Ok(mut u_in)) = (client.try_clone(), upstream.try_clone()) else {
        return (0, 0);
    };
    let worker = thread::spawn(move || {
        let n = pipe(&mut c_in, &mut u_in);
        let _ = c_in.shutdown(Shutdown::Both);
        let _ = u_in.shutdown(Shutdown::Both);
        n
    });
    let down = pipe(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Both);
    let _ = upstream.shutdown(Shutdown::Both);
    let up = worker.join().unwrap_or(0);
    (up, down)
}

/// `from`에서 읽어 `to`에 쓰고, 보낸 바이트 수를 돌려준다. 읽기 끝이나 오류에서 멈춘다.
fn pipe(from: &mut TcpStream, to: &mut TcpStream) -> u64 {
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
        total += n as u64;
    }
    total
}

/// 중계를 시작하고, 끝나면 바이트 수를 로그에 남긴다.
fn relay_and_log(client: TcpStream, upstream: TcpStream, ctx: &Ctx) {
    // 중계 중에는 유휴 시간 제한을 두지 않는다.
    let _ = client.set_read_timeout(None);
    let (up, down) = relay(client, upstream);
    ctx.say(format!("종료 · 클라이언트→서버 {up}바이트 · 서버→클라이언트 {down}바이트"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc::{channel, Receiver};

    use rustls::pki_types::ServerName;
    use rustls::ClientConnection;

    /// 실제 rustls 클라이언트가 만든 ClientHello 바이트.
    fn client_hello(host: &str) -> Vec<u8> {
        let name = ServerName::try_from(host.to_string()).unwrap();
        let mut conn = ClientConnection::new(crate::tls::build_config(), name).unwrap();
        let mut out = Vec::new();
        while conn.write_tls(&mut out).unwrap() > 0 {}
        out
    }

    fn settings(split: bool) -> Arc<ProxyConfig> {
        Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(split),
            use_doh: AtomicBool::new(false),
        })
    }

    /// 어떤 호스트든 127.0.0.1로 해석하는 테스트용 해석기.
    fn loopback_resolver() -> Arc<Resolver> {
        Arc::new(
            |host: &str, _doh: bool, logs: &mut Vec<String>| -> Result<(Ipv4Addr, Source), String> {
                logs.push(format!("테스트 해석 {host}"));
                Ok((Ipv4Addr::LOCALHOST, Source::System))
            },
        )
    }

    /// 연결 하나를 받아 (읽기마다의 크기, 받은 전체 바이트)를 돌려주는 가짜 업스트림.
    fn fake_upstream(expect: usize) -> (u16, JoinHandle<(Vec<usize>, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let (mut sizes, mut got) = (Vec::new(), Vec::new());
            let mut buf = [0u8; 4096];
            while got.len() < expect {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                sizes.push(n);
                got.extend_from_slice(&buf[..n]);
            }
            (sizes, got)
        });
        (port, h)
    }

    /// 헤더 끝(\r\n\r\n)까지 한 바이트씩 읽는다. TLS 데이터를 미리 읽지 않게 하려는 것이다.
    fn read_head_text(c: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            assert_eq!(c.read(&mut b).unwrap(), 1, "헤더 중간에 연결이 닫혔다");
            buf.push(b[0]);
        }
        String::from_utf8(buf).unwrap()
    }

    /// 프록시에 CONNECT를 보내고 200 응답까지 확인한 소켓을 돌려준다.
    fn connect_via(proxy: u16, target: &str) -> TcpStream {
        let mut c = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(c, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
        let head = read_head_text(&mut c);
        assert!(head.starts_with("HTTP/1.1 200"), "응답: {head}");
        c
    }

    /// 로그 채널에서 `needle`이 들어간 줄이 올 때까지 기다린다.
    fn wait_log(rx: &Receiver<String>, needle: &str) -> String {
        loop {
            let m = rx
                .recv_timeout(Duration::from_secs(10))
                .expect("로그 대기 시간 초과");
            if m.contains(needle) {
                return m;
            }
        }
    }

    #[test]
    fn connect_forwards_client_hello_split_after_one_sni_byte() {
        let hello = client_hello("www.example.test");
        let (sni_at, _) = find_sni(&hello).expect("SNI 위치");
        let (up_port, upstream) = fake_upstream(hello.len());
        let (tx, rx) = channel();
        let (proxy_port, _h) =
            start_with_resolver(0, loopback_resolver(), settings(true), tx).unwrap();

        let mut c = connect_via(proxy_port, &format!("www.example.test:{up_port}"));
        c.write_all(&hello).unwrap();

        let (sizes, got) = upstream.join().unwrap();
        assert_eq!(got, hello, "업스트림이 받은 바이트가 원본과 다르다");
        assert!(
            sizes[0] <= sni_at + SNI_HEAD_BYTES,
            "첫 읽기 {}바이트가 SNI 시작 +1을 넘었다",
            sizes[0]
        );
        let summary = wait_log(&rx, "조각");
        assert!(summary.contains(&format!("{sni_at}번 위치")), "{summary}");
    }

    #[test]
    fn split_plan_cuts_after_one_sni_byte_and_covers_all() {
        let hello = client_hello("www.example.test");
        let (at, _) = find_sni(&hello).unwrap();
        let (ranges, reason) = plan_split(&hello, true, true);
        assert_eq!(ranges[0], 0..at + SNI_HEAD_BYTES);
        assert_eq!(ranges.last().unwrap().end, hello.len());
        assert!(ranges.windows(2).all(|w| w[0].end == w[1].start));
        assert!(ranges[1..].iter().all(|r| r.len() <= CHUNK));
        assert!(reason.contains("번 위치"), "{reason}");
        let (whole, _) = plan_split(&hello, true, false);
        assert_eq!(whole, vec![0..hello.len()]);
    }

    #[test]
    fn to_origin_form_strips_absolute_uri_and_proxy_connection() {
        let head = b"GET http://example.test:8080/a?b=1 HTTP/1.1\r\nHost: example.test:8080\r\nProxy-Connection: keep-alive\r\nUser-Agent: t\r\n\r\n";
        let (host, port, out) = to_origin_form(head).unwrap();
        assert_eq!((host.as_str(), port), ("example.test", 8080));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "GET /a?b=1 HTTP/1.1\r\nHost: example.test:8080\r\nUser-Agent: t\r\nConnection: close\r\n\r\n"
        );
        let (h2, p2, o2) = to_origin_form(b"GET http://example.test HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((h2.as_str(), p2), ("example.test", 80));
        assert!(String::from_utf8(o2).unwrap().starts_with("GET / HTTP/1.1\r\n"));
        assert!(to_origin_form(b"GET /x HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn plain_http_request_is_relayed_in_origin_form() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = listener.local_addr().unwrap().port();
        let upstream = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while find_sub(&req, b"\r\n\r\n").is_none() {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0, "요청이 끝나기 전에 닫혔다");
                req.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            String::from_utf8(req).unwrap()
        });
        let (tx, _rx) = channel();
        let (proxy_port, _h) =
            start_with_resolver(0, loopback_resolver(), settings(true), tx).unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            c,
            "GET http://www.example.test:{up_port}/x HTTP/1.1\r\nHost: www.example.test:{up_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
        )
        .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("ok"));

        let req = upstream.join().unwrap();
        assert!(req.starts_with("GET /x HTTP/1.1\r\n"), "{req}");
        assert!(!req.to_ascii_lowercase().contains("proxy-connection"), "{req}");
    }

    /// 실제 네트워크 필요. `cargo test -- --ignored`로 실행한다.
    #[test]
    #[ignore = "실제 네트워크 필요: cargo test -- --ignored"]
    fn real_youtube_handshake_through_proxy() {
        let cfg = crate::tls::build_config();
        let settings = Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(true),
            use_doh: AtomicBool::new(true),
        });
        let (tx, rx) = channel();
        let (port, _h) = start(0, cfg.clone(), settings, tx).unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        c.write_all(b"CONNECT www.youtube.com:443 HTTP/1.1\r\nHost: www.youtube.com:443\r\n\r\n")
            .unwrap();
        let head = read_head_text(&mut c);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");

        let name = ServerName::try_from("www.youtube.com".to_string()).unwrap();
        let mut conn = ClientConnection::new(cfg, name).unwrap();
        conn.complete_io(&mut c).expect("TLS 핸드셰이크 실패");
        assert!(!conn.is_handshaking());
        while let Ok(m) = rx.try_recv() {
            println!("{m}");
        }
    }
}
