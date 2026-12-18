// DPI 우회 전략(TLS 레코드 분할, TCP 조각)별 핸드셰이크 성공률을 실측하는 실험 도구다.
//
// 사용법: dpi_probe <host> [--ip <IPv4>] [--repeat N]
//   <host>     SNI와 Host 헤더에 쓸 호스트 이름
//   --ip       접속할 IPv4. 없으면 DoH(1.1.1.1)로 해석한다.
//   --repeat   전략마다 시도 횟수(기본 3). 회차마다 전략 순서를 돌린다.
//
// 분할 로직과 SNI 위치 찾기는 이 파일 안에 직접 있다. 다른 모듈은 doh.rs(DNS 메시지)만 쓴다.
// 응답은 HEAD 요청의 상태 줄만 읽고 본문은 받지 않는다.
// 주의: ClientHello는 rustls가 만든 것이라 WebView2(Chromium)의 ClientHello와 모양이 다르다.

#[allow(dead_code)]
#[path = "../src/doh.rs"]
mod doh;

use std::cmp::Ordering;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::ops::Range;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const IO_TIMEOUT: Duration = Duration::from_secs(8);
/// DoH 서버는 1.1.1.1 하나만 쓴다. 인증서의 IP SAN으로 검증한다.
const DOH_SERVER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const DOH_QUERY_ID: u16 = 0x5151;
/// TLS 레코드 헤더 길이(타입 1 + 버전 2 + 길이 2).
const RECORD_HEADER: usize = 5;
/// 전략 b의 첫 TCP 조각에 남기는 이름 바이트 수. 앱의 현재 값과 같다.
const SNI_HEAD_BYTES: usize = 1;
/// 전략 b의 이후 TCP 조각 크기. 앱의 현재 값과 같다.
const CHUNK: usize = 64;
/// 조각 사이 기본 지연. 앱의 현재 값과 같다.
const GAP_MS: u64 = 2;

/// 전략 종류. ClientHello를 어떻게 나누어 보낼지 정한다.
#[derive(Clone, Copy)]
enum Kind {
    /// a: 나누지 않는다.
    Whole,
    /// b: TCP 조각. 첫 조각은 이름 1바이트까지, 나머지는 64바이트 조각.
    TcpChunks,
    /// c: TCP 조각. 이름의 바이트마다 따로 쓴다.
    TcpNameBytes,
    /// d: TLS 레코드 2개를 TCP 한 번에 쓴다.
    RecordsOneWrite,
    /// e, h: TLS 레코드 2개를 레코드마다 따로 쓴다. 지연은 전략마다 다르다.
    RecordsEach { gap_ms: u64 },
    /// f: TLS 레코드 4개를 이름 중간에 두고 레코드마다 따로 쓴다.
    RecordsNameSplits,
    /// g: TLS 레코드 2개를 확장 목록 시작에 두고 레코드마다 따로 쓴다.
    RecordsAtExtensions,
}

/// (표시 이름, 설명, 종류). h0과 h20은 전략 h의 지연 변형이다.
const STRATEGIES: [(&str, &str, Kind); 9] = [
    ("a", "분할 없음", Kind::Whole),
    ("b", "TCP 조각 (이름 1바이트, 64바이트 조각, 2ms)", Kind::TcpChunks),
    ("c", "TCP 조각 (이름 1바이트씩, 2ms)", Kind::TcpNameBytes),
    ("d", "TLS 레코드 2개, TCP 한 번 쓰기", Kind::RecordsOneWrite),
    ("e", "TLS 레코드 2개, 레코드마다 TCP 조각 (2ms)", Kind::RecordsEach { gap_ms: GAP_MS }),
    ("f", "TLS 레코드 4개 (이름 중간), 레코드마다 TCP 조각 (2ms)", Kind::RecordsNameSplits),
    ("g", "TLS 레코드 2개 (확장 목록 시작), 레코드마다 TCP 조각 (2ms)", Kind::RecordsAtExtensions),
    ("h0", "e와 같음, 조각 사이 0ms", Kind::RecordsEach { gap_ms: 0 }),
    ("h20", "e와 같음, 조각 사이 20ms", Kind::RecordsEach { gap_ms: 20 }),
];

/// 전략 하나를 실제로 보낼 모양. 조각 목록과 조각 사이 지연이다.
struct Plan {
    pieces: Vec<Vec<u8>>,
    gap_ms: u64,
}

/// 실패 한 번의 기록. stage는 실패한 단계, cat은 짧은 분류다.
#[derive(Clone)]
struct Fail {
    stage: &'static str,
    cat: &'static str,
    detail: String,
}

#[derive(Clone)]
enum Outcome {
    Ok { status: u16, hs_ms: f64 },
    Fail(Fail),
}

fn io_fail(stage: &'static str, e: &io::Error) -> Fail {
    let cat = match e.kind() {
        io::ErrorKind::ConnectionReset => "리셋",
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "시간 초과",
        io::ErrorKind::ConnectionAborted => "연결 중단",
        io::ErrorKind::ConnectionRefused => "연결 거부",
        io::ErrorKind::UnexpectedEof => "EOF",
        _ => "IO 오류",
    };
    Fail { stage, cat, detail: e.to_string() }
}

fn tls_fail(stage: &'static str, e: &rustls::Error) -> Fail {
    let cat = match e {
        rustls::Error::AlertReceived(_) => "TLS 경고",
        _ => "TLS 오류",
    };
    Fail { stage, cat, detail: e.to_string() }
}

fn other_fail(stage: &'static str, cat: &'static str, detail: impl Into<String>) -> Fail {
    Fail { stage, cat, detail: detail.into() }
}

/// rustls 설정. tls.rs와 같이 ring 제공자를 쓰며, deprecated 경고는 이 함수에서만 끈다.
#[allow(deprecated)]
fn build_config() -> Arc<ClientConfig> {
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

/// 하나의 TLS 레코드를 여러 레코드로 다시 쓴다. `cuts`는 `hello` 안의 절대 위치이며 오름차순이고 본문 안에 있어야 한다.
/// 레코드 헤더의 타입과 버전은 원본을 따르고 길이만 다시 쓴다. 핸드셰이크 메시지는 레코드 경계와 무관하므로 서버는 이를 이어 붙여 읽는다.
fn to_records(hello: &[u8], cuts: &[usize]) -> Result<Vec<Vec<u8>>, String> {
    if hello.len() < RECORD_HEADER || hello[0] != 0x16 {
        return Err("ClientHello 레코드가 아닙니다".into());
    }
    let declared = u16::from_be_bytes([hello[3], hello[4]]) as usize;
    if declared + RECORD_HEADER != hello.len() {
        return Err("ClientHello가 한 레코드가 아닙니다".into());
    }
    let mut bounds = vec![RECORD_HEADER];
    for &c in cuts {
        if c <= *bounds.last().unwrap_or(&0) || c >= hello.len() {
            return Err(format!("분할 위치 {c}가 본문 범위를 벗어났습니다"));
        }
        bounds.push(c);
    }
    bounds.push(hello.len());
    Ok(bounds
        .windows(2)
        .map(|w| {
            let body = &hello[w[0]..w[1]];
            let mut rec = Vec::with_capacity(RECORD_HEADER + body.len());
            rec.extend_from_slice(&[0x16, hello[1], hello[2]]);
            rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
            rec.extend_from_slice(body);
            rec
        })
        .collect())
}

/// 확장 목록(extensions) 본문의 시작 위치를 찾는다. 길이 필드 두 바이트 뒤가 본문이다.
fn extensions_start(h: &[u8]) -> Option<usize> {
    if h.len() < 6 || h[0] != 0x16 || h[RECORD_HEADER] != 0x01 {
        return None; // ClientHello 레코드가 아니다
    }
    // 레코드 헤더 5 + 핸드셰이크 헤더 4 + client_version 2 + random 32
    let mut p = RECORD_HEADER + 4 + 2 + 32;
    let sid = *h.get(p)? as usize;
    p += 1 + sid;
    let cs = u16::from_be_bytes([*h.get(p)?, *h.get(p + 1)?]) as usize;
    p += 2 + cs;
    let comp = *h.get(p)? as usize;
    p += 1 + comp;
    if p + 2 > h.len() {
        return None;
    }
    Some(p + 2)
}

/// ClientHello에서 SNI 호스트 이름의 (오프셋, 길이)를 찾는다. 오프셋은 레코드 헤더를 포함한 버퍼 기준이다.
fn find_sni(h: &[u8]) -> Option<(usize, usize)> {
    let mut p = extensions_start(h)?;
    let total = u16::from_be_bytes([h[p - 2], h[p - 1]]) as usize;
    let end = (p + total).min(h.len());
    while p + 4 <= end {
        let etype = u16::from_be_bytes([h[p], h[p + 1]]);
        let elen = u16::from_be_bytes([h[p + 2], h[p + 3]]) as usize;
        p += 4;
        if p + elen > h.len() {
            return None;
        }
        if etype == 0 {
            // server_name 목록: list_len(2) name_type(1) name_len(2) name
            if elen < 5 || h[p + 2] != 0 {
                return None;
            }
            let name_len = u16::from_be_bytes([h[p + 3], h[p + 4]]) as usize;
            return (name_len > 0 && p + 5 + name_len <= h.len()).then_some((p + 5, name_len));
        }
        p += elen;
    }
    None
}

/// 전략 종류에 따라 보낼 조각 목록을 만든다. 네트워크를 쓰지 않는다.
fn build_plan(kind: Kind, hello: &[u8], sni: (usize, usize), ext: usize) -> Result<Plan, String> {
    let (at, len) = sni;
    let end = hello.len();
    let pieces_of = |ranges: Vec<Range<usize>>| -> Vec<Vec<u8>> { ranges.into_iter().map(|r| hello[r].to_vec()).collect() };
    Ok(match kind {
        Kind::Whole => Plan { pieces: vec![hello.to_vec()], gap_ms: 0 },
        Kind::TcpChunks => {
            let mut ranges = vec![0..at + SNI_HEAD_BYTES];
            let mut p = at + SNI_HEAD_BYTES;
            while p < end {
                let e = (p + CHUNK).min(end);
                ranges.push(p..e);
                p = e;
            }
            Plan { pieces: pieces_of(ranges), gap_ms: GAP_MS }
        }
        Kind::TcpNameBytes => {
            let mut ranges = vec![0..at];
            ranges.extend((at..at + len).map(|i| i..i + 1));
            ranges.push(at + len..end);
            Plan { pieces: pieces_of(ranges), gap_ms: GAP_MS }
        }
        Kind::RecordsOneWrite => Plan { pieces: vec![to_records(hello, &[at + 1])?.concat()], gap_ms: 0 },
        Kind::RecordsEach { gap_ms } => Plan { pieces: to_records(hello, &[at + 1])?, gap_ms },
        Kind::RecordsNameSplits => {
            let cuts = [at + len / 4, at + len / 2, at + len * 3 / 4];
            Plan { pieces: to_records(hello, &cuts)?, gap_ms: GAP_MS }
        }
        Kind::RecordsAtExtensions => Plan { pieces: to_records(hello, &[ext])?, gap_ms: GAP_MS },
    })
}

/// rustls가 내보낼 TLS 바이트를 모두 소켓에 쓴다.
fn flush(conn: &mut ClientConnection, tcp: &mut TcpStream, stage: &'static str) -> Result<(), Fail> {
    let mut out = Vec::new();
    conn.write_tls(&mut out).map_err(|e| io_fail(stage, &e))?;
    if !out.is_empty() {
        tcp.write_all(&out).map_err(|e| io_fail(stage, &e))?;
    }
    Ok(())
}

/// 핸드셰이크를 rustls로 끝까지 진행한다. 서버 응답은 rustls가 그대로 처리한다.
fn drive_handshake(conn: &mut ClientConnection, tcp: &mut TcpStream) -> Result<(), Fail> {
    for _ in 0..64 {
        flush(conn, tcp, "핸드셰이크")?;
        if !conn.is_handshaking() {
            return Ok(());
        }
        let n = conn.read_tls(tcp).map_err(|e| io_fail("핸드셰이크", &e))?;
        if n == 0 {
            return Err(other_fail("핸드셰이크", "EOF", "서버가 핸드셰이크 중에 연결을 닫았습니다"));
        }
        conn.process_new_packets().map_err(|e| tls_fail("핸드셰이크", &e))?;
    }
    Err(other_fail("핸드셰이크", "오류", "핸드셰이크 반복 횟수를 넘었습니다"))
}

/// HEAD 요청을 보내고 상태 줄의 코드만 읽는다. 본문은 받지 않는다.
fn head_status(conn: &mut ClientConnection, tcp: &mut TcpStream, host: &str) -> Result<u16, Fail> {
    let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    conn.writer().write_all(req.as_bytes()).map_err(|e| io_fail("HTTP", &e))?;
    flush(conn, tcp, "HTTP")?;
    let mut line = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = conn.read_tls(tcp).map_err(|e| io_fail("HTTP", &e))?;
        if n == 0 {
            return Err(other_fail("HTTP", "EOF", "응답 전에 서버가 연결을 닫았습니다"));
        }
        conn.process_new_packets().map_err(|e| tls_fail("HTTP", &e))?;
        loop {
            match conn.reader().read(&mut buf) {
                Ok(0) => break,
                Ok(k) => line.extend_from_slice(&buf[..k]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(io_fail("HTTP", &e)),
            }
        }
        if let Some(end) = find_sub(&line, b"\r\n") {
            let text = String::from_utf8_lossy(&line[..end]).to_string();
            return text
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or_else(|| other_fail("HTTP", "오류", "상태 줄 형식이 올바르지 않습니다"));
        }
        if line.len() > 8192 {
            return Err(other_fail("HTTP", "오류", "상태 줄이 너무 깁니다"));
        }
    }
}

/// 전략 하나로 한 번 연결한다. 핸드셰이크가 끝나고 HTTP 상태 줄을 받으면 성공이다.
fn attempt(cfg: &Arc<ClientConfig>, host: &str, ip: Ipv4Addr, kind: Kind) -> Outcome {
    match attempt_inner(cfg, host, ip, kind) {
        Ok((status, hs_ms)) => Outcome::Ok { status, hs_ms },
        Err(f) => Outcome::Fail(f),
    }
}

fn attempt_inner(cfg: &Arc<ClientConfig>, host: &str, ip: Ipv4Addr, kind: Kind) -> Result<(u16, f64), Fail> {
    let started = Instant::now();
    let mut tcp = TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), CONNECT_TIMEOUT).map_err(|e| io_fail("연결", &e))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
    let name = ServerName::try_from(host.to_string()).map_err(|e| other_fail("준비", "오류", format!("호스트 이름 오류: {e}")))?;
    let mut conn = ClientConnection::new(cfg.clone(), name).map_err(|e| tls_fail("준비", &e))?;

    // rustls가 만든 ClientHello 레코드를 얻고, 전략에 따라 다시 나눠 보낸다.
    let mut flight = Vec::new();
    while conn.write_tls(&mut flight).map_err(|e| io_fail("준비", &e))? > 0 {}
    let sni = find_sni(&flight).ok_or_else(|| other_fail("준비", "오류", "ClientHello에서 SNI를 찾지 못했습니다"))?;
    let ext = extensions_start(&flight).ok_or_else(|| other_fail("준비", "오류", "확장 목록 위치를 찾지 못했습니다"))?;
    let plan = build_plan(kind, &flight, sni, ext).map_err(|e| other_fail("준비", "오류", e))?;

    for (i, piece) in plan.pieces.iter().enumerate() {
        tcp.write_all(piece).map_err(|e| io_fail("첫 전송", &e))?;
        let _ = tcp.flush();
        if i + 1 < plan.pieces.len() && plan.gap_ms > 0 {
            sleep(Duration::from_millis(plan.gap_ms));
        }
    }
    drive_handshake(&mut conn, &mut tcp)?;
    let hs_ms = started.elapsed().as_secs_f64() * 1000.0;
    let status = head_status(&mut conn, &mut tcp, host)?;
    Ok((status, hs_ms))
}

/// DoH(1.1.1.1)로 A 레코드를 얻는다. 응답 본문이 chunked면 풀어서 읽는다.
fn resolve_doh(cfg: &Arc<ClientConfig>, host: &str) -> Result<Vec<Ipv4Addr>, String> {
    let query = doh::build_query(DOH_QUERY_ID, host);
    let mut tcp = TcpStream::connect_timeout(&SocketAddr::from((DOH_SERVER, 443)), CONNECT_TIMEOUT)
        .map_err(|e| format!("DoH 연결 실패: {e}"))?;
    let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
    let name = ServerName::try_from(DOH_SERVER.to_string()).map_err(|e| format!("DoH 서버 이름 오류: {e}"))?;
    let mut conn = ClientConnection::new(cfg.clone(), name).map_err(|e| format!("DoH TLS 준비 실패: {e}"))?;
    let mut req = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {DOH_SERVER}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    )
    .into_bytes();
    req.extend_from_slice(&query);
    let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
    stream.write_all(&req).map_err(|e| format!("DoH 요청 쓰기 실패: {e}"))?;
    let mut raw = Vec::new();
    // 서버가 닫으면 끝난다. 덜 받았으면 아래 헤더 검사와 파싱에서 걸린다.
    let _ = stream.read_to_end(&mut raw);
    let pos = find_sub(&raw, b"\r\n\r\n").ok_or("DoH 응답에 헤더가 없습니다")?;
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!("DoH 상태 줄: {}", head.lines().next().unwrap_or("")));
    }
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        dechunk(&raw[pos + 4..])?
    } else {
        raw[pos + 4..].to_vec()
    };
    doh::parse_answers(&body, DOH_QUERY_ID)
}

/// chunked 전송 본문을 풀어 데이터만 돌려준다.
fn dechunk(mut p: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let eol = find_sub(p, b"\r\n").ok_or("DoH 청크 크기 줄이 없습니다")?;
        let size_text = std::str::from_utf8(&p[..eol]).map_err(|_| "DoH 청크 크기가 깨졌습니다")?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "DoH 청크 크기가 올바르지 않습니다")?;
        p = &p[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if p.len() < size.saturating_add(2) {
            return Err("DoH 청크 본문이 잘렸습니다".into());
        }
        out.extend_from_slice(&p[..size]);
        p = &p[size + 2..];
    }
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

struct Args {
    host: String,
    ip: Option<Ipv4Addr>,
    repeat: usize,
}

fn parse_args() -> Result<Args, String> {
    let mut host = None;
    let mut ip = None;
    let mut repeat = 3usize;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if a == "--ip" {
            let v = it.next().ok_or("--ip 값이 없습니다")?;
            ip = Some(v.parse::<Ipv4Addr>().map_err(|e| format!("--ip 값 오류: {e}"))?);
        } else if a == "--repeat" {
            let v = it.next().ok_or("--repeat 값이 없습니다")?;
            repeat = v
                .parse::<usize>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or("--repeat는 1 이상의 정수여야 합니다")?;
        } else if a.starts_with("--") {
            return Err(format!("알 수 없는 옵션 {a}"));
        } else if host.replace(a).is_some() {
            return Err("호스트는 하나만 줄 수 있습니다".into());
        }
    }
    let host = host.ok_or("사용법: dpi_probe <host> [--ip <IPv4>] [--repeat N]")?;
    Ok(Args { host, ip, repeat })
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let cfg = build_config();
    let ip = match args.ip {
        Some(ip) => {
            println!("지정한 IP를 씁니다: {ip}");
            ip
        }
        None => match resolve_doh(&cfg, &args.host) {
            Ok(list) if !list.is_empty() => {
                println!("DoH {DOH_SERVER}: 주소 {}개, 첫 번째 {}를 씁니다", list.len(), list[0]);
                list[0]
            }
            Ok(_) => {
                eprintln!("DoH 응답에 A 레코드가 없습니다");
                return ExitCode::from(1);
            }
            Err(e) => {
                eprintln!("DoH 해석 실패: {e}");
                return ExitCode::from(1);
            }
        },
    };
    println!("대상 {ip}:443, 전략 {}개, 전략마다 {}회", STRATEGIES.len(), args.repeat);

    let mut outcomes: Vec<Vec<Outcome>> = vec![Vec::new(); STRATEGIES.len()];
    for rep in 0..args.repeat {
        // 회차마다 시작 전략을 바꿔 순서에 따른 치우침을 줄인다.
        for k in 0..STRATEGIES.len() {
            let idx = (k + rep) % STRATEGIES.len();
            let (id, _, kind) = STRATEGIES[idx];
            let out = attempt(&cfg, &args.host, ip, kind);
            match &out {
                Outcome::Ok { status, hs_ms } => {
                    println!("[{id}] #{} 성공 · HTTP {status} · 핸드셰이크 {hs_ms:.0}ms", rep + 1)
                }
                Outcome::Fail(f) => println!("[{id}] #{} 실패 · {} · {} · {}", rep + 1, f.stage, f.cat, f.detail),
            }
            outcomes[idx].push(out);
        }
    }

    println!();
    println!("| 전략 | 성공/시도 | 실패 사유 | 평균 핸드셰이크 |");
    println!("|---|---|---|---|");
    // (전략 인덱스, 성공 수, 평균 핸드셰이크 ms)
    let mut ranking: Vec<(usize, usize, Option<f64>)> = Vec::new();
    for (idx, (id, desc, _)) in STRATEGIES.iter().enumerate() {
        let total = outcomes[idx].len();
        let mut ok = 0usize;
        let mut hs_sum = 0.0f64;
        let mut reasons: Vec<(String, usize)> = Vec::new();
        for o in &outcomes[idx] {
            match o {
                Outcome::Ok { hs_ms, .. } => {
                    ok += 1;
                    hs_sum += *hs_ms;
                }
                Outcome::Fail(f) => {
                    let label = format!("{}: {}", f.stage, f.cat);
                    match reasons.iter_mut().find(|(l, _)| *l == label) {
                        Some(e) => e.1 += 1,
                        None => reasons.push((label, 1)),
                    }
                }
            }
        }
        let avg = (ok > 0).then(|| hs_sum / ok as f64);
        let reason_text = if reasons.is_empty() {
            "-".to_string()
        } else {
            reasons.iter().map(|(l, n)| format!("{l} {n}회")).collect::<Vec<_>>().join(", ")
        };
        let avg_text = avg.map(|v| format!("{v:.0}ms")).unwrap_or_else(|| "-".into());
        println!("| {id} {desc} | {ok}/{total} | {reason_text} | {avg_text} |");
        ranking.push((idx, ok, avg));
    }

    // 성공 수가 많은 순, 같으면 평균 핸드셰이크가 짧은 순, 그다음은 표 순서다.
    ranking.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.2.unwrap_or(f64::MAX).partial_cmp(&b.2.unwrap_or(f64::MAX)).unwrap_or(Ordering::Equal))
            .then(a.0.cmp(&b.0))
    });
    let (best_idx, best_ok, _) = ranking[0];
    println!();
    if best_ok == 0 {
        println!("BEST_STRATEGY=none");
    } else {
        let letter = STRATEGIES[best_idx].0.trim_end_matches(|c: char| c.is_ascii_digit());
        println!("BEST_STRATEGY={letter}");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// rustls로 실제 ClientHello 레코드를 만든다. 서버에 연결하지 않는다.
    fn client_hello(host: &str) -> Vec<u8> {
        let name = ServerName::try_from(host.to_string()).unwrap();
        let mut conn = ClientConnection::new(build_config(), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    #[test]
    fn records_keep_the_handshake_bytes_in_order() {
        let hello = client_hello("www.youtube.com");
        let (at, len) = find_sni(&hello).unwrap();
        assert_eq!(&hello[at..at + len], b"www.youtube.com");
        let records = to_records(&hello, &[at + 1]).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].len(), at + 1, "첫 레코드는 이름 시작 + 1 바이트까지다");
        for r in &records {
            assert_eq!(r[0], 0x16);
            assert_eq!(&r[1..3], &hello[1..3]);
            assert_eq!(u16::from_be_bytes([r[3], r[4]]) as usize, r.len() - RECORD_HEADER);
        }
        let joined: Vec<u8> = records.iter().flat_map(|r| r[RECORD_HEADER..].iter().copied()).collect();
        assert_eq!(joined, hello[RECORD_HEADER..].to_vec());
    }

    #[test]
    fn records_reject_cuts_outside_the_body() {
        let hello = client_hello("www.youtube.com");
        assert!(to_records(&hello, &[3]).is_err());
        assert!(to_records(&hello, &[hello.len()]).is_err());
        assert!(to_records(&hello, &[40, 40]).is_err());
    }

    #[test]
    fn plans_cut_where_each_strategy_says() {
        let hello = client_hello("www.youtube.com");
        let sni = find_sni(&hello).unwrap();
        let (at, len) = sni;
        let ext = extensions_start(&hello).unwrap();
        assert!(ext + 2 <= at - 9, "확장 목록 시작은 SNI 확장 앞이다");

        let whole = build_plan(Kind::Whole, &hello, sni, ext).unwrap();
        assert_eq!(whole.pieces.concat(), hello);

        let b = build_plan(Kind::TcpChunks, &hello, sni, ext).unwrap();
        assert_eq!(b.pieces.concat(), hello);
        assert_eq!(b.pieces[0].len(), at + SNI_HEAD_BYTES);

        let c = build_plan(Kind::TcpNameBytes, &hello, sni, ext).unwrap();
        assert_eq!(c.pieces.concat(), hello);
        assert_eq!(c.pieces.len(), 1 + len + 1);

        let d = build_plan(Kind::RecordsOneWrite, &hello, sni, ext).unwrap();
        assert_eq!(d.pieces.len(), 1);
        assert_eq!(d.gap_ms, 0);

        let e = build_plan(Kind::RecordsEach { gap_ms: GAP_MS }, &hello, sni, ext).unwrap();
        assert_eq!(e.pieces.len(), 2);

        let f = build_plan(Kind::RecordsNameSplits, &hello, sni, ext).unwrap();
        assert_eq!(f.pieces.len(), 4);
        // 레코드 길이에는 헤더 5바이트가 들어 있으므로, 원본 위치는 헤더를 뺀 길이를 누적해 구한다.
        let mut edge = RECORD_HEADER;
        for p in &f.pieces[..3] {
            edge += p.len() - RECORD_HEADER;
            assert!(edge > at && edge < at + len, "레코드 경계 {edge}는 이름 안에 있어야 한다");
        }

        let g = build_plan(Kind::RecordsAtExtensions, &hello, sni, ext).unwrap();
        assert_eq!(g.pieces.len(), 2);
        assert_eq!(g.pieces[0].len(), ext);
    }
}
