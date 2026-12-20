// VPN 출구 풀을 차례로 띄워(1개 새 목록, 3개 새 목록, 3개 캐시), 첫 출구·목표 도달 시간과 동시 6개 평문 다운로드, www.google.com:443 연결 시간을 비교한다.
//
// 사용법: vpn_bench <list.csv 경로>
//   목록은 www.vpngate.net을 직접 받지 않고 파일에서 읽는다(R21에서 직접 GET이 RST를 받았다).
//   연결은 라운드로빈으로 출구에 나눠 보낸다. 출구가 여럿일 때 동시 연결이 고르게 나가게 하려는 측정용 라우터다.

#[allow(dead_code)]
#[path = "../src/dns.rs"]
#[allow(dead_code)]
mod dns;

#[path = "../src/doh.rs"]
mod doh;
#[allow(dead_code)]
#[path = "../src/hello.rs"]
mod hello;
#[allow(dead_code)]
#[path = "../src/tls.rs"]
mod tls;
#[allow(dead_code)]
#[path = "../src/netstack.rs"]
mod netstack;
#[allow(dead_code)]
#[path = "../src/ovpn/mod.rs"]
mod ovpn;
#[allow(dead_code)]
#[path = "../src/vpn_api.rs"]
mod vpn_api;
#[allow(dead_code)]
#[path = "../src/vpngate.rs"]
mod vpngate;
#[allow(dead_code)]
#[path = "../src/vpn/mod.rs"]
mod vpn;

use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use vpn::pool::{ExitPool, PoolOptions};
use vpn_api::{ExitId, ExitView, RouteDecision, Router, VpnDialer};

/// 동시 다운로드 연결 수.
const CONNS: usize = 6;
/// 다운로드 주소(평문 HTTP). 2,000,000바이트를 받는다.
const DOWNLOAD_HOST: &str = "speed.cloudflare.com";
const DOWNLOAD_REQUEST: &str =
    "GET /__down?bytes=2000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: sni-browser-bench\r\nConnection: close\r\n\r\n";
/// 연결 하나의 제한 시간.
const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// 풀이 목표 출구 수를 채우기를 기다리는 시간.
const READY_TIMEOUT: Duration = Duration::from_secs(240);

/// 건강한 출구에 연결을 번갈아 보내는 라우터. 동시에 들어온 연결도 고르게 나간다.
struct RoundRobin {
    next: AtomicUsize,
}

impl Router for RoundRobin {
    fn route(&self, _host: &str, exits: &[ExitView]) -> RouteDecision {
        let healthy: Vec<ExitId> = exits.iter().filter(|e| e.healthy).map(|e| e.id).collect();
        if healthy.is_empty() {
            return RouteDecision::NoExit("건강한 출구가 없습니다".to_string());
        }
        let i = self.next.fetch_add(1, Ordering::Relaxed) % healthy.len();
        RouteDecision::Single(healthy[i])
    }

    fn report_success(&self, _host: &str, _exit: ExitId, _connect_ms: f64) {}

    fn report_failure(&self, _host: &str, _exit: ExitId) {}

    fn forget_exit(&self, _exit: ExitId) {}

    fn pins(&self) -> Vec<(String, ExitId)> {
        Vec::new()
    }
}

/// 한 번의 측정 결과.
struct Row {
    label: &'static str,
    exits: usize,
    up: usize,
    first_secs: Option<f64>,
    ready_secs: f64,
    downloads: Vec<String>,
    total_secs: f64,
    total_mb: f64,
    google_ms: Option<f64>,
}

fn main() {
    let Some(list_path) = std::env::args().nth(1) else {
        eprintln!("사용법: vpn_bench <list.csv 경로>");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(&list_path).unwrap_or_else(|e| {
        eprintln!("목록 파일을 읽지 못했습니다: {e}");
        std::process::exit(1);
    });
    // 첫 실행은 캐시를 지우고 새 목록·새 측정으로 돈다. 두 번째 실행은 그 캐시를 그대로 쓴다.
    let mut rows = Vec::new();
    for (exits, label, cold) in [(1usize, "새 목록", true), (3, "새 목록", true), (3, "캐시", false)] {
        match run(&text, exits, label, cold) {
            Ok(row) => rows.push(row),
            Err(e) => println!("출구 {exits}개({label}): 실패 — {e}"),
        }
    }
    println!();
    for row in &rows {
        let first = row.first_secs.map_or("없음".to_string(), |s| format!("{s:.1}초"));
        println!(
            "출구 {}개 요청 [{}] / {}개 연결 (첫 출구 {first}, 목표 도달 {:.1}초)",
            row.exits, row.label, row.up, row.ready_secs
        );
        for line in &row.downloads {
            println!("  다운로드: {line}");
        }
        let speed = row.total_mb / row.total_secs.max(f64::EPSILON);
        println!(
            "  {CONNS}개 동시 다운로드 총 {:.2}초, {:.2} MB, {:.2} MB/s",
            row.total_secs, row.total_mb, speed
        );
        match row.google_ms {
            Some(ms) => println!("  www.google.com:443 연결 {ms:.0} ms"),
            None => println!("  www.google.com:443 연결 실패"),
        }
    }
}

fn run(text: &str, exits: usize, label: &'static str, cold: bool) -> Result<Row, String> {
    let (log_tx, log_rx) = mpsc::channel::<String>();
    let owned = text.to_string();
    let appdata_dir = std::env::temp_dir().join("sni-vpn-bench");
    if cold {
        let _ = std::fs::remove_dir_all(&appdata_dir);
    }
    let opts = PoolOptions {
        exits,
        countries: Vec::new(),
        appdata_dir,
        list_fetch: Box::new(move |_| Ok(owned.clone())),
    };
    let router = Arc::new(RoundRobin { next: AtomicUsize::new(0) });
    let pool = ExitPool::start(opts, router, log_tx);

    let started = Instant::now();
    let mut first_secs = None;
    loop {
        let up = pool.status().exits.len();
        if up >= 1 && first_secs.is_none() {
            first_secs = Some(started.elapsed().as_secs_f64());
        }
        if up >= exits || started.elapsed() >= READY_TIMEOUT {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let ready_secs = started.elapsed().as_secs_f64();
    let status = pool.status();
    for line in log_rx.try_iter() {
        println!("  [로그] {line}");
    }
    println!("출구 {exits}개: {}", status.summary);
    if status.exits.is_empty() {
        pool.shutdown();
        return Err(format!("연결된 출구가 없습니다 ({})", status.summary));
    }

    let t0 = Instant::now();
    let results: Vec<Result<Download, String>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..CONNS).map(|_| scope.spawn(|| download(&pool))).collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("스레드 패닉".to_string())))
            .collect()
    });
    let total_secs = t0.elapsed().as_secs_f64();
    let mut downloads = Vec::new();
    let mut total_bytes = 0usize;
    for result in results {
        match result {
            Ok(d) => {
                total_bytes += d.bytes;
                downloads.push(format!("출구 {}: {} / {} 바이트", d.exit, d.status, d.bytes));
            }
            Err(e) => downloads.push(format!("실패: {e}")),
        }
    }

    let g = Instant::now();
    let google_ms = match pool.dial("www.google.com", 443, IO_TIMEOUT) {
        Ok((stream, _)) => {
            drop(stream);
            Some(g.elapsed().as_secs_f64() * 1000.0)
        }
        Err(e) => {
            println!("  www.google.com:443 오류: {e}");
            None
        }
    };
    pool.shutdown();
    Ok(Row {
        label,
        exits,
        up: status.exits.len(),
        first_secs,
        ready_secs,
        downloads,
        total_secs,
        total_mb: total_bytes as f64 / 1_000_000.0,
        google_ms,
    })
}

/// 다운로드 한 번의 결과.
struct Download {
    exit: ExitId,
    status: String,
    bytes: usize,
}

/// 다운로드 한 번: 출구에 연결해 GET을 보내고 응답 끝까지 읽는다.
fn download(pool: &ExitPool) -> Result<Download, String> {
    let (mut stream, exit) = pool.dial(DOWNLOAD_HOST, 80, IO_TIMEOUT).map_err(|e| format!("연결 실패: {e}"))?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(|e| format!("출구 {exit}: 시간 제한 설정 실패: {e}"))?;
    stream
        .write_all(DOWNLOAD_REQUEST.as_bytes())
        .map_err(|e| format!("출구 {exit}: 요청 전송 실패: {e}"))?;
    let mut body = Vec::new();
    if let Err(e) = stream.read_to_end(&mut body) {
        return Err(format!("출구 {exit}: 응답 읽기 실패 ({} 바이트 뒤): {e}", body.len()));
    }
    let status = String::from_utf8_lossy(&body[..body.len().min(64)])
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    Ok(Download { exit, status, bytes: body.len() })
}
