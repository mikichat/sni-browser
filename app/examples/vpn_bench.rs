// VPN 출구 풀을 차례로 띄워(1개 새 목록, 3개 새 목록, 3개 캐시), 첫 출구·목표 도달 시간과 동시 6개 평문 다운로드, www.google.com:443 연결 시간을 비교한다.
//
// 사용법: vpn_bench <list.csv 경로> [--grid [--cc none|reno|cubic] [--exits 1,2,3] [--conns 1,6,12]] [--country JP]
//   --grid를 주면 출구 1·2·3·4개 × 동시 연결 1·6·12개 격자와 직접 연결 기준값을 재고 마크다운 표를 낸다(run_grid).
//   --country <약자>를 주면 그 나라 출구로만 example.com:80 GET과 2MB 다운로드 처리량을 잰다(run_country).
//   --cc는 SNI_NS_CC 환경 변수를 거쳐 NetStackConfig의 혼잡 제어를 바꾼다. --exits·--conns는 격자 크기를 줄인다.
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

/// vpn_bench 명령줄 옵션. --grid가 없으면 기존 첫 출구·동시 6개 측정을 돌린다.
struct BenchArgs {
    list_path: String,
    grid: bool,
    cc: Option<String>,
    exits: Vec<usize>,
    conns: Vec<usize>,
    /// 있으면 그 나라 출구 실측만 한다(예: JP).
    country: Option<String>,
}

fn parse_bench_args() -> BenchArgs {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!(
            "사용법: vpn_bench <list.csv 경로> [--grid [--cc none|reno|cubic] [--exits 1,2,3] [--conns 1,6,12]] [--country JP]"
        );
        std::process::exit(2);
    }
    let mut parsed = BenchArgs {
        list_path: args[0].clone(),
        grid: false,
        cc: None,
        exits: GRID_EXITS.to_vec(),
        conns: GRID_CONNS.to_vec(),
        country: None,
    };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--grid" => parsed.grid = true,
            "--cc" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("--cc 뒤에 none|reno|cubic 값이 필요합니다");
                    std::process::exit(2);
                };
                if netstack::parse_congestion_control(value).is_none() {
                    eprintln!("알 수 없는 혼잡 제어입니다: {value} (none|reno|cubic)");
                    std::process::exit(2);
                }
                parsed.cc = Some(value.clone());
            }
            "--country" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("--country 뒤에 JP 같은 국가 약자가 필요합니다");
                    std::process::exit(2);
                };
                let code = value.trim().to_ascii_uppercase();
                if code.is_empty() {
                    eprintln!("--country 값이 비어 있습니다");
                    std::process::exit(2);
                }
                parsed.country = Some(code);
            }
            "--exits" | "--conns" => {
                let flag = args[i].clone();
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("{flag} 뒤에 쉼표로 구분한 숫자 목록이 필요합니다");
                    std::process::exit(2);
                };
                let mut numbers = Vec::new();
                for part in value.split(',') {
                    match part.trim().parse::<usize>() {
                        Ok(n) if n > 0 => numbers.push(n),
                        _ => {
                            eprintln!("{flag} 값이 잘못되었습니다: {value}");
                            std::process::exit(2);
                        }
                    }
                }
                if flag == "--exits" {
                    parsed.exits = numbers;
                } else {
                    parsed.conns = numbers;
                }
            }
            other => {
                eprintln!("알 수 없는 옵션입니다: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    parsed
}

fn main() {
    let parsed = parse_bench_args();
    let list_path = parsed.list_path;
    let text = std::fs::read_to_string(&list_path).unwrap_or_else(|e| {
        eprintln!("목록 파일을 읽지 못했습니다: {e}");
        std::process::exit(1);
    });
    if let Some(cc) = &parsed.cc {
        std::env::set_var("SNI_NS_CC", cc);
    }
    if parsed.grid {
        run_grid(&text, &parsed.exits, &parsed.conns, parsed.cc.as_deref());
        return;
    }
    if let Some(country) = &parsed.country {
        run_country(&text, country);
        return;
    }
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

/// 국가 출구(`--country`) 실측: 그 나라 출구로만 example.com:80 GET과 2MB 다운로드 처리량을 잰다.
/// 기본 출구 후보는 일부러 비운 국가 필터로 막아 두고, dial_in 국가 경로만 쓴다.
fn run_country(text: &str, country: &str) {
    let (log_tx, log_rx) = mpsc::channel::<String>();
    let owned = text.to_string();
    let opts = PoolOptions {
        exits: 1,
        countries: vec!["__none__".to_string()],
        appdata_dir: std::env::temp_dir().join("sni-vpn-bench-country"),
        list_fetch: Box::new(move |_| Ok(owned.clone())),
    };
    let router = Arc::new(RoundRobin { next: AtomicUsize::new(0) });
    let pool = ExitPool::start(opts, router, log_tx);
    let code = country.to_ascii_uppercase();

    let started = Instant::now();
    match pool.dial_in("example.com", 80, IO_TIMEOUT, Some(&code)) {
        Ok((mut stream, id)) => {
            let connect_secs = started.elapsed().as_secs_f64();
            let mut failure = None;
            if let Err(e) = stream.set_read_timeout(Some(IO_TIMEOUT)) {
                failure = Some(format!("시간 제한 설정 실패: {e}"));
            } else if let Err(e) = stream.write_all(GET_EXAMPLE_REQUEST.as_bytes()) {
                failure = Some(format!("요청 전송 실패: {e}"));
            }
            if let Some(e) = failure {
                println!("[{code}] example.com 실패: {e}");
            } else {
                let mut body = Vec::new();
                match stream.read_to_end(&mut body) {
                    Ok(_) => {
                        let first = String::from_utf8_lossy(&body[..body.len().min(64)])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        println!(
                            "[{code}] example.com:80 GET 출구 {id} 연결 {connect_secs:.2}초, {}바이트, 응답 {first:?}",
                            body.len()
                        );
                    }
                    Err(e) => println!("[{code}] example.com 응답 읽기 실패 ({}바이트 뒤): {e}", body.len()),
                }
            }
        }
        Err(e) => println!("[{code}] example.com 연결 실패: {e}"),
    }

    let t0 = Instant::now();
    match pool.dial_in(DOWNLOAD_HOST, 80, IO_TIMEOUT, Some(&code)) {
        Ok((mut stream, id)) => {
            let connect_secs = t0.elapsed().as_secs_f64();
            let mut failure = None;
            if let Err(e) = stream.set_read_timeout(Some(IO_TIMEOUT)) {
                failure = Some(format!("시간 제한 설정 실패: {e}"));
            } else if let Err(e) = stream.write_all(DOWNLOAD_REQUEST.as_bytes()) {
                failure = Some(format!("요청 전송 실패: {e}"));
            }
            if let Some(e) = failure {
                println!("[{code}] 다운로드 실패: {e}");
            } else {
                let mut body = Vec::new();
                match stream.read_to_end(&mut body) {
                    Ok(_) => {
                        let total = t0.elapsed().as_secs_f64();
                        println!(
                            "[{code}] 다운로드 출구 {id} 연결 {connect_secs:.2}초, {}바이트, 총 {total:.2}초, {:.2} MB/s",
                            body.len(),
                            body.len() as f64 / 1_000_000.0 / total.max(f64::EPSILON)
                        );
                    }
                    Err(e) => println!("[{code}] 다운로드 응답 읽기 실패 ({}바이트 뒤): {e}", body.len()),
                }
            }
        }
        Err(e) => println!("[{code}] 다운로드 연결 실패: {e}"),
    }

    let status = pool.status();
    for line in log_rx.try_iter() {
        println!("  [로그] {line}");
    }
    println!("[{code}] 상태: {}", status.summary);
    for exit in &status.exits {
        let latency = exit.latency_ms.map_or("없음".to_string(), |ms| format!("{ms:.0}"));
        println!("  출구 {} {} {} 지연 {latency} ms", exit.id, exit.country, exit.state);
    }
    pool.shutdown();
}

/// example.com:80 평문 GET 요청.
const GET_EXAMPLE_REQUEST: &str =
    "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: sni-browser-bench\r\nConnection: close\r\n\r\n";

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

/// 격자 행은 출구 수, 열은 동시 연결 수다. 셀마다 같은 조건을 `GRID_REPS`번 재고 중앙값을 쓴다.
const GRID_EXITS: [usize; 4] = [1, 2, 3, 4];
const GRID_CONNS: [usize; 3] = [1, 6, 12];
const GRID_REPS: usize = 3;

/// 격자 한 셀의 반복별 처리량(MB/s)과 실패 연결 수.
struct GridCell {
    runs: Vec<f64>,
    failed: usize,
}

impl GridCell {
    /// 반복 수가 홀수(3회)라서 정렬 뒤 가운데 값이 곧 중앙값이다.
    fn median(&self) -> Option<f64> {
        let mut runs = self.runs.clone();
        runs.sort_by(|a, b| a.total_cmp(b));
        runs.get(runs.len() / 2).copied()
    }

    fn label(&self) -> String {
        match self.median() {
            Some(mbps) if self.failed == 0 => format!("{mbps:.2}"),
            Some(mbps) => format!("{mbps:.2} (실패 {})", self.failed),
            None => "-".to_string(),
        }
    }
}

/// `conns`개 동시 다운로드 한 번의 처리량(MB/s)과 실패 연결 수. 성공한 연결의 바이트 합을 전체 벽시계 시간으로 나눈다.
fn timed_batch(conns: usize, get: &(dyn Fn() -> Result<usize, String> + Sync)) -> (f64, usize) {
    let t0 = Instant::now();
    let results: Vec<Result<usize, String>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..conns).map(|_| scope.spawn(|| get())).collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("스레드 패닉".to_string())))
            .collect()
    });
    let secs = t0.elapsed().as_secs_f64();
    let bytes: usize = results.iter().filter_map(|r| r.as_ref().ok()).sum();
    let failed = results.iter().filter(|r| r.is_err()).count();
    (bytes as f64 / 1_000_000.0 / secs.max(f64::EPSILON), failed)
}

/// 같은 조건을 `GRID_REPS`번 재서 셀을 만든다. 반복별 값은 표준 오류 출력에 남긴다.
fn measure_cell(label: &str, conns: usize, get: &(dyn Fn() -> Result<usize, String> + Sync)) -> GridCell {
    let mut cell = GridCell { runs: Vec::new(), failed: 0 };
    for rep in 1..=GRID_REPS {
        let (mbps, failed) = timed_batch(conns, get);
        eprintln!("  [{label}] 동시 {conns} 반복 {rep}: {mbps:.2} MB/s (실패 {failed})");
        cell.runs.push(mbps);
        cell.failed += failed;
    }
    cell
}

/// VPN 없이 같은 요청을 직접 보낸다(기준값). 이름 풀이는 시스템 DNS를 쓴다.
fn direct_download() -> Result<usize, String> {
    let mut stream =
        std::net::TcpStream::connect((DOWNLOAD_HOST, 80)).map_err(|e| format!("직접 연결 실패: {e}"))?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("직접 시간 제한 설정 실패: {e}"))?;
    stream
        .write_all(DOWNLOAD_REQUEST.as_bytes())
        .map_err(|e| format!("직접 요청 전송 실패: {e}"))?;
    let mut body = Vec::new();
    stream
        .read_to_end(&mut body)
        .map_err(|e| format!("직접 응답 읽기 실패 ({} 바이트 뒤): {e}", body.len()))?;
    Ok(body.len())
}

/// 격자 측정 전체를 돌리고 마크다운 표를 표준 출력에 낸다. 출구 수마다 풀을 한 번 띄워 그 풀에서 모든 동시 수를 잰다.
fn run_grid(text: &str, grid_exits: &[usize], grid_conns: &[usize], cc: Option<&str>) {
    let mut table = String::new();
    table.push_str("| 구성 |");
    for conns in grid_conns {
        table.push_str(&format!(" 동시 {conns} |"));
    }
    table.push_str("\n|---|");
    for _ in grid_conns {
        table.push_str("---|");
    }
    table.push('\n');

    let direct: Vec<String> = grid_conns
        .iter()
        .map(|&conns| measure_cell("직접", conns, &|| direct_download()).label())
        .collect();
    table.push_str(&format!("| 직접 연결 (VPN 없음) | {} |\n", direct.join(" | ")));

    for &exits in grid_exits {
        let (log_tx, _log_rx) = mpsc::channel::<String>();
        let owned = text.to_string();
        let opts = PoolOptions {
            exits,
            countries: Vec::new(),
            appdata_dir: std::env::temp_dir().join(format!("sni-vpn-grid-{exits}-{}", std::process::id())),
            list_fetch: Box::new(move |_| Ok(owned.clone())),
        };
        let router = Arc::new(RoundRobin { next: AtomicUsize::new(0) });
        let pool = ExitPool::start(opts, router, log_tx);
        let started = Instant::now();
        while pool.status().exits.len() < exits && started.elapsed() < READY_TIMEOUT {
            thread::sleep(Duration::from_millis(500));
        }
        let up = pool.status().exits.len();
        if up == 0 {
            table.push_str(&format!("| 출구 {exits}개 요청 / 0개 연결 | 실패 | 실패 | 실패 |\n"));
            pool.shutdown();
            continue;
        }
        let cells: Vec<String> = grid_conns
            .iter()
            .map(|&conns| {
                measure_cell(&format!("출구 {exits}"), conns, &|| download(&pool).map(|d| d.bytes)).label()
            })
            .collect();
        table.push_str(&format!("| 출구 {exits}개 요청 / {up}개 연결 | {} |\n", cells.join(" | ")));
        pool.shutdown();
    }

    let cc_label = cc.unwrap_or("기본값");
    println!("# 측정 격자 (처리량 MB/s, 셀마다 {GRID_REPS}회 중앙값, 다운로드 2MB, 혼잡 제어 {cc_label})");
    println!();
    print!("{table}");
}
