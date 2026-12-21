//! VPN 출구 풀. VPN Gate 서버 N개에 OpenVPN 세션을 붙잡고, 출구마다 NetStack을 올려 `VpnDialer`를 구현한다.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::{Duration, Instant};

use crate::doh;
use crate::netstack::{NetStack, NetStats, DEFAULT_MTU};
use crate::ovpn::session::{OvpnLink, Session};
use crate::vpn_api::{
    ExitId, ExitStatus, ExitView, RouteDecision, Router, VpnDialer, VpnStatus, VpnStream,
};
use crate::vpngate::{self, Probe, Proto, VpnServer};

use super::tunnel::{FailureSlot, SessionTunnel};

/// 출구 수 기본값.
#[allow(dead_code)] // 테스트와 이후 UI에서 쓴다
pub const DEFAULT_EXITS: usize = 3;
/// 출구 수 상한.
pub const MAX_EXITS: usize = 6;
/// 국가 출구 수 상한(국가당).
const COUNTRY_EXITS_MAX: usize = 2;
/// 나라 출구를 채울 때 동시에 시도하는 후보 수. 자원봉사 서버는 죽은 곳이 많아 출구 상한보다 넓게 시도하고,
/// 상한을 넘겨 붙은 연결은 `commit_country`가 버린다.
const COUNTRY_PARALLEL: usize = 4;
/// 목록 받기에 실패했을 때 처음 다시 받기까지 기다리는 시간과 그 상한.
const LIST_RETRY_FIRST: Duration = if cfg!(test) { Duration::from_millis(50) } else { Duration::from_secs(30) };
const LIST_RETRY_MAX: Duration = Duration::from_secs(300);
/// 전체 출구 수 상한(기본 출구 + 국가 출구).
const TOTAL_EXITS_MAX: usize = 10;
/// 국가 출구를 쓰는 연결이 이 시간 동안 없으면 닫는다.
const COUNTRY_IDLE: Duration = Duration::from_secs(10 * 60);
/// UDP 후보에 더하는 지연 여유(ms). 기본 출구에서 이만큼 빨라야 TCP보다 UDP를 먼저 쓴다.
const UDP_LATENCY_MARGIN_MS: f64 = 25.0;
/// 상태 점검 주기. 끊긴 출구를 이 간격 안에 찾아 다음 후보로 바꾼다.
const HEALTH_INTERVAL: Duration = Duration::from_secs(5);
/// 빠른 시작에서 목표 수 밖에 더 동시에 시도하는 자리 수.
const SPARE_ATTEMPTS: usize = 2;
/// 연결에 실패한 서버를 후보에서 빼 두는 시간. 풀이 살아 있는 동안만 기억한다.
const FAIL_MEMORY: Duration = Duration::from_secs(30 * 60);
/// 연속 dial 실패 한계. 닿으면 라우팅에서 빼고 탐침으로 출구가 살아 있는지 확인한다.
const FAIL_LIMIT: u32 = 3;
/// 출구 능동 탐침 주기. 상태 점검마다 보되, 마지막 탐침 뒤 이만큼 지난 출구만 다시 잰다.
const EXIT_PROBE_INTERVAL: Duration = Duration::from_secs(15);
/// 탐침 하나의 응답 제한 시간.
const EXIT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// 연속 탐침 무응답 한계. 닿으면 출구를 빼고 다음 순위 서버로 바꾼다.
const EXIT_PROBE_FAIL_LIMIT: u32 = 2;
/// 탐침으로 출구 안 DNS에 묻는 이름. 응답의 내용은 보지 않고 왕복만 본다.
const EXIT_PROBE_NAME: &str = "www.google.com";
/// 탐침 성공으로 연속 dial 실패를 지운 뒤 이 시간 안에 다시 한계에 닿으면 반쯤 죽은 출구(DNS만 되고 TCP가 안 됨)로 보고 뺀다.
const SUSPECT_WINDOW: Duration = Duration::from_secs(5 * 60);
/// 탐침 성공으로 dial 실패를 지운 뒤 이 시간 안에 다시 한계에 닿으면 빼지 않고 다시 탐침한다. 지우기 전에 시작한 dial이
/// 늦게 실패한 것일 수 있기 때문이다. VPN dial 제한 시간(10초)에 상태 점검 주기를 더한 값이다.
const SUSPECT_GRACE: Duration = Duration::from_secs(15);
/// 이름 풀이 캐시 TTL.
const NAME_TTL: Duration = Duration::from_secs(60);
/// 출구 하나의 이름 풀이 캐시 항목 상한. 넘으면 비운다.
const NAME_CACHE_MAX: usize = 256;
/// 출구 안 DNS 첫 질의 제한 시간. 시간 초과면 새 id로 한 번 더 묻는다.
/// 테스트 빌드에서도 줄이지 않는다. 실제 망 라이브 테스트가 제품과 같은 이름 풀이 예산을 써야 한다.
const DNS_FIRST_TIMEOUT: Duration = Duration::from_secs(1);
/// 출구 안 DNS 재질의 제한 시간. 첫 질의와 합쳐 3초를 넘지 않는다.
const DNS_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
/// PUSH_REPLY에 DNS가 없을 때 쓰는 출구 안 DNS 서버.
const DEFAULT_DNS: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const DNS_PORT: u16 = 53;
/// VPN 서버 TCP 연결 제한 시간.
const SERVER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// OpenVPN 핸드셰이크(PUSH_REPLY까지) 제한 시간.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// 후보 측정: 서버마다 연결 횟수와 제한 시간.
const PROBE_ROUNDS: u32 = 2;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// 빠른 시작 전 1라운드 측정의 연결 제한 시간. 가까운 서버만 고르면 되므로 짧게 둔다.
const QUICK_PROBE_TIMEOUT: Duration = Duration::from_millis(800);
/// 연결 수립 시간 이동 평균에서 새 표본의 가중치.
const LATENCY_ALPHA: f64 = 0.3;
/// 이 시간 안에 바이트가 오간 열린 연결만 바쁜 연결로 센다.
const BUSY_WINDOW: Duration = if cfg!(test) { Duration::from_millis(250) } else { Duration::from_secs(3) };

/// 출구 풀 설정.
pub struct PoolOptions {
    /// 목표 출구 수. 1~6 범위로 맞춘다.
    pub exits: usize,
    /// 국가 약자 필터(JP, KR …). 비어 있으면 전체다.
    pub countries: Vec<String>,
    /// 목록 캐시 파일을 둘 앱 데이터 폴더.
    pub appdata_dir: PathBuf,
    /// 목록 주소 하나를 받아 본문을 돌려주는 함수. R22 통합에서 프록시 경유 함수를 넘긴다.
    pub list_fetch: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,
}

/// 출구 하나의 연결 능력. 실제 구현은 OpenVPN 세션 위의 NetStack이고, 테스트는 가짜를 넣는다.
pub trait ExitLink: Send + Sync {
    fn tunnel_ip(&self) -> String;
    /// 출구 안에서 이름 풀이에 쓸 DNS 서버.
    fn dns_server(&self) -> Ipv4Addr;
    fn connect_tcp(&self, dst: SocketAddrV4, timeout: Duration) -> io::Result<Box<dyn VpnStream>>;
    fn udp_query(&self, dst: SocketAddrV4, payload: &[u8], timeout: Duration) -> io::Result<Vec<u8>>;
    fn stats(&self) -> NetStats;
    /// 세션이 끊겼으면 사유를 돌려준다.
    fn failure(&self) -> Option<String>;
    /// 테스트용: 출구의 서버 TCP 연결을 끊는다. 실제 구현만 동작하고 나머지는 아무것도 하지 않는다.
    #[cfg(test)]
    fn cut_tcp(&self) {}
}

/// 서버 하나에 출구 연결을 맺는다. 실제 구현은 OpenVPN 핸드셰이크와 NetStack 생성이고, 테스트는 가짜를 넣는다.
pub trait ExitConnector: Send + Sync {
    fn connect(&self, server: &VpnServer, timeout: Duration) -> Result<Box<dyn ExitLink>, String>;
}

/// VPN 출구 풀. 상태는 `Core`가 쥐고 백그라운드 스레드와 나눈다.
pub struct ExitPool {
    core: Arc<Core>,
}

impl ExitPool {
    /// 풀을 시작한다. 목록 받기·연결은 백그라운드 스레드에서 하므로 바로 돌아온다.
    pub fn start(opts: PoolOptions, router: Arc<dyn Router>, log: Sender<String>) -> Arc<ExitPool> {
        let target = opts.exits.clamp(1, MAX_EXITS);
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let core = Arc::new(Core::new(target, router, log, Arc::new(OvpnConnector)));
        *lock_recover(&core.stop_tx) = Some(stop_tx);
        core.lock().booting = true;
        let worker = Arc::clone(&core);
        thread::spawn(move || {
            Arc::clone(&worker).bootstrap(opts);
            worker.health_loop(stop_rx);
        });
        Arc::new(ExitPool { core })
    }
}

impl VpnDialer for ExitPool {
    fn dial(&self, host: &str, port: u16, timeout: Duration) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        self.core.dial(host, port, timeout)
    }

    fn dial_in(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
        country: Option<&str>,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        self.core.dial_in(host, port, timeout, country)
    }

    fn status(&self) -> VpnStatus {
        self.core.status()
    }

    fn shutdown(&self) {
        self.core.stop();
    }
}

impl Drop for ExitPool {
    fn drop(&mut self) {
        self.core.stop();
    }
}

/// 풀의 공유 상태. 목표 수, 라우터, 로그 채널, 접속 함수, 출구 목록과 후보 순위를 가진다.
struct Core {
    target: usize,
    router: Arc<dyn Router>,
    log_tx: Sender<String>,
    connector: Arc<dyn ExitConnector>,
    next_id: AtomicU32,
    /// 드롭되면 상태 점검 루프가 끝난다.
    stop_tx: Mutex<Option<Sender<()>>>,
    state: Mutex<State>,
    /// 출구가 붙거나 시작이 끝나거나 풀이 멈추면 깨운다. 첫 출구를 기다리는 dial이 쓴다.
    ready: Condvar,
    /// 지금 시각을 읽는 함수. 국가 출구 유휴 정리 테스트에서 시간을 주입한다.
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    /// 진행 중인 새 사이트 경쟁. 키는 "<국가>/<등록 도메인>"이고, 같은 사이트의 뒤 연결이 결과를 기다린다.
    flights: Mutex<HashMap<String, Arc<Flight>>>,
}

struct State {
    stopped: bool,
    /// 시작 단계(목록 받기와 첫 연결 시도)가 아직 도는 중이면 true다.
    booting: bool,
    phase: Phase,
    exits: Vec<Arc<Exit>>,
    /// 아직 시도하지 않은 후보. 빠른 시작에서는 score·ping 순이고, 측정이 끝나면 측정 순위로 바뀐다.
    queue: VecDeque<VpnServer>,
    /// 접속을 시도 중인 자리 수. 목표 수 계산에 넣는다.
    reserved: usize,
    /// 연결에 실패한 서버의 기억. 기억이 살아 있는 동안 후보에서 건너뛴다.
    failed: FailMemory,
    /// 목록 전체(모든 국가·TCP/UDP). 국가 출구 후보를 고를 때 쓴다. 국가 필터와 무관하다.
    servers: Vec<VpnServer>,
    /// 빠른 시작에서 잰 서버별 기준 지연(ms). TCP는 connect 시간, UDP는 VPN Gate ping이다.
    latency: HashMap<String, f64>,
    /// 국가별 출구 묶음. 키는 대문자 국가 약자다.
    countries: HashMap<String, CountryPool>,
    /// 기본 출구 후보의 국가 필터(시작할 때 받은 값). 큐가 바닥나면 이 필터로 목록 전체에서 큐를 다시 만든다.
    pool_countries: Vec<String>,
}

impl State {
    /// 지금 시도할 수 있는 후보의 위치다. 최근에 실패해 막힌 서버는 건너뛴다.
    fn candidate_at(&self, now: Instant) -> Option<usize> {
        self.queue.iter().position(|s| !self.failed.blocked(&server_key(s), now))
    }

    /// 시도할 후보가 없고 기본 출구가 `target`보다 적으며 기본·국가 출구의 접속 중인 시도도 없으면 목록 전체에서 큐를 다시 만든다.
    /// 국가 필터를 걸어 가까운 순으로 두고, 지금 붙어 있는 서버(기본·국가 출구)는 뺀다.
    /// 최근 실패한 서버도 큐에는 들어가지만 `FAIL_MEMORY`가 지날 때까지 `candidate_at`이 건너뛴다.
    /// 긴 세션에서 큐가 소모되어 출구가 0까지 줄고 회복하지 않던 문제를 막는다.
    fn rebuild_queue(&mut self, now: Instant, target: usize) {
        if self.stopped
            || self.exits.len() >= target
            || self.total_reserved() > 0
            || self.servers.is_empty()
            || self.candidate_at(now).is_some()
        {
            return;
        }
        // 출구의 addr는 server_key와 같은 `ip:port`다.
        let connected: Vec<String> = self.all_exits().iter().map(|e| e.addr.clone()).collect();
        let candidates: Vec<VpnServer> = pool_candidates(&self.servers, &self.pool_countries)
            .into_iter()
            .filter(|s| !connected.contains(&server_key(s)))
            .collect();
        self.queue = VecDeque::from(latency_order(candidates, &self.latency));
    }

    /// 기본 출구와 국가 출구를 모두 합친 지금 연결된 출구 수다.
    fn total_exits(&self) -> usize {
        self.exits.len() + self.countries.values().map(|p| p.exits.len()).sum::<usize>()
    }

    /// 기본 출구와 국가 출구의 접속 시도 중인 자리 수 합이다.
    fn total_reserved(&self) -> usize {
        self.reserved + self.countries.values().map(|p| p.reserved).sum::<usize>()
    }

    /// 기본 출구와 모든 국가 출구를 기본 출구 먼저, 국가는 코드 순으로 모은다.
    fn all_exits(&self) -> Vec<Arc<Exit>> {
        let mut out = self.exits.clone();
        let mut codes: Vec<&String> = self.countries.keys().collect();
        codes.sort();
        for code in codes {
            out.extend(self.countries[code].exits.iter().cloned());
        }
        out
    }
}

/// 국가 하나의 출구 묶음. 국가당 최대 `COUNTRY_EXITS_MAX`개를 유지한다.
struct CountryPool {
    exits: Vec<Arc<Exit>>,
    /// 이 나라 후보 큐. 가까운 TCP 후보가 먼저, UDP 후보가 뒤에 온다.
    queue: VecDeque<VpnServer>,
    /// 접속을 시도 중인 자리 수.
    reserved: usize,
    /// 마지막으로 이 나라를 쓴(연결을 열거나 연 연결이 살아 있던) 시각. 유휴 정리 기준이다.
    last_used: Instant,
    /// 마지막 연결 실패 사유. 출구를 붙이지 못했을 때 오류 문구에 넣는다.
    last_error: Option<String>,
}

impl CountryPool {
    /// 지금 시도할 수 있는 후보가 있는지 본다. 최근에 실패해 막힌 서버는 건너뛴다.
    fn has_candidate(&self, failed: &FailMemory, now: Instant) -> bool {
        self.queue.iter().any(|s| !failed.blocked(&server_key(s), now))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Loading,
    Ready,
}

/// 연결에 실패한 서버를 `ip:port` 키로 기억한다. 기억은 메모리에만 두고 풀이 끝나면 사라진다.
#[derive(Default)]
struct FailMemory {
    at: HashMap<String, Instant>,
}

impl FailMemory {
    fn mark(&mut self, key: &str, now: Instant) {
        self.at.insert(key.to_string(), now);
    }

    /// `FAIL_MEMORY` 안에 실패한 적이 있으면 막혀 있다.
    fn blocked(&self, key: &str, now: Instant) -> bool {
        self.at
            .get(key)
            .is_some_and(|&failed| now.saturating_duration_since(failed) < FAIL_MEMORY)
    }
}

/// 서버를 가리키는 키다(`ip:port`). 실패 기억과 측정 캐시가 같이 쓴다.
fn server_key(server: &VpnServer) -> String {
    format!("{}:{}", server.ip, server.config.remote_port)
}

/// 빠른 시작 후보 순서다. VPN Gate 점수가 높은 것부터, 같으면 핑이 짧은 것부터 나간다.
fn quick_order(mut servers: Vec<VpnServer>) -> Vec<VpnServer> {
    servers.sort_by(|a, b| b.score.cmp(&a.score).then(a.ping_ms.cmp(&b.ping_ms)));
    servers
}

/// 서버의 비교용 지연(ms)이다. TCP는 측정한 connect 시간(없으면 모름)이고,
/// UDP는 TCP connect로 잴 수 없어 VPN Gate 목록의 `ping_ms`를 쓰며 TCP 우선 여유(`UDP_LATENCY_MARGIN_MS`)를 더한다.
/// 그래서 같은 조건이면 TCP가 앞서고, UDP는 지연이 확실히 짧을 때만 앞에 온다.
fn effective_latency(server: &VpnServer, latency: &HashMap<String, f64>) -> Option<f64> {
    match server.config.proto {
        Proto::Tcp => latency.get(&server_key(server)).copied(),
        Proto::Udp => {
            let base = latency.get(&server_key(server)).copied().unwrap_or(f64::from(server.ping_ms));
            Some(base + UDP_LATENCY_MARGIN_MS)
        }
    }
}

/// 빠른 시작 순서다. 지연을 아는 서버(측정 캐시 또는 1라운드 짧은 측정)를 지연이 짧은 순으로 앞에 두고,
/// 모르는 서버는 점수 순으로 뒤에 둔다. 점수 순만 쓰면 먼 서버가 먼저 붙어 연결당 처리량이 떨어진다(창 크기 ÷ RTT).
fn latency_order(servers: Vec<VpnServer>, latency: &HashMap<String, f64>) -> Vec<VpnServer> {
    let mut servers = quick_order(servers);
    servers.sort_by(|a, b| match (effective_latency(a, latency), effective_latency(b, latency)) {
        (Some(x), Some(y)) => x
            .total_cmp(&y)
            .then_with(|| (a.config.proto == Proto::Udp).cmp(&(b.config.proto == Proto::Udp)))
            .then_with(|| a.ping_ms.cmp(&b.ping_ms)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    servers
}

/// 출구 하나. 연결 능력, 이름 풀이 캐시, 열린 연결 수, 지연과 연속 실패 기록을 가진다.
struct Exit {
    id: ExitId,
    host: String,
    /// 서버 주소(`ip:port`). 기록 표시용이다.
    addr: String,
    country: String,
    link: Box<dyn ExitLink>,
    names: Mutex<NameCache>,
    open: Arc<AtomicU32>,
    latency_ms: Mutex<Option<f64>>,
    fails: AtomicU32,
    /// 출구 자체의 왕복 시간(ms). `ExitView::rtt_ms`로 나간다.
    rtt_ms: Mutex<Option<f64>>,
    /// 출구를 만든 시각. 연결 표식의 마지막 I/O 시각(ms)을 이 시각부터 잰다.
    born: Instant,
    /// 열린 연결들의 표식. 바쁜 연결 수를 셀 때 버려진 것을 정리한다.
    marks: Mutex<Vec<Weak<OpenMark>>>,
    /// 진행 중인 연결 시도(이름 풀이와 TCP 연결) 수.
    pending: AtomicU32,
    /// 연속 탐침 무응답 수. `EXIT_PROBE_FAIL_LIMIT`에 닿으면 출구를 뺀다.
    probe_fails: AtomicU32,
    /// 능동 탐침 일정과 직전 점검의 수신 바이트.
    probe: Mutex<ProbeState>,
}

impl Exit {
    fn new(id: ExitId, server: &VpnServer, link: Box<dyn ExitLink>) -> Self {
        Self {
            id,
            host: server.host.clone(),
            addr: format!("{}:{}", server.ip, server.config.remote_port),
            country: server.country_short.clone(),
            link,
            names: Mutex::new(NameCache::default()),
            open: Arc::new(AtomicU32::new(0)),
            latency_ms: Mutex::new(None),
            fails: AtomicU32::new(0),
            rtt_ms: Mutex::new(None),
            born: Instant::now(),
            marks: Mutex::new(Vec::new()),
            pending: AtomicU32::new(0),
            probe_fails: AtomicU32::new(0),
            probe: Mutex::new(ProbeState::default()),
        }
    }

    /// 부하로 치는 연결 수. 최근 `BUSY_WINDOW` 안에 바이트가 오간 열린 연결과 진행 중인 연결 시도를 더한다.
    /// 오래 조용한 keep-alive 연결은 열려 있어도 세지 않는다.
    fn busy_streams(&self) -> u32 {
        let now = ms_since(self.born);
        let window = BUSY_WINDOW.as_millis() as u64;
        let mut marks = lock_recover(&self.marks);
        marks.retain(|m| m.strong_count() > 0);
        let active = marks
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|m| now.saturating_sub(m.last_io_ms.load(Ordering::Relaxed)) < window)
            .count() as u32;
        active + self.pending.load(Ordering::Relaxed)
    }

    /// 실패 사유. 세션이 끊겼거나, 탐침이 연속으로 무응답이거나, 연속 dial 실패가 한계에 닿았으면 Some이다.
    /// Some인 출구는 라우팅에서 빠진다.
    fn failure_reason(&self) -> Option<String> {
        self.dead_reason().or_else(|| {
            let fails = self.fails.load(Ordering::Relaxed);
            (fails >= FAIL_LIMIT).then(|| format!("연속 연결 실패 {fails}회"))
        })
    }

    /// 출구가 죽었다고 볼 사유. 세션이 끊겼거나 탐침이 연속으로 무응답이면 Some이다.
    fn dead_reason(&self) -> Option<String> {
        if let Some(reason) = self.link.failure() {
            return Some(reason);
        }
        let probe_fails = self.probe_fails.load(Ordering::Relaxed);
        (probe_fails >= EXIT_PROBE_FAIL_LIMIT).then(|| format!("탐침 무응답 {probe_fails}회"))
    }

    /// 출구를 풀에서 뺄 사유. 죽은 출구(`dead_reason`)만 뺀다. 연속 dial 실패는 목적지 탓(차단, RST)일 수 있어
    /// 라우팅에서만 빼고 탐침으로 확인한다. 다만 탐침 성공으로 dial 실패를 지운 뒤 `SUSPECT_GRACE`가 지나고
    /// `SUSPECT_WINDOW` 안에 다시 한계에 닿으면 DNS만 되고 TCP가 안 되는 반쯤 죽은 출구로 보고 뺀다.
    fn removal_reason(&self, now: Instant) -> Option<String> {
        self.dead_reason().or_else(|| {
            // 탐침 스레드가 probe 락 안에서 dial 실패를 지우고 cleared_at을 남기므로 두 값을 같은 락 안에서 읽는다.
            let probe = lock_recover(&self.probe);
            let fails = self.fails.load(Ordering::Relaxed);
            let again = fails >= FAIL_LIMIT
                && probe.cleared_at.is_some_and(|t| {
                    let since = now.saturating_duration_since(t);
                    SUSPECT_GRACE <= since && since < SUSPECT_WINDOW
                });
            again.then(|| {
                format!("연속 연결 실패 {fails}회, 탐침 정상 확인 뒤 {}분 안에 다시 실패", SUSPECT_WINDOW.as_secs() / 60)
            })
        })
    }

    fn view(&self) -> ExitView {
        ExitView {
            id: self.id,
            country: self.country.clone(),
            latency_ms: *lock_recover(&self.latency_ms),
            open_streams: self.open.load(Ordering::Relaxed),
            healthy: self.failure_reason().is_none(),
            rtt_ms: *lock_recover(&self.rtt_ms),
            busy_streams: self.busy_streams(),
        }
    }

    fn status(&self) -> ExitStatus {
        let stats = self.link.stats();
        ExitStatus {
            id: self.id,
            server_host: self.host.clone(),
            country: self.country.clone(),
            state: match self.failure_reason() {
                Some(reason) => format!("실패: {reason}"),
                None => "정상".to_string(),
            },
            tunnel_ip: Some(self.link.tunnel_ip()),
            latency_ms: *lock_recover(&self.latency_ms),
            open_streams: self.open.load(Ordering::Relaxed),
            bytes_in: stats.bytes_in,
            bytes_out: stats.bytes_out,
        }
    }

    fn record_success(&self, elapsed: Duration) {
        self.fails.store(0, Ordering::Relaxed);
        let ms = elapsed.as_secs_f64() * 1000.0;
        let mut latency = lock_recover(&self.latency_ms);
        *latency = Some(match *latency {
            None => ms,
            Some(prev) => prev * (1.0 - LATENCY_ALPHA) + ms * LATENCY_ALPHA,
        });
    }

    fn record_failure(&self) {
        self.fails.fetch_add(1, Ordering::Relaxed);
    }
}

/// 출구 하나의 능동 탐침 상태.
#[derive(Default)]
struct ProbeState {
    /// 탐침 스레드가 도는 중이면 true다. 출구마다 탐침은 하나만 띄운다.
    in_flight: bool,
    /// 마지막으로 탐침을 띄웠거나 수신 바이트 증가로 갈음한 시각.
    last: Option<Instant>,
    /// 직전 상태 점검에서 본 수신 바이트(`NetStats::bytes_in`).
    bytes_in: u64,
    /// 탐침 성공으로 연속 dial 실패를 지운 시각. `SUSPECT_GRACE` 안에 다시 지우면 처음 시각을 그대로 둔다.
    cleared_at: Option<Instant>,
}

impl Core {
    fn new(
        target: usize,
        router: Arc<dyn Router>,
        log_tx: Sender<String>,
        connector: Arc<dyn ExitConnector>,
    ) -> Self {
        Self::with_clock(target, router, log_tx, connector, Box::new(Instant::now))
    }

    fn with_clock(
        target: usize,
        router: Arc<dyn Router>,
        log_tx: Sender<String>,
        connector: Arc<dyn ExitConnector>,
        clock: Box<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self {
            target,
            router,
            log_tx,
            connector,
            next_id: AtomicU32::new(1),
            stop_tx: Mutex::new(None),
            state: Mutex::new(State {
                stopped: false,
                booting: false,
                phase: Phase::Loading,
                exits: Vec::new(),
                queue: VecDeque::new(),
                reserved: 0,
                failed: FailMemory::default(),
                servers: Vec::new(),
                latency: HashMap::new(),
                countries: HashMap::new(),
                // 시작할 때 국가 필터로 채운다. 비어 있으면 전체다.
                pool_countries: Vec::new(),
            }),
            ready: Condvar::new(),
            clock,
            flights: Mutex::new(HashMap::new()),
        }
    }

    fn now(&self) -> Instant {
        (self.clock)()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        lock_recover(&self.state)
    }

    fn log(&self, msg: impl Into<String>) {
        let _ = self.log_tx.send(msg.into());
    }

    /// 목록을 받고, score·ping 순 상위 후보에 목표 수 + 2개를 바로 동시에 연결한다. 전체 측정은 뒤에서 따로 돈다.
    fn bootstrap(self: Arc<Self>, opts: PoolOptions) {
        let PoolOptions { countries, appdata_dir, list_fetch, .. } = opts;
        // 목록 서버가 가끔 30초 넘게 응답하지 않는다. 실패하면 기다리던 연결은 풀어 주고,
        // 30초부터 두 배씩(최대 5분) 늘려 다시 받는다. 예전에는 한 번 실패하면 앱을 다시 켤 때까지 VPN이 멈췄다.
        let mut retry = LIST_RETRY_FIRST;
        let servers = loop {
            match acquire_servers(&appdata_dir, list_fetch.as_ref(), &self.log_tx) {
                Ok((servers, source)) => {
                    self.log(match source {
                        ListSource::Cache => "VPN 목록: 캐시 사용".to_string(),
                        ListSource::Fetched => "VPN 목록: 새로 받음".to_string(),
                        ListSource::Stale => "VPN 목록 받기 실패, 만료된 캐시 사용".to_string(),
                    });
                    break servers;
                }
                Err(e) => {
                    self.log(format!("VPN 목록을 받지 못했습니다: {e} ({}초 뒤 다시 받습니다)", retry.as_secs()));
                    self.set_queue(VecDeque::new());
                    self.finish_boot();
                    if !self.sleep_unless_stopped(retry) {
                        return;
                    }
                    retry = (retry * 2).min(LIST_RETRY_MAX);
                    self.lock().booting = true;
                }
            }
        };
        let candidates = pool_candidates(&servers, &countries);
        let latency = self.quick_latency(&candidates, &appdata_dir);
        let candidates = latency_order(candidates, &latency);
        self.log(format!(
            "VPN 후보 {}개(지연 확인 {}개), 가까운 서버부터 연결합니다",
            candidates.len(),
            latency.len()
        ));
        {
            let mut st = self.lock();
            st.servers = servers;
            st.latency = latency;
            st.pool_countries = countries;
        }
        self.set_queue(VecDeque::from(candidates.clone()));
        let measurer = Arc::clone(&self);
        thread::spawn(move || measurer.measure_and_rank(candidates, appdata_dir));
        // 첫 연결 시도는 기다리지 않고 돌아와 상태 점검 루프가 바로 돈다.
        // 시작 단계는 이 시도들이 모두 끝나거나 목표 출구에 닿으면 한 번만 끝낸다.
        let attempts = self.fill(SPARE_ATTEMPTS);
        self.finish_boot_when_done(attempts);
    }

    /// 시작 단계를 끝낼 때를 기다리는 스레드를 띄운다. 부팅 시도가 모두 끝나거나 출구가 목표 수에 닿거나
    /// 풀이 멈추면 `finish_boot`를 한 번 부른다. 남은 여분 시도는 기다리지 않고 버리며, 나중에 붙으면
    /// `commit`이 거절하면서 서버를 큐 앞으로 되돌린다.
    fn finish_boot_when_done(self: &Arc<Self>, attempts: Vec<thread::JoinHandle<()>>) {
        let booter = Arc::clone(self);
        thread::spawn(move || {
            let mut st = booter.lock();
            loop {
                if st.stopped
                    || st.exits.len() >= booter.target
                    || attempts.iter().all(|attempt| attempt.is_finished())
                {
                    break;
                }
                let (next, _) = booter
                    .ready
                    .wait_timeout(st, Duration::from_millis(20))
                    .unwrap_or_else(|e| e.into_inner());
                st = next;
            }
            drop(st);
            booter.finish_boot();
        });
    }

    /// 빠른 시작 순서에 쓸 서버별 지연(ms). 측정 캐시가 후보 절반 이상을 덮으면 캐시만 쓰고,
    /// 아니면 전체 후보를 1라운드·짧은 제한 시간으로 동시에 잰다(1초 안팎).
    fn quick_latency(&self, candidates: &[VpnServer], appdata_dir: &Path) -> HashMap<String, f64> {
        let now = vpngate::unix_now();
        let cache = vpngate::load_probe_cache(&vpngate::probe_cache_path(appdata_dir), now, vpngate::PROBE_CACHE_MAX_AGE);
        let mut latency: HashMap<String, f64> = candidates
            .iter()
            .filter_map(|s| cache.get(&server_key(s)).map(|&(ms, _)| (server_key(s), ms)))
            .collect();
        // UDP 서버는 TCP connect로 잴 수 없고 probe_all도 건너뛴다. VPN Gate가 목록에 적은 ping_ms를 대신 쓴다.
        // OpenVPN 하드 리셋 왕복 시간으로 재는 방법은 아직 쓰지 않는다.
        for s in candidates.iter().filter(|s| s.config.proto == Proto::Udp) {
            latency.insert(server_key(s), f64::from(s.ping_ms));
        }
        let tcp_count = candidates.iter().filter(|s| s.config.proto == Proto::Tcp).count();
        let known_tcp = candidates
            .iter()
            .filter(|s| s.config.proto == Proto::Tcp && latency.contains_key(&server_key(s)))
            .count();
        if known_tcp * 2 >= tcp_count {
            return latency;
        }
        for probe in vpngate::probe_all(candidates, 1, QUICK_PROBE_TIMEOUT, 64) {
            if let (Some(ms), Some(server)) = (probe.avg_ms, candidates.get(probe.idx)) {
                latency.insert(server_key(server), ms);
            }
        }
        latency
    }

    /// 목록 전체를 TCP로 재서 측정 캐시에 넣고, 아직 시도하지 않은 후보의 순서를 측정 순위로 바꾼다.
    /// 측정은 빠른 시작을 기다리지 않는다. 결과는 교체 후보 순위에만 쓴다.
    fn measure_and_rank(&self, candidates: Vec<VpnServer>, appdata_dir: PathBuf) {
        let path = vpngate::probe_cache_path(&appdata_dir);
        let now = vpngate::unix_now();
        let mut cache = vpngate::load_probe_cache(&path, now, vpngate::PROBE_CACHE_MAX_AGE);
        let unmeasured: Vec<VpnServer> = candidates
            .iter()
            .filter(|s| s.config.proto == Proto::Tcp && !cache.contains_key(&server_key(s)))
            .cloned()
            .collect();
        if !unmeasured.is_empty() {
            let probes = vpngate::probe_all(&unmeasured, PROBE_ROUNDS, PROBE_TIMEOUT, vpngate::DEFAULT_MAX_THREADS);
            for probe in probes {
                if let (Some(ms), Some(server)) = (probe.avg_ms, unmeasured.get(probe.idx)) {
                    cache.insert(server_key(server), (ms, now));
                }
            }
            if let Err(e) = vpngate::save_probe_cache(&path, &cache) {
                self.log(format!("VPN 측정 캐시 저장 실패: {e}"));
            }
        }
        let probes: Vec<Probe> = candidates
            .iter()
            .enumerate()
            .filter_map(|(idx, server)| {
                if server.config.proto == Proto::Udp {
                    // UDP는 TCP connect 측정 대신 VPN Gate ping에 TCP 우선 여유를 더한 값을 측정값처럼 쓴다.
                    return Some(Probe {
                        idx,
                        ok: 1,
                        rounds: 1,
                        avg_ms: Some(f64::from(server.ping_ms) + UDP_LATENCY_MARGIN_MS),
                        skipped: false,
                    });
                }
                cache.get(&server_key(server)).map(|&(ms, _)| Probe {
                    idx,
                    ok: 1,
                    rounds: 1,
                    avg_ms: Some(ms),
                    skipped: false,
                })
            })
            .collect();
        let order = vpngate::rank(&candidates, &probes);
        let position: HashMap<String, usize> = order
            .iter()
            .enumerate()
            .map(|(pos, &i)| (server_key(&candidates[i]), pos))
            .collect();
        let mut st = self.lock();
        if st.stopped {
            return;
        }
        st.queue
            .make_contiguous()
            .sort_by_key(|s| position.get(&server_key(s)).copied().unwrap_or(usize::MAX));
        drop(st);
        self.log(format!("VPN 서버 측정 완료: {}개 중 {}개", candidates.len(), probes.len()));
    }

    /// 시작 단계가 끝났음을 알린다. 첫 출구를 기다리던 dial은 깨어나 결과를 본다.
    /// `dur` 동안 기다린다. 그사이 풀이 꺼지면 false다(1초마다 확인).
    fn sleep_unless_stopped(&self, dur: Duration) -> bool {
        let end = Instant::now() + dur;
        loop {
            if self.lock().stopped {
                return false;
            }
            let Some(left) = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                return true;
            };
            thread::sleep(left.min(Duration::from_secs(1)));
        }
    }

    fn finish_boot(&self) {
        self.lock().booting = false;
        self.ready.notify_all();
    }

    /// 주기마다 실패한 출구를 빼고 다음 순위로 채운다. 풀이 꺼지면 끝난다.
    fn health_loop(self: &Arc<Self>, stop_rx: Receiver<()>) {
        loop {
            match stop_rx.recv_timeout(HEALTH_INTERVAL) {
                Err(RecvTimeoutError::Timeout) => self.health_check(),
                _ => return,
            }
        }
    }

    /// 주기마다 실패한 출구를 빼고 다음 순위로 채운다. 국가 출구도 실패하면 바꾸고, 오랫동안 쓰지 않으면 닫는다.
    /// 출구마다 능동 탐침을 띄워 조용히 죽은 출구도 찾는다(`probe_exits`).
    fn health_check(self: &Arc<Self>) {
        let now = self.now();
        self.probe_exits(now);
        let mut dead: Vec<(Arc<Exit>, String)> = Vec::new();
        let mut idle: Vec<(String, Vec<Arc<Exit>>)> = Vec::new();
        let mut refill: Vec<String> = Vec::new();
        {
            let mut st = self.lock();
            if st.stopped {
                return;
            }
            let mut alive = Vec::with_capacity(st.exits.len());
            for exit in std::mem::take(&mut st.exits) {
                match exit.removal_reason(now) {
                    Some(reason) => dead.push((exit, reason)),
                    None => alive.push(exit),
                }
            }
            st.exits = alive;

            let codes: Vec<String> = st.countries.keys().cloned().collect();
            for code in codes {
                let idle_due = {
                    let pool = st.countries.get_mut(&code).expect("국가 묶음이 있어야 한다");
                    let mut alive = Vec::with_capacity(pool.exits.len());
                    for exit in std::mem::take(&mut pool.exits) {
                        match exit.removal_reason(now) {
                            Some(reason) => dead.push((exit, reason)),
                            None => alive.push(exit),
                        }
                    }
                    pool.exits = alive;
                    // 연결을 시도 중이거나 열린 연결이 있으면 방금 쓴 것으로 본다.
                    if pool.reserved > 0 || pool.exits.iter().any(|e| e.open.load(Ordering::Relaxed) > 0) {
                        pool.last_used = now;
                    }
                    pool.reserved == 0 && now.saturating_duration_since(pool.last_used) >= COUNTRY_IDLE
                };
                if idle_due {
                    let pool = st.countries.remove(&code).expect("국가 묶음이 있어야 한다");
                    if !pool.exits.is_empty() {
                        idle.push((code, pool.exits));
                    }
                } else {
                    refill.push(code);
                }
            }
        }
        for (exit, reason) in &dead {
            self.router.forget_exit(exit.id);
            self.log(format!("출구 제외: {} ({}) — {reason}", exit.host, exit.addr));
        }
        for (code, exits) in &idle {
            for exit in exits {
                self.router.forget_exit(exit.id);
            }
            self.log(format!(
                "국가 출구 닫음: {code} {}개 ({}분 유휴)",
                exits.len(),
                COUNTRY_IDLE.as_secs() / 60
            ));
        }
        // 빠진 출구의 서버는 실패로 기억해 `FAIL_MEMORY` 동안 다시 고르지 않는다. addr는 server_key와 같은 `ip:port`다.
        if !dead.is_empty() {
            let mut st = self.lock();
            for (exit, _) in &dead {
                st.failed.mark(&exit.addr, now);
            }
        }
        // NetStack을 내리는 일(종료 신호와 join)은 상태 락 밖, 따로 띄운 스레드에서 한다.
        // 멈춘 터널 스레드가 있어도 점검 루프는 막히지 않는다.
        if !dead.is_empty() || !idle.is_empty() {
            thread::spawn(move || drop((dead, idle)));
        }
        // 교체 시도는 기다리지 않는다. 핸드셰이크가 길어도 다음 점검이 제때 돈다.
        drop(self.fill(0));
        for code in refill {
            self.start_country_attempts(&code);
        }
    }

    /// 기본 출구와 국가 출구마다 능동 탐침을 띄운다. 탐침은 출구 안 DNS 서버에 질의 하나를 보내 터널 왕복을 본다.
    /// 탐침이 도는 출구는 건너뛰고, 마지막 탐침 뒤 `EXIT_PROBE_INTERVAL`이 지났거나 의심스러운 출구(연속 dial 실패가
    /// 한계에 닿았거나 직전 탐침이 무응답)만 띄운다. 직전 점검 뒤 받은 바이트가 늘었으면 데이터 경로가 살아 있으므로
    /// 탐침 없이 성공으로 친다. dial 실패로 의심 중인 출구는 DNS만 살아 있을 수 있어 바이트 증가로 갈음하지 않는다.
    /// 탐침은 출구마다 따로 스레드에서 돌아 상태 점검을 막지 않는다.
    fn probe_exits(self: &Arc<Self>, now: Instant) {
        let exits = {
            let st = self.lock();
            if st.stopped {
                return;
            }
            st.all_exits()
        };
        for exit in exits {
            if exit.removal_reason(now).is_some() {
                continue;
            }
            let suspect = exit.fails.load(Ordering::Relaxed) >= FAIL_LIMIT;
            let bytes_in = exit.link.stats().bytes_in;
            {
                let mut probe = lock_recover(&exit.probe);
                let grew = bytes_in > probe.bytes_in;
                probe.bytes_in = bytes_in;
                if probe.in_flight {
                    continue;
                }
                if grew && !suspect {
                    exit.probe_fails.store(0, Ordering::Relaxed);
                    probe.last = Some(now);
                    continue;
                }
                let due = suspect
                    || exit.probe_fails.load(Ordering::Relaxed) > 0
                    || probe.last.is_none_or(|t| now.saturating_duration_since(t) >= EXIT_PROBE_INTERVAL);
                if !due {
                    continue;
                }
                probe.in_flight = true;
                probe.last = Some(now);
            }
            let core = Arc::clone(self);
            thread::spawn(move || core.probe_one(&exit, suspect, now));
        }
    }

    /// 탐침 하나를 보내고 결과를 출구에 남긴다. 질의 id가 맞는 응답이면 NXDOMAIN이라도 터널 왕복이 산 것이므로 성공이다.
    /// 성공하면 걸린 시간을 `rtt_ms` 이동 평균에 넣고 탐침 무응답 수를 지운다. dial 실패로 의심 중이었으면 그 실패는
    /// 목적지 탓으로 보고 dial 실패 수도 지운다. 무응답이면 탐침 무응답 수를 하나 올린다. `at`은 탐침을 띄운 점검 시각이다.
    fn probe_one(&self, exit: &Exit, suspect: bool, at: Instant) {
        let id = next_query_id();
        let query = doh::build_query(id, EXIT_PROBE_NAME);
        let dst = SocketAddrV4::new(exit.link.dns_server(), DNS_PORT);
        let started = Instant::now();
        let answered = exit
            .link
            .udp_query(dst, &query, EXIT_PROBE_TIMEOUT)
            .is_ok_and(|reply| reply.get(..2) == Some(&id.to_be_bytes()[..]));
        let mut cleared = 0;
        if answered {
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            {
                let mut rtt = lock_recover(&exit.rtt_ms);
                *rtt = Some(match *rtt {
                    None => ms,
                    Some(prev) => prev * (1.0 - LATENCY_ALPHA) + ms * LATENCY_ALPHA,
                });
            }
            exit.probe_fails.store(0, Ordering::Relaxed);
        } else {
            exit.probe_fails.fetch_add(1, Ordering::Relaxed);
        }
        let bytes_in = exit.link.stats().bytes_in;
        {
            let mut probe = lock_recover(&exit.probe);
            if answered {
                // 탐침 자신의 응답 바이트를 다음 점검이 데이터 경로 증거로 세지 않게 다시 찍는다.
                probe.bytes_in = bytes_in;
                if suspect {
                    // removal_reason이 지운 실패 수와 새 cleared_at을 함께 보도록 같은 락 안에서 바꾼다.
                    cleared = exit.fails.swap(0, Ordering::Relaxed);
                    if !probe.cleared_at.is_some_and(|t| at.saturating_duration_since(t) < SUSPECT_GRACE) {
                        probe.cleared_at = Some(at);
                    }
                }
            }
            probe.in_flight = false;
        }
        if cleared > 0 {
            self.log(format!("출구 유지: {} ({}) — 연속 연결 실패 {cleared}회지만 탐침 응답 정상", exit.host, exit.addr));
            // 다시 건강해진 출구를 국가 dial이 바로 쓰도록 상태 락을 잡은 채 깨운다.
            let _st = self.lock();
            self.ready.notify_all();
        }
    }

    fn set_queue(&self, queue: VecDeque<VpnServer>) {
        let mut st = self.lock();
        st.queue = queue;
        st.phase = Phase::Ready;
    }

    #[allow(dead_code)] // 테스트와 이후 UI에서 쓴다
    fn stopped(&self) -> bool {
        self.lock().stopped
    }

    /// 테스트용: 출구 `id`의 서버 TCP 연결을 끊는다. 그런 출구가 없으면 false다.
    #[cfg(test)]
    fn cut_exit(&self, id: ExitId) -> bool {
        let exit = self.lock().all_exits().into_iter().find(|e| e.id == id);
        match exit {
            Some(exit) => {
                exit.link.cut_tcp();
                true
            }
            None => false,
        }
    }

    /// 건강한 출구가 하나도 없고 시작 단계가 아직 도는 중이면 첫 출구가 붙을 때까지 `deadline`까지 기다린다.
    /// 그 밖에는 기다리지 않는다. 시작이 끝났는데 출구가 없으면 바로 돌아오고, 호출자가 라우팅에서 실패로 끝낸다.
    /// 실제로 기다린 끝에 건강한 출구가 생겼으면 그때부터 적어도 `POST_WAIT_BUDGET`이 남도록 `deadline`을 늦춘다.
    fn wait_for_exit(&self, deadline: &mut Instant) -> io::Result<Vec<Arc<Exit>>> {
        let mut st = self.lock();
        let mut waited = false;
        loop {
            if st.stopped {
                return Err(not_connected("VPN 풀이 종료되었습니다"));
            }
            if !st.booting || st.exits.iter().any(|e| e.failure_reason().is_none()) {
                break;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                break;
            };
            st = self.ready.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
            waited = true;
        }
        if waited && st.exits.iter().any(|e| e.failure_reason().is_none()) {
            extend_after_wait(deadline);
        }
        Ok(st.exits.clone())
    }

    /// 목표 수에 `spare`를 더한 자리에서 지금 있는 출구와 접속 중인 자리를 뺀 수다.
    /// 출구가 목표 수에 찼거나 시도할 후보가 없으면 0이다.
    fn missing(&self, spare: usize) -> usize {
        let now = self.now();
        let st = self.lock();
        if st.exits.len() >= self.target || st.candidate_at(now).is_none() {
            return 0;
        }
        (self.target + spare).saturating_sub(st.exits.len() + st.reserved)
    }

    /// 빈 자리마다 자리를 잡고 워커 스레드 하나를 띄워 후보를 순위대로 시도한다.
    /// 핸드셰이크를 기다리지 않고 워커 핸들을 돌려준다. 상태 점검은 핸들을 버리고, 시작 단계는 핸들로 끝을 기다린다.
    /// 시도할 후보가 없으면 먼저 목록 전체에서 큐를 다시 만든다.
    fn fill(self: &Arc<Self>, spare: usize) -> Vec<thread::JoinHandle<()>> {
        let now = self.now();
        self.lock().rebuild_queue(now, self.target);
        let need = self.missing(spare);
        let mut workers = Vec::with_capacity(need);
        for _ in 0..need {
            if !self.reserve(spare) {
                break;
            }
            let worker = Arc::clone(self);
            workers.push(thread::spawn(move || worker.fill_one()));
        }
        workers
    }

    /// 잡아 둔 자리 하나로 후보를 순위대로 시도한다. 성공하면 출구로 넣고 끝낸다.
    /// 출구가 목표 수에 차면 다음 후보를 꺼내지 않고 자리를 푼다.
    fn fill_one(&self) {
        while let Some(server) = self.next_candidate() {
            match self.connector.connect(&server, HANDSHAKE_TIMEOUT) {
                Ok(link) => {
                    self.commit(&server, link);
                    return;
                }
                Err(e) => {
                    let now = self.now();
                    self.lock().failed.mark(&server_key(&server), now);
                    self.log(format!("출구 건너뜀: {} ({}:{}) — {e}", server.host, server.ip, server.config.remote_port));
                }
            }
        }
        if self.release() {
            self.log("VPN 후보 서버를 모두 시도했습니다");
        }
    }

    /// 출구가 목표 수보다 적고 목표 수에 `spare`를 더한 자리가 남았으면 자리 하나를 잡는다.
    fn reserve(&self, spare: usize) -> bool {
        let mut st = self.lock();
        if st.stopped || st.exits.len() >= self.target || st.exits.len() + st.reserved >= self.target + spare {
            return false;
        }
        st.reserved += 1;
        true
    }

    /// 잡아 둔 자리를 푼다. 풀이 켜져 있고 출구가 아직 목표 수보다 적으면(후보가 바닥난 경우) true다.
    fn release(&self) -> bool {
        let mut st = self.lock();
        st.reserved = st.reserved.saturating_sub(1);
        !st.stopped && st.exits.len() < self.target
    }

    /// 다음에 시도할 후보를 큐에서 꺼낸다. 풀이 꺼졌거나 출구가 목표 수에 찼으면 None이다.
    fn next_candidate(&self) -> Option<VpnServer> {
        let now = self.now();
        let mut st = self.lock();
        if st.stopped || st.exits.len() >= self.target {
            return None;
        }
        let at = st.candidate_at(now)?;
        st.queue.remove(at)
    }

    /// 잡아 둔 자리에 연결을 넣는다. 그사이 풀이 꺼졌거나 출구가 목표 수에 찼으면(여분 시도) 연결을 버린다.
    fn commit(&self, server: &VpnServer, link: Box<dyn ExitLink>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let exit = Arc::new(Exit::new(id, server, link));
        let count = {
            let mut st = self.lock();
            *lock_recover(&exit.rtt_ms) = effective_latency(server, &st.latency);
            st.reserved = st.reserved.saturating_sub(1);
            let total = st.total_exits();
            if st.stopped || st.exits.len() >= self.target || total >= TOTAL_EXITS_MAX {
                // 연결은 버리되, 여분 시도로 넘치게 붙은 가까운 서버는 다음 교체 후보로 큐 앞에 되돌린다.
                if !st.stopped {
                    st.queue.push_front(server.clone());
                }
                return;
            }
            st.exits.push(Arc::clone(&exit));
            st.exits.len()
        };
        self.ready.notify_all();
        self.log(format!(
            "출구 연결: {} ({}) 터널 {} — {count}/{}",
            exit.host,
            exit.country,
            exit.link.tunnel_ip(),
            self.target
        ));
    }

    /// 국가 출구를 최대 `COUNTRY_EXITS_MAX`개까지 채우는 워커를 띄운다. 이미 있는 출구는 세지 않는다.
    /// 시도 자리(reserved)를 먼저 잡고 스레드를 띄우므로 호출자는 기다리지 않는다.
    fn start_country_attempts(self: &Arc<Self>, code: &str) -> bool {
        let now = self.now();
        let mut dead: Vec<Arc<Exit>> = Vec::new();
        let n = {
            let mut st = self.lock();
            if st.stopped || st.phase != Phase::Ready {
                return false;
            }
            let server_count = st.servers.iter().filter(|s| s.country_short.eq_ignore_ascii_case(code)).count();
            if !st.countries.contains_key(code) {
                let queue = VecDeque::from(country_candidates(&st.servers, &st.latency, code));
                st.countries.insert(
                    code.to_string(),
                    CountryPool {
                        exits: Vec::new(),
                        queue,
                        reserved: 0,
                        last_used: now,
                        last_error: (server_count == 0).then(|| format!("목록에 {code} 서버가 없습니다")),
                    },
                );
            }
            let total = st.total_exits();
            let total_reserved = st.total_reserved();
            let State { countries, failed, .. } = &mut *st;
            let pool = countries.get_mut(code).expect("국가 묶음이 있어야 한다");
            // 끊긴 국가 출구는 먼저 뺀다. health_check 밖에서도 불릴 수 있다.
            let mut alive = Vec::with_capacity(pool.exits.len());
            for exit in std::mem::take(&mut pool.exits) {
                if exit.removal_reason(now).is_none() {
                    alive.push(exit);
                } else {
                    dead.push(exit);
                }
            }
            pool.exits = alive;
            if pool.reserved > 0 || pool.exits.iter().any(|e| e.open.load(Ordering::Relaxed) > 0) {
                pool.last_used = now;
            }
            let now_real = Instant::now();
            let room = if pool.exits.len() < COUNTRY_EXITS_MAX {
                COUNTRY_PARALLEL.saturating_sub(pool.reserved)
            } else {
                0
            };
            let cap_room = TOTAL_EXITS_MAX.saturating_sub(total + total_reserved);
            let candidates = pool.queue.iter().filter(|s| !failed.blocked(&server_key(s), now_real)).count();
            let attempts = room.min(cap_room).min(candidates);
            if attempts == 0 || !pool.has_candidate(failed, now_real) {
                if pool.exits.is_empty() && pool.reserved == 0 {
                    if cap_room == 0 && room > 0 {
                        pool.last_error = Some(format!("전체 출구 상한({TOTAL_EXITS_MAX}개)에 도달했습니다"));
                    } else if pool.last_error.is_none() {
                        pool.last_error = Some(format!("{code} 후보가 없습니다"));
                    }
                }
                0
            } else {
                pool.reserved += attempts;
                attempts
            }
        };
        for exit in &dead {
            self.router.forget_exit(exit.id);
            self.log(format!("국가 출구 제외: [{}] {} ({})", exit.country, exit.host, exit.addr));
        }
        drop(dead);
        if n == 0 {
            return false;
        }
        self.ready.notify_all();
        for _ in 0..n {
            let worker = Arc::clone(self);
            let code = code.to_string();
            thread::spawn(move || worker.country_fill_one(&code));
        }
        true
    }

    /// 국가 출구 워커 하나. 잡아 둔 자리에서 후보를 하나씩 시도해 성공하면 출구로 넣고 끝낸다.
    /// 후보가 없거나 상한에 차면 자리를 풀고 last_error를 남긴다.
    fn country_fill_one(self: Arc<Self>, code: &str) {
        loop {
            let now = Instant::now();
            let mut done = false;
            let next = {
                let mut st = self.lock();
                let total = st.total_exits();
                let stopped = st.stopped;
                let State { countries, failed, .. } = &mut *st;
                let Some(pool) = countries.get_mut(code) else {
                    return;
                };
                if stopped || total >= TOTAL_EXITS_MAX || pool.exits.len() >= COUNTRY_EXITS_MAX {
                    pool.reserved = pool.reserved.saturating_sub(1);
                    if pool.exits.is_empty() && pool.reserved == 0 && pool.last_error.is_none() {
                        pool.last_error = Some(if total >= TOTAL_EXITS_MAX {
                            format!("전체 출구 상한({TOTAL_EXITS_MAX}개)에 도달했습니다")
                        } else {
                            format!("{code} 국가 출구 자리가 이미 찼습니다")
                        });
                    }
                    done = true;
                    None
                } else {
                    let at = pool.queue.iter().position(|s| !failed.blocked(&server_key(s), now));
                    match at {
                        Some(at) => pool.queue.remove(at),
                        None => {
                            pool.reserved = pool.reserved.saturating_sub(1);
                            if pool.exits.is_empty() && pool.reserved == 0 && pool.last_error.is_none() {
                                pool.last_error = Some(format!("{code} 후보가 없습니다"));
                            }
                            done = true;
                            None
                        }
                    }
                }
            };
            if done {
                self.ready.notify_all();
                return;
            }
            let Some(server) = next else {
                continue;
            };
            match self.connector.connect(&server, HANDSHAKE_TIMEOUT) {
                Ok(link) => {
                    self.commit_country(code, &server, link);
                    return;
                }
                Err(e) => {
                    {
                        let mut st = self.lock();
                        st.failed.mark(&server_key(&server), Instant::now());
                        if let Some(pool) = st.countries.get_mut(code) {
                            pool.last_error = Some(format!("{}: {e}", server.host));
                        }
                    }
                    self.log(format!(
                        "국가 출구 건너뜀: [{code}] {} ({}:{}) — {e}",
                        server.host, server.ip, server.config.remote_port
                    ));
                }
            }
        }
    }

    /// 국가 출구를 묶음에 넣는다. 그사이 풀이 꺼졌거나 상한에 찼으면 연결을 버린다.
    fn commit_country(&self, code: &str, server: &VpnServer, link: Box<dyn ExitLink>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let exit = Arc::new(Exit::new(id, server, link));
        let now = self.now();
        let mut accepted_count = None;
        {
            let mut st = self.lock();
            *lock_recover(&exit.rtt_ms) = effective_latency(server, &st.latency);
            let total = st.total_exits();
            let stopped = st.stopped;
            let Some(pool) = st.countries.get_mut(code) else {
                return;
            };
            pool.reserved = pool.reserved.saturating_sub(1);
            if stopped || pool.exits.len() >= COUNTRY_EXITS_MAX || total >= TOTAL_EXITS_MAX {
                // 자리만 풀고 연결은 버린다. 동시 시도로 넘치게 붙은 좋은 서버는 교체 후보로 다시 앞에 둔다.
                if !stopped {
                    pool.queue.push_front(server.clone());
                }
            } else {
                pool.exits.push(Arc::clone(&exit));
                pool.last_used = now;
                pool.last_error = None;
                accepted_count = Some(pool.exits.len());
            }
        }
        self.ready.notify_all();
        if let Some(count) = accepted_count {
            self.log(format!(
                "국가 출구 연결: [{code}] {} ({}) 터널 {} — {count}/{COUNTRY_EXITS_MAX}",
                exit.host,
                exit.country,
                exit.link.tunnel_ip(),
            ));
        }
    }

    fn dial(&self, host: &str, port: u16, timeout: Duration) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let mut deadline = Instant::now() + timeout;
        let exits = self.wait_for_exit(&mut deadline)?;
        self.dial_routed(&exits, host, port, deadline, "", |reason| not_connected(reason))
    }

    /// 라우터에 출구를 묻고 헤지 다이얼로 연다. dial과 dial_country가 같이 쓴다.
    /// 새 사이트 경쟁(Race)이 같은 묶음(`scope`)에서 같은 등록 도메인으로 이미 진행 중이면 그 경쟁이 끝나거나
    /// H가 지날 때까지 한 번 기다린 뒤 다시 묻는다. 보통은 그사이 생긴 고정 출구(Single)로 가서 첫 연결들이 한 출구에 모인다.
    fn dial_routed(
        &self,
        exits: &[Arc<Exit>],
        host: &str,
        port: u16,
        deadline: Instant,
        scope: &str,
        no_exit: impl Fn(&str) -> io::Error,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let key = format!("{scope}/{}", crate::dns::registrable_domain(host));
        let mut waited = false;
        loop {
            let views: Vec<ExitView> = exits.iter().map(|e| e.view()).collect();
            let started = Instant::now();
            // 라우팅과 경쟁 등록을 한 락 안에서 해서, 앞 경쟁이 고정을 남기기 전에 내린 Race 결정이 새 경쟁을 열지 못하게 한다.
            let mut flights = lock_recover(&self.flights);
            let (ids, racing) = match self.router.route(host, &views) {
                RouteDecision::Single(id) => (vec![id], false),
                RouteDecision::Race(ids) => (ids, true),
                RouteDecision::NoExit(reason) => return Err(no_exit(&reason)),
            };
            let mut lead = None;
            if racing {
                match flights.get(&key) {
                    Some(flight) if !waited => {
                        let flight = Arc::clone(flight);
                        drop(flights);
                        waited = true;
                        let hedge = views.iter().filter(|v| ids.contains(&v.id)).map(hedge_delay).max();
                        flight.wait(deadline.min(Instant::now() + hedge.unwrap_or(HEDGE_DEFAULT)));
                        continue;
                    }
                    // 한 번 기다렸는데도 경쟁 중이면 따로 경쟁한다.
                    Some(_) => {}
                    None => {
                        let flight = Arc::new(Flight::default());
                        flights.insert(key.clone(), Arc::clone(&flight));
                        lead = Some(FlightGuard { flights: &self.flights, key: key.clone(), flight });
                    }
                }
            }
            drop(flights);
            let (stream, id) =
                self.dial_legs(exits, &ids, host, port, deadline.saturating_duration_since(Instant::now()))?;
            self.router.report_success(host, id, started.elapsed().as_secs_f64() * 1000.0);
            // 고정이 생긴 뒤에 기다리는 연결을 깨운다. 실패하면(위 `?`) 깨어난 연결이 따로 경쟁한다.
            drop(lead);
            return Ok((stream, id));
        }
    }

    fn dial_in(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        timeout: Duration,
        country: Option<&str>,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        match country.map(str::trim).filter(|c| !c.is_empty()) {
            None => self.dial(host, port, timeout),
            Some(code) => self.dial_country(host, port, timeout, &code.to_ascii_uppercase()),
        }
    }

    /// 국가 출구로만 연다. 건강한 출구가 없으면 그 나라 후보에 최대 2곳 동시 연결을 시작하고
    /// 첫 출구가 붙을 때까지 `timeout`까지 기다린다. 다른 나라 출구로는 넘어가지 않는다.
    fn dial_country(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        timeout: Duration,
        code: &str,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let mut deadline = Instant::now() + timeout;
        let exits = self.wait_country(code, &mut deadline)?;
        // 백업 leg도 같은 나라 출구에서만 고른다.
        self.dial_routed(&exits, host, port, deadline, code, |reason| country_error(code, reason))
    }

    /// 그 나라의 건강한 출구를 돌려준다. 없으면 후보 연결을 시작하고 첫 출구가 붙거나
    /// 후보·시간이 다할 때까지 기다린다. 실패하면 "<국가> 출구를 붙이지 못했습니다: <사유>" 오류다.
    /// 실제로 기다린 끝에 출구가 생겼으면 그때부터 적어도 `POST_WAIT_BUDGET`이 남도록 `deadline`을 늦춘다.
    fn wait_country(self: &Arc<Self>, code: &str, deadline: &mut Instant) -> io::Result<Vec<Arc<Exit>>> {
        let mut waited = false;
        loop {
            {
                let mut st = self.lock();
                while st.phase == Phase::Loading && st.booting && !st.stopped {
                    let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                        return Err(country_error(code, "목록 받는 시간 초과"));
                    };
                    st = self.ready.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
                    waited = true;
                }
                if st.stopped {
                    return Err(country_error(code, "VPN 풀이 종료되었습니다"));
                }
                if st.phase != Phase::Ready {
                    return Err(country_error(code, "목록이 준비되지 않았습니다"));
                }
            }
            self.start_country_attempts(code);
            let now = self.now();
            let mut st = self.lock();
            if let Some(pool) = st.countries.get_mut(code) {
                if pool.reserved > 0
                    || pool
                        .exits
                        .iter()
                        .any(|e| e.failure_reason().is_none() || e.open.load(Ordering::Relaxed) > 0)
                {
                    pool.last_used = now;
                }
                let healthy: Vec<Arc<Exit>> = pool
                    .exits
                    .iter()
                    .filter(|e| e.failure_reason().is_none())
                    .cloned()
                    .collect();
                if !healthy.is_empty() {
                    if waited {
                        extend_after_wait(deadline);
                    }
                    return Ok(healthy);
                }
                if pool.reserved == 0 {
                    // 탐침 결과를 기다리는 의심 출구만 남았으면 바로 실패하지 않고 탐침이 끝날 때까지 기다린다.
                    let checking = pool
                        .exits
                        .iter()
                        .any(|e| e.failure_reason().is_some() && e.removal_reason(now).is_none());
                    if !checking {
                        let reason = pool.last_error.clone().unwrap_or_else(|| format!("{code} 후보가 없습니다"));
                        return Err(country_error(code, &reason));
                    }
                }
            } else {
                return Err(country_error(code, "국가 출구를 시작하지 못했습니다"));
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                let reason = st
                    .countries
                    .get(code)
                    .and_then(|p| p.last_error.clone())
                    .unwrap_or_else(|| "시간 초과".to_string());
                return Err(country_error(code, &reason));
            };
            let (next, _) = self.ready.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner());
            drop(next);
            waited = true;
        }
    }

    /// `ids`의 출구로 연결을 연다. `exits`는 백업 leg를 고를 출구 묶음이다(기본 출구 또는 한 나라 출구).
    /// 남은 시간이 `MIN_LEG_BUDGET`보다 짧으면 leg를 띄우지 않고 TimedOut을 돌려준다. 출구 실패와 라우터 실패는 남기지 않는다.
    fn dial_legs(
        &self,
        exits: &[Arc<Exit>],
        ids: &[ExitId],
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let legs: Vec<Arc<Exit>> = exits.iter().filter(|e| ids.contains(&e.id)).cloned().collect();
        if legs.is_empty() {
            return Err(not_connected("선택한 출구가 없습니다"));
        }
        if timeout < MIN_LEG_BUDGET {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "출구 연결에 남은 시간이 모자랍니다"));
        }
        self.race(exits, legs, host, port, Instant::now() + timeout)
    }

    /// 헤지 다이얼. 처음 leg들을 한꺼번에 띄우고 먼저 성공한 연결을 쓴다.
    /// 마지막으로 띄운 leg부터 H 안에 성공이 없거나 돌던 leg가 모두 출구 탓으로 실패하면, `exits`에서 아직 안 쓴
    /// 가장 좋은 건강한 출구로 백업 leg를 하나 더 띄운다(dial마다 최대 `MAX_BACKUPS`개). 목적지가 거절한 연결(`ConnectionRefused`)도
    /// H를 기다리지 않고 백업을 바로 띄운다. 이름 오류는 출구를 바꿔도 같으니 바로 돌려준다.
    /// 진 leg는 뒤에서 계속 돈다. 늦게 성공한 연결은 받는 쪽이 없어 버려지며 닫히고, 늦은 실패도 leg 스레드가 라우터에 알린다.
    fn race(
        &self,
        exits: &[Arc<Exit>],
        legs: Vec<Arc<Exit>>,
        host: &str,
        port: u16,
        deadline: Instant,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let (tx, rx) = mpsc::channel::<(ExitId, io::Result<Box<dyn VpnStream>>)>();
        let mut tried: Vec<ExitId> = legs.iter().map(|e| e.id).collect();
        let mut running = legs.len();
        let mut hedge_at = legs.iter().map(|leg| self.spawn_leg(leg, host, port, deadline, &tx)).max();
        let mut backups = 0;
        let mut errors: Vec<(ExitId, io::Error)> = Vec::new();
        while running > 0 {
            let now = Instant::now();
            let Some(left) = deadline.checked_duration_since(now).filter(|d| !d.is_zero()) else {
                break;
            };
            let wait = hedge_at.map_or(left, |at| at.saturating_duration_since(now).min(left));
            let hedge_now = match rx.recv_timeout(wait) {
                Ok((id, Ok(stream))) => return Ok((stream, id)),
                Ok((id, Err(e))) => {
                    running -= 1;
                    if is_name_error(&e) {
                        return Err(e);
                    }
                    let refused = e.kind() == io::ErrorKind::ConnectionRefused;
                    errors.push((id, e));
                    // 돌던 leg가 모두 실패했거나 목적지가 거절한 연결이면 H를 기다리지 않고 바로 백업을 띄운다.
                    refused || running == 0
                }
                Err(_) => hedge_at.is_some_and(|at| Instant::now() >= at),
            };
            if !hedge_now {
                continue;
            }
            hedge_at = None;
            if backups < MAX_BACKUPS && deadline.saturating_duration_since(Instant::now()) >= MIN_LEG_BUDGET {
                let views: Vec<ExitView> = exits.iter().map(|e| e.view()).collect();
                if let Some(next) = fallback(&views, &tried).and_then(|id| exits.iter().find(|e| e.id == id)) {
                    backups += 1;
                    running += 1;
                    tried.push(next.id);
                    let at = self.spawn_leg(next, host, port, deadline, &tx);
                    hedge_at = (backups < MAX_BACKUPS).then_some(at);
                }
            }
        }
        if running > 0 {
            // 마감이 지났는데 아직 도는 leg가 있다. 그 leg의 실패는 leg 스레드가 나중에 알린다.
            let mut msg: Vec<String> = errors.iter().map(|(id, e)| format!("출구 {id}: {e}")).collect();
            msg.push("출구 연결 시간 초과".to_string());
            return Err(io::Error::new(io::ErrorKind::TimedOut, msg.join("; ")));
        }
        if errors.len() == 1 {
            return Err(errors.remove(0).1);
        }
        Err(io::Error::other(errors.iter().map(|(id, e)| format!("출구 {id}: {e}")).collect::<Vec<_>>().join("; ")))
    }

    /// leg 하나를 스레드로 띄우고, 이 leg 다음 백업을 띄울 시각(지금 + H)을 돌려준다. 처음 leg가 여럿이면 race가 그중 가장 늦은 시각을 쓴다.
    /// leg는 `deadline`까지 남은 시간을 모두 받는다. 이름 오류가 아닌 실패는 dial이 끝난 뒤에 나도 라우터에 알린다.
    fn spawn_leg(
        &self,
        leg: &Arc<Exit>,
        host: &str,
        port: u16,
        deadline: Instant,
        tx: &Sender<(ExitId, io::Result<Box<dyn VpnStream>>)>,
    ) -> Instant {
        let hedge = hedge_delay(&leg.view());
        let timeout = deadline.saturating_duration_since(Instant::now());
        let leg = Arc::clone(leg);
        let router = Arc::clone(&self.router);
        let host = host.to_string();
        let tx = tx.clone();
        thread::spawn(move || {
            let result = run_leg(&leg, &host, port, timeout);
            if let Err(e) = &result {
                if !is_name_error(e) {
                    router.report_failure(&host, leg.id);
                }
            }
            let _ = tx.send((leg.id, result));
        });
        Instant::now() + hedge
    }

    fn status(&self) -> VpnStatus {
        let (running, summary, exits) = {
            let st = self.lock();
            (!st.stopped, self.summary(&st), st.all_exits())
        };
        VpnStatus {
            running,
            summary,
            exits: exits.iter().map(|e| e.status()).collect(),
            pins: self.router.pins(),
        }
    }

    fn summary(&self, st: &State) -> String {
        if st.stopped {
            return "종료됨".to_string();
        }
        match st.phase {
            Phase::Loading => "목록 받는 중".to_string(),
            Phase::Ready => {
                let n = st.exits.len();
                let mut codes: Vec<&String> = st.countries.keys().collect();
                codes.sort();
                let country: Vec<String> = codes
                    .into_iter()
                    .filter_map(|code| {
                        let count = st.countries[code].exits.len();
                        (count > 0).then(|| format!("{code} {count}"))
                    })
                    .collect();
                let mut line = match (n, st.reserved) {
                    (0, 0) if country.is_empty() => "연결된 출구가 없습니다".to_string(),
                    (0, 0) => format!("출구 0/{} 연결됨", self.target),
                    (_, 0) => format!("출구 {n}/{} 연결됨", self.target),
                    _ => format!("출구 {n}/{} 연결됨, {}개 연결 중", self.target, st.reserved),
                };
                if !country.is_empty() {
                    line.push_str(&format!(" · {}", country.join(" · ")));
                }
                line
            }
        }
    }

    /// 모든 출구를 내리고 상태 점검 루프를 끝낸다. 두 번 불러도 안전하다.
    fn stop(&self) {
        let exits = {
            let mut st = self.lock();
            if st.stopped {
                return;
            }
            st.stopped = true;
            st.queue.clear();
            let mut all = std::mem::take(&mut st.exits);
            let countries = std::mem::take(&mut st.countries);
            for pool in countries.values() {
                all.extend(pool.exits.iter().cloned());
            }
            all
        };
        self.ready.notify_all();
        drop(lock_recover(&self.stop_tx).take());
        for exit in &exits {
            self.router.forget_exit(exit.id);
        }
        // NetStack과 세션을 닫는 일은 상태 락 밖에서 한다.
        drop(exits);
        self.log("VPN 풀 종료");
    }
}

/// 헤지 대기 시간(H)의 하한·상한·기본값. 마지막 leg를 띄운 뒤 H 안에 성공이 없으면 백업 leg를 띄운다.
/// 하한 1s는 SYN 한 번 손실이 복구되는 시간(초기 RTO 약 0.7s + RTT)이고, 상한 2.5s면 10s 예산 중 7.5s 이상이 백업에 남는다.
const HEDGE_MIN: Duration = if cfg!(test) { Duration::from_millis(250) } else { Duration::from_millis(1000) };
const HEDGE_MAX: Duration = if cfg!(test) { Duration::from_millis(600) } else { Duration::from_millis(2500) };
/// 출구 품질을 모를 때의 H.
const HEDGE_DEFAULT: Duration = if cfg!(test) { Duration::from_millis(400) } else { Duration::from_millis(1500) };
/// dial 하나가 띄우는 백업 leg의 최대 수.
const MAX_BACKUPS: usize = 2;
/// leg 하나를 띄우는 데 필요한 최소 남은 시간. 이보다 짧으면 실패가 멀쩡한 출구 탓으로 기록되므로 띄우지 않는다.
const MIN_LEG_BUDGET: Duration = if cfg!(test) { Duration::from_millis(100) } else { Duration::from_secs(1) };
/// 출구가 붙기를 기다린 dial에 출구가 생긴 시점부터 보장하는 남은 시간. 프록시의 10s 예산은 요청일 뿐이다.
const POST_WAIT_BUDGET: Duration = Duration::from_secs(3);
/// 백업 출구 점수에서 부하로 치는 연결 하나의 값(ms). 라우터의 점수와 같은 크기다.
const BUSY_PENALTY_MS: f64 = 30.0;

/// 출구 하나로 한 연결을 연다. 성공과 실패를 출구의 지연·연속 실패 기록에 남긴다.
/// 이름이 없어서 난 실패(`NotFound`, `InvalidInput`)와 목적지가 거절한 연결(`ConnectionRefused`, 살아 있는 터널을 지나 온 RST)은
/// 출구 탓이 아니므로 연속 실패에 세지 않는다.
fn run_leg(exit: &Exit, host: &str, port: u16, timeout: Duration) -> io::Result<Box<dyn VpnStream>> {
    let started = Instant::now();
    match attempt(exit, host, port, timeout) {
        Ok(stream) => {
            exit.record_success(started.elapsed());
            Ok(stream)
        }
        Err(e) => {
            if !is_name_error(&e) && e.kind() != io::ErrorKind::ConnectionRefused {
                exit.record_failure();
            }
            Err(e)
        }
    }
}

/// 목적지 이름 탓 오류다(`NotFound`는 NXDOMAIN·NODATA, `InvalidInput`은 IPv6 리터럴).
/// 다른 출구로 다시 열어도 결과가 같으므로 백업 leg를 띄우지 않고 라우터에도 알리지 않는다.
fn is_name_error(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidInput)
}

/// 출구의 H. 출구 품질(왕복 시간, 없으면 연결 지연)의 3배를 `HEDGE_MIN`..`HEDGE_MAX`로 자르고, 모르면 `HEDGE_DEFAULT`다.
fn hedge_delay(view: &ExitView) -> Duration {
    view.rtt_ms
        .or(view.latency_ms)
        .and_then(|ms| Duration::try_from_secs_f64(3.0 * ms / 1000.0).ok())
        .map_or(HEDGE_DEFAULT, |d| d.clamp(HEDGE_MIN, HEDGE_MAX))
}

/// 출구를 기다린 뒤 지금부터 적어도 `POST_WAIT_BUDGET`이 남도록 마감을 늦춘다. 이미 더 남았으면 그대로 둔다.
fn extend_after_wait(deadline: &mut Instant) {
    *deadline = (*deadline).max(Instant::now() + POST_WAIT_BUDGET);
}

/// 진행 중인 새 사이트 경쟁 하나. 경쟁이 끝나면 `done`을 세우고 기다리는 dial을 깨운다.
#[derive(Default)]
struct Flight {
    done: Mutex<bool>,
    cv: Condvar,
}

impl Flight {
    /// 경쟁이 끝나거나 `until`이 될 때까지 기다린다.
    fn wait(&self, until: Instant) {
        let mut done = lock_recover(&self.done);
        while !*done {
            let Some(left) = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                return;
            };
            done = self.cv.wait_timeout(done, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

/// 경쟁을 연 dial이 쥐는 표. 드롭되면(성공·실패 모두) 경쟁을 목록에서 빼고 기다리는 dial을 깨운다.
struct FlightGuard<'a> {
    flights: &'a Mutex<HashMap<String, Arc<Flight>>>,
    key: String,
    flight: Arc<Flight>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        lock_recover(self.flights).remove(&self.key);
        *lock_recover(&self.flight.done) = true;
        self.flight.cv.notify_all();
    }
}

/// 연결 시도 하나. 끝날 때까지(이름 풀이와 TCP 연결) 출구의 진행 중 시도 수에 든다.
fn attempt(exit: &Exit, host: &str, port: u16, timeout: Duration) -> io::Result<Box<dyn VpnStream>> {
    let _pending = PendingMark::new(&exit.pending);
    let deadline = Instant::now() + timeout;
    let ip = resolve_on(exit, host, deadline)?;
    let stream = exit.link.connect_tcp(SocketAddrV4::new(ip, port), time_left(deadline)?)?;
    Ok(Box::new(CountedStream::new(stream, exit)))
}

/// 출구 안에서 이름을 A 레코드로 풀고, 결과를 출구별 캐시에 TTL 동안 둔다. IP 리터럴은 그대로 쓴다.
/// 첫 질의가 시간 초과면 새 id로 한 번 더 묻는다. NXDOMAIN 같은 응답 오류는 다시 묻지 않는다.
fn resolve_on(exit: &Exit, host: &str, deadline: Instant) -> io::Result<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "IPv6 주소는 지원하지 않습니다"));
    }
    let key = host.to_ascii_lowercase();
    if let Some(ip) = lock_recover(&exit.names).get(&key, Instant::now()) {
        return Ok(ip);
    }
    let ips = match query_a(exit, &key, DNS_FIRST_TIMEOUT, deadline) {
        Err(e) if e.kind() == io::ErrorKind::TimedOut => query_a(exit, &key, DNS_RETRY_TIMEOUT, deadline),
        first => first,
    }?;
    let ip = *ips
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("A 레코드가 없습니다: {key}")))?;
    lock_recover(&exit.names).put(&key, ip, Instant::now());
    Ok(ip)
}

/// 출구 안 DNS로 A 질의 하나를 보내고 답의 주소들을 돌려준다. 제한 시간은 `limit`과 남은 시간 중 짧은 쪽이다.
fn query_a(exit: &Exit, name: &str, limit: Duration, deadline: Instant) -> io::Result<Vec<Ipv4Addr>> {
    let id = next_query_id();
    let query = doh::build_query(id, name);
    let timeout = time_left(deadline)?.min(limit);
    let reply = exit.link.udp_query(SocketAddrV4::new(exit.link.dns_server(), DNS_PORT), &query, timeout)?;
    doh::parse_answers(&reply, id).map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))
}

fn next_query_id() -> u16 {
    static QUERY_ID: AtomicU16 = AtomicU16::new(1);
    QUERY_ID.fetch_add(1, Ordering::Relaxed)
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "출구 연결 시간 초과"))
}

/// 이미 쓴 출구들을 뺀 건강한 출구 중 점수가 가장 낮은 것 하나다. 같으면 id가 작은 쪽이다.
/// 점수는 품질(왕복 시간, 없으면 연결 지연) + 부하 연결 수 × `BUSY_PENALTY_MS`다.
/// 품질을 모르는 출구는 후보 중 아는 품질의 중앙값(하나도 없으면 0)으로 쳐서 맨 앞도 맨 뒤도 아니게 둔다.
fn fallback(views: &[ExitView], tried: &[ExitId]) -> Option<ExitId> {
    let candidates: Vec<&ExitView> = views.iter().filter(|v| v.healthy && !tried.contains(&v.id)).collect();
    let mut known: Vec<f64> = candidates.iter().filter_map(|v| v.rtt_ms.or(v.latency_ms)).collect();
    known.sort_by(f64::total_cmp);
    let n = known.len();
    let mid = match n {
        0 => 0.0,
        _ if n % 2 == 1 => known[n / 2],
        _ => (known[n / 2 - 1] + known[n / 2]) / 2.0,
    };
    let score = |v: &ExitView| v.rtt_ms.or(v.latency_ms).unwrap_or(mid) + f64::from(v.busy_streams) * BUSY_PENALTY_MS;
    candidates
        .into_iter()
        .min_by(|a, b| score(a).total_cmp(&score(b)).then_with(|| a.id.cmp(&b.id)))
        .map(|v| v.id)
}

/// 출구 하나의 이름 풀이 캐시. 항목마다 넣은 시각을 적고, TTL이 지나면 버린다.
#[derive(Default)]
struct NameCache {
    entries: HashMap<String, (Ipv4Addr, Instant)>,
}

impl NameCache {
    fn get(&mut self, host: &str, now: Instant) -> Option<Ipv4Addr> {
        match self.entries.get(host) {
            Some(&(ip, at)) if now.saturating_duration_since(at) < NAME_TTL => Some(ip),
            Some(_) => {
                self.entries.remove(host);
                None
            }
            None => None,
        }
    }

    fn put(&mut self, host: &str, ip: Ipv4Addr, now: Instant) {
        if self.entries.len() >= NAME_CACHE_MAX && !self.entries.contains_key(host) {
            self.entries.clear();
        }
        self.entries.insert(host.to_string(), (ip, now));
    }
}

/// 열린 연결 하나의 표식. 연결의 모든 핸들이 버려질 때 열린 연결 수를 줄인다. 마지막 I/O 시각도 적는다.
struct OpenMark {
    open: Arc<AtomicU32>,
    /// 출구를 만든 시각. `last_io_ms`의 기준이다.
    born: Instant,
    /// 마지막으로 바이트를 읽거나 쓴 시각(`born`부터 ms). 연 순간으로 시작한다.
    last_io_ms: AtomicU64,
}

impl OpenMark {
    fn touch(&self) {
        self.last_io_ms.store(ms_since(self.born), Ordering::Relaxed);
    }
}

impl Drop for OpenMark {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// `born`부터 지금까지 지난 ms.
fn ms_since(born: Instant) -> u64 {
    born.elapsed().as_millis() as u64
}

/// 진행 중인 연결 시도 표식. 만들 때 출구의 시도 수를 올리고 버릴 때 내린다.
struct PendingMark<'a>(&'a AtomicU32);

impl<'a> PendingMark<'a> {
    fn new(pending: &'a AtomicU32) -> Self {
        pending.fetch_add(1, Ordering::Relaxed);
        Self(pending)
    }
}

impl Drop for PendingMark<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 출구가 준 연결을 감싸 열린 연결 수와 마지막 I/O 시각을 맞춘다. 복제한 핸들은 같은 표식을 공유한다.
struct CountedStream {
    inner: Box<dyn VpnStream>,
    mark: Arc<OpenMark>,
}

impl CountedStream {
    /// 열린 연결 수를 올리고 출구에 표식을 등록한다. 새 연결은 연 순간 바쁜 연결로 친다.
    fn new(inner: Box<dyn VpnStream>, exit: &Exit) -> Self {
        exit.open.fetch_add(1, Ordering::Relaxed);
        let mark = Arc::new(OpenMark {
            open: Arc::clone(&exit.open),
            born: exit.born,
            last_io_ms: AtomicU64::new(ms_since(exit.born)),
        });
        let mut marks = lock_recover(&exit.marks);
        marks.retain(|m| m.strong_count() > 0);
        marks.push(Arc::downgrade(&mark));
        drop(marks);
        Self { inner, mark }
    }
}

impl Read for CountedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.mark.touch();
        }
        Ok(n)
    }
}

impl Write for CountedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.mark.touch();
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl VpnStream for CountedStream {
    fn try_clone_box(&self) -> io::Result<Box<dyn VpnStream>> {
        Ok(Box::new(CountedStream {
            inner: self.inner.try_clone_box()?,
            mark: Arc::clone(&self.mark),
        }))
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }
}

/// 목록 텍스트를 어디서 얻었는지.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListSource {
    Cache,
    Fetched,
    Stale,
}

/// 목록 텍스트를 고른다. 신선한 캐시가 있으면 그것을, 없으면 받아서 저장하고, 받기도 실패하면 만료된 캐시를 쓴다.
fn pick_list(
    fresh: Option<String>,
    fetch: impl FnOnce() -> Result<String, String>,
    save: impl FnOnce(&str),
    stale: impl FnOnce() -> Option<String>,
) -> Result<(String, ListSource), String> {
    if let Some(text) = fresh {
        return Ok((text, ListSource::Cache));
    }
    match fetch() {
        Ok(text) => {
            save(&text);
            Ok((text, ListSource::Fetched))
        }
        Err(e) => match stale() {
            Some(text) => Ok((text, ListSource::Stale)),
            None => Err(e),
        },
    }
}

fn acquire_servers(
    appdata: &Path,
    fetch: &dyn Fn(&str) -> Result<String, String>,
    log: &Sender<String>,
) -> Result<(Vec<VpnServer>, ListSource), String> {
    let path = vpngate::cache_path(appdata);
    let (text, source) = pick_list(
        vpngate::load_cache(&path, vpngate::CACHE_MAX_AGE),
        || {
            let text = vpngate::fetch_list(fetch)?;
            if vpngate::parse_list(&text).is_empty() {
                return Err("받은 목록을 해석하지 못했습니다".to_string());
            }
            Ok(text)
        },
        |text| {
            if let Err(e) = vpngate::save_cache(&path, text) {
                let _ = log.send(format!("VPN 목록 캐시 저장 실패: {e}"));
            }
        },
        || vpngate::load_cache(&path, Duration::MAX),
    )?;
    Ok((vpngate::parse_list(&text), source))
}

/// 목록에서 국가 필터를 걸어 TCP와 UDP 서버를 모두 고른다. 빈 필터는 전체다.
/// 기본 출구 후보에 UDP도 넣지만 순서(`latency_order`)에서 UDP는 TCP보다 확실히 빠를 때만 앞에 온다.
fn pool_candidates(servers: &[VpnServer], countries: &[String]) -> Vec<VpnServer> {
    let short: Vec<&str> = countries.iter().map(String::as_str).collect();
    vpngate::filter_country(servers, &short).into_iter().map(|i| servers[i].clone()).collect()
}

/// 국가 출구 후보를 가까운 순으로 고른다. 그 나라 TCP 후보를 먼저 두고 UDP 후보를 뒤에 둔다.
/// 지연은 측정값이 있으면 그것을, 없으면 VPN Gate `ping_ms`를 쓴다.
/// TCP를 먼저 시도해 검증된 경로를 쓰고, TCP 후보가 모자라거나 모두 실패했을 때만 UDP가 뽑힌다.
fn country_candidates(servers: &[VpnServer], latency: &HashMap<String, f64>, code: &str) -> Vec<VpnServer> {
    // 측정에 응답한 서버(지연을 아는 서버)를 먼저 둔다. 모르는 서버를 VPN Gate ping_ms로 섞으면
    // 그 값(VPN Gate에서 잰 값, 대개 수 ms)이 실제 지연보다 작아 응답 없는 서버가 앞에 선다.
    let base = |s: &VpnServer| match latency.get(&server_key(s)) {
        Some(&ms) => (0u8, ms),
        None => (1u8, f64::from(s.ping_ms)),
    };
    let mut tcp: Vec<VpnServer> = servers
        .iter()
        .filter(|s| s.country_short.eq_ignore_ascii_case(code) && s.config.proto == Proto::Tcp)
        .cloned()
        .collect();
    let mut udp: Vec<VpnServer> = servers
        .iter()
        .filter(|s| s.country_short.eq_ignore_ascii_case(code) && s.config.proto == Proto::Udp)
        .cloned()
        .collect();
    let order = |a: &VpnServer, b: &VpnServer| {
        let (ka, ma) = base(a);
        let (kb, mb) = base(b);
        ka.cmp(&kb)
            .then_with(|| ma.total_cmp(&mb))
            .then_with(|| a.ping_ms.cmp(&b.ping_ms))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| a.host.cmp(&b.host))
    };
    tcp.sort_by(order);
    udp.sort_by(order);
    tcp.extend(udp);
    tcp
}

/// 넷마스크(255.255.255.0)를 프리픽스 길이(24)로 바꾼다. 연속된 1 비트가 아니면 None이다.
fn prefix_len_from_mask(mask: &str) -> Option<u8> {
    let bits = u32::from(mask.parse::<Ipv4Addr>().ok()?);
    let ones = bits.leading_ones();
    let rest = bits.checked_shl(ones).unwrap_or(0);
    (rest == 0).then_some(ones as u8)
}

/// ifconfig 둘째 값으로 프리픽스를 정한다. 넷마스크(topology subnet)면 그 길이를 쓰고,
/// net30처럼 넷마스크가 아니라 원격 주소가 오면 점대점으로 보고 /32를 쓴다. 스택은 로컬 주소를 기본 경로로 둔다.
fn tunnel_prefix(second: Option<&str>) -> u8 {
    second.and_then(prefix_len_from_mask).unwrap_or(32)
}

/// OpenVPN 세션을 열고 PUSH_REPLY의 주소·넷마스크·DNS로 NetStack을 올리는 실제 접속 함수.
struct OvpnConnector;

impl ExitConnector for OvpnConnector {
    fn connect(&self, server: &VpnServer, timeout: Duration) -> Result<Box<dyn ExitLink>, String> {
        let remote = SocketAddr::new(server.ip, server.config.remote_port);
        let mut link = OvpnLink::new(remote);
        link.ca_pem = server.config.ca_pem.clone();
        link.cert_pem = server.config.cert_pem.clone();
        link.key_pem = server.config.key_pem.clone();
        if !server.config.cipher.is_empty() {
            link.cipher = server.config.cipher.clone();
        }
        if !server.config.auth.is_empty() {
            link.auth = server.config.auth.clone();
        }
        // proto에 따라 TCP 또는 UDP 세션을 연다. UDP 서버는 TCP 소켓이 없어 끊기 테스트 핸들을 만들지 않는다.
        let (session, tcp) = match server.config.proto {
            Proto::Tcp => {
                let tcp = TcpStream::connect_timeout(&remote, SERVER_CONNECT_TIMEOUT)
                    .map_err(|e| format!("TCP 연결 실패: {e}"))?;
                // 세션이 TCP를 가져가기 전에 같은 소켓의 핸들을 남겨, 테스트가 서버 연결을 끊을 수 있게 한다.
                let cut_handle = tcp.try_clone().map_err(|e| format!("TCP 핸들 복제 실패: {e}"))?;
                let session = Session::connect(&link, tcp, timeout)?;
                (session, Some(cut_handle))
            }
            Proto::Udp => {
                // R25 ovpn-udp 워커 구현을 부른다. 아직 미지원이면 오류가 그대로 이 서버의 실패 사유가 된다.
                let session = Session::connect_udp(&link, timeout)?;
                (session, None)
            }
        };
        let (tunnel_ip, prefix, dns) = {
            let push = session.push_reply().ok_or("PUSH_REPLY가 없습니다")?;
            let ip = push
                .tunnel_ip()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .ok_or("PUSH_REPLY에 IPv4 ifconfig가 없습니다")?;
            let prefix = tunnel_prefix(push.tunnel_mask());
            let dns = push
                .dns_servers()
                .first()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .unwrap_or(DEFAULT_DNS);
            (ip, prefix, dns)
        };
        let failed: FailureSlot = Arc::default();
        let tunnel = SessionTunnel::new(session, Arc::clone(&failed));
        let stack = NetStack::new(Box::new(tunnel), tunnel_ip, prefix, DEFAULT_MTU)
            .map_err(|e| format!("네트워크 스택 시작 실패: {e}"))?;
        Ok(Box::new(NetExit { stack, tunnel_ip, dns, failed, tcp }))
    }
}

/// NetStack 하나를 감싼 출구. 세션 실패 사유는 `SessionTunnel`이 `failed`에 남긴다.
struct NetExit {
    stack: NetStack,
    tunnel_ip: Ipv4Addr,
    dns: Ipv4Addr,
    failed: FailureSlot,
    /// 서버 TCP 소켓의 두 번째 핸들. 테스트가 끊을 때만 쓴다. UDP 출구에는 없다.
    #[allow(dead_code)] // 실서버 테스트의 연결 끊기에 쓴다
    tcp: Option<TcpStream>,
}

impl ExitLink for NetExit {
    fn tunnel_ip(&self) -> String {
        self.tunnel_ip.to_string()
    }

    fn dns_server(&self) -> Ipv4Addr {
        self.dns
    }

    fn connect_tcp(&self, dst: SocketAddrV4, timeout: Duration) -> io::Result<Box<dyn VpnStream>> {
        Ok(Box::new(self.stack.connect(dst, timeout)?))
    }

    fn udp_query(&self, dst: SocketAddrV4, payload: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
        self.stack.udp_query(dst, payload, timeout)
    }

    fn stats(&self) -> NetStats {
        self.stack.stats()
    }

    fn failure(&self) -> Option<String> {
        lock_recover(&self.failed).clone()
    }

    #[cfg(test)]
    fn cut_tcp(&self) {
        if let Some(tcp) = &self.tcp {
            let _ = tcp.shutdown(Shutdown::Both);
        }
    }
}

/// 잠금이 중독되었어도 안의 값을 그대로 쓴다. 풀 상태는 단순 값이라 복구해도 안전하다.
fn lock_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn not_connected(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, msg)
}

/// 국가 출구를 붙이지 못했을 때의 오류다. 다른 나라 출구로 넘어가지 않았다는 뜻이다.
fn country_error(code: &str, reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, format!("{code} 출구를 붙이지 못했습니다: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

    /// 가짜 출구 하나의 동작. 지연, 끊김 상태, 받은 접속 목적지, DNS 질의 수를 테스트가 들여다본다.
    #[derive(Clone)]
    struct Up {
        delay: Duration,
        drops: Arc<AtomicUsize>,
        dead: Arc<Mutex<Option<String>>>,
        dialed: Arc<Mutex<Vec<SocketAddrV4>>>,
        dns_queries: Arc<AtomicUsize>,
        dns_answer: Option<Ipv4Addr>,
        /// 켜면 connect_tcp가 제한 시간만큼 잔 뒤 TimedOut을 낸다(조용히 멈춘 출구).
        hang: Arc<AtomicBool>,
        /// Some이면 connect_tcp가 이 종류의 오류를 낸다(예: 목적지 RST는 ConnectionRefused).
        connect_error: Arc<Mutex<Option<io::ErrorKind>>>,
        /// 0보다 크면 udp_query가 하나 줄이고 제한 시간만큼 잔 뒤 TimedOut을 낸다(DNS 손실).
        dns_drop: Arc<AtomicUsize>,
        /// 켜면 udp_query가 바로 TimedOut을 낸다(출구 안 DNS가 응답하지 않음, 실행 중 바꿀 수 있다).
        dns_down: Arc<AtomicBool>,
        /// 켜면 DNS 응답이 NXDOMAIN(rcode 3)이다.
        dns_nx: Arc<AtomicBool>,
        /// stats().bytes_in으로 나가는 값. 테스트가 늘려 데이터 경로가 살아 있음을 흉내 낸다.
        bytes_in: Arc<AtomicU64>,
    }

    impl Up {
        fn new(delay_ms: u64) -> Self {
            Self {
                delay: Duration::from_millis(delay_ms),
                drops: Arc::new(AtomicUsize::new(0)),
                dead: Arc::new(Mutex::new(None)),
                dialed: Arc::new(Mutex::new(Vec::new())),
                dns_queries: Arc::new(AtomicUsize::new(0)),
                dns_answer: Some(Ipv4Addr::new(198, 51, 100, 9)),
                hang: Arc::new(AtomicBool::new(false)),
                connect_error: Arc::new(Mutex::new(None)),
                dns_drop: Arc::new(AtomicUsize::new(0)),
                dns_down: Arc::new(AtomicBool::new(false)),
                dns_nx: Arc::new(AtomicBool::new(false)),
                bytes_in: Arc::new(AtomicU64::new(0)),
            }
        }
    }

    enum Plan {
        Up(Up),
        Down(&'static str),
        /// 지연 뒤 실패한다(죽은 후보가 TCP·핸드셰이크 제한 시간을 쓰는 경우).
        #[allow(dead_code)] // R26 워커 테스트가 쓴다
        SlowDown(Duration, &'static str),
    }

    struct FakeConnector {
        plans: HashMap<String, Plan>,
        /// 접속을 시도한 서버 기록(`host:Proto`). TCP 우선·UDP 대체 순서를 확인한다.
        attempts: Arc<Mutex<Vec<String>>>,
    }

    impl ExitConnector for FakeConnector {
        fn connect(&self, server: &VpnServer, _timeout: Duration) -> Result<Box<dyn ExitLink>, String> {
            self.attempts.lock().unwrap().push(format!("{}:{:?}", server.host, server.config.proto));
            match self.plans.get(&server.host) {
                Some(Plan::Up(up)) => {
                    thread::sleep(up.delay);
                    Ok(Box::new(FakeLink { up: up.clone() }))
                }
                Some(Plan::Down(msg)) => Err(msg.to_string()),
                Some(Plan::SlowDown(delay, msg)) => {
                    thread::sleep(*delay);
                    Err(msg.to_string())
                }
                None => Err("계획 없음".to_string()),
            }
        }
    }

    struct FakeLink {
        up: Up,
    }

    impl ExitLink for FakeLink {
        fn tunnel_ip(&self) -> String {
            "10.8.0.2".to_string()
        }

        fn dns_server(&self) -> Ipv4Addr {
            Ipv4Addr::new(10, 8, 0, 1)
        }

        fn connect_tcp(&self, dst: SocketAddrV4, timeout: Duration) -> io::Result<Box<dyn VpnStream>> {
            if self.up.hang.load(Ordering::Relaxed) {
                thread::sleep(timeout);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "가짜 출구가 멈췄습니다"));
            }
            thread::sleep(self.up.delay);
            if self.up.dead.lock().unwrap().is_some() {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "가짜 세션이 끊겼습니다"));
            }
            if let Some(kind) = *self.up.connect_error.lock().unwrap() {
                return Err(io::Error::new(kind, "가짜 목적지 오류"));
            }
            self.up.dialed.lock().unwrap().push(dst);
            Ok(Box::new(FakeStream { drops: Arc::clone(&self.up.drops) }))
        }

        fn udp_query(&self, _dst: SocketAddrV4, payload: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
            self.up.dns_queries.fetch_add(1, Ordering::Relaxed);
            let mut left = self.up.dns_drop.load(Ordering::Relaxed);
            let dropped = loop {
                if left == 0 {
                    break false;
                }
                match self.up.dns_drop.compare_exchange(left, left - 1, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => break true,
                    Err(now) => left = now,
                }
            };
            if dropped {
                thread::sleep(timeout);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "UDP 응답 시간 초과"));
            }
            if self.up.dns_down.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "UDP 응답 시간 초과"));
            }
            if self.up.dns_nx.load(Ordering::Relaxed) {
                let mut r = dns_reply(payload, Ipv4Addr::UNSPECIFIED);
                r[3] = (r[3] & 0xF0) | 3;
                return Ok(r);
            }
            match self.up.dns_answer {
                Some(ip) => Ok(dns_reply(payload, ip)),
                None => Err(io::Error::new(io::ErrorKind::TimedOut, "DNS 응답 없음")),
            }
        }

        fn stats(&self) -> NetStats {
            NetStats {
                bytes_in: self.up.bytes_in.load(Ordering::Relaxed),
                ..NetStats::default()
            }
        }

        fn failure(&self) -> Option<String> {
            self.up.dead.lock().unwrap().clone()
        }
    }

    #[test]
    fn fake_link_knobs_simulate_hang_refusal_and_dns_faults() {
        let up = Up::new(0);
        let link = FakeLink { up: up.clone() };
        let dst = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 443);
        let dns = SocketAddrV4::new(link.dns_server(), DNS_PORT);
        let query = doh::build_query(7, "example.com");

        up.hang.store(true, Ordering::Relaxed);
        let started = Instant::now();
        let err = link.connect_tcp(dst, Duration::from_millis(30)).err().expect("멈춘 출구는 실패");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(30), "제한 시간만큼 기다린다");
        up.hang.store(false, Ordering::Relaxed);

        *up.connect_error.lock().unwrap() = Some(io::ErrorKind::ConnectionRefused);
        let err = link.connect_tcp(dst, Duration::from_secs(1)).err().expect("목적지 RST");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        *up.connect_error.lock().unwrap() = None;
        assert!(link.connect_tcp(dst, Duration::from_secs(1)).is_ok());

        up.dns_drop.store(1, Ordering::Relaxed);
        let err = link.udp_query(dns, &query, Duration::from_millis(20)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "첫 질의는 손실");
        let reply = link.udp_query(dns, &query, Duration::from_millis(20)).expect("두 번째는 응답");
        assert_eq!(doh::parse_answers(&reply, 7).unwrap(), vec![Ipv4Addr::new(198, 51, 100, 9)]);

        up.dns_nx.store(true, Ordering::Relaxed);
        let reply = link.udp_query(dns, &query, Duration::from_millis(20)).unwrap();
        assert!(doh::parse_answers(&reply, 7).is_err(), "NXDOMAIN은 해석 오류");
        up.dns_nx.store(false, Ordering::Relaxed);

        up.dns_down.store(true, Ordering::Relaxed);
        assert!(link.udp_query(dns, &query, Duration::from_millis(20)).is_err());
        assert_eq!(up.dns_queries.load(Ordering::Relaxed), 4);

        up.bytes_in.store(1234, Ordering::Relaxed);
        assert_eq!(link.stats().bytes_in, 1234);
    }

    /// 질의 섹션을 그대로 붙이고 A 레코드 하나를 답하는 DNS 응답을 만든다.
    fn dns_reply(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&query[..2]);
        r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        r.extend_from_slice(&query[12..]);
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r.extend_from_slice(&ip.octets());
        r
    }

    struct FakeStream {
        drops: Arc<AtomicUsize>,
    }

    impl Read for FakeStream {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for FakeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl VpnStream for FakeStream {
        fn try_clone_box(&self) -> io::Result<Box<dyn VpnStream>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "가짜 스트림은 복제하지 않습니다"))
        }

        fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
            Ok(())
        }

        fn set_read_timeout(&self, _dur: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for FakeStream {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    type Pick = Box<dyn Fn(&str, &[ExitView]) -> RouteDecision + Send + Sync>;

    /// 정해진 규칙으로 출구를 고르고, 보고받은 결과와 제외된 출구를 기록하는 라우터.
    struct TestRouter {
        pick: Pick,
        reports: Mutex<Vec<String>>,
        forgotten: Mutex<Vec<ExitId>>,
    }

    impl TestRouter {
        fn new(pick: Pick) -> Arc<Self> {
            Arc::new(Self {
                pick,
                reports: Mutex::new(Vec::new()),
                forgotten: Mutex::new(Vec::new()),
            })
        }
    }

    impl Router for TestRouter {
        fn route(&self, host: &str, exits: &[ExitView]) -> RouteDecision {
            (self.pick)(host, exits)
        }

        fn report_success(&self, host: &str, exit: ExitId, _connect_ms: f64) {
            self.reports.lock().unwrap().push(format!("ok {exit} {host}"));
        }

        fn report_failure(&self, host: &str, exit: ExitId) {
            self.reports.lock().unwrap().push(format!("fail {exit} {host}"));
        }

        fn forget_exit(&self, exit: ExitId) {
            self.forgotten.lock().unwrap().push(exit);
        }

        fn pins(&self) -> Vec<(String, ExitId)> {
            Vec::new()
        }
    }

    fn first_healthy() -> Pick {
        Box::new(|_: &str, exits: &[ExitView]| {
            exits
                .iter()
                .find(|e| e.healthy)
                .map_or_else(|| RouteDecision::NoExit("건강한 출구가 없습니다".to_string()), |e| RouteDecision::Single(e.id))
        })
    }

    fn by_country(code: &'static str) -> Pick {
        Box::new(move |_: &str, exits: &[ExitView]| {
            exits
                .iter()
                .find(|e| e.country == code)
                .map_or_else(|| RouteDecision::NoExit("국가 없음".to_string()), |e| RouteDecision::Single(e.id))
        })
    }

    fn race_all() -> Pick {
        Box::new(|_: &str, exits: &[ExitView]| RouteDecision::Race(exits.iter().map(|e| e.id).collect()))
    }

    fn server(host: &str, country: &str, ip: [u8; 4]) -> VpnServer {
        let ip = Ipv4Addr::from(ip);
        VpnServer {
            host: host.to_string(),
            ip: IpAddr::V4(ip),
            country_long: country.to_string(),
            country_short: country.to_string(),
            score: 0,
            ping_ms: 0,
            speed_bps: 0,
            sessions: 0,
            config: vpngate::OvpnConfig {
                remote_host: ip.to_string(),
                remote_port: 443,
                proto: Proto::Tcp,
                cipher: "AES-128-CBC".to_string(),
                auth: "SHA1".to_string(),
                ca_pem: String::new(),
                cert_pem: String::new(),
                key_pem: String::new(),
            },
        }
    }

    fn build_core(
        target: usize,
        router: Arc<TestRouter>,
        plans: Vec<(&str, Plan)>,
        clock: Box<dyn Fn() -> Instant + Send + Sync>,
    ) -> (Arc<Core>, Arc<Mutex<Vec<String>>>) {
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let connector = FakeConnector {
            plans: plans.into_iter().map(|(h, p)| (h.to_string(), p)).collect(),
            attempts: Arc::clone(&attempts),
        };
        let (log_tx, _log_rx) = mpsc::channel();
        let core = Core::with_clock(target, router, log_tx, Arc::new(connector), clock);
        (Arc::new(core), attempts)
    }

    fn core_with_attempts(
        target: usize,
        router: Arc<TestRouter>,
        plans: Vec<(&str, Plan)>,
    ) -> (Arc<Core>, Arc<Mutex<Vec<String>>>) {
        build_core(target, router, plans, Box::new(Instant::now))
    }

    fn core_with(target: usize, router: Arc<TestRouter>, plans: Vec<(&str, Plan)>) -> Arc<Core> {
        core_with_attempts(target, router, plans).0
    }

    /// 국가 출구 테스트용: 목록 전체 서버를 상태에 넣는다. 실제로는 bootstrap이 채운다.
    fn set_servers(core: &Core, servers: Vec<VpnServer>) {
        core.lock().servers = servers;
    }

    fn exit_id(core: &Core, host: &str) -> ExitId {
        let st = core.lock();
        st.all_exits().into_iter().find(|e| e.host == host).map(|e| e.id).expect("출구가 있어야 한다")
    }

    fn exit_hosts(core: &Core) -> Vec<String> {
        let mut hosts: Vec<String> = core.lock().exits.iter().map(|e| e.host.clone()).collect();
        hosts.sort();
        hosts
    }

    fn wait_until(mut condition: impl FnMut() -> bool, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if condition() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        condition()
    }

    #[test]
    fn pick_list_uses_fresh_cache_then_fetch_then_stale() {
        let fetch_calls = Cell::new(0);
        let (text, source) = pick_list(
            Some("캐시".to_string()),
            || {
                fetch_calls.set(fetch_calls.get() + 1);
                Ok("새 목록".to_string())
            },
            |_| panic!("신선한 캐시가 있으면 저장하지 않는다"),
            || None,
        )
        .unwrap();
        assert_eq!((text.as_str(), source, fetch_calls.get()), ("캐시", ListSource::Cache, 0));

        let saved = RefCell::new(None);
        let (text, source) = pick_list(
            None,
            || Ok("새 목록".to_string()),
            |t| *saved.borrow_mut() = Some(t.to_string()),
            || Some("오래된 목록".to_string()),
        )
        .unwrap();
        assert_eq!((text.as_str(), source), ("새 목록", ListSource::Fetched));
        assert_eq!(saved.borrow().as_deref(), Some("새 목록"));

        let (text, source) = pick_list(None, || Err("막힘".to_string()), |_| {}, || Some("오래된 목록".to_string())).unwrap();
        assert_eq!((text.as_str(), source), ("오래된 목록", ListSource::Stale));

        assert_eq!(pick_list(None, || Err("막힘".to_string()), |_| {}, || None).unwrap_err(), "막힘");
    }

    #[test]
    fn prefix_len_reads_contiguous_netmasks_only() {
        assert_eq!(prefix_len_from_mask("255.255.255.0"), Some(24));
        assert_eq!(prefix_len_from_mask("255.255.0.0"), Some(16));
        assert_eq!(prefix_len_from_mask("255.255.255.255"), Some(32));
        assert_eq!(prefix_len_from_mask("255.0.255.0"), None);
        assert_eq!(prefix_len_from_mask("넷마스크"), None);
    }

    #[test]
    fn tunnel_prefix_falls_back_to_point_to_point_for_net30() {
        assert_eq!(tunnel_prefix(Some("255.255.255.0")), 24);
        assert_eq!(tunnel_prefix(Some("10.8.0.5")), 32, "net30 원격 주소는 넷마스크가 아니다");
        assert_eq!(tunnel_prefix(None), 32);
    }

    #[test]
    fn candidates_include_tcp_and_udp_and_apply_country_filter() {
        let mut udp = server("udp-kr", "KR", [10, 0, 0, 3]);
        udp.config.proto = Proto::Udp;
        let servers = vec![server("jp-1", "JP", [10, 0, 0, 1]), server("kr-1", "KR", [10, 0, 0, 2]), udp];
        let hosts = |list: Vec<VpnServer>| list.into_iter().map(|s| s.host).collect::<Vec<_>>();
        assert_eq!(hosts(pool_candidates(&servers, &[])), vec!["jp-1", "kr-1", "udp-kr"]);
        assert_eq!(hosts(pool_candidates(&servers, &["kr".to_string()])), vec!["kr-1", "udp-kr"]);
    }

    #[test]
    fn latency_order_puts_udp_first_only_when_clearly_faster() {
        let mut udp_fast = server("udp-fast", "JP", [10, 0, 0, 1]);
        udp_fast.config.proto = Proto::Udp;
        udp_fast.ping_ms = 5;
        let mut udp_tie = server("udp-tie", "JP", [10, 0, 0, 2]);
        udp_tie.config.proto = Proto::Udp;
        udp_tie.ping_ms = 15;
        let tcp = server("tcp-near", "JP", [10, 0, 0, 3]);
        let mut latency = HashMap::new();
        latency.insert(server_key(&tcp), 40.0);
        // TCP 40ms, UDP 5ms+여유 25ms=30ms → UDP가 확실히 빨라 앞선다.
        let order = latency_order(vec![tcp.clone(), udp_tie.clone(), udp_fast.clone()], &latency);
        assert_eq!(order.iter().map(|s| s.host.as_str()).collect::<Vec<_>>(), vec!["udp-fast", "tcp-near", "udp-tie"]);
        // TCP 40ms, UDP 15ms+25ms=40ms 동률이면 TCP가 앞선다.
        let order = latency_order(vec![udp_tie, tcp], &latency);
        assert_eq!(order[0].host, "tcp-near", "같은 조건이면 TCP가 먼저다");
    }

    #[test]
    fn country_candidates_try_tcp_first_then_udp_and_ignore_other_countries() {
        let mut tcp_far = server("jp-tcp-far", "JP", [10, 0, 0, 1]);
        tcp_far.ping_ms = 80;
        let mut tcp_near = server("jp-tcp-near", "JP", [10, 0, 0, 2]);
        tcp_near.ping_ms = 10;
        let mut udp_fast = server("jp-udp-fast", "JP", [10, 0, 0, 3]);
        udp_fast.config.proto = Proto::Udp;
        udp_fast.ping_ms = 1;
        let kr = server("kr-1", "KR", [10, 0, 0, 4]);
        let servers = vec![kr, udp_fast, tcp_far, tcp_near];
        let order: Vec<String> =
            country_candidates(&servers, &HashMap::new(), "jp").into_iter().map(|s| s.host).collect();
        assert_eq!(order, vec!["jp-tcp-near", "jp-tcp-far", "jp-udp-fast"], "TCP를 가까운 순으로 먼저, UDP는 뒤에");
    }

    #[test]
    fn country_candidates_put_measured_servers_before_unmeasured_ones() {
        let mut dead = server("jp-dead", "JP", [10, 0, 0, 1]);
        dead.ping_ms = 1;
        let mut alive = server("jp-alive", "JP", [10, 0, 0, 2]);
        alive.ping_ms = 40;
        let mut latency = HashMap::new();
        latency.insert(server_key(&alive), 35.0);
        let order: Vec<String> =
            country_candidates(&[dead, alive], &latency, "JP").into_iter().map(|s| s.host).collect();
        assert_eq!(order, vec!["jp-alive", "jp-dead"]);
    }

    #[test]
    fn dial_in_country_waits_for_exit_and_reuses_it() {
        let router = TestRouter::new(first_healthy());
        let (core, attempts) = core_with_attempts(1, Arc::clone(&router), vec![("jp-1", Plan::Up(Up::new(300)))]);
        core.set_queue(VecDeque::new());
        set_servers(&core, vec![server("jp-1", "JP", [10, 0, 0, 1])]);
        let pool = ExitPool { core: Arc::clone(&core) };
        let started = Instant::now();
        let (stream, id) = pool
            .dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP"))
            .expect("JP 출구가 붙어야 한다");
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(250) && waited < Duration::from_secs(4), "{waited:?}");
        let jp_id = exit_id(&core, "jp-1");
        assert_eq!(id, jp_id);
        let calls_after_first = attempts.lock().unwrap().len();
        drop(stream);
        let (_second, id2) = pool
            .dial_in("203.0.113.50", 80, Duration::from_secs(2), Some("jp"))
            .expect("기존 JP 출구를 재사용한다");
        assert_eq!(id2, jp_id);
        assert_eq!(attempts.lock().unwrap().len(), calls_after_first, "두 번째 dial은 새로 연결하지 않는다");
        let status = pool.status();
        assert_eq!(status.exits.iter().filter(|e| e.country == "JP").count(), 1);
        assert_eq!(status.summary, "출구 0/1 연결됨 · JP 1");
    }

    #[test]
    fn dial_in_country_failure_does_not_fall_back_to_default_exit() {
        let kr = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let (core, attempts) = core_with_attempts(
            1,
            Arc::clone(&router),
            vec![("kr-1", Plan::Up(kr.clone())), ("jp-1", Plan::Down("AUTH_FAILED"))],
        );
        let kr_server = server("kr-1", "KR", [10, 0, 0, 2]);
        core.set_queue(VecDeque::from(vec![kr_server.clone()]));
        fill_wait(&core, 0);
        assert_eq!(exit_hosts(&core), vec!["kr-1"]);
        set_servers(&core, vec![server("jp-1", "JP", [10, 0, 0, 1]), kr_server]);
        attempts.lock().unwrap().clear();
        let pool = ExitPool { core: Arc::clone(&core) };
        let err = pool
            .dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP"))
            .err()
            .expect("JP 출구가 없으면 실패해야 한다");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        let msg = err.to_string();
        assert!(msg.contains("JP 출구를 붙이지 못했습니다"), "{msg}");
        assert!(msg.contains("AUTH_FAILED"), "{msg}");
        assert!(kr.dialed.lock().unwrap().is_empty(), "기본 출구로 넘어가지 않는다");
        assert!(attempts.lock().unwrap().iter().all(|a| a.starts_with("jp-1")), "{:?}", attempts.lock().unwrap());
        assert!(pool.status().exits.iter().any(|e| e.server_host == "kr-1"), "기본 출구는 그대로 있다");
    }

    #[test]
    fn country_exit_closes_after_ten_idle_minutes_with_injected_clock() {
        let clock = Arc::new(Mutex::new(Instant::now()));
        let reader = Arc::clone(&clock);
        let router = TestRouter::new(first_healthy());
        let (core, _attempts) = build_core(
            1,
            Arc::clone(&router),
            vec![("jp-1", Plan::Up(Up::new(0)))],
            Box::new(move || *reader.lock().unwrap()),
        );
        core.set_queue(VecDeque::new());
        set_servers(&core, vec![server("jp-1", "JP", [10, 0, 0, 1])]);
        let pool = ExitPool { core: Arc::clone(&core) };
        let (stream, id) = pool.dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP")).unwrap();
        drop(stream);
        assert!(pool.status().summary.contains("JP 1"), "{}", pool.status().summary);
        *clock.lock().unwrap() += Duration::from_secs(9 * 60);
        core.health_check();
        assert!(pool.status().exits.iter().any(|e| e.id == id), "10분 전에는 닫지 않는다");
        *clock.lock().unwrap() += Duration::from_secs(61);
        core.health_check();
        let status = pool.status();
        assert!(!status.exits.iter().any(|e| e.id == id), "10분 유휴 뒤에는 닫는다");
        assert!(!status.summary.contains("JP"), "{}", status.summary);
        assert_eq!(*router.forgotten.lock().unwrap(), vec![id]);
    }

    #[test]
    fn country_uses_tcp_before_udp_and_caps_at_two_exits() {
        let router = TestRouter::new(first_healthy());
        let mut jp_tcp1 = server("jp-tcp-1", "JP", [10, 0, 0, 1]);
        jp_tcp1.ping_ms = 10;
        let mut jp_tcp2 = server("jp-tcp-2", "JP", [10, 0, 0, 2]);
        jp_tcp2.ping_ms = 20;
        let mut jp_udp = server("jp-udp", "JP", [10, 0, 0, 3]);
        jp_udp.config.proto = Proto::Udp;
        jp_udp.ping_ms = 1;
        let (core, attempts) = core_with_attempts(
            1,
            Arc::clone(&router),
            vec![
                ("jp-tcp-1", Plan::Up(Up::new(20))),
                ("jp-tcp-2", Plan::Up(Up::new(20))),
                ("jp-udp", Plan::Up(Up::new(0))),
            ],
        );
        core.set_queue(VecDeque::new());
        set_servers(&core, vec![jp_udp, jp_tcp2, jp_tcp1]);
        let pool = ExitPool { core: Arc::clone(&core) };
        let (stream, _) = pool.dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP")).unwrap();
        drop(stream);
        assert!(
            wait_until(|| pool.status().exits.iter().filter(|e| e.country == "JP").count() == 2, Duration::from_secs(3)),
            "국가당 최대 2개: {}",
            pool.status().summary
        );
        let hosts: Vec<String> = attempts
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.split(':').next().unwrap().to_string())
            .collect();
        // 동시 시도(COUNTRY_PARALLEL)로 UDP도 시도될 수 있지만, 순서는 TCP가 먼저다.
        assert!(hosts.len() >= 2 && hosts[..2].iter().all(|h| h.starts_with("jp-tcp")), "TCP 후보를 먼저 시도한다: {hosts:?}");
        assert_eq!(pool.status().exits.iter().filter(|e| e.country == "JP").count(), 2);
    }

    #[test]
    fn country_uses_udp_when_tcp_candidates_are_not_enough() {
        let router = TestRouter::new(first_healthy());
        let mut jp_tcp = server("jp-tcp", "JP", [10, 0, 0, 1]);
        jp_tcp.ping_ms = 10;
        let mut jp_udp = server("jp-udp", "JP", [10, 0, 0, 2]);
        jp_udp.config.proto = Proto::Udp;
        jp_udp.ping_ms = 5;
        let (core, attempts) = core_with_attempts(
            1,
            Arc::clone(&router),
            vec![("jp-tcp", Plan::Down("AUTH_FAILED")), ("jp-udp", Plan::Up(Up::new(0)))],
        );
        core.set_queue(VecDeque::new());
        set_servers(&core, vec![jp_udp, jp_tcp]);
        let pool = ExitPool { core: Arc::clone(&core) };
        let (stream, id) = pool
            .dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP"))
            .expect("TCP가 실패하면 UDP JP 후보로 붙는다");
        drop(stream);
        assert_eq!(id, exit_id(&core, "jp-udp"));
        let log = attempts.lock().unwrap().clone();
        assert_eq!(log.len(), 2, "{log:?}");
        assert!(log[0].starts_with("jp-tcp"), "TCP를 먼저 시도한다: {log:?}");
        assert!(log[1].starts_with("jp-udp"), "TCP가 모자라면 UDP로 대체한다: {log:?}");
    }

    #[test]
    fn dead_country_exit_is_replaced_and_failed_server_is_remembered() {
        let router = TestRouter::new(first_healthy());
        let jp1_up = Up::new(0);
        let bad_plan = server("jp-bad", "JP", [10, 0, 0, 1]);
        let mut jp_bad = bad_plan.clone();
        let mut jp1 = server("jp-1", "JP", [10, 0, 0, 2]);
        let mut jp2 = server("jp-2", "JP", [10, 0, 0, 3]);
        let mut jp3 = server("jp-3", "JP", [10, 0, 0, 4]);
        jp_bad.ping_ms = 1;
        jp1.ping_ms = 10;
        jp2.ping_ms = 20;
        jp3.ping_ms = 30;
        let (core, attempts) = core_with_attempts(
            1,
            Arc::clone(&router),
            vec![
                ("jp-bad", Plan::Down("AUTH_FAILED")),
                ("jp-1", Plan::Up(jp1_up.clone())),
                ("jp-2", Plan::Up(Up::new(30))),
                ("jp-3", Plan::Up(Up::new(0))),
            ],
        );
        core.set_queue(VecDeque::new());
        let jp_bad_server = jp_bad.clone();
        set_servers(&core, vec![jp_bad, jp1, jp2, jp3]);
        let pool = ExitPool { core: Arc::clone(&core) };
        let (stream, _) = pool.dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP")).unwrap();
        drop(stream);
        assert!(
            wait_until(
                || {
                    let st = core.lock();
                    st.exits.len() + st.countries.get("JP").map_or(0, |p| p.exits.len()) == 2
                },
                Duration::from_secs(3)
            ),
            "JP 출구 2개가 붙어야 한다"
        );
        assert!(
            core.lock().failed.blocked(&server_key(&jp_bad_server), Instant::now()),
            "실패한 JP 서버는 30분 기억한다"
        );
        assert!(attempts.lock().unwrap().iter().any(|a| a.starts_with("jp-bad")), "느린 순서라도 jp-bad를 먼저 시도한다");
        let jp1_id = exit_id(&core, "jp-1");
        let survivor = core.lock().countries["JP"].exits.iter().find(|e| e.host != "jp-1").map(|e| e.id).unwrap();
        *jp1_up.dead.lock().unwrap() = Some("세션 끊김".to_string());
        core.health_check();
        assert!(
            wait_until(
                || {
                    let st = core.lock();
                    st.countries
                        .get("JP")
                        .is_some_and(|p| p.exits.len() == 2 && p.exits.iter().all(|e| e.host != "jp-1"))
                },
                Duration::from_secs(3)
            ),
            "끊긴 JP 출구는 다음 JP 후보로 바뀐다: {}",
            pool.status().summary
        );
        assert!(router.forgotten.lock().unwrap().contains(&jp1_id));
        assert!(core.lock().countries["JP"].exits.iter().any(|e| e.id == survivor), "살아 있는 JP 출구는 남는다");
    }

    #[test]
    fn total_exits_cap_blocks_extra_country_exits() {
        let router = TestRouter::new(first_healthy());
        let default_hosts = ["def-0", "def-1", "def-2", "def-3", "def-4", "def-5"];
        let mut plans: Vec<(&str, Plan)> = default_hosts.iter().map(|h| (*h, Plan::Up(Up::new(0)))).collect();
        plans.extend([
            ("jp-1", Plan::Up(Up::new(0))),
            ("jp-2", Plan::Up(Up::new(0))),
            ("kr-1", Plan::Up(Up::new(0))),
            ("kr-2", Plan::Up(Up::new(0))),
            ("us-1", Plan::Up(Up::new(0))),
            ("us-2", Plan::Up(Up::new(0))),
        ]);
        let (core, _attempts) = core_with_attempts(6, Arc::clone(&router), plans);
        let default_servers: Vec<VpnServer> = default_hosts
            .iter()
            .enumerate()
            .map(|(i, h)| server(h, "ZZ", [10, 1, 0, i as u8 + 1]))
            .collect();
        core.set_queue(VecDeque::from(default_servers.clone()));
        fill_wait(&core, 0);
        assert_eq!(exit_hosts(&core).len(), 6);

        let mut servers = default_servers;
        for (host, country, oct) in [
            ("jp-1", "JP", 1u8),
            ("jp-2", "JP", 2),
            ("kr-1", "KR", 3),
            ("kr-2", "KR", 4),
            ("us-1", "US", 5),
            ("us-2", "US", 6),
        ] {
            servers.push(server(host, country, [10, 2, 0, oct]));
        }
        set_servers(&core, servers);
        let pool = ExitPool { core: Arc::clone(&core) };
        let (s1, _) = pool.dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP")).unwrap();
        drop(s1);
        assert!(
            wait_until(|| pool.status().exits.iter().filter(|e| e.country == "JP").count() == 2, Duration::from_secs(3))
        );
        let (s2, _) = pool.dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("KR")).unwrap();
        drop(s2);
        assert!(wait_until(
            || pool.status().exits.iter().filter(|e| e.country == "KR").count() == 2,
            Duration::from_secs(3)
        ));
        assert_eq!(pool.status().exits.len(), 10, "기본 6 + 국가 4 = 10");
        let err = pool
            .dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("US"))
            .err()
            .expect("전체 상한에 차면 실패한다");
        let msg = err.to_string();
        assert!(msg.contains("US 출구를 붙이지 못했습니다"), "{msg}");
        assert!(msg.contains("상한"), "{msg}");
        assert_eq!(pool.status().exits.len(), 10, "상한을 넘지 않는다");
    }

    #[test]
    fn name_cache_expires_after_ttl() {
        let mut cache = NameCache::default();
        let t0 = Instant::now();
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        cache.put("example.com", ip, t0);
        assert_eq!(cache.get("example.com", t0 + Duration::from_secs(59)), Some(ip));
        assert_eq!(cache.get("example.com", t0 + Duration::from_secs(61)), None);
        assert_eq!(cache.get("example.com", t0 + Duration::from_secs(62)), None, "만료된 항목은 지워진다");
    }

    #[test]
    fn fallback_picks_least_loaded_healthy_exit_except_tried() {
        // 예전에는 열린 연결 수를 먼저 비교해서, 멀지만 한가한 출구가 가깝고 조금 바쁜 출구를 이겼다.
        // 이제 백업 출구는 라우터와 같은 점수(품질 + 부하 연결 수 × 30ms)로 고른다. 품질은 출구 왕복 시간이 있으면 그것을 쓴다.
        let view = |id, busy_streams, latency_ms, healthy| ExitView {
            id,
            country: "JP".to_string(),
            latency_ms,
            open_streams: busy_streams,
            healthy,
            rtt_ms: None,
            busy_streams,
        };
        let views = vec![
            view(1, 2, Some(10.0), true),
            view(2, 0, Some(100.0), true),
            view(3, 0, Some(20.0), true),
            view(4, 0, Some(5.0), false),
        ];
        assert_eq!(fallback(&views, &[3]), Some(1), "연결 2개(10 + 60 = 70)가 빈 먼 출구(100)를 이긴다");
        assert_eq!(fallback(&views, &[1]), Some(3), "부하가 같으면 지연이 작은 쪽");
        assert_eq!(fallback(&views, &[1, 2, 3]), None, "건강하지 않은 출구는 고르지 않는다");

        let mut rtt = views.clone();
        rtt[1].rtt_ms = Some(5.0);
        assert_eq!(fallback(&rtt, &[]), Some(2), "왕복 시간이 있으면 연결 지연보다 먼저 쓴다");

        // 품질을 모르는 출구는 아는 품질(20, 100)의 중앙값 60으로 친다. 20보다 뒤, 100보다 앞이다.
        let unknown = vec![view(1, 0, Some(20.0), true), view(2, 0, None, true), view(3, 0, Some(100.0), true)];
        assert_eq!(fallback(&unknown, &[]), Some(1));
        assert_eq!(fallback(&unknown, &[1]), Some(2));
        assert_eq!(fallback(&[view(5, 1, None, true), view(6, 0, None, true)], &[]), Some(6), "모두 모르면 부하로 고른다");
    }

    #[test]
    fn dial_resolves_name_inside_exit_and_caches_it_for_ttl() {
        let up = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, Arc::clone(&router), vec![("jp-1", Plan::Up(up.clone()))]);
        core.set_queue(VecDeque::from(vec![server("jp-1", "JP", [203, 0, 113, 1])]));
        fill_wait(&core, 0);
        let pool = ExitPool { core: Arc::clone(&core) };

        let (first, _) = pool.dial("Example.com", 80, Duration::from_secs(5)).unwrap();
        let (second, _) = pool.dial("example.com", 80, Duration::from_secs(5)).unwrap();
        assert_eq!(up.dns_queries.load(Ordering::Relaxed), 1, "두 번째 연결은 이름 풀이 캐시를 쓴다");
        let answer = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 80);
        assert_eq!(*up.dialed.lock().unwrap(), vec![answer, answer]);
        drop((first, second));
    }

    #[test]
    fn dial_retries_once_on_another_exit_after_failure() {
        let broken = Up::new(0);
        let good = Up::new(0);
        let router = TestRouter::new(by_country("AA"));
        let core = core_with(
            2,
            Arc::clone(&router),
            vec![("aa", Plan::Up(broken.clone())), ("bb", Plan::Up(good.clone()))],
        );
        core.set_queue(VecDeque::from(vec![server("aa", "AA", [10, 0, 0, 1]), server("bb", "BB", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let aa = exit_id(&core, "aa");
        let bb = exit_id(&core, "bb");
        *broken.dead.lock().unwrap() = Some("세션 끊김".to_string());

        let pool = ExitPool { core: Arc::clone(&core) };
        let (_stream, id) = pool.dial("203.0.113.50", 80, Duration::from_secs(5)).unwrap();
        assert_eq!(id, bb, "실패한 출구 대신 다른 출구로 다시 연다");
        let reports = router.reports.lock().unwrap().clone();
        assert!(reports.contains(&format!("fail {aa} 203.0.113.50")), "{reports:?}");
        assert!(reports.contains(&format!("ok {bb} 203.0.113.50")), "{reports:?}");
    }

    #[test]
    fn dial_race_returns_first_success_and_closes_the_loser() {
        let fast = Up::new(0);
        let slow = Up::new(400);
        let router = TestRouter::new(race_all());
        let core = core_with(
            2,
            Arc::clone(&router),
            vec![("fast", Plan::Up(fast.clone())), ("slow", Plan::Up(slow.clone()))],
        );
        core.set_queue(VecDeque::from(vec![server("fast", "AA", [10, 0, 0, 1]), server("slow", "BB", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let fast_id = exit_id(&core, "fast");
        let pool = ExitPool { core: Arc::clone(&core) };

        let (stream, id) = pool.dial("203.0.113.50", 80, Duration::from_secs(5)).unwrap();
        assert_eq!(id, fast_id, "먼저 성공한 출구를 쓴다");
        assert_eq!(fast.drops.load(Ordering::Relaxed), 0, "이긴 연결은 호출자가 쥐고 있다");
        assert!(
            wait_until(|| slow.drops.load(Ordering::Relaxed) == 1, Duration::from_secs(3)),
            "늦게 성공한 연결은 닫혀야 한다"
        );
        drop(stream);
        assert!(wait_until(|| fast.drops.load(Ordering::Relaxed) == 1, Duration::from_secs(1)));
    }

    #[test]
    fn dial_without_usable_exit_is_not_connected() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, router, Vec::new());
        let pool = ExitPool { core };
        let err = pool.dial("example.com", 80, Duration::from_secs(1)).err().expect("출구가 없으면 실패");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn ipv6_literal_is_refused_without_penalizing_the_exit() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, router, vec![("jp-1", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("jp-1", "JP", [203, 0, 113, 1])]));
        fill_wait(&core, 0);
        let pool = ExitPool { core: Arc::clone(&core) };
        assert!(pool.dial("2001:db8::1", 80, Duration::from_secs(1)).is_err());
        assert_eq!(core.lock().exits[0].fails.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn fill_skips_failed_candidates_until_target() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(
            3,
            router,
            vec![
                ("bad-1", Plan::Down("거부")),
                ("bad-2", Plan::Down("시간 초과")),
                ("ok-1", Plan::Up(Up::new(0))),
                ("ok-2", Plan::Up(Up::new(0))),
                ("ok-3", Plan::Up(Up::new(0))),
            ],
        );
        core.set_queue(VecDeque::from(vec![
            server("bad-1", "JP", [10, 0, 0, 1]),
            server("bad-2", "JP", [10, 0, 0, 2]),
            server("ok-1", "JP", [10, 0, 0, 3]),
            server("ok-2", "JP", [10, 0, 0, 4]),
            server("ok-3", "JP", [10, 0, 0, 5]),
        ]));
        fill_wait(&core, 0);
        assert_eq!(exit_hosts(&core), vec!["ok-1", "ok-2", "ok-3"]);
    }

    #[test]
    fn health_check_replaces_a_dead_exit_with_the_next_candidate() {
        let a = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let core = core_with(
            2,
            Arc::clone(&router),
            vec![
                ("a", Plan::Up(a.clone())),
                ("b", Plan::Up(Up::new(0))),
                ("c", Plan::Up(Up::new(0))),
            ],
        );
        core.set_queue(VecDeque::from(vec![
            server("a", "JP", [10, 0, 0, 1]),
            server("b", "JP", [10, 0, 0, 2]),
            server("c", "JP", [10, 0, 0, 3]),
        ]));
        fill_wait(&core, 0);
        assert_eq!(exit_hosts(&core), vec!["a", "b"]);
        let a_id = exit_id(&core, "a");

        *a.dead.lock().unwrap() = Some("ping-restart 동안 응답 없음".to_string());
        core.health_check();
        // 교체는 health_check가 기다리지 않으므로 붙을 때까지 본다.
        assert!(
            wait_until(|| exit_hosts(&core) == ["b", "c"], Duration::from_secs(3)),
            "끊긴 출구 자리에 다음 순위 서버가 들어간다: {:?}",
            exit_hosts(&core)
        );
        assert_eq!(*router.forgotten.lock().unwrap(), vec![a_id]);
    }

    #[test]
    fn three_consecutive_dial_failures_mark_an_exit_unhealthy() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, Arc::clone(&router), vec![("jp-1", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("jp-1", "JP", [10, 0, 0, 1])]));
        fill_wait(&core, 0);
        let exit = Arc::clone(&core.lock().exits[0]);
        exit.record_failure();
        exit.record_failure();
        assert!(exit.view().healthy, "두 번까지는 아직 건강하다");
        exit.record_success(Duration::from_millis(10));
        exit.record_failure();
        exit.record_failure();
        assert!(exit.view().healthy, "성공하면 연속 실패 횟수가 초기화된다");
        exit.record_failure();
        assert!(!exit.view().healthy, "세 번 연속 실패하면 건강하지 않다");

        core.health_check();
        assert_eq!(exit_hosts(&core), vec!["jp-1"], "dial 실패만으로는 빼지 않고 탐침으로 확인한다");
        assert!(router.forgotten.lock().unwrap().is_empty());
    }

    #[test]
    fn status_reports_summary_and_exit_rows() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(
            2,
            router,
            vec![("a", Plan::Up(Up::new(0))), ("b", Plan::Up(Up::new(0)))],
        );
        let pool = ExitPool { core: Arc::clone(&core) };
        assert_eq!(pool.status().summary, "목록 받는 중");
        core.set_queue(VecDeque::from(vec![server("a", "JP", [10, 0, 0, 1]), server("b", "KR", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let status = pool.status();
        assert!(status.running);
        assert_eq!(status.summary, "출구 2/2 연결됨");
        assert_eq!(status.exits.len(), 2);
        assert!(status.exits.iter().all(|e| e.state == "정상" && e.tunnel_ip.as_deref() == Some("10.8.0.2")));
    }

    #[test]
    fn shutdown_stops_dial_and_closes_every_exit() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, Arc::clone(&router), vec![("jp-1", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("jp-1", "JP", [10, 0, 0, 1])]));
        fill_wait(&core, 0);
        let id = exit_id(&core, "jp-1");
        let pool = ExitPool { core: Arc::clone(&core) };

        pool.shutdown();
        pool.shutdown();
        let status = pool.status();
        assert!(!status.running);
        assert_eq!(status.summary, "종료됨");
        assert!(status.exits.is_empty());
        assert_eq!(*router.forgotten.lock().unwrap(), vec![id]);
        assert!(pool.dial("example.com", 80, Duration::from_secs(1)).is_err());
    }

    fn server_on(host: &str, ip: [u8; 4], port: u16) -> VpnServer {
        let mut s = server(host, "JP", ip);
        s.config.remote_port = port;
        s
    }

    #[test]
    fn latency_order_puts_known_near_servers_first_then_score() {
        let scored = |host: &str, ip: [u8; 4], score: u64| {
            let mut s = server(host, "JP", ip);
            s.score = score;
            s
        };
        let servers = vec![scored("far", [10, 0, 0, 1], 100), scored("near", [10, 0, 0, 2], 1), scored("unknown", [10, 0, 0, 3], 50)];
        let mut latency = HashMap::new();
        latency.insert(server_key(&servers[0]), 45.0);
        latency.insert(server_key(&servers[1]), 9.0);
        let order: Vec<String> = latency_order(servers, &latency).into_iter().map(|s| s.host).collect();
        assert_eq!(order, vec!["near", "far", "unknown"]);
    }

    #[test]
    fn quick_start_orders_candidates_by_score_then_ping() {
        let scored = |host: &str, score: u64, ping_ms: u32| {
            let mut s = server(host, "JP", [10, 0, 0, 1]);
            s.score = score;
            s.ping_ms = ping_ms;
            s
        };
        let order = quick_order(vec![scored("a", 10, 50), scored("b", 30, 20), scored("c", 30, 5)]);
        let hosts: Vec<&str> = order.iter().map(|s| s.host.as_str()).collect();
        assert_eq!(hosts, vec!["c", "b", "a"], "점수가 높은 순, 같으면 핑이 짧은 순");
    }

    #[test]
    fn failed_server_is_skipped_until_memory_expires() {
        let a = server("a", "JP", [10, 0, 0, 1]);
        let b = server("b", "JP", [10, 0, 0, 2]);
        let key_a = server_key(&a);
        let t0 = Instant::now();
        let mut state = State {
            stopped: false,
            booting: false,
            phase: Phase::Ready,
            exits: Vec::new(),
            queue: VecDeque::from(vec![a, b]),
            reserved: 0,
            failed: FailMemory::default(),
            servers: Vec::new(),
            latency: HashMap::new(),
            countries: HashMap::new(),
            pool_countries: Vec::new(),
        };
        state.failed.mark(&key_a, t0);
        assert_eq!(state.candidate_at(t0 + Duration::from_secs(29 * 60)), Some(1), "30분 안에는 건너뛴다");
        assert_eq!(state.candidate_at(t0 + Duration::from_secs(31 * 60)), Some(0), "30분이 지나면 다시 후보가 된다");
    }

    #[test]
    fn connect_failure_is_remembered_and_not_retried_by_the_next_fill() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, router, vec![("bad", Plan::Down("AUTH_FAILED"))]);
        core.set_queue(VecDeque::from(vec![server("bad", "JP", [10, 0, 0, 1])]));
        fill_wait(&core, 0);
        assert!(core.lock().exits.is_empty());
        assert!(core.lock().queue.is_empty(), "실패한 서버는 큐에서 한 번 뽑힌다");

        core.set_queue(VecDeque::from(vec![server("bad", "JP", [10, 0, 0, 1])]));
        fill_wait(&core, 0);
        assert_eq!(core.lock().queue.len(), 1, "기억 안의 서버는 다시 시도하지 않고 큐에 남는다");
        assert_eq!(core.missing(0), 0, "시도할 후보가 없으면 빈 자리를 채우지 않는다");
    }

    #[test]
    fn quick_start_attempts_target_plus_two_and_keeps_only_target_exits() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(
            2,
            router,
            vec![
                ("a", Plan::Up(Up::new(200))),
                ("b", Plan::Up(Up::new(200))),
                ("c", Plan::Up(Up::new(200))),
                ("d", Plan::Up(Up::new(200))),
            ],
        );
        core.set_queue(VecDeque::from(vec![
            server("a", "JP", [10, 0, 0, 1]),
            server("b", "JP", [10, 0, 0, 2]),
            server("c", "JP", [10, 0, 0, 3]),
            server("d", "JP", [10, 0, 0, 4]),
        ]));
        fill_wait(&core, SPARE_ATTEMPTS);
        assert_eq!(exit_hosts(&core).len(), 2, "목표 수만 남기고 여분으로 붙은 연결은 닫는다");
        assert_eq!(core.lock().reserved, 0);
    }

    #[test]
    fn dial_waits_for_the_first_exit_while_booting() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, router, vec![("jp-1", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("jp-1", "JP", [10, 0, 0, 1])]));
        core.lock().booting = true;
        let late = Arc::clone(&core);
        let filler = thread::spawn(move || {
            thread::sleep(Duration::from_secs(2));
            late.fill(0);
        });
        let pool = ExitPool { core: Arc::clone(&core) };
        let started = Instant::now();
        let (_stream, id) = pool
            .dial("203.0.113.50", 80, Duration::from_secs(10))
            .expect("첫 출구가 붙으면 dial이 성공한다");
        let waited = started.elapsed();
        filler.join().unwrap();
        assert!(waited >= Duration::from_millis(1500) && waited < Duration::from_secs(8), "{waited:?}");
        assert_eq!(id, exit_id(&core, "jp-1"));
    }

    #[test]
    fn dial_fails_at_once_when_boot_ends_without_exit() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, router, Vec::new());
        core.lock().booting = true;
        let ending = Arc::clone(&core);
        let ender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            ending.finish_boot();
        });
        let pool = ExitPool { core };
        let started = Instant::now();
        let err = pool
            .dial("example.com", 80, Duration::from_secs(10))
            .err()
            .expect("시작이 끝나고 출구가 없으면 실패한다");
        ender.join().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn dial_gives_up_after_its_timeout_while_booting() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, router, Vec::new());
        core.lock().booting = true;
        let pool = ExitPool { core };
        let started = Instant::now();
        let err = pool.dial("example.com", 80, Duration::from_secs(1)).err().expect("출구가 붙지 않으면 실패한다");
        let waited = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(waited >= Duration::from_millis(900) && waited < Duration::from_secs(5), "{waited:?}");
    }

    #[test]
    fn measure_moves_measured_servers_to_the_front_and_caches_them() {
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open_port = open.local_addr().unwrap().port();
        let closed_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let closed = server_on("closed", [127, 0, 0, 1], closed_port);
        let good = server_on("good", [127, 0, 0, 1], open_port);
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, router, Vec::new());
        core.set_queue(VecDeque::from(vec![closed.clone(), good.clone()]));

        let dir = std::env::temp_dir().join(format!("sni-vpn-measure-{}", std::process::id()));
        core.measure_and_rank(vec![closed, good], dir.clone());
        let queue: Vec<String> = core.lock().queue.iter().map(|s| s.host.clone()).collect();
        assert_eq!(queue, vec!["good", "closed"], "측정에 성공한 서버가 앞에 온다");

        let cache = vpngate::load_probe_cache(
            &vpngate::probe_cache_path(&dir),
            vpngate::unix_now(),
            vpngate::PROBE_CACHE_MAX_AGE,
        );
        assert!(cache.contains_key(&format!("127.0.0.1:{open_port}")), "{cache:?}");
        assert!(!cache.contains_key(&format!("127.0.0.1:{closed_port}")), "잰 적 없는 서버는 캐시에 없다");
        let _ = std::fs::remove_dir_all(&dir);
        drop(open);
    }

    #[test]
    fn list_fetch_failure_is_retried_until_it_succeeds() {
        // 국가 필터 ZZ로 후보를 비워 실제 서버에는 연결하지 않는다.
        let text = include_str!("../../tests/fixtures/vpngate_sample.csv").to_string();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let opts = PoolOptions {
            exits: 1,
            countries: vec!["ZZ".to_string()],
            appdata_dir: std::env::temp_dir().join(format!("sni-vpn-retry-{}-{}", std::process::id(), line!())),
            list_fetch: Box::new(move |_| {
                // 첫 시도(https·http 두 주소)는 실패, 다음 시도는 성공.
                if seen.fetch_add(1, Ordering::SeqCst) < 2 {
                    Err("일시 실패".to_string())
                } else {
                    Ok(text.clone())
                }
            }),
        };
        let (log_tx, log_rx) = mpsc::channel();
        let router: Arc<dyn Router> = TestRouter::new(first_healthy());
        let pool = ExitPool::start(opts, router, log_tx);
        let started = Instant::now();
        let mut lines = Vec::new();
        while started.elapsed() < Duration::from_secs(5) && !lines.iter().any(|l: &String| l.contains("VPN 목록: 새로 받음")) {
            lines.extend(log_rx.try_iter());
            thread::sleep(Duration::from_millis(20));
        }
        pool.shutdown();
        assert!(lines.iter().any(|l| l.contains("다시 받습니다")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("VPN 목록: 새로 받음")), "실패 뒤 다시 받아야 한다: {lines:?}");
        assert!(calls.load(Ordering::SeqCst) >= 3);
    }

    /// 실제 VPN Gate 출구 2개에 붙은 뒤 한 출구의 서버 TCP를 끊어, 15초 안에 다른 서버로 바뀌고 그 출구의 사이트 고정이 풀리는지 본다.
    /// 망과 VPN Gate에 접속하므로 수동으로만 돌린다.
    /// 실행: `SNI_VPN_LIST=<list.csv 경로> cargo test live_cut_exit_is_replaced_within_15s -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_cut_exit_is_replaced_within_15s() {
        let path = std::env::var("SNI_VPN_LIST").expect("SNI_VPN_LIST에 목록 파일 경로를 준다");
        let text = std::fs::read_to_string(&path).expect("목록 파일을 읽는다");
        let opts = PoolOptions {
            exits: 2,
            countries: Vec::new(),
            appdata_dir: std::env::temp_dir().join(format!("sni-vpn-cut-{}", std::process::id())),
            list_fetch: Box::new(move |_| Ok(text.clone())),
        };
        let (log_tx, log_rx) = mpsc::channel();
        let router: Arc<dyn Router> = Arc::new(crate::vpn::router::SiteRouter::new());
        let pool = ExitPool::start(opts, router, log_tx);
        let started = Instant::now();
        while pool.status().exits.len() < 2 && started.elapsed() < Duration::from_secs(300) {
            thread::sleep(Duration::from_secs(1));
        }
        assert_eq!(pool.status().exits.len(), 2, "출구 2개가 붙어야 한다");

        let (stream, pinned) = pool.dial("example.com", 80, Duration::from_secs(30)).expect("example.com:80 연결");
        drop(stream);
        assert!(pool.status().pins.iter().any(|(site, id)| site == "example.com" && *id == pinned), "고정이 생겨야 한다");

        assert!(pool.core.cut_exit(pinned), "끊을 출구가 있어야 한다");
        let cut_at = Instant::now();
        let replaced = wait_until(
            || {
                let s = pool.status();
                s.exits.len() == 2 && !s.exits.iter().any(|e| e.id == pinned)
            },
            Duration::from_secs(60),
        );
        let elapsed = cut_at.elapsed();
        for line in log_rx.try_iter() {
            eprintln!("{line}");
        }
        let status = pool.status();
        eprintln!("끊은 뒤 {:.1}초: {} / 고정 {:?}", elapsed.as_secs_f64(), status.summary, status.pins);
        assert!(replaced, "60초 안에 교체되지 않았다: {}", status.summary);
        assert!(elapsed <= Duration::from_secs(15), "15초를 넘었다: {elapsed:?}");
        assert!(!status.pins.iter().any(|(_, id)| *id == pinned), "끊긴 출구의 고정은 풀려야 한다");
        pool.shutdown();
    }

    /// 실제 VPN Gate 출구 3개에 붙어 example.com:80 GET 응답을 받는다. 망과 VPN Gate에 접속하므로 수동으로만 돌린다.
    /// 실행: `SNI_VPN_LIST=<list.csv 경로> cargo test live_three_exits_get_example_com -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_three_exits_get_example_com() {
        let path = std::env::var("SNI_VPN_LIST").expect("SNI_VPN_LIST에 목록 파일 경로를 준다");
        let text = std::fs::read_to_string(&path).expect("목록 파일을 읽는다");
        let opts = PoolOptions {
            exits: 3,
            countries: Vec::new(),
            appdata_dir: std::env::temp_dir().join(format!("sni-vpn-live-{}", std::process::id())),
            list_fetch: Box::new(move |_| Ok(text.clone())),
        };
        let (log_tx, log_rx) = mpsc::channel();
        let router: Arc<dyn Router> = TestRouter::new(first_healthy());
        let pool = ExitPool::start(opts, router, log_tx);
        let started = Instant::now();
        while pool.status().exits.len() < 3 && started.elapsed() < Duration::from_secs(300) {
            thread::sleep(Duration::from_secs(1));
        }
        for line in log_rx.try_iter() {
            eprintln!("{line}");
        }
        let status = pool.status();
        eprintln!("상태: {} ({:.1}초)", status.summary, started.elapsed().as_secs_f64());
        assert!(!status.exits.is_empty(), "출구가 하나도 붙지 않았다");

        let (mut stream, id) = pool.dial("example.com", 80, Duration::from_secs(30)).expect("example.com:80 연결");
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: sni-browser-test\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        let head = String::from_utf8_lossy(&response[..response.len().min(60)]).to_string();
        eprintln!("출구 {id} 응답: {head:?}");
        assert!(response.starts_with(b"HTTP/1.1 200"), "{head:?}");
        pool.shutdown();
    }

    // ---- r26-busy ----

    /// 출구 하나(jp-1)를 붙인 풀과 그 출구. 라우터는 첫 건강한 출구를 고른다.
    fn one_exit_core(up: &Up) -> (Arc<Core>, Arc<Exit>) {
        let core = core_with(1, TestRouter::new(first_healthy()), vec![("jp-1", Plan::Up(up.clone()))]);
        core.set_queue(VecDeque::from(vec![server("jp-1", "JP", [203, 0, 113, 1])]));
        fill_wait(&core, 0);
        let exit = Arc::clone(&core.lock().exits[0]);
        (core, exit)
    }

    #[test]
    fn busy_streams_count_only_recent_io_while_open_streams_count_all() {
        let (core, exit) = one_exit_core(&Up::new(0));
        let (mut stream, _) = core.dial("203.0.113.50", 80, Duration::from_secs(1)).unwrap();
        assert_eq!(exit.view().busy_streams, 1, "새 연결은 연 순간 바쁜 연결이다");

        thread::sleep(BUSY_WINDOW + Duration::from_millis(100));
        let v = exit.view();
        assert_eq!((v.busy_streams, v.open_streams), (0, 1), "조용한 연결은 열려 있어도 바쁘지 않다");

        stream.write_all(b"ping").unwrap();
        assert_eq!(exit.view().busy_streams, 1, "바이트를 쓰면 다시 바쁜 연결이다");

        thread::sleep(BUSY_WINDOW + Duration::from_millis(100));
        let v = exit.view();
        assert_eq!((v.busy_streams, v.open_streams), (0, 1), "창이 지나면 다시 한가하다");
        assert_eq!(exit.status().open_streams, 1, "UI의 열린 연결 수는 그대로다");

        drop(stream);
        let v = exit.view();
        assert_eq!((v.busy_streams, v.open_streams), (0, 0));
    }

    #[test]
    fn busy_streams_include_dials_in_progress() {
        let up = Up::new(300);
        let (core, exit) = one_exit_core(&up);

        let dialer = Arc::clone(&core);
        let handle = thread::spawn(move || dialer.dial("203.0.113.50", 80, Duration::from_secs(2)));
        assert!(
            wait_until(
                || {
                    let v = exit.view();
                    v.busy_streams >= 1 && v.open_streams == 0
                },
                Duration::from_secs(1),
            ),
            "연결 중인 시도도 바쁜 연결로 센다"
        );
        let (stream, _) = handle.join().unwrap().expect("느린 연결도 성공한다");
        drop(stream);
        let v = exit.view();
        assert_eq!((v.busy_streams, v.open_streams), (0, 0), "연결을 버리면 빠진다");

        *up.connect_error.lock().unwrap() = Some(io::ErrorKind::ConnectionRefused);
        let dialer = Arc::clone(&core);
        let handle = thread::spawn(move || dialer.dial("203.0.113.50", 80, Duration::from_secs(2)));
        assert!(wait_until(|| exit.view().busy_streams >= 1, Duration::from_secs(1)), "실패할 시도도 도는 동안은 센다");
        assert!(handle.join().unwrap().is_err());
        assert_eq!(exit.view().busy_streams, 0, "실패한 시도는 빠진다");
    }

    #[test]
    fn lost_dns_query_is_asked_again_after_the_first_short_timeout() {
        let up = Up::new(0);
        let (core, exit) = one_exit_core(&up);
        up.dns_drop.store(1, Ordering::Relaxed);

        let started = Instant::now();
        let (stream, _) = core.dial("example.com", 80, Duration::from_secs(2)).expect("두 번째 질의로 풀린다");
        let elapsed = started.elapsed();
        assert_eq!(up.dns_queries.load(Ordering::Relaxed), 2);
        assert_eq!(exit.fails.load(Ordering::Relaxed), 0, "질의 손실 한 번은 출구 실패가 아니다");
        assert!(
            elapsed >= DNS_FIRST_TIMEOUT && elapsed < DNS_FIRST_TIMEOUT + DNS_RETRY_TIMEOUT,
            "첫 질의 제한 시간만큼만 늦는다: {elapsed:?}"
        );
        drop(stream);
    }

    #[test]
    fn nxdomain_is_not_asked_again() {
        let up = Up::new(0);
        let (core, _exit) = one_exit_core(&up);
        up.dns_nx.store(true, Ordering::Relaxed);

        assert!(core.dial("nx.example", 80, Duration::from_secs(2)).is_err());
        assert_eq!(up.dns_queries.load(Ordering::Relaxed), 1, "NXDOMAIN은 다시 묻지 않는다");
    }

    // ---- r26-dial ----

    /// 실제 SiteRouter 같은 임의의 라우터로 풀 상태를 만든다.
    fn core_with_router(target: usize, router: Arc<dyn Router>, plans: Vec<(&str, Plan)>) -> Arc<Core> {
        let connector = FakeConnector {
            plans: plans.into_iter().map(|(h, p)| (h.to_string(), p)).collect(),
            attempts: Arc::new(Mutex::new(Vec::new())),
        };
        let (log_tx, _log_rx) = mpsc::channel();
        Arc::new(Core::new(target, router, log_tx, Arc::new(connector)))
    }

    /// 기본 출구 묶음에서 호스트 이름으로 출구를 찾는다.
    fn exit_named(core: &Core, host: &str) -> Arc<Exit> {
        core.lock().exits.iter().find(|e| e.host == host).cloned().expect("출구가 있어야 한다")
    }

    #[test]
    fn hung_single_exit_is_hedged_to_another_exit_and_its_failure_reported_later() {
        let a = Up::new(0);
        let b = Up::new(0);
        let router = TestRouter::new(by_country("AA"));
        let core = core_with(2, Arc::clone(&router), vec![("a", Plan::Up(a.clone())), ("b", Plan::Up(b.clone()))]);
        core.set_queue(VecDeque::from(vec![server("a", "AA", [10, 0, 0, 1]), server("b", "BB", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let (a_id, b_id) = (exit_id(&core, "a"), exit_id(&core, "b"));
        a.hang.store(true, Ordering::Relaxed);

        let pool = ExitPool { core: Arc::clone(&core) };
        let started = Instant::now();
        let (_stream, id) = pool
            .dial("203.0.113.50", 80, Duration::from_millis(1500))
            .expect("멈춘 출구 대신 백업 출구로 열려야 한다");
        let took = started.elapsed();
        assert_eq!(id, b_id);
        assert!(took >= HEDGE_MIN && took < Duration::from_secs(1), "H 뒤 백업이 이긴다: {took:?}");
        let fail_a = format!("fail {a_id} 203.0.113.50");
        assert!(!router.reports.lock().unwrap().contains(&fail_a), "멈춘 leg는 아직 돈다");
        assert!(router.reports.lock().unwrap().contains(&format!("ok {b_id} 203.0.113.50")));
        assert!(
            wait_until(|| router.reports.lock().unwrap().contains(&fail_a), Duration::from_secs(3)),
            "멈춘 leg의 늦은 실패도 라우터에 알린다: {:?}",
            router.reports.lock().unwrap()
        );
    }

    #[test]
    fn race_with_hung_and_refused_legs_is_won_by_a_backup_exit() {
        let (a, b, c) = (Up::new(0), Up::new(0), Up::new(0));
        // 라우터는 AA·BB 출구만 경쟁시킨다. CC 출구는 백업 leg로만 쓰인다.
        let router = TestRouter::new(Box::new(|_: &str, exits: &[ExitView]| {
            RouteDecision::Race(exits.iter().filter(|e| e.country != "CC").map(|e| e.id).collect())
        }));
        let core = core_with(
            3,
            Arc::clone(&router),
            vec![("a", Plan::Up(a.clone())), ("b", Plan::Up(b.clone())), ("c", Plan::Up(c.clone()))],
        );
        core.set_queue(VecDeque::from(vec![
            server("a", "AA", [10, 0, 0, 1]),
            server("b", "BB", [10, 0, 0, 2]),
            server("c", "CC", [10, 0, 0, 3]),
        ]));
        fill_wait(&core, 0);
        let (a_id, b_id, c_id) = (exit_id(&core, "a"), exit_id(&core, "b"), exit_id(&core, "c"));
        a.hang.store(true, Ordering::Relaxed);
        *b.connect_error.lock().unwrap() = Some(io::ErrorKind::ConnectionRefused);

        let pool = ExitPool { core: Arc::clone(&core) };
        let started = Instant::now();
        let (_stream, id) = pool
            .dial("203.0.113.50", 443, Duration::from_millis(1500))
            .expect("백업 출구 C로 열려야 한다");
        assert_eq!(id, c_id);
        assert!(
            started.elapsed() < HEDGE_MIN,
            "거절은 모든 leg가 끝나기를 기다리지 않고 백업을 바로 띄운다: {:?}",
            started.elapsed()
        );
        assert_eq!(c.dialed.lock().unwrap().len(), 1);
        let reports = router.reports.lock().unwrap().clone();
        assert!(reports.contains(&format!("fail {b_id} 203.0.113.50")), "목적지 거절은 라우터에 알린다: {reports:?}");
        assert_eq!(exit_named(&core, "b").fails.load(Ordering::Relaxed), 0, "목적지 거절은 출구 실패가 아니다");
        assert!(wait_until(
            || router.reports.lock().unwrap().contains(&format!("fail {a_id} 203.0.113.50")),
            Duration::from_secs(3)
        ));
    }

    #[test]
    fn exit_that_connects_within_h_gets_no_backup_leg() {
        let a = Up::new(50);
        let b = Up::new(0);
        let router = TestRouter::new(by_country("AA"));
        let core = core_with(2, Arc::clone(&router), vec![("a", Plan::Up(a.clone())), ("b", Plan::Up(b.clone()))]);
        core.set_queue(VecDeque::from(vec![server("a", "AA", [10, 0, 0, 1]), server("b", "BB", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let a_id = exit_id(&core, "a");

        let pool = ExitPool { core: Arc::clone(&core) };
        let (_stream, id) = pool.dial("203.0.113.50", 80, Duration::from_secs(2)).unwrap();
        assert_eq!(id, a_id);
        assert!(b.dialed.lock().unwrap().is_empty(), "H 안에 성공하면 백업을 띄우지 않는다");
        assert_eq!(*router.reports.lock().unwrap(), vec![format!("ok {a_id} 203.0.113.50")]);
    }

    #[test]
    fn nxdomain_on_a_pinned_site_keeps_the_pin_and_asks_no_other_exit() {
        let (a, b) = (Up::new(0), Up::new(0));
        let router = Arc::new(crate::vpn::router::SiteRouter::new());
        let core = core_with_router(
            2,
            Arc::clone(&router) as Arc<dyn Router>,
            vec![("a", Plan::Up(a.clone())), ("b", Plan::Up(b.clone()))],
        );
        core.set_queue(VecDeque::from(vec![server("a", "AA", [10, 0, 0, 1]), server("b", "BB", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let pool = ExitPool { core: Arc::clone(&core) };
        let (stream, pinned) = pool.dial("www.site.test", 443, Duration::from_secs(2)).expect("첫 연결");
        drop(stream);
        assert_eq!(router.pins(), vec![("site.test".to_string(), pinned)]);
        // 경쟁에서 진 leg도 이름을 한 번 묻는다. 그 질의가 끝난 뒤의 수를 기준으로 삼는다.
        let queries = || a.dns_queries.load(Ordering::Relaxed) + b.dns_queries.load(Ordering::Relaxed);
        assert!(wait_until(|| queries() == 2, Duration::from_secs(2)), "{}", queries());
        let other = if pinned == exit_id(&core, "a") { &b } else { &a };
        let before = other.dns_queries.load(Ordering::Relaxed);
        a.dns_nx.store(true, Ordering::Relaxed);
        b.dns_nx.store(true, Ordering::Relaxed);

        for host in ["nx1.site.test", "nx2.site.test"] {
            let err = pool.dial(host, 443, Duration::from_secs(2)).err().expect("NXDOMAIN은 실패");
            assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        }
        assert_eq!(router.pins(), vec![("site.test".to_string(), pinned)], "이름 오류로 고정이 풀리지 않는다");
        assert_eq!(other.dns_queries.load(Ordering::Relaxed), before, "다른 출구로 이름을 다시 묻지 않는다");
        assert!(core.lock().exits.iter().all(|e| e.fails.load(Ordering::Relaxed) == 0));
    }

    #[test]
    fn tiny_budget_starts_no_leg_and_records_no_failure() {
        let a = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, Arc::clone(&router), vec![("a", Plan::Up(a.clone()))]);
        core.set_queue(VecDeque::from(vec![server("a", "AA", [10, 0, 0, 1])]));
        fill_wait(&core, 0);
        let exits = core.lock().exits.clone();
        let id = exits[0].id;
        for _ in 0..3 {
            let err = core
                .dial_legs(&exits, &[id], "example.com", 80, Duration::from_millis(5))
                .err()
                .expect("시간이 모자라면 실패");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
        let pool = ExitPool { core: Arc::clone(&core) };
        let err = pool.dial("example.com", 80, Duration::from_millis(5)).err().expect("시간이 모자라면 실패");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(exits[0].fails.load(Ordering::Relaxed), 0);
        assert!(exits[0].view().healthy);
        assert_eq!(a.dns_queries.load(Ordering::Relaxed), 0, "leg를 띄우지 않는다");
        assert!(router.reports.lock().unwrap().is_empty(), "{:?}", router.reports.lock().unwrap());
    }

    #[test]
    fn waiting_for_the_first_exit_leaves_post_wait_budget() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, router, vec![("a", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("a", "AA", [10, 0, 0, 1])]));
        core.lock().booting = true;
        let late = Arc::clone(&core);
        let filler = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            fill_wait(&late, 0);
        });
        let mut deadline = Instant::now() + Duration::from_secs(1);
        let exits = core.wait_for_exit(&mut deadline).unwrap();
        filler.join().unwrap();
        assert_eq!(exits.len(), 1);
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(left > Duration::from_secs(2), "출구가 생긴 뒤 POST_WAIT_BUDGET을 남긴다: {left:?}");

        // 기다리지 않았으면 마감을 늘리지 않는다.
        let mut short = Instant::now() + Duration::from_millis(5);
        let before = short;
        core.wait_for_exit(&mut short).unwrap();
        assert_eq!(short, before);
    }

    #[test]
    fn waiting_for_a_country_exit_leaves_post_wait_budget() {
        let router = TestRouter::new(first_healthy());
        // 출구가 80ms 뒤에 붙으므로 wait_country가 실제로 기다린다.
        let core = core_with(1, router, vec![("jp-1", Plan::Up(Up::new(80)))]);
        core.set_queue(VecDeque::new());
        set_servers(&core, vec![server("jp-1", "JP", [10, 0, 0, 1])]);
        let mut deadline = Instant::now() + Duration::from_secs(1);
        let exits = core.wait_country("JP", &mut deadline).expect("JP 출구가 붙는다");
        assert_eq!(exits.len(), 1);
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(left > Duration::from_secs(2), "출구가 생긴 뒤 POST_WAIT_BUDGET을 남긴다: {left:?}");
    }

    #[test]
    fn concurrent_first_dials_to_one_site_share_one_exit() {
        let router = Arc::new(crate::vpn::router::SiteRouter::new());
        let core = core_with_router(
            2,
            Arc::clone(&router) as Arc<dyn Router>,
            vec![("a", Plan::Up(Up::new(50))), ("b", Plan::Up(Up::new(50)))],
        );
        core.set_queue(VecDeque::from(vec![server("a", "AA", [10, 0, 0, 1]), server("b", "BB", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let pool = ExitPool { core: Arc::clone(&core) };
        let ids: Vec<ExitId> = thread::scope(|s| {
            let handles: Vec<_> = (0..6)
                .map(|i| {
                    let pool = &pool;
                    s.spawn(move || pool.dial(&format!("h{i}.site.test"), 443, Duration::from_secs(2)).map(|(_, id)| id))
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap().expect("연결")).collect()
        });
        assert!(ids.iter().all(|&id| id == ids[0]), "같은 사이트의 첫 연결들은 한 출구로 모인다: {ids:?}");
        assert_eq!(router.pins(), vec![("site.test".to_string(), ids[0])]);
    }

    #[test]
    fn country_dial_hedges_to_the_other_exit_of_the_same_country() {
        let (jp1, jp2) = (Up::new(0), Up::new(0));
        let target = Arc::new(AtomicU32::new(0));
        let want = Arc::clone(&target);
        // 정해 둔 출구가 있으면 그것으로, 없으면 첫 건강한 출구로 보낸다.
        let router = TestRouter::new(Box::new(move |_: &str, exits: &[ExitView]| {
            let want = want.load(Ordering::Relaxed);
            exits
                .iter()
                .find(|e| e.id == want)
                .or_else(|| exits.iter().find(|e| e.healthy))
                .map_or_else(|| RouteDecision::NoExit("출구 없음".to_string()), |e| RouteDecision::Single(e.id))
        }));
        let core = core_with(1, Arc::clone(&router), vec![("jp-1", Plan::Up(jp1.clone())), ("jp-2", Plan::Up(jp2.clone()))]);
        core.set_queue(VecDeque::new());
        set_servers(&core, vec![server("jp-1", "JP", [10, 0, 0, 1]), server("jp-2", "JP", [10, 0, 0, 2])]);
        let pool = ExitPool { core: Arc::clone(&core) };
        drop(pool.dial_in("203.0.113.50", 80, Duration::from_secs(2), Some("JP")).expect("JP 출구가 붙는다"));
        assert!(wait_until(
            || pool.status().exits.iter().filter(|e| e.country == "JP").count() == 2,
            Duration::from_secs(2)
        ));
        let (jp1_id, jp2_id) = (exit_id(&core, "jp-1"), exit_id(&core, "jp-2"));
        target.store(jp1_id, Ordering::Relaxed);
        jp1.hang.store(true, Ordering::Relaxed);

        let started = Instant::now();
        let (_stream, id) = pool
            .dial_in("203.0.113.51", 80, Duration::from_millis(1500), Some("JP"))
            .expect("같은 나라의 다른 출구로 열려야 한다");
        assert_eq!(id, jp2_id);
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        let fail = format!("fail {jp1_id} 203.0.113.51");
        assert!(wait_until(|| router.reports.lock().unwrap().contains(&fail), Duration::from_secs(3)));
    }

    // ---- r26-probe ----

    /// 주입한 시계를 쓰는 풀을 만든다. 테스트가 시계를 앞으로 돌린다.
    fn probe_core(
        target: usize,
        router: Arc<TestRouter>,
        plans: Vec<(&str, Plan)>,
    ) -> (Arc<Core>, Arc<Mutex<Instant>>) {
        let clock = Arc::new(Mutex::new(Instant::now()));
        let reader = Arc::clone(&clock);
        let (core, _attempts) = build_core(target, router, plans, Box::new(move || *reader.lock().unwrap()));
        (core, clock)
    }

    /// 상태 점검을 한 번 돌리고, 남은 출구의 탐침 스레드가 끝날 때까지 기다린다.
    fn tick(core: &Arc<Core>) {
        core.health_check();
        let exits = core.lock().all_exits();
        assert!(
            wait_until(|| exits.iter().all(|e| !lock_recover(&e.probe).in_flight), Duration::from_secs(2)),
            "탐침이 끝나야 한다"
        );
    }

    fn find_exit(core: &Core, host: &str) -> Arc<Exit> {
        core.lock().all_exits().into_iter().find(|e| e.host == host).expect("출구가 있어야 한다")
    }

    #[test]
    fn exit_without_probe_answer_twice_is_removed_and_forgotten() {
        let a = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let (core, _clock) =
            probe_core(2, Arc::clone(&router), vec![("a", Plan::Up(a.clone())), ("b", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("a", "JP", [10, 0, 0, 1]), server("b", "JP", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let exit_a = find_exit(&core, "a");
        a.dns_down.store(true, Ordering::Relaxed);

        tick(&core);
        assert_eq!(exit_a.probe_fails.load(Ordering::Relaxed), 1);
        assert!(exit_a.view().healthy, "한 번 무응답은 아직 건강하다");
        assert_eq!(exit_hosts(&core), vec!["a", "b"]);

        tick(&core);
        assert_eq!(exit_a.failure_reason().as_deref(), Some("탐침 무응답 2회"));
        assert!(!exit_a.view().healthy);
        core.health_check();
        assert_eq!(exit_hosts(&core), vec!["b"], "두 번 연속 무응답인 출구는 빼고 정상 출구는 남긴다");
        assert_eq!(*router.forgotten.lock().unwrap(), vec![exit_a.id]);
        assert_eq!(a.dns_queries.load(Ordering::Relaxed), 2, "빠질 출구에는 탐침을 더 보내지 않는다");
    }

    #[test]
    fn one_missed_probe_then_answer_keeps_the_exit_and_resets_the_count() {
        let a = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let (core, _clock) = probe_core(1, Arc::clone(&router), vec![("a", Plan::Up(a.clone()))]);
        core.set_queue(VecDeque::from(vec![server("a", "JP", [10, 0, 0, 1])]));
        fill_wait(&core, 0);
        let exit = find_exit(&core, "a");

        a.dns_down.store(true, Ordering::Relaxed);
        tick(&core);
        assert_eq!(exit.probe_fails.load(Ordering::Relaxed), 1);
        a.dns_down.store(false, Ordering::Relaxed);
        a.dns_nx.store(true, Ordering::Relaxed);
        tick(&core);
        assert_eq!(a.dns_queries.load(Ordering::Relaxed), 2, "무응답 뒤에는 주기를 기다리지 않고 다시 잰다");
        assert_eq!(exit.probe_fails.load(Ordering::Relaxed), 0, "NXDOMAIN이라도 응답이 오면 무응답 수를 지운다");
        tick(&core);
        assert_eq!(exit_hosts(&core), vec!["a"]);
        assert!(exit.view().healthy);
        assert!(router.forgotten.lock().unwrap().is_empty());
    }

    #[test]
    fn growing_bytes_in_counts_as_a_probe_without_dns_query() {
        let a = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let (core, clock) = probe_core(1, router, vec![("a", Plan::Up(a.clone()))]);
        core.set_queue(VecDeque::from(vec![server("a", "JP", [10, 0, 0, 1])]));
        fill_wait(&core, 0);
        let exit = find_exit(&core, "a");

        exit.probe_fails.store(1, Ordering::Relaxed);
        a.bytes_in.store(1000, Ordering::Relaxed);
        tick(&core);
        assert_eq!(exit.probe_fails.load(Ordering::Relaxed), 0, "데이터가 들어오면 탐침 성공으로 친다");
        *clock.lock().unwrap() += EXIT_PROBE_INTERVAL;
        a.bytes_in.store(2000, Ordering::Relaxed);
        tick(&core);
        assert_eq!(a.dns_queries.load(Ordering::Relaxed), 0, "받은 바이트가 늘면 탐침을 보내지 않는다");

        *clock.lock().unwrap() += EXIT_PROBE_INTERVAL;
        tick(&core);
        assert_eq!(a.dns_queries.load(Ordering::Relaxed), 1, "데이터가 멈추면 주기마다 탐침을 보낸다");
        tick(&core);
        assert_eq!(a.dns_queries.load(Ordering::Relaxed), 1, "주기 안에는 다시 보내지 않는다");
    }

    #[test]
    fn dial_failures_with_live_probe_keep_the_exit_unless_they_return_within_the_window() {
        let router = TestRouter::new(first_healthy());
        let (core, clock) =
            probe_core(2, Arc::clone(&router), vec![("a", Plan::Up(Up::new(0))), ("b", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("a", "JP", [10, 0, 0, 1]), server("b", "JP", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let a = find_exit(&core, "a");
        let b = find_exit(&core, "b");
        for exit in [&a, &b] {
            for _ in 0..FAIL_LIMIT {
                exit.record_failure();
            }
        }
        assert!(!a.view().healthy && !b.view().healthy, "dial 실패가 한계에 닿으면 라우팅에서 빠진다");

        tick(&core);
        assert_eq!(exit_hosts(&core), vec!["a", "b"], "탐침이 응답하면 출구를 남긴다");
        assert_eq!(a.fails.load(Ordering::Relaxed), 0, "목적지 탓으로 보고 dial 실패를 지운다");
        assert!(a.view().healthy && b.view().healthy);

        *clock.lock().unwrap() += Duration::from_secs(60);
        for _ in 0..FAIL_LIMIT {
            a.record_failure();
        }
        tick(&core);
        assert_eq!(exit_hosts(&core), vec!["b"], "창 안에 다시 한계에 닿으면 반쯤 죽은 출구로 보고 뺀다");
        assert_eq!(*router.forgotten.lock().unwrap(), vec![a.id]);

        *clock.lock().unwrap() += SUSPECT_WINDOW;
        for _ in 0..FAIL_LIMIT {
            b.record_failure();
        }
        tick(&core);
        assert_eq!(exit_hosts(&core), vec!["b"], "창이 지난 뒤의 실패는 다시 탐침으로 확인한다");
        assert_eq!(b.fails.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn dial_failures_within_grace_after_probe_are_rechecked_not_removed() {
        let router = TestRouter::new(first_healthy());
        let (core, clock) =
            probe_core(2, Arc::clone(&router), vec![("a", Plan::Up(Up::new(0))), ("b", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("a", "JP", [10, 0, 0, 1]), server("b", "JP", [10, 0, 0, 2])]));
        fill_wait(&core, 0);
        let a = find_exit(&core, "a");
        for _ in 0..FAIL_LIMIT {
            a.record_failure();
        }
        tick(&core);
        assert_eq!(a.fails.load(Ordering::Relaxed), 0, "탐침이 응답하면 실패 수를 지운다");

        *clock.lock().unwrap() += Duration::from_secs(5);
        for _ in 0..FAIL_LIMIT {
            a.record_failure();
        }
        tick(&core);
        assert_eq!(exit_hosts(&core), vec!["a", "b"], "탐침 성공 뒤 유예 시간 안의 실패는 늦게 도착한 dial 실패일 수 있어 빼지 않는다");
        assert_eq!(a.fails.load(Ordering::Relaxed), 0, "다시 탐침해 응답하면 실패 수를 지운다");
        assert!(router.forgotten.lock().unwrap().is_empty());

        *clock.lock().unwrap() += SUSPECT_GRACE;
        for _ in 0..FAIL_LIMIT {
            a.record_failure();
        }
        tick(&core);
        assert_eq!(exit_hosts(&core), vec!["b"], "유예 시간이 지난 뒤 다시 한계에 닿으면 반쯤 죽은 출구로 보고 뺀다");
        assert_eq!(*router.forgotten.lock().unwrap(), vec![a.id]);
    }

    #[test]
    fn rtt_is_seeded_from_measured_latency_at_commit_and_updated_by_probe() {
        let router = TestRouter::new(first_healthy());
        let (core, _clock) = probe_core(
            2,
            router,
            vec![("tcp", Plan::Up(Up::new(0))), ("udp", Plan::Up(Up::new(0))), ("jp", Plan::Up(Up::new(0)))],
        );
        let tcp = server("tcp", "KR", [10, 0, 0, 1]);
        let mut udp = server("udp", "KR", [10, 0, 0, 2]);
        udp.config.proto = Proto::Udp;
        udp.ping_ms = 40;
        let jp = server("jp", "JP", [10, 0, 0, 3]);
        {
            let mut st = core.lock();
            st.latency.insert(server_key(&tcp), 1000.0);
            st.latency.insert(server_key(&jp), 120.0);
        }
        core.set_queue(VecDeque::from(vec![tcp, udp]));
        fill_wait(&core, 0);
        let rtt = |host: &str| find_exit(&core, host).view().rtt_ms;
        assert_eq!(rtt("tcp"), Some(1000.0), "TCP는 잰 connect 시간으로 시작한다");
        assert_eq!(rtt("udp"), Some(40.0 + UDP_LATENCY_MARGIN_MS), "UDP는 VPN Gate ping에 여유를 더한다");

        set_servers(&core, vec![jp]);
        let pool = ExitPool { core: Arc::clone(&core) };
        let (stream, _) = pool.dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP")).unwrap();
        drop(stream);
        assert_eq!(rtt("jp"), Some(120.0), "국가 출구도 잰 지연으로 시작한다");

        tick(&core);
        let probed = rtt("tcp").unwrap();
        // 시작값 1000에 가중치 0.3을 적용하면 700 + 0.3 × 탐침 왕복(ms)이다. 가짜 탐침 왕복은 200ms 안이면 통과한다.
        assert!((700.0..760.0).contains(&probed), "탐침 왕복이 이동 평균으로 들어간다: {probed}");
    }

    #[test]
    fn country_dial_waits_while_both_country_exits_await_probe_then_uses_them() {
        let router = TestRouter::new(first_healthy());
        let (core, _clock) = probe_core(
            1,
            Arc::clone(&router),
            vec![("jp-1", Plan::Up(Up::new(0))), ("jp-2", Plan::Up(Up::new(0)))],
        );
        core.set_queue(VecDeque::new());
        set_servers(&core, vec![server("jp-1", "JP", [10, 0, 0, 1]), server("jp-2", "JP", [10, 0, 0, 2])]);
        let pool = ExitPool { core: Arc::clone(&core) };
        let (stream, _) = pool.dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP")).unwrap();
        drop(stream);
        assert!(
            wait_until(
                || core.lock().countries.get("JP").is_some_and(|p| p.exits.len() == 2),
                Duration::from_secs(3)
            ),
            "JP 출구 2개가 붙어야 한다"
        );
        for exit in core.lock().countries["JP"].exits.clone() {
            for _ in 0..FAIL_LIMIT {
                exit.record_failure();
            }
        }
        assert!(
            core.lock().countries["JP"].exits.iter().all(|e| !e.view().healthy),
            "두 JP 출구 모두 dial 실패로 라우팅에서 빠진다"
        );

        let waiting = Arc::clone(&core);
        let dialer = thread::spawn(move || {
            waiting.dial_in("203.0.113.50", 80, Duration::from_secs(5), Some("JP")).map(|(stream, id)| {
                drop(stream);
                id
            })
        });
        thread::sleep(Duration::from_millis(150));
        assert!(!dialer.is_finished(), "의심 출구만 남았을 때는 바로 실패하지 않고 탐침 결과를 기다린다");
        tick(&core);
        let id = dialer.join().unwrap().expect("탐침이 응답하면 JP 출구로 dial이 성공한다");
        let exits = core.lock().countries["JP"].exits.clone();
        assert!(exits.iter().any(|e| e.id == id), "붙어 있던 JP 출구를 쓴다");
        assert!(exits.iter().all(|e| e.view().healthy), "탐침이 응답하면 실패 수를 지운다");
    }

    // ---- r26-fill ----

    /// 빈 자리를 채우고, 띄운 워커가 모두 끝날 때까지(최대 5초) 기다린다. fill은 핸드셰이크를 기다리지 않는다.
    fn fill_wait(core: &Arc<Core>, spare: usize) {
        let workers = core.fill(spare);
        assert!(
            wait_until(|| workers.iter().all(|w| w.is_finished()), Duration::from_secs(5)),
            "채우기 워커가 5초 안에 끝나야 한다"
        );
    }

    fn queue_hosts(core: &Core) -> Vec<String> {
        core.lock().queue.iter().map(|s| s.host.clone()).collect()
    }

    #[test]
    fn health_check_does_not_wait_for_slow_replacement_handshakes() {
        let a = Up::new(0);
        let b = Up::new(0);
        let slow = Duration::from_millis(800);
        let router = TestRouter::new(first_healthy());
        let core = core_with(
            2,
            router,
            vec![
                ("a", Plan::Up(a.clone())),
                ("b", Plan::Up(b.clone())),
                ("slow-1", Plan::SlowDown(slow, "핸드셰이크 시간 초과")),
                ("slow-2", Plan::SlowDown(slow, "핸드셰이크 시간 초과")),
                ("slow-3", Plan::SlowDown(slow, "핸드셰이크 시간 초과")),
                ("c", Plan::Up(Up::new(0))),
            ],
        );
        core.set_queue(VecDeque::from(vec![
            server("a", "JP", [10, 0, 0, 1]),
            server("b", "JP", [10, 0, 0, 2]),
            server("slow-1", "JP", [10, 0, 0, 3]),
            server("slow-2", "JP", [10, 0, 0, 4]),
            server("slow-3", "JP", [10, 0, 0, 5]),
            server("c", "JP", [10, 0, 0, 6]),
        ]));
        fill_wait(&core, 0);
        assert_eq!(exit_hosts(&core), vec!["a", "b"]);

        *a.dead.lock().unwrap() = Some("세션 끊김".to_string());
        let started = Instant::now();
        core.health_check();
        let took = started.elapsed();
        assert!(took < Duration::from_millis(500), "교체 핸드셰이크를 기다리지 않는다: {took:?}");
        assert_eq!(exit_hosts(&core), vec!["b"]);

        // 첫 교체가 아직 느린 후보를 시도하는 중에도 다음 점검은 바로 돌아 끊긴 출구를 뺀다.
        *b.dead.lock().unwrap() = Some("세션 끊김".to_string());
        let started = Instant::now();
        core.health_check();
        let took = started.elapsed();
        assert!(took < Duration::from_millis(500), "두 번째 점검도 기다리지 않는다: {took:?}");
        assert!(exit_hosts(&core).is_empty(), "끊긴 출구는 다음 점검에서 바로 빠진다");
        assert_eq!(core.lock().reserved, 2, "빈 자리 2개를 모두 교체 시도 중이다");
        core.stop();
    }

    #[test]
    fn spare_handshakes_over_target_go_back_to_the_front_of_the_queue() {
        // 네 자리가 모두 후보를 꺼낸 뒤 a, b가 먼저 붙고 c, d는 목표가 찬 뒤에 붙는다.
        // a, b가 붙기 전에 네 워커가 모두 후보를 꺼내도록 앞선 지연을 뒤쪽보다 충분히 짧게 두되, 스레드 시작 여유를 둔다.
        let a = Up::new(200);
        let router = TestRouter::new(first_healthy());
        let (core, attempts) = core_with_attempts(
            2,
            router,
            vec![
                ("a", Plan::Up(a.clone())),
                ("b", Plan::Up(Up::new(200))),
                ("c", Plan::Up(Up::new(500))),
                ("d", Plan::Up(Up::new(500))),
                ("e", Plan::Up(Up::new(0))),
            ],
        );
        core.set_queue(VecDeque::from(vec![
            server("a", "JP", [10, 0, 0, 1]),
            server("b", "JP", [10, 0, 0, 2]),
            server("c", "JP", [10, 0, 0, 3]),
            server("d", "JP", [10, 0, 0, 4]),
            server("e", "JP", [10, 0, 0, 5]),
        ]));
        fill_wait(&core, SPARE_ATTEMPTS);
        assert_eq!(exit_hosts(&core), vec!["a", "b"]);
        assert_eq!(core.lock().reserved, 0);
        assert_eq!(attempts.lock().unwrap().len(), 4, "목표 + 여분 2자리만 시도한다");
        let queue = queue_hosts(&core);
        let mut front = queue[..2].to_vec();
        front.sort();
        assert_eq!(front, vec!["c", "d"], "넘치게 붙은 가까운 서버는 큐 앞으로 되돌아간다: {queue:?}");
        assert_eq!(queue[2..], ["e"]);

        // 출구 하나가 끊기면 되돌려 둔 가까운 서버가 다음 출구가 된다.
        let next = queue[0].clone();
        *a.dead.lock().unwrap() = Some("세션 끊김".to_string());
        core.health_check();
        let mut want = vec!["b".to_string(), next];
        want.sort();
        assert!(
            wait_until(|| exit_hosts(&core) == want, Duration::from_secs(3)),
            "되돌려 둔 서버로 교체한다: {:?}",
            exit_hosts(&core)
        );
    }

    #[test]
    fn fill_worker_stops_taking_candidates_once_target_is_full() {
        let router = TestRouter::new(first_healthy());
        let (core, attempts) = core_with_attempts(
            2,
            router,
            vec![
                ("a", Plan::Up(Up::new(200))),
                ("b", Plan::Up(Up::new(200))),
                ("x", Plan::SlowDown(Duration::from_millis(500), "핸드셰이크 시간 초과")),
                ("y", Plan::SlowDown(Duration::from_millis(500), "핸드셰이크 시간 초과")),
                ("e", Plan::Up(Up::new(0))),
            ],
        );
        core.set_queue(VecDeque::from(vec![
            server("a", "JP", [10, 0, 0, 1]),
            server("b", "JP", [10, 0, 0, 2]),
            server("x", "JP", [10, 0, 0, 3]),
            server("y", "JP", [10, 0, 0, 4]),
            server("e", "JP", [10, 0, 0, 5]),
        ]));
        fill_wait(&core, SPARE_ATTEMPTS);
        assert_eq!(exit_hosts(&core), vec!["a", "b"]);
        let tried = attempts.lock().unwrap().clone();
        assert_eq!(tried.len(), 4, "목표 + 여분 2자리가 a, b, x, y를 시도한다: {tried:?}");
        assert!(!tried.iter().any(|t| t.starts_with("e:")), "목표가 찬 뒤에는 다음 후보를 꺼내지 않는다: {tried:?}");
        assert_eq!(queue_hosts(&core), vec!["e"]);
        assert_eq!(core.lock().reserved, 0);
    }

    #[test]
    fn rebuilt_queue_uses_country_filter_and_skips_connected_servers() {
        let router = TestRouter::new(first_healthy());
        let (core, attempts) = core_with_attempts(
            2,
            router,
            vec![
                ("a", Plan::Up(Up::new(0))),
                ("b", Plan::Up(Up::new(0))),
                ("kr", Plan::Up(Up::new(0))),
            ],
        );
        let a = server("a", "JP", [10, 0, 0, 1]);
        set_servers(&core, vec![a.clone(), server("b", "JP", [10, 0, 0, 2]), server("kr", "KR", [10, 0, 0, 3])]);
        core.lock().pool_countries = vec!["JP".to_string()];
        core.set_queue(VecDeque::from(vec![a]));
        fill_wait(&core, 0);
        assert_eq!(exit_hosts(&core), vec!["a"]);
        assert!(core.lock().queue.is_empty());

        fill_wait(&core, 0);
        assert_eq!(exit_hosts(&core), vec!["a", "b"], "큐가 바닥나면 목록에서 다시 만든다");
        let tried = attempts.lock().unwrap().clone();
        assert_eq!(tried, vec!["a:Tcp", "b:Tcp"], "붙어 있는 서버와 필터 밖 나라는 고르지 않는다");
    }

    #[test]
    fn failed_servers_are_retried_from_the_rebuilt_queue_after_fail_memory() {
        let clock = Arc::new(Mutex::new(Instant::now()));
        let reader = Arc::clone(&clock);
        let b = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let (core, attempts) = build_core(
            1,
            router,
            vec![("a", Plan::Down("AUTH_FAILED")), ("b", Plan::Up(b.clone()))],
            Box::new(move || *reader.lock().unwrap()),
        );
        let servers = vec![server("a", "JP", [10, 0, 0, 1]), server("b", "JP", [10, 0, 0, 2])];
        set_servers(&core, servers.clone());
        core.set_queue(VecDeque::from(servers));
        fill_wait(&core, 0);
        assert_eq!(exit_hosts(&core), vec!["b"]);
        assert_eq!(*attempts.lock().unwrap(), vec!["a:Tcp", "b:Tcp"]);

        *b.dead.lock().unwrap() = Some("세션 끊김".to_string());
        core.health_check();
        assert!(exit_hosts(&core).is_empty());
        assert_eq!(queue_hosts(&core), vec!["a", "b"], "후보가 바닥나면 목록에서 큐를 다시 만든다");
        assert_eq!(core.lock().reserved, 0, "실패한 서버와 끊겨 빠진 서버는 기억 안에서 시도하지 않는다");

        *clock.lock().unwrap() += Duration::from_secs(29 * 60);
        core.health_check();
        assert_eq!(attempts.lock().unwrap().len(), 2, "30분 전에는 다시 시도하지 않는다");

        *clock.lock().unwrap() += Duration::from_secs(2 * 60);
        core.health_check();
        assert!(
            wait_until(
                || attempts.lock().unwrap().iter().filter(|t| *t == "a:Tcp").count() == 2,
                Duration::from_secs(2)
            ),
            "기억이 끝나면 a를 다시 시도한다: {:?}",
            attempts.lock().unwrap()
        );
        core.stop();
    }

    #[test]
    fn boot_finishes_when_the_target_is_reached_without_waiting_for_spare_handshakes() {
        let router = TestRouter::new(first_healthy());
        let (core, attempts) = core_with_attempts(
            1,
            router,
            vec![
                ("a", Plan::Up(Up::new(50))),
                ("spare-1", Plan::Up(Up::new(1000))),
                ("spare-2", Plan::Up(Up::new(1000))),
            ],
        );
        core.set_queue(VecDeque::from(vec![
            server("a", "JP", [10, 0, 0, 1]),
            server("spare-1", "JP", [10, 0, 0, 2]),
            server("spare-2", "JP", [10, 0, 0, 3]),
        ]));
        core.lock().booting = true;
        let attempts_handles = core.fill(SPARE_ATTEMPTS);
        assert_eq!(attempts_handles.len(), 3, "목표 1 + 여분 2자리를 시도한다");
        let started = Instant::now();
        core.finish_boot_when_done(attempts_handles);
        assert!(
            wait_until(|| !core.lock().booting, Duration::from_millis(600)),
            "목표 출구가 붙으면 여분 핸드셰이크를 기다리지 않고 시작 단계를 끝낸다"
        );
        let took = started.elapsed();
        assert!(took < Duration::from_millis(600), "여분 시도(1000ms)보다 먼저 끝난다: {took:?}");
        assert_eq!(exit_hosts(&core), vec!["a"]);

        // 남은 여분 시도는 버려지지 않고 거절되어 큐 앞으로 돌아오며, 시작 단계는 다시 끝나지 않는다.
        assert!(
            wait_until(
                || {
                    let st = core.lock();
                    st.reserved == 0 && st.queue.len() == 2
                },
                Duration::from_secs(4)
            ),
            "여분 시도가 끝나면 거절된 서버 2개가 큐에 남는다"
        );
        assert!(!core.lock().booting, "finish_boot는 한 번만 끝난다");
        assert_eq!(exit_hosts(&core), vec!["a"]);
        assert_eq!(attempts.lock().unwrap().len(), 3, "세 서버만 시도한다");
    }

    #[test]
    fn rebuild_queue_waits_while_a_country_attempt_is_in_flight() {
        let a = server("a", "JP", [10, 0, 0, 1]);
        let b = server("b", "JP", [10, 0, 0, 2]);
        let t0 = Instant::now();
        let mut state = State {
            stopped: false,
            booting: false,
            phase: Phase::Ready,
            exits: Vec::new(),
            queue: VecDeque::new(),
            reserved: 0,
            failed: FailMemory::default(),
            servers: vec![a, b],
            latency: HashMap::new(),
            countries: HashMap::from([(
                "JP".to_string(),
                CountryPool {
                    exits: Vec::new(),
                    queue: VecDeque::new(),
                    reserved: 1,
                    last_used: t0,
                    last_error: None,
                },
            )]),
            pool_countries: Vec::new(),
        };
        state.rebuild_queue(t0, 1);
        assert!(state.queue.is_empty(), "국가 출구를 시도하는 동안에는 기본 큐를 다시 만들지 않는다");
        state.countries.get_mut("JP").unwrap().reserved = 0;
        state.rebuild_queue(t0, 1);
        let hosts: Vec<String> = state.queue.iter().map(|s| s.host.clone()).collect();
        assert_eq!(hosts, vec!["a", "b"], "시도가 끝나면 목록 전체에서 큐를 다시 만든다");
    }
}
