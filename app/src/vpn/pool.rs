//! VPN 출구 풀. VPN Gate 서버 N개에 OpenVPN 세션을 붙잡고, 출구마다 NetStack을 올려 `VpnDialer`를 구현한다.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::doh;
use crate::netstack::{NetStack, NetStats, DEFAULT_MTU};
use crate::ovpn::session::{OvpnLink, Session};
use crate::vpn_api::{
    ExitId, ExitStatus, ExitView, RouteDecision, Router, VpnDialer, VpnStatus, VpnStream,
};
use crate::vpngate::{self, Proto, VpnServer};

use super::tunnel::{FailureSlot, SessionTunnel};

/// 출구 수 기본값.
#[allow(dead_code)] // 테스트와 이후 UI에서 쓴다
pub const DEFAULT_EXITS: usize = 3;
/// 출구 수 상한.
pub const MAX_EXITS: usize = 6;
/// 상태 점검 주기.
const HEALTH_INTERVAL: Duration = Duration::from_secs(15);
/// 연속 dial 실패 한계. 넘으면 출구를 빼고 다음 순위 서버로 바꾼다.
const FAIL_LIMIT: u32 = 3;
/// 이름 풀이 캐시 TTL.
const NAME_TTL: Duration = Duration::from_secs(60);
/// 출구 하나의 이름 풀이 캐시 항목 상한. 넘으면 비운다.
const NAME_CACHE_MAX: usize = 256;
/// 출구 안 DNS 질의 제한 시간.
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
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
/// 연결 수립 시간 이동 평균에서 새 표본의 가중치.
const LATENCY_ALPHA: f64 = 0.3;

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
    /// 풀을 시작한다. 목록 받기·측정·연결은 백그라운드 스레드에서 하므로 바로 돌아온다.
    pub fn start(opts: PoolOptions, router: Arc<dyn Router>, log: Sender<String>) -> Arc<ExitPool> {
        let target = opts.exits.clamp(1, MAX_EXITS);
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let core = Arc::new(Core::new(target, router, log, Arc::new(OvpnConnector)));
        *lock_recover(&core.stop_tx) = Some(stop_tx);
        let worker = Arc::clone(&core);
        thread::spawn(move || {
            worker.bootstrap(opts);
            worker.health_loop(stop_rx);
        });
        Arc::new(ExitPool { core })
    }
}

impl VpnDialer for ExitPool {
    fn dial(&self, host: &str, port: u16, timeout: Duration) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        self.core.dial(host, port, timeout)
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
}

struct State {
    stopped: bool,
    phase: Phase,
    exits: Vec<Arc<Exit>>,
    /// 아직 시도하지 않은 후보. 순위가 높은 것부터 나간다.
    queue: VecDeque<VpnServer>,
    /// 접속을 시도 중인 자리 수. 목표 수 계산에 넣는다.
    reserved: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Loading,
    Probing,
    Ready,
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
        }
    }

    /// 실패 사유. 세션이 끊겼거나 연속 dial 실패가 한계에 닿았으면 Some이다.
    fn failure_reason(&self) -> Option<String> {
        if let Some(reason) = self.link.failure() {
            return Some(reason);
        }
        let fails = self.fails.load(Ordering::Relaxed);
        (fails >= FAIL_LIMIT).then(|| format!("연속 연결 실패 {fails}회"))
    }

    fn view(&self) -> ExitView {
        ExitView {
            id: self.id,
            country: self.country.clone(),
            latency_ms: *lock_recover(&self.latency_ms),
            open_streams: self.open.load(Ordering::Relaxed),
            healthy: self.failure_reason().is_none(),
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

impl Core {
    fn new(
        target: usize,
        router: Arc<dyn Router>,
        log_tx: Sender<String>,
        connector: Arc<dyn ExitConnector>,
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
                phase: Phase::Loading,
                exits: Vec::new(),
                queue: VecDeque::new(),
                reserved: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        lock_recover(&self.state)
    }

    fn log(&self, msg: impl Into<String>) {
        let _ = self.log_tx.send(msg.into());
    }

    /// 목록을 받고, TCP 서버를 골라 측정하고, 목표 수까지 연결한다.
    fn bootstrap(&self, opts: PoolOptions) {
        let PoolOptions { countries, appdata_dir, list_fetch, .. } = opts;
        let servers = match acquire_servers(&appdata_dir, list_fetch.as_ref(), &self.log_tx) {
            Ok((servers, source)) => {
                self.log(match source {
                    ListSource::Cache => "VPN 목록: 캐시 사용".to_string(),
                    ListSource::Fetched => "VPN 목록: 새로 받음".to_string(),
                    ListSource::Stale => "VPN 목록 받기 실패, 만료된 캐시 사용".to_string(),
                });
                servers
            }
            Err(e) => {
                self.log(format!("VPN 목록을 받지 못했습니다: {e}"));
                self.set_queue(VecDeque::new());
                return;
            }
        };
        let candidates = tcp_candidates(servers, &countries);
        self.set_phase(Phase::Probing);
        self.log(format!("VPN 후보 {}개 측정 중", candidates.len()));
        let probes = vpngate::probe_all(&candidates, PROBE_ROUNDS, PROBE_TIMEOUT, vpngate::DEFAULT_MAX_THREADS);
        let order = vpngate::rank(&candidates, &probes);
        self.set_queue(order.into_iter().map(|i| candidates[i].clone()).collect());
        self.fill();
    }

    /// 주기마다 실패한 출구를 빼고 다음 순위로 채운다. 풀이 꺼지면 끝난다.
    fn health_loop(&self, stop_rx: Receiver<()>) {
        loop {
            match stop_rx.recv_timeout(HEALTH_INTERVAL) {
                Err(RecvTimeoutError::Timeout) => self.health_check(),
                _ => return,
            }
        }
    }

    fn health_check(&self) {
        let dead: Vec<(Arc<Exit>, String)> = {
            let mut st = self.lock();
            if st.stopped {
                return;
            }
            let mut alive = Vec::with_capacity(st.exits.len());
            let mut dead = Vec::new();
            for exit in std::mem::take(&mut st.exits) {
                match exit.failure_reason() {
                    Some(reason) => dead.push((exit, reason)),
                    None => alive.push(exit),
                }
            }
            st.exits = alive;
            dead
        };
        for (exit, reason) in &dead {
            self.router.forget_exit(exit.id);
            self.log(format!("출구 제외: {} ({}) — {reason}", exit.host, exit.addr));
        }
        // NetStack을 내리는 일은 상태 락 밖에서 한다.
        drop(dead);
        self.fill();
    }

    fn set_phase(&self, phase: Phase) {
        self.lock().phase = phase;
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

    fn snapshot(&self) -> io::Result<Vec<Arc<Exit>>> {
        let st = self.lock();
        if st.stopped {
            return Err(not_connected("VPN 풀이 종료되었습니다"));
        }
        Ok(st.exits.clone())
    }

    /// 목표 수에서 지금 있는 출구와 접속 중인 자리를 뺀 수. 후보가 없으면 0이다.
    fn missing(&self) -> usize {
        let st = self.lock();
        if st.queue.is_empty() {
            return 0;
        }
        self.target.saturating_sub(st.exits.len() + st.reserved)
    }

    /// 빈 자리마다 워커 하나를 띄워 후보를 순위대로 시도한다. 워커들이 끝날 때까지 기다린다.
    fn fill(&self) {
        let need = self.missing();
        thread::scope(|scope| {
            for _ in 0..need {
                scope.spawn(|| self.fill_one());
            }
        });
    }

    fn fill_one(&self) {
        if !self.reserve() {
            return;
        }
        while let Some(server) = self.next_candidate() {
            match self.connector.connect(&server, HANDSHAKE_TIMEOUT) {
                Ok(link) => {
                    self.commit(&server, link);
                    return;
                }
                Err(e) => self.log(format!("출구 건너뜀: {} ({}:{}) — {e}", server.host, server.ip, server.config.remote_port)),
            }
        }
        self.release();
        self.log("VPN 후보 서버를 모두 시도했습니다");
    }

    /// 목표 수 안이고 풀이 살아 있으면 자리 하나를 잡는다.
    fn reserve(&self) -> bool {
        let mut st = self.lock();
        if st.stopped || st.exits.len() + st.reserved >= self.target {
            return false;
        }
        st.reserved += 1;
        true
    }

    fn release(&self) {
        let mut st = self.lock();
        st.reserved = st.reserved.saturating_sub(1);
    }

    fn next_candidate(&self) -> Option<VpnServer> {
        let mut st = self.lock();
        if st.stopped {
            return None;
        }
        st.queue.pop_front()
    }

    /// 잡아 둔 자리에 연결을 넣는다. 그사이 풀이 꺼졌으면 연결을 버린다.
    fn commit(&self, server: &VpnServer, link: Box<dyn ExitLink>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let exit = Arc::new(Exit::new(id, server, link));
        let count = {
            let mut st = self.lock();
            st.reserved = st.reserved.saturating_sub(1);
            if st.stopped {
                return;
            }
            st.exits.push(Arc::clone(&exit));
            st.exits.len()
        };
        self.log(format!(
            "출구 연결: {} ({}) 터널 {} — {count}/{}",
            exit.host,
            exit.country,
            exit.link.tunnel_ip(),
            self.target
        ));
    }

    fn dial(&self, host: &str, port: u16, timeout: Duration) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let started = Instant::now();
        let exits = self.snapshot()?;
        let views: Vec<ExitView> = exits.iter().map(|e| e.view()).collect();
        let ids = match self.router.route(host, &views) {
            RouteDecision::Single(id) => vec![id],
            RouteDecision::Race(ids) => ids,
            RouteDecision::NoExit(reason) => return Err(not_connected(&reason)),
        };
        let (stream, id) = match self.dial_legs(&exits, &ids, host, port, timeout) {
            Ok(done) => done,
            Err(first) => {
                // 실패하면 다른 건강한 출구로 한 번만 다시 연다.
                let Some(other) = fallback(&views, &ids) else {
                    return Err(first);
                };
                let left = timeout
                    .checked_sub(started.elapsed())
                    .filter(|d| !d.is_zero())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "출구 연결 시간 초과"))?;
                self.dial_legs(&exits, &[other], host, port, left)?
            }
        };
        self.router.report_success(host, id, started.elapsed().as_secs_f64() * 1000.0);
        Ok((stream, id))
    }

    fn dial_legs(
        &self,
        exits: &[Arc<Exit>],
        ids: &[ExitId],
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let legs: Vec<Arc<Exit>> = exits.iter().filter(|e| ids.contains(&e.id)).cloned().collect();
        match legs.len() {
            0 => Err(not_connected("선택한 출구가 없습니다")),
            1 => {
                let leg = &legs[0];
                match run_leg(leg, host, port, timeout) {
                    Ok(stream) => Ok((stream, leg.id)),
                    Err(e) => {
                        self.router.report_failure(host, leg.id);
                        Err(e)
                    }
                }
            }
            _ => self.race(legs, host, port, timeout),
        }
    }

    /// 후보 출구마다 스레드를 띄워 먼저 성공한 연결을 쓴다. 늦게 성공한 연결은 받는 쪽이 없어 버려지며 닫힌다.
    fn race(
        &self,
        legs: Vec<Arc<Exit>>,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let (tx, rx) = mpsc::channel::<(ExitId, io::Result<Box<dyn VpnStream>>)>();
        for leg in legs {
            let tx = tx.clone();
            let host = host.to_string();
            thread::spawn(move || {
                let result = run_leg(&leg, &host, port, timeout);
                let _ = tx.send((leg.id, result));
            });
        }
        drop(tx);
        let mut errors = Vec::new();
        while let Ok((id, result)) = rx.recv() {
            match result {
                Ok(stream) => return Ok((stream, id)),
                Err(e) => {
                    self.router.report_failure(host, id);
                    errors.push(format!("출구 {id}: {e}"));
                }
            }
        }
        Err(io::Error::other(errors.join("; ")))
    }

    fn status(&self) -> VpnStatus {
        let (running, summary, exits) = {
            let st = self.lock();
            (!st.stopped, self.summary(&st), st.exits.clone())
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
            Phase::Probing => "서버 측정 중".to_string(),
            Phase::Ready => {
                let n = st.exits.len();
                match (n, st.reserved) {
                    (0, 0) => "연결된 출구가 없습니다".to_string(),
                    (_, 0) => format!("출구 {n}/{} 연결됨", self.target),
                    _ => format!("출구 {n}/{} 연결됨, {}개 연결 중", self.target, st.reserved),
                }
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
            std::mem::take(&mut st.exits)
        };
        drop(lock_recover(&self.stop_tx).take());
        for exit in &exits {
            self.router.forget_exit(exit.id);
        }
        // NetStack과 세션을 닫는 일은 상태 락 밖에서 한다.
        drop(exits);
        self.log("VPN 풀 종료");
    }
}

/// 출구 하나로 한 연결을 연다. 성공과 실패를 출구의 지연·연속 실패 기록에 남긴다.
/// 이름이 없어서 난 실패(`NotFound`, `InvalidInput`)는 출구 탓이 아니므로 연속 실패에 세지 않는다.
fn run_leg(exit: &Exit, host: &str, port: u16, timeout: Duration) -> io::Result<Box<dyn VpnStream>> {
    let started = Instant::now();
    match attempt(exit, host, port, timeout) {
        Ok(stream) => {
            exit.record_success(started.elapsed());
            Ok(stream)
        }
        Err(e) => {
            if !matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidInput) {
                exit.record_failure();
            }
            Err(e)
        }
    }
}

fn attempt(exit: &Exit, host: &str, port: u16, timeout: Duration) -> io::Result<Box<dyn VpnStream>> {
    let deadline = Instant::now() + timeout;
    let ip = resolve_on(exit, host, deadline)?;
    let stream = exit.link.connect_tcp(SocketAddrV4::new(ip, port), time_left(deadline)?)?;
    Ok(Box::new(CountedStream::new(stream, &exit.open)))
}

/// 출구 안에서 이름을 A 레코드로 풀고, 결과를 출구별 캐시에 TTL 동안 둔다. IP 리터럴은 그대로 쓴다.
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
    let id = next_query_id();
    let query = doh::build_query(id, &key);
    let timeout = time_left(deadline)?.min(DNS_TIMEOUT);
    let reply = exit.link.udp_query(SocketAddrV4::new(exit.link.dns_server(), DNS_PORT), &query, timeout)?;
    let ips = doh::parse_answers(&reply, id).map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;
    let ip = *ips
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("A 레코드가 없습니다: {key}")))?;
    lock_recover(&exit.names).put(&key, ip, Instant::now());
    Ok(ip)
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

/// 실패한 출구들을 뺀 건강한 출구 중 가장 한가한 것 하나다. 연결 수, 지연, id 순으로 고른다.
fn fallback(views: &[ExitView], tried: &[ExitId]) -> Option<ExitId> {
    views
        .iter()
        .filter(|v| v.healthy && !tried.contains(&v.id))
        .min_by(|a, b| {
            a.open_streams
                .cmp(&b.open_streams)
                .then_with(|| a.latency_ms.unwrap_or(f64::MAX).total_cmp(&b.latency_ms.unwrap_or(f64::MAX)))
                .then_with(|| a.id.cmp(&b.id))
        })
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

/// 열린 연결 수를 세는 표식. 연결의 모든 핸들이 버려질 때 줄어든다.
struct OpenMark(Arc<AtomicU32>);

impl Drop for OpenMark {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 출구가 준 연결을 감싸 열린 연결 수를 맞춘다. 복제한 핸들은 같은 표식을 공유한다.
struct CountedStream {
    inner: Box<dyn VpnStream>,
    mark: Arc<OpenMark>,
}

impl CountedStream {
    fn new(inner: Box<dyn VpnStream>, open: &Arc<AtomicU32>) -> Self {
        open.fetch_add(1, Ordering::Relaxed);
        Self {
            inner,
            mark: Arc::new(OpenMark(Arc::clone(open))),
        }
    }
}

impl Read for CountedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for CountedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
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

/// 목록에서 TCP 서버만 고르고 국가 필터를 건다. 빈 필터는 전체다.
fn tcp_candidates(servers: Vec<VpnServer>, countries: &[String]) -> Vec<VpnServer> {
    let tcp: Vec<VpnServer> = servers.into_iter().filter(|s| s.config.proto == Proto::Tcp).collect();
    let short: Vec<&str> = countries.iter().map(String::as_str).collect();
    vpngate::filter_country(&tcp, &short).into_iter().map(|i| tcp[i].clone()).collect()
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
        let tcp = TcpStream::connect_timeout(&remote, SERVER_CONNECT_TIMEOUT)
            .map_err(|e| format!("TCP 연결 실패: {e}"))?;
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
        let session = Session::connect(&link, tcp, timeout)?;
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
        Ok(Box::new(NetExit { stack, tunnel_ip, dns, failed }))
    }
}

/// NetStack 하나를 감싼 출구. 세션 실패 사유는 `SessionTunnel`이 `failed`에 남긴다.
struct NetExit {
    stack: NetStack,
    tunnel_ip: Ipv4Addr,
    dns: Ipv4Addr,
    failed: FailureSlot,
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
}

/// 잠금이 중독되었어도 안의 값을 그대로 쓴다. 풀 상태는 단순 값이라 복구해도 안전하다.
fn lock_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn not_connected(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::AtomicUsize;

    /// 가짜 출구 하나의 동작. 지연, 끊김 상태, 받은 접속 목적지, DNS 질의 수를 테스트가 들여다본다.
    #[derive(Clone)]
    struct Up {
        delay: Duration,
        drops: Arc<AtomicUsize>,
        dead: Arc<Mutex<Option<String>>>,
        dialed: Arc<Mutex<Vec<SocketAddrV4>>>,
        dns_queries: Arc<AtomicUsize>,
        dns_answer: Option<Ipv4Addr>,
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
            }
        }
    }

    enum Plan {
        Up(Up),
        Down(&'static str),
    }

    struct FakeConnector {
        plans: HashMap<String, Plan>,
    }

    impl ExitConnector for FakeConnector {
        fn connect(&self, server: &VpnServer, _timeout: Duration) -> Result<Box<dyn ExitLink>, String> {
            match self.plans.get(&server.host) {
                Some(Plan::Up(up)) => Ok(Box::new(FakeLink { up: up.clone() })),
                Some(Plan::Down(msg)) => Err(msg.to_string()),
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

        fn connect_tcp(&self, dst: SocketAddrV4, _timeout: Duration) -> io::Result<Box<dyn VpnStream>> {
            thread::sleep(self.up.delay);
            if self.up.dead.lock().unwrap().is_some() {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "가짜 세션이 끊겼습니다"));
            }
            self.up.dialed.lock().unwrap().push(dst);
            Ok(Box::new(FakeStream { drops: Arc::clone(&self.up.drops) }))
        }

        fn udp_query(&self, _dst: SocketAddrV4, payload: &[u8], _timeout: Duration) -> io::Result<Vec<u8>> {
            self.up.dns_queries.fetch_add(1, Ordering::Relaxed);
            match self.up.dns_answer {
                Some(ip) => Ok(dns_reply(payload, ip)),
                None => Err(io::Error::new(io::ErrorKind::TimedOut, "DNS 응답 없음")),
            }
        }

        fn stats(&self) -> NetStats {
            NetStats::default()
        }

        fn failure(&self) -> Option<String> {
            self.up.dead.lock().unwrap().clone()
        }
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

    fn core_with(target: usize, router: Arc<TestRouter>, plans: Vec<(&str, Plan)>) -> Arc<Core> {
        let connector = FakeConnector {
            plans: plans.into_iter().map(|(h, p)| (h.to_string(), p)).collect(),
        };
        let (log_tx, _log_rx) = mpsc::channel();
        Arc::new(Core::new(target, router, log_tx, Arc::new(connector)))
    }

    fn exit_id(core: &Core, host: &str) -> ExitId {
        core.lock().exits.iter().find(|e| e.host == host).map(|e| e.id).expect("출구가 있어야 한다")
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
    fn tcp_candidates_keep_tcp_and_apply_country_filter() {
        let mut udp = server("udp-kr", "KR", [10, 0, 0, 3]);
        udp.config.proto = Proto::Udp;
        let servers = vec![server("jp-1", "JP", [10, 0, 0, 1]), server("kr-1", "KR", [10, 0, 0, 2]), udp];
        let hosts = |list: Vec<VpnServer>| list.into_iter().map(|s| s.host).collect::<Vec<_>>();
        assert_eq!(hosts(tcp_candidates(servers.clone(), &[])), vec!["jp-1", "kr-1"]);
        assert_eq!(hosts(tcp_candidates(servers, &["kr".to_string()])), vec!["kr-1"]);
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
        let view = |id, open_streams, latency_ms, healthy| ExitView {
            id,
            country: "JP".to_string(),
            latency_ms,
            open_streams,
            healthy,
        };
        let views = vec![
            view(1, 2, Some(10.0), true),
            view(2, 0, Some(50.0), true),
            view(3, 0, Some(20.0), true),
            view(4, 0, Some(5.0), false),
        ];
        assert_eq!(fallback(&views, &[1]), Some(3), "연결 수가 같으면 지연이 작은 쪽");
        assert_eq!(fallback(&views, &[1, 2, 3]), None, "건강하지 않은 출구는 고르지 않는다");
    }

    #[test]
    fn dial_resolves_name_inside_exit_and_caches_it_for_ttl() {
        let up = Up::new(0);
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, Arc::clone(&router), vec![("jp-1", Plan::Up(up.clone()))]);
        core.set_queue(VecDeque::from(vec![server("jp-1", "JP", [203, 0, 113, 1])]));
        core.fill();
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
        core.fill();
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
        core.fill();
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
        core.fill();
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
        core.fill();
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
        core.fill();
        assert_eq!(exit_hosts(&core), vec!["a", "b"]);
        let a_id = exit_id(&core, "a");

        *a.dead.lock().unwrap() = Some("ping-restart 동안 응답 없음".to_string());
        core.health_check();
        assert_eq!(exit_hosts(&core), vec!["b", "c"], "끊긴 출구 자리에 다음 순위 서버가 들어간다");
        assert_eq!(*router.forgotten.lock().unwrap(), vec![a_id]);
    }

    #[test]
    fn three_consecutive_dial_failures_mark_an_exit_unhealthy() {
        let router = TestRouter::new(first_healthy());
        let core = core_with(1, Arc::clone(&router), vec![("jp-1", Plan::Up(Up::new(0)))]);
        core.set_queue(VecDeque::from(vec![server("jp-1", "JP", [10, 0, 0, 1])]));
        core.fill();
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
        assert!(core.lock().exits.is_empty(), "건강하지 않은 출구는 뺀다");
        assert_eq!(*router.forgotten.lock().unwrap(), vec![exit.id]);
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
        core.fill();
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
        core.fill();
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
}
