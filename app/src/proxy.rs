//! 로컬 HTTP 프록시. CONNECT는 첫 TLS 레코드(ClientHello)를 SNI 근처에서 나눠 보내고, 평문 HTTP는 absolute-form을 origin-form으로 바꿔 중계한다.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};

use crate::dns::{self, AdBlocklist, Source};
use crate::site_route::{self, Decision};
use crate::strategy::{next_after_failure, Strategy, StrategyMemory};
use crate::tls::{dechunk, find_sub, first_flight_plan, split_plan};
use crate::vpn_api::{ExitId, VpnDialer, VpnStream};

/// 요청 헤더의 최대 크기.
const HEAD_LIMIT: usize = 16 * 1024;
/// 클라이언트가 요청 헤더를 보내기까지 기다리는 시간(읽기마다).
const CLIENT_WAIT: Duration = Duration::from_secs(15);
/// 업스트림 연결 한 번의 제한 시간. 주소가 여럿이면 각각에 적용한다.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// 연결 시도를 시작하는 간격. 첫 주소(IPv4)가 이 시간 안에 이어지지 않으면 다음 주소(IPv6 첫 주소)를 병렬로 시도한다.
const IPV6_FALLBACK_DELAY: Duration = Duration::from_millis(250);
/// 업스트림 연결 뒤 클라이언트가 첫 레코드를 보내야 하는 총 제한 시간.
const FIRST_RECORD_WAIT: Duration = Duration::from_secs(30);
/// 조각 사이 간격. tls.rs와 같은 값이다.
const PIECE_GAP: Duration = Duration::from_millis(2);
/// 중계 버퍼 크기.
const RELAY_BUF: usize = 64 * 1024;
/// 중계 중 두 방향 모두 데이터가 없으면 연결을 닫기까지 기다리는 시간.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// 첫 전송 뒤 서버의 첫 응답 바이트를 기다리는 시간. 이 안에 연결이 닫히거나 리셋되면 다음 전략으로 재시도한다.
const FIRST_RESPONSE_WAIT: Duration = Duration::from_secs(5);
/// 호스트별 성공 전략을 기억하는 기간.
const STRATEGY_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// 전략 기억을 파일에 저장하는 최소 간격.
const STRATEGY_SAVE_INTERVAL: Duration = Duration::from_secs(3);

/// VPN 출구로 연결을 여는 제한 시간. `VpnDialer::dial`의 timeout 인자로 넘긴다.
const VPN_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// 평문 HTTP 자동 전환 판정에서 읽어 보는 응답 앞부분의 최대 크기.
const PLAIN_SNIFF_LIMIT: usize = 16 * 1024;

/// 직접 경로 표시 헤더 이름. `vpn_list_fetcher`가 붙이고, 프록시가 이 헤더를 받으면 VPN 대신 직접 연결하며 원격으로는 보내지 않는다.
const DIRECT_HEADER: &str = "X-Sni-Direct";

/// VPN 목록 요청의 소켓 제한 시간.
const LIST_GET_TIMEOUT: Duration = Duration::from_secs(30);

/// VPN 목록 응답 상한. VPN Gate 목록은 수백 KB 수준이라 8MiB면 넉넉하다.
const LIST_MAX_BYTES: usize = 8 * 1024 * 1024;

/// 프록시가 시작할 때 정하는 전략 기억 파일 경로. 테스트가 부르는 start_with_resolver에서는 None이라 실제 APPDATA를 건드리지 않는다.
static STRATEGY_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);
/// 마지막으로 전략 기억을 저장한 때. 여러 연결이 한꺼번에 보고해도 이 간격 안에는 한 번만 쓴다.
static STRATEGY_LAST_SAVE: Mutex<Option<Instant>> = Mutex::new(None);

/// 전략 기억 파일 경로(`%APPDATA%\SNI Browser\strategy.json`).
fn strategy_store_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("SNI Browser").join("strategy.json"))
}

/// 사이트별 자동 VPN 학습 파일 경로(%APPDATA%\SNI Browser\vpn_routes.json).
fn vpn_routes_store_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("SNI Browser").join("vpn_routes.json"))
}

/// 체크박스로 정한 기본 전략. SNI 쪼개기와 TLS 레코드 분할의 켬·끔 조합에 맞춘다.
fn default_strategy(settings: &ProxyConfig) -> Strategy {
    match (
        settings.split_sni.load(Ordering::Relaxed),
        settings.tls_record_split.load(Ordering::Relaxed),
    ) {
        (true, true) => Strategy::Both,
        (true, false) => Strategy::TcpSplit,
        (false, true) => Strategy::RecordSplit,
        (false, false) => Strategy::Plain,
    }
}

/// 전략이 쓰는 (SNI 쪼개기, TLS 레코드 분할) 값.
fn strategy_flags(s: Strategy) -> (bool, bool) {
    match s {
        Strategy::Plain => (false, false),
        Strategy::TcpSplit => (true, false),
        Strategy::RecordSplit => (false, true),
        Strategy::Both => (true, true),
    }
}

/// 전략 보고를 기억에 남기고, 간격이 지났으면 파일에 저장한다. 저장 실패는 무시한다.
fn report_strategy(mem: &StrategyMemory, file: &Option<PathBuf>, host: &str, s: Strategy, ok: bool) {
    mem.report(host, s, ok);
    let Some(path) = file else {
        return;
    };
    let mut last = STRATEGY_LAST_SAVE.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|t| t.elapsed() < STRATEGY_SAVE_INTERVAL) {
        return;
    }
    if mem.save(path).is_ok() {
        *last = Some(Instant::now());
    }
}

/// 받은 연결 수, 분할한 연결 수, 오류 수. 프로세스 시작 뒤 누적한다.
static CONNS: AtomicU64 = AtomicU64::new(0);
static SPLITS: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);
/// 지금 살아 있는 연결 처리 스레드 수. 테스트가 스레드가 남지 않았는지 확인할 때 쓴다.
static LIVE: AtomicU64 = AtomicU64::new(0);
/// 광고 도메인 차단으로 403을 보낸 연결 수. 프로세스 시작 뒤 누적한다.
static AD_BLOCKS: AtomicU64 = AtomicU64::new(0);
/// 클라이언트에서 업스트림으로, 업스트림에서 클라이언트로 보낸 바이트 수. 프로세스 시작 뒤 누적한다.
static BYTES_UP: AtomicU64 = AtomicU64::new(0);
static BYTES_DOWN: AtomicU64 = AtomicU64::new(0);
/// 지금 프록시가 쓰는 사용자 차단 목록. `start`가 등록하고, 도메인을 추가하면 이 목록을 바로 다시 읽는다.
static ACTIVE_BLOCKS: Mutex<Option<Arc<AdBlocklist>>> = Mutex::new(None);

/// 호스트를 주소 목록으로 바꾸는 함수. (호스트, DoH 사용 여부, 로그 버퍼) → (주소 목록, 출처). 목록은 IPv4가 먼저, IPv6가 뒤다.
type Resolver =
    dyn Fn(&str, bool, &mut Vec<String>) -> Result<(Vec<IpAddr>, Source), String> + Send + Sync;

/// 주소 하나에 TCP 연결을 거는 함수. 실제 값은 `TcpStream::connect`이고, 테스트는 가짜를 넣는다.
type Connector = dyn Fn(SocketAddr) -> io::Result<TcpStream> + Send + Sync;

/// 실행 중에도 바꿀 수 있는 설정. UI와 프록시가 `Arc`로 함께 든다.
#[allow(dead_code)]
pub struct ProxyConfig {
    pub split_sni: AtomicBool,
    pub use_doh: AtomicBool,
    /// 첫 TLS 레코드(ClientHello)를 호스트 이름 안에서 여러 TLS 레코드로 나눈다.
    pub tls_record_split: AtomicBool,
    /// 켜져 있으면 내장 광고 차단 목록에 일치하는 호스트로 가는 연결을 업스트림에 잇지 않고 403으로 거부한다.
    /// 사용자가 직접 추가한 도메인(`blocklist.txt`)은 이 값과 상관없이 항상 거부한다.
    pub block_ads: AtomicBool,
    /// 켜져 있으면 CONNECT와 평문 HTTP를 `vpn`의 출구로 연다. 이름 풀이·SNI 분할·TLS 레코드 분할·전략 기억은 건너뛴다.
    /// 꺼져 있으면 지금 경로다.
    pub vpn_mode: AtomicBool,
    /// VPN 출구 풀. 아직 준비되지 않았으면 `None`이고, VPN 모드가 켜진 채 `None`이면 연결을 502로 끝낸다(직접 연결하지 않는다).
    pub vpn: Mutex<Option<Arc<dyn VpnDialer>>>,
    /// 사이트별 경로 표. VPN 모드가 켜져 있을 때 호스트마다 직접·VPN·자동 전환을 정하고 학습 결과를 기억한다.
    pub routes: Arc<site_route::RouteTable>,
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
            dns::resolve_addrs_cached(&cfg, host, use_doh, logs)
        });
    // 사용자 차단 목록은 프록시를 시작할 때 한 번 읽고, 그 뒤에는 판정할 때 60초마다 수정 시각을 본다.
    let blocks = Arc::new(AdBlocklist::new(dns::user_blocklist_path(), Instant::now()));
    *ACTIVE_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()) = Some(blocks.clone());
    // 전략 기억 파일은 앱 프록시를 시작할 때만 정한다. 단위 테스트는 파일을 건드리지 않는다.
    *STRATEGY_FILE.lock().unwrap_or_else(|e| e.into_inner()) = strategy_store_path();
    // 사이트별 자동 VPN 학습 파일도 앱 프록시를 시작할 때만 연결하고 읽는다. 단위 테스트는 파일을 건드리지 않는다.
    if let Some(path) = vpn_routes_store_path() {
        let loaded = settings.routes.attach_file(&path);
        if loaded > 0 {
            let _ = log.send(format!("자동 VPN 기억 불러옴: {loaded}개 사이트"));
        }
    }
    start_with_resolver(port, resolver, settings, blocks, log)
}

/// 프록시 통계 한 묶음. `active`를 뺀 값은 프로세스 시작 뒤 누적이고, `active`는 지금 처리 중인 연결 수다.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyStats {
    /// 받은 연결 수.
    pub connections: u64,
    /// 지금 처리 중인 연결 수.
    pub active: u64,
    /// 클라이언트에서 업스트림으로 보낸 바이트.
    pub bytes_up: u64,
    /// 업스트림에서 클라이언트로 보낸 바이트.
    pub bytes_down: u64,
    /// 광고 도메인 차단으로 403을 보낸 연결 수.
    pub blocked: u64,
    /// 오류 수. 연결 실패와 중계 오류를 센다. 유휴 시간 초과로 닫은 연결은 세지 않는다.
    pub failures: u64,
}

/// 프록시 통계를 한 번에 읽는다.
#[allow(dead_code)]
pub fn stats() -> ProxyStats {
    ProxyStats {
        connections: CONNS.load(Ordering::Relaxed),
        active: LIVE.load(Ordering::SeqCst),
        bytes_up: BYTES_UP.load(Ordering::Relaxed),
        bytes_down: BYTES_DOWN.load(Ordering::Relaxed),
        blocked: AD_BLOCKS.load(Ordering::Relaxed),
        failures: ERRORS.load(Ordering::Relaxed),
    }
}

/// 첫 레코드를 나눠 보낸 연결 수. 프로세스 시작 뒤 누적한다. `stats`와 따로 둔다.
#[allow(dead_code)]
pub fn split_count() -> u64 {
    SPLITS.load(Ordering::Relaxed)
}

/// 광고 도메인 차단으로 403을 보낸 연결 수. 프로세스 시작 뒤 누적한다. `stats`와 따로 둔다.
#[allow(dead_code)]
pub fn ad_block_count() -> u64 {
    AD_BLOCKS.load(Ordering::Relaxed)
}

/// `start`와 같지만 해석기와 차단 목록을 바꿔 넣을 수 있다. 테스트가 가짜 해석기와 임시 목록으로 쓴다.
fn start_with_resolver(
    port: u16,
    resolver: Arc<Resolver>,
    settings: Arc<ProxyConfig>,
    blocks: Arc<AdBlocklist>,
    log: Sender<String>,
) -> Result<(u16, JoinHandle<()>), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("프록시 바인드 실패 127.0.0.1:{port} — {e}"))?;
    let actual = listener
        .local_addr()
        .map_err(|e| format!("프록시 주소 확인 실패: {e}"))?
        .port();
    // 호스트별 성공 전략 기억. 앱 프록시일 때만 파일에서 읽는다.
    let strategy_file = STRATEGY_FILE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let strategy = Arc::new(StrategyMemory::new(STRATEGY_TTL));
    if let Some(path) = &strategy_file {
        let loaded = strategy.load(path);
        if loaded > 0 {
            let _ = log.send(format!("우회 전략 기억 불러옴: {loaded}개 호스트"));
        }
    }
    let _ = log.send(format!("프록시 대기 중 127.0.0.1:{actual}"));
    let _ = log.send(format!("광고 차단 목록 {}", blocks.describe()));
    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let (resolver, settings, blocks, log, strategy, strategy_file) = (
                        resolver.clone(),
                        settings.clone(),
                        blocks.clone(),
                        log.clone(),
                        strategy.clone(),
                        strategy_file.clone(),
                    );
                    // 스레드를 만들지 못하면 그 연결만 닫는다(클로저가 버려지며 stream도 닫힌다).
                    let err_log = log.clone();
                    let spawned = thread::Builder::new().name("proxy-conn".into()).spawn(move || {
                        let _live = LiveGuard::new();
                        CONNS.fetch_add(1, Ordering::Relaxed);
                        let tag = stream
                            .peer_addr()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|_| "?".into());
                        let ctx = Ctx {
                            tag,
                            log: &log,
                            resolver: &*resolver,
                            settings: &*settings,
                            blocks: &*blocks,
                            strategy: &strategy,
                            strategy_file: &strategy_file,
                        };
                        handle_client(stream, &ctx);
                    });
                    if let Err(e) = spawned {
                        ERRORS.fetch_add(1, Ordering::Relaxed);
                        let _ = err_log.send(format!("연결 처리 스레드를 만들지 못해 연결을 닫음: {e}"));
                    }
                }
                Err(e) => {
                    ERRORS.fetch_add(1, Ordering::Relaxed);
                    let _ = log.send(format!("연결 수락 실패: {e}"));
                }
            }
        }
    });
    Ok((actual, handle))
}

/// 연결 처리 스레드가 살아 있는 동안 `LIVE`를 센다. 패닉으로 끝나도 줄어든다.
struct LiveGuard;

impl LiveGuard {
    fn new() -> Self {
        LIVE.fetch_add(1, Ordering::SeqCst);
        LiveGuard
    }
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 연결 하나의 문맥. 로그 줄마다 연결 주소를 붙인다.
struct Ctx<'a> {
    tag: String,
    log: &'a Sender<String>,
    resolver: &'a Resolver,
    settings: &'a ProxyConfig,
    blocks: &'a AdBlocklist,
    strategy: &'a StrategyMemory,
    strategy_file: &'a Option<PathBuf>,
}

impl Ctx<'_> {
    /// 정상 진행 로그. 연결마다 요약 한 줄만 남긴다.
    fn say(&self, msg: impl std::fmt::Display) {
        let _ = self.log.send(format!("[{}] {msg}", self.tag));
    }

    /// 오류 로그. 오류 수를 세고 남긴다.
    fn fail(&self, msg: impl std::fmt::Display) {
        ERRORS.fetch_add(1, Ordering::Relaxed);
        self.say(format!("오류 · {msg}"));
    }

    /// 사용자가 추가한 도메인은 '광고 도메인 차단' 설정과 상관없이 항상 막고, 내장 광고 목록은 설정이 켜져 있을 때만 막는다.
    fn ad_blocked(&self, host: &str) -> bool {
        self.blocks.is_blocked_with(
            host,
            Instant::now(),
            self.settings.block_ads.load(Ordering::Relaxed),
        )
    }

    /// 지금 설정에서 host로 가는 새 연결이 나갈 길. VPN 모드가 꺼져 있으면 직접 연결이다.
    /// 켜져 있으면 경로 표가 호스트별로 직접·VPN·자동 전환을 정한다.
    fn route(&self, host: &str) -> Route {
        if !self.settings.vpn_mode.load(Ordering::Relaxed) {
            return Route::Direct;
        }
        let dialer = self.settings.vpn.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match self.settings.routes.decide(host) {
            Decision::Direct => Route::Direct,
            Decision::Vpn => Route::Vpn(dialer),
            Decision::DirectThenVpn => Route::DirectThenVpn(dialer),
        }
    }
}

/// 연결 하나가 나갈 길. 직접 연결이거나 VPN 출구 풀이다. 출구 풀이 아직 없으면 Vpn(None)이고, 그 연결은 502로 끝난다.
/// DirectThenVpn은 직접 먼저 하고, 실패하면 같은 연결 안에서 VPN으로 넘긴다.
enum Route {
    Direct,
    Vpn(Option<Arc<dyn VpnDialer>>),
    DirectThenVpn(Option<Arc<dyn VpnDialer>>),
}

/// 직접 경로가 실패했을 때 같은 연결에서 VPN으로 넘길 수 있는지.
enum Fallback {
    /// 넘기지 않는다(직접 지정이거나 VPN 모드 꺼짐, 직접 경로 표시).
    None,
    /// 넘긴다. 출구 풀이 아직 없으면 None이다.
    Vpn(Option<Arc<dyn VpnDialer>>),
}

/// 열린 CONNECT 터널이 지금 쓰는 경로.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TunnelPath {
    Direct,
    Vpn,
}

/// 열린 CONNECT 터널 하나. 경로가 바뀌었을 때 클라이언트 쪽 소켓을 닫아 웹뷰가 새 연결을 열게 한다.
struct OpenTunnel {
    /// 등록 도메인. close_site_connections가 찾는 키다.
    domain: String,
    /// 클라이언트 쪽 소켓 핸들. 다른 핸들과 같은 연결을 가리키므로 shutdown이 원래 연결을 닫는다.
    client: TcpStream,
    /// 지금 경로. 직접에서 VPN으로 넘어가면 갱신한다.
    #[allow(dead_code)] // UI 표시 통합에서 읽는다
    path: TunnelPath,
    /// 목록에서 뺄 때 쓰는 식별자.
    id: u64,
}

/// 열린 CONNECT 터널 목록. 연결 처리 스레드 여러 개가 함께 쓰므로 Mutex로 감싼다.
static OPEN_TUNNELS: Mutex<Vec<OpenTunnel>> = Mutex::new(Vec::new());
/// 다음 터널 식별자.
static NEXT_TUNNEL_ID: AtomicU64 = AtomicU64::new(1);

/// client의 복제 핸들을 터널 목록에 올리고 id를 돌려준다. 키는 host의 등록 도메인이다.
fn register_tunnel(client: &TcpStream, host: &str, path: TunnelPath) -> Option<u64> {
    let handle = client.try_clone().ok()?;
    let domain = dns::registrable_domain(host);
    if domain.is_empty() {
        return None;
    }
    let id = NEXT_TUNNEL_ID.fetch_add(1, Ordering::Relaxed);
    OPEN_TUNNELS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(OpenTunnel {
            domain,
            client: handle,
            path,
            id,
        });
    Some(id)
}

/// 터널의 지금 경로를 바꾼다.
fn mark_tunnel_path(id: Option<u64>, path: TunnelPath) {
    let Some(id) = id else {
        return;
    };
    let mut list = OPEN_TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = list.iter_mut().find(|e| e.id == id) {
        entry.path = path;
    }
}

/// 터널을 목록에서 뺀다. 이미 경로 변경으로 닫혀 목록에 없으면 아무 일도 하지 않는다.
fn unregister_tunnel(id: Option<u64>) {
    let Some(id) = id else {
        return;
    };
    OPEN_TUNNELS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|e| e.id != id);
}

/// 터널 처리 동안 목록 항목을 쥐는 가드. 터널 함수가 끝나면(패닉 포함) 목록에서 뺀다.
struct TunnelGuard {
    id: Option<u64>,
}

impl TunnelGuard {
    fn new(client: &TcpStream, host: &str, path: TunnelPath) -> Self {
        TunnelGuard {
            id: register_tunnel(client, host, path),
        }
    }

    /// 직접 경로에서 VPN으로 넘어갔음을 표시한다.
    fn mark_vpn(&self) {
        mark_tunnel_path(self.id, TunnelPath::Vpn);
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        unregister_tunnel(self.id);
    }
}

/// domain(등록 도메인)의 열린 CONNECT 터널을 모두 닫고 닫은 개수를 돌려준다.
/// 클라이언트 쪽 소켓을 Shutdown::Both로 닫아 웹뷰가 새 경로로 다시 연결하게 한다.
pub fn close_site_connections(domain: &str) -> usize {
    let domain = dns::registrable_domain(domain);
    if domain.is_empty() {
        return 0;
    }
    let mut list = OPEN_TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
    let mut closed = 0;
    list.retain(|e| {
        if e.domain == domain {
            let _ = e.client.shutdown(Shutdown::Both);
            closed += 1;
            false
        } else {
            true
        }
    });
    closed
}

/// 열린 CONNECT 터널을 모두 닫고 닫은 개수를 돌려준다. VPN 범위나 VPN 모드가 바뀔 때 쓴다.
pub fn close_all_connections() -> usize {
    let mut list = OPEN_TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
    for e in list.iter() {
        let _ = e.client.shutdown(Shutdown::Both);
    }
    let n = list.len();
    list.clear();
    n
}

/// 연결 하나를 처리한다. CONNECT면 터널, 그 밖이면 평문 HTTP로 넘긴다.
fn handle_client(mut client: TcpStream, ctx: &Ctx) {
    let _ = client.set_read_timeout(Some(CLIENT_WAIT));
    let _ = client.set_nodelay(true);
    let (head, rest) = match read_head(&mut client) {
        Ok(Some(v)) => v,
        // 아무 바이트도 보내지 않고 닫은 연결(미리 맺어 둔 소켓)은 오류가 아니다.
        Ok(None) => return,
        Err(e) => return ctx.fail(format!("요청 읽기 실패: {e}")),
    };
    let text = String::from_utf8_lossy(&head);
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        return reply(&mut client, ctx, "400 Bad Request", "요청 줄 형식이 잘못되었습니다");
    };
    // 직접 경로 표시가 맞으면 VPN 모드와 상관없이 직접 연결한다(목록 받기 전용).
    let forced_direct = direct_request(&head);
    if method.eq_ignore_ascii_case("CONNECT") {
        tunnel(client, target, rest, ctx, forced_direct);
    } else {
        forward_http(client, &head, rest, ctx, forced_direct);
    }
}

/// 첫 서버 응답을 기다린 결과.
enum Probe {
    /// 서버가 보낸 첫 바이트를 클라이언트로 전달했다.
    Data,
    /// 제한 시간 안에 아무 데이터도 오지 않았다. 연결이 살아 있으므로 중계로 넘긴다.
    Timeout,
    /// 첫 응답 전에 서버가 닫았거나 연결이 리셋됐다. 다음 전략으로 재시도할 수 있다.
    Failed(String),
}

/// 첫 전송 뒤 서버의 첫 응답을 기다린다. 데이터가 오면 바로 클라이언트로 넘긴다.
fn probe_first_response(upstream: &mut TcpStream, client: &mut TcpStream) -> Probe {
    let _ = upstream.set_read_timeout(Some(FIRST_RESPONSE_WAIT));
    let mut buf = [0u8; 8192];
    match upstream.read(&mut buf) {
        Ok(0) => Probe::Failed("첫 응답 전에 서버가 연결을 닫음".into()),
        Ok(n) => {
            if let Err(e) = client.write_all(&buf[..n]) {
                return Probe::Failed(format!("클라이언트 쓰기 실패: {e}"));
            }
            BYTES_DOWN.fetch_add(n as u64, Ordering::Relaxed);
            Probe::Data
        }
        Err(e) if is_idle(&e) => Probe::Timeout,
        Err(e) => Probe::Failed(format!("첫 응답 전에 연결 오류: {e}")),
    }
}

/// CONNECT 터널 입구. 주소 확인과 차단 검사를 한 뒤 경로 표의 결정에 따라 VPN 전용이나 직접 경로로 보낸다.
fn tunnel(mut client: TcpStream, target: &str, rest: Vec<u8>, ctx: &Ctx, forced_direct: bool) {
    let Some((host, port)) = parse_authority(target) else {
        return reply(&mut client, ctx, "400 Bad Request", "CONNECT 대상은 host:port 형식이어야 합니다");
    };
    if ctx.ad_blocked(host) {
        return deny(&mut client, ctx, host);
    }
    let route = if forced_direct { Route::Direct } else { ctx.route(host) };
    let fallback = match route {
        Route::Vpn(dialer) => return tunnel_vpn(client, host, port, rest, dialer, ctx),
        Route::Direct => Fallback::None,
        Route::DirectThenVpn(dialer) => Fallback::Vpn(dialer),
    };
    tunnel_direct(client, host, port, rest, ctx, fallback);
}

/// 직접 경로 CONNECT 본체. 주소 확인과 연결 → 200 응답 → 첫 TLS 레코드를 나눠 보냄 → 양방향 중계.
/// 호스트별로 기억한 전략(없으면 체크박스 기본 전략)으로 보내고, 첫 서버 응답 전에 연결이 끊기거나
/// 리셋되면 next_after_failure의 다음 전략으로 다시 시도하며 성공·실패를 기억에 보고한다.
/// fallback이 VPN이면 직접 연결 자체가 실패하거나 모든 우회 전략이 실패했을 때 같은 연결 안에서 VPN으로 넘긴다.
fn tunnel_direct(mut client: TcpStream, host: &str, port: u16, rest: Vec<u8>, ctx: &Ctx, fallback: Fallback) {
    // 경로가 바뀌면 이 터널을 닫을 수 있도록 열린 목록에 올린다. 함수가 끝나면 가드가 목록에서 뺀다.
    let guard = TunnelGuard::new(&client, host, TunnelPath::Direct);
    let (mut upstream, mut addr, mut src) = match open_upstream(host, port, ctx) {
        Ok(v) => v,
        Err((kind, e)) => {
            return match fallback {
                Fallback::None => reply(&mut client, ctx, "502 Bad Gateway", &e),
                // 200 전이라 VPN 연결에 성공하면 200을 보내고, VPN 역시 실패하면 기존 502 경로로 끝난다.
                Fallback::Vpn(dialer) => switch_to_vpn(
                    client,
                    host,
                    port,
                    false,
                    None,
                    rest,
                    dialer,
                    ctx,
                    guard,
                    kind.label(),
                ),
            };
        }
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return ctx.fail("200 응답 전송 실패");
    }
    let deadline = Instant::now() + FIRST_RECORD_WAIT;
    let (first, extra, is_tls) = match read_first_record(&mut client, rest, deadline) {
        Ok(v) => v,
        Err(e) => return ctx.fail(format!("첫 TLS 레코드 읽기 실패: {e}")),
    };
    if !is_tls {
        // TLS 레코드가 아니면 전략과 상관없이 한 덩어리로 보내고 바로 중계한다.
        let (bytes, ranges, reason) = plan_first(&first, false, false, false);
        if let Err(e) = write_pieces(&mut upstream, &bytes, &ranges) {
            return ctx.fail(format!("업스트림 쓰기 실패: {e}"));
        }
        BYTES_UP.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        if !extra.is_empty() {
            if let Err(e) = upstream.write_all(&extra) {
                return ctx.fail(format!("업스트림 쓰기 실패: {e}"));
            }
            BYTES_UP.fetch_add(extra.len() as u64, Ordering::Relaxed);
        }
        ctx.say(format!(
            "{host}:{port} → {} ({}), 첫 전송 {}바이트 · {reason}",
            ip_label(addr.ip()),
            src.label(),
            bytes.len()
        ));
        return relay_and_log(client, upstream, ctx);
    }
    let mut strategy = ctx.strategy.pick(host, default_strategy(ctx.settings));
    let mut tries = 0u32;
    loop {
        tries += 1;
        let (split_on, record_on) = strategy_flags(strategy);
        let (bytes, ranges, reason) = plan_first(&first, true, record_on, split_on);
        if let Err(e) = write_pieces(&mut upstream, &bytes, &ranges) {
            match fallback {
                Fallback::None => {
                    ctx.fail(format!("업스트림 쓰기 실패: {e}"));
                    return;
                }
                Fallback::Vpn(dialer) => {
                    let _ = upstream.shutdown(Shutdown::Both);
                    return switch_to_vpn(
                        client,
                        host,
                        port,
                        true,
                        Some((first, extra)),
                        Vec::new(),
                        dialer,
                        ctx,
                        guard,
                        &e,
                    );
                }
            }
        }
        BYTES_UP.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        if !extra.is_empty() {
            if let Err(e) = upstream.write_all(&extra) {
                match fallback {
                    Fallback::None => {
                        ctx.fail(format!("업스트림 쓰기 실패: {e}"));
                        return;
                    }
                    Fallback::Vpn(dialer) => {
                        let _ = upstream.shutdown(Shutdown::Both);
                        return switch_to_vpn(
                            client,
                            host,
                            port,
                            true,
                            Some((first, extra)),
                            Vec::new(),
                            dialer,
                            ctx,
                            guard,
                            &format!("업스트림 쓰기 실패: {e}"),
                        );
                    }
                }
            }
            BYTES_UP.fetch_add(extra.len() as u64, Ordering::Relaxed);
        }
        if ranges.len() > 1 {
            SPLITS.fetch_add(1, Ordering::Relaxed);
        }
        ctx.say(format!(
            "{host}:{port} → {} ({}), 첫 전송 {}바이트 · {reason}",
            ip_label(addr.ip()),
            src.label(),
            bytes.len()
        ));
        match probe_first_response(&mut upstream, &mut client) {
            Probe::Data | Probe::Timeout => {
                report_strategy(ctx.strategy, ctx.strategy_file, host, strategy, true);
                break;
            }
            Probe::Failed(why) => {
                report_strategy(ctx.strategy, ctx.strategy_file, host, strategy, false);
                let Some(next) = next_after_failure(strategy) else {
                    match fallback {
                        Fallback::None => {
                            ctx.fail(format!("{host} 모든 우회 전략 실패: {why}"));
                            let _ = upstream.shutdown(Shutdown::Both);
                            let _ = client.shutdown(Shutdown::Both);
                            return;
                        }
                        // 클라이언트에는 200을 이미 보냈다. 받아 둔 첫 레코드를 그대로 VPN으로 보낸다.
                        Fallback::Vpn(dialer) => {
                            let _ = upstream.shutdown(Shutdown::Both);
                            return switch_to_vpn(
                                client,
                                host,
                                port,
                                true,
                                Some((first, extra)),
                                Vec::new(),
                                dialer,
                                ctx,
                                guard,
                                &why,
                            );
                        }
                    }
                };
                let (new_upstream, new_addr, new_src) = match open_upstream(host, port, ctx) {
                    Ok(v) => v,
                    Err((kind, e)) => match fallback {
                        Fallback::None => {
                            ctx.fail(format!("전략 전환 뒤 업스트림 재연결 실패: {e}"));
                            let _ = client.shutdown(Shutdown::Both);
                            return;
                        }
                        Fallback::Vpn(dialer) => {
                            let _ = upstream.shutdown(Shutdown::Both);
                            return switch_to_vpn(
                                client,
                                host,
                                port,
                                true,
                                Some((first, extra)),
                                Vec::new(),
                                dialer,
                                ctx,
                                guard,
                                kind.label(),
                            );
                        }
                    },
                };
                upstream = new_upstream;
                addr = new_addr;
                src = new_src;
                let prev = strategy;
                strategy = next;
                ctx.say(format!(
                    "전략 전환: {host} {}→{}",
                    prev.label(),
                    strategy.label()
                ));
                if tries >= 8 {
                    match fallback {
                        Fallback::None => {
                            ctx.fail(format!("{host} 우회 전략 재시도 한도 초과: {why}"));
                            let _ = upstream.shutdown(Shutdown::Both);
                            let _ = client.shutdown(Shutdown::Both);
                            return;
                        }
                        Fallback::Vpn(dialer) => {
                            let _ = upstream.shutdown(Shutdown::Both);
                            return switch_to_vpn(
                                client,
                                host,
                                port,
                                true,
                                Some((first, extra)),
                                Vec::new(),
                                dialer,
                                ctx,
                                guard,
                                &why,
                            );
                        }
                    }
                }
            }
        }
    }
    relay_and_log(client, upstream, ctx);
}

/// 직접 경로가 실패했을 때 같은 클라이언트 연결 안에서 VPN 출구로 넘긴다.
/// sent_200이 참이면 200을 이미 보냈으므로 다시 보내지 않는다. 200 전이면 VPN 연결에 성공한 뒤 200을 보내고,
/// VPN 연결마저 실패하면 기존 502 경로로 끝낸다. first는 이미 받아 둔 첫 TLS 레코드(ClientHello)와 그 뒤 바이트이고,
/// None이면 200을 보낸 뒤 클라이언트에서 첫 레코드를 읽는다(pending은 CONNECT와 함께 먼저 받은 바이트).
/// 성공하면 자동 VPN 전환 기록을 남기고 경로 표에 학습하며, 열린 터널 목록의 경로를 VPN으로 바꾼다.
fn switch_to_vpn(
    mut client: TcpStream,
    host: &str,
    port: u16,
    sent_200: bool,
    first: Option<(Vec<u8>, Vec<u8>)>,
    pending: Vec<u8>,
    dialer: Option<Arc<dyn VpnDialer>>,
    ctx: &Ctx,
    guard: TunnelGuard,
    reason: &str,
) {
    let (mut upstream, id) = match vpn_dial(dialer.as_deref(), host, port, ctx.settings.routes.country_for(host)) {
        Ok(v) => v,
        Err(why) => {
            if sent_200 {
                // 200을 이미 보냈으면 502를 보낼 수 없다. 직접 경로처럼 실패로 남기고 닫는다.
                ctx.fail(format!("{host} 자동 VPN 전환 실패({reason}): {why}"));
                let _ = client.shutdown(Shutdown::Both);
            } else {
                // VPN 출구 풀이 없거나 VPN 연결에 실패하면 기존 502 경로다.
                vpn_fail(&mut client, ctx, host, &why);
            }
            return;
        }
    };
    if !sent_200
        && client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
    {
        ctx.fail("200 응답 전송 실패");
        return;
    }
    let (first, extra) = match first {
        Some(v) => v,
        None => {
            let deadline = Instant::now() + FIRST_RECORD_WAIT;
            match read_first_record(&mut client, pending, deadline) {
                Ok((first, extra, _is_tls)) => (first, extra),
                Err(e) => {
                    ctx.fail(format!("첫 TLS 레코드 읽기 실패: {e}"));
                    let _ = upstream.shutdown(Shutdown::Both);
                    return;
                }
            }
        }
    };
    // 직접 경로에서 받아 둔 첫 레코드를 나누지 않고 그대로 출구로 보낸다.
    if let Err(e) = upstream.write_all(&first) {
        ctx.fail(format!("VPN 출구 쓰기 실패: {e}"));
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown(Shutdown::Both);
        return;
    }
    BYTES_UP.fetch_add(first.len() as u64, Ordering::Relaxed);
    if !extra.is_empty() {
        if let Err(e) = upstream.write_all(&extra) {
            ctx.fail(format!("VPN 출구 쓰기 실패: {e}"));
            let _ = upstream.shutdown(Shutdown::Both);
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
        BYTES_UP.fetch_add(extra.len() as u64, Ordering::Relaxed);
    }
    guard.mark_vpn();
    ctx.say(format!("자동 VPN 전환: {host} ({reason})"));
    ctx.say(format!("VPN 출구 {id}: {host}:{port}"));
    ctx.settings.routes.learn(host, reason);
    relay_and_log(client, upstream, ctx);
}

/// VPN 출구 경로의 CONNECT. 출구로 `host:port`를 연 뒤 200을 보내고, 클라이언트 바이트를 그대로 중계한다.
/// 이름 풀이, SNI·TLS 레코드 분할, 전략 기억은 쓰지 않는다. 출구가 없거나 연결에 실패하면 직접 연결하지 않고 502로 끝낸다.
fn tunnel_vpn(
    mut client: TcpStream,
    host: &str,
    port: u16,
    rest: Vec<u8>,
    dialer: Option<Arc<dyn VpnDialer>>,
    ctx: &Ctx,
) {
    // 경로가 바뀌면 이 터널을 닫을 수 있도록 열린 목록에 올린다. 함수가 끝나면 가드가 목록에서 뺀다.
    let _guard = TunnelGuard::new(&client, host, TunnelPath::Vpn);
    let (mut upstream, id) = match vpn_dial(dialer.as_deref(), host, port, ctx.settings.routes.country_for(host)) {
        Ok(v) => v,
        Err(why) => return vpn_fail(&mut client, ctx, host, &why),
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return ctx.fail("200 응답 전송 실패");
    }
    // 200 전에 받아 둔 바이트(클라이언트가 CONNECT 바로 뒤에 보낸 TLS 레코드)를 먼저 출구로 보낸다.
    if !rest.is_empty() {
        if let Err(e) = upstream.write_all(&rest) {
            return ctx.fail(format!("VPN 출구 쓰기 실패: {e}"));
        }
        BYTES_UP.fetch_add(rest.len() as u64, Ordering::Relaxed);
    }
    ctx.say(format!("VPN 출구 {id}: {host}:{port}"));
    relay_and_log(client, upstream, ctx);
}

/// VPN 출구로 `host:port`를 연다. 출구 풀이 없으면 `None`과 같은 사유 문구를 돌려준다.
/// 사이트에 출구 국가가 정해져 있으면(`RouteTable::country_for`) 그 나라 출구로만 연다.
fn vpn_dial(
    dialer: Option<&dyn VpnDialer>,
    host: &str,
    port: u16,
    country: Option<String>,
) -> Result<(Box<dyn VpnStream>, ExitId), String> {
    let Some(dialer) = dialer else {
        return Err("출구가 아직 준비되지 않음".into());
    };
    dialer
        .dial_in(host, port, VPN_DIAL_TIMEOUT, country.as_deref())
        .map_err(|e| e.to_string())
}

/// VPN 출구 연결 실패를 기록하고 502로 답한다. 실패해도 직접 연결로 넘어가지 않는다.
fn vpn_fail(client: &mut TcpStream, ctx: &Ctx, host: &str, why: &str) {
    ctx.fail(format!("VPN 연결 실패: {host} {why}"));
    write_status(client, "502 Bad Gateway", &format!("VPN 출구 연결 실패: {why}"));
}

/// 평문 HTTP: absolute-form 요청을 origin-form으로 바꿔 업스트림에 보내고 중계한다.
/// 경로 표가 직접 후 VPN을 고르면 직접 연결 실패나 국내 차단 안내일 때 같은 요청을 VPN으로 다시 보낸다.
fn forward_http(mut client: TcpStream, head: &[u8], rest: Vec<u8>, ctx: &Ctx, forced_direct: bool) {
    let (host, port, new_head) = match to_origin_form(head) {
        Ok(v) => v,
        Err(e) => return reply(&mut client, ctx, "400 Bad Request", &e),
    };
    if ctx.ad_blocked(&host) {
        return deny(&mut client, ctx, &host);
    }
    let route = if forced_direct { Route::Direct } else { ctx.route(&host) };
    match route {
        Route::Vpn(dialer) => {
            let (mut upstream, id) = match vpn_dial(dialer.as_deref(), &host, port, ctx.settings.routes.country_for(&host)) {
                Ok(v) => v,
                Err(why) => return vpn_fail(&mut client, ctx, &host, &why),
            };
            if !send_plain_request(&mut client, ctx, &mut upstream, &new_head, &rest) {
                return;
            }
            ctx.say(format!("VPN 출구 {id}: {host}:{port}"));
            relay_and_log(client, upstream, ctx);
        }
        Route::Direct => {
            let (mut upstream, addr, src) = match open_upstream(&host, port, ctx) {
                Ok(v) => v,
                Err((_, e)) => return reply(&mut client, ctx, "502 Bad Gateway", &e),
            };
            if !send_plain_request(&mut client, ctx, &mut upstream, &new_head, &rest) {
                return;
            }
            ctx.say(format!(
                "{host}:{port} → {} ({}), 평문 HTTP라 분할 안 함",
                ip_label(addr.ip()),
                src.label()
            ));
            relay_and_log(client, upstream, ctx);
        }
        Route::DirectThenVpn(dialer) => {
            forward_http_auto(client, host, port, new_head, rest, ctx, dialer)
        }
    }
}

/// 평문 HTTP의 직접 우선 경로. 직접 연결이 실패하거나 응답이 국내 차단 안내(warning.or.kr로 가는 302 Location,
/// 또는 본문에 warning.or.kr)면 같은 요청을 VPN으로 다시 보내고, 성공하면 경로 표에 학습한다.
fn forward_http_auto(
    mut client: TcpStream,
    host: String,
    port: u16,
    new_head: Vec<u8>,
    rest: Vec<u8>,
    ctx: &Ctx,
    dialer: Option<Arc<dyn VpnDialer>>,
) {
    let reason: String;
    match open_upstream(&host, port, ctx) {
        Err((kind, _e)) => reason = kind.label().to_string(),
        Ok((mut upstream, addr, src)) => {
            if !send_plain_request(&mut client, ctx, &mut upstream, &new_head, &rest) {
                return;
            }
            match sniff_plain_response(&mut upstream) {
                Ok(PlainSniff::Forward(bytes)) => {
                    if !bytes.is_empty() {
                        if let Err(e) = client.write_all(&bytes) {
                            return ctx.fail(format!("클라이언트 쓰기 실패: {e}"));
                        }
                        BYTES_DOWN.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    }
                    ctx.say(format!(
                        "{host}:{port} → {} ({}), 평문 HTTP라 분할 안 함",
                        ip_label(addr.ip()),
                        src.label()
                    ));
                    relay_and_log(client, upstream, ctx);
                    return;
                }
                Ok(PlainSniff::Warning) => {
                    let _ = upstream.shutdown(Shutdown::Both);
                    reason = "차단 안내(warning.or.kr)".to_string();
                }
                Err(e) => {
                    return reply(&mut client, ctx, "502 Bad Gateway", &format!("응답 읽기 실패: {e}"));
                }
            }
        }
    }
    // 여기까지 왔으면 직접 경로가 막혔다. 같은 요청을 VPN으로 다시 보낸다.
    let (mut upstream, id) = match vpn_dial(dialer.as_deref(), &host, port, ctx.settings.routes.country_for(&host)) {
        Ok(v) => v,
        Err(why) => return vpn_fail(&mut client, ctx, &host, &why),
    };
    if !send_plain_request(&mut client, ctx, &mut upstream, &new_head, &rest) {
        return;
    }
    ctx.say(format!("자동 VPN 전환: {host} ({reason})"));
    ctx.say(format!("VPN 출구 {id}: {host}:{port}"));
    ctx.settings.routes.learn(&host, &reason);
    relay_and_log(client, upstream, ctx);
}

/// 평문 HTTP 직접 응답의 앞부분을 살펴본 결과.
enum PlainSniff {
    /// 차단 안내가 아니다. 읽어 둔 바이트를 그대로 클라이언트에 보내고 중계로 넘긴다.
    Forward(Vec<u8>),
    /// 국내 차단 안내다. 버리고 VPN으로 다시 보낸다.
    Warning,
}

/// 평문 HTTP 응답의 앞부분을 최대 PLAIN_SNIFF_LIMIT바이트까지 읽어 국내 차단 안내인지 본다.
/// 차단 안내가 아니면 읽어 둔 바이트를 그대로 돌려준다. 응답이 느리면 FIRST_RESPONSE_WAIT까지만 기다리고 지금까지 읽은 바이트로 판단한다.
fn sniff_plain_response(upstream: &mut TcpStream) -> io::Result<PlainSniff> {
    let deadline = Instant::now() + FIRST_RESPONSE_WAIT;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(sniff_result(buf));
        }
        upstream.set_read_timeout(Some(left))?;
        match upstream.read(&mut tmp) {
            Ok(0) => return Ok(sniff_result(buf)),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if plain_is_warning(&buf) {
                    return Ok(PlainSniff::Warning);
                }
                if buf.len() >= PLAIN_SNIFF_LIMIT {
                    return Ok(PlainSniff::Forward(buf));
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if is_idle(&e) || !buf.is_empty() => return Ok(sniff_result(buf)),
            Err(e) => return Err(e),
        }
    }
}

/// 읽어 둔 응답 앞부분이 차단 안내면 Warning, 아니면 그대로 중계할 바이트로 돌려준다.
fn sniff_result(buf: Vec<u8>) -> PlainSniff {
    if plain_is_warning(&buf) {
        PlainSniff::Warning
    } else {
        PlainSniff::Forward(buf)
    }
}

/// 평문 HTTP 응답 앞부분이 국내 차단 안내인지 본다. 헤더가 끝나 있어야 판정한다.
/// 302 응답의 Location이 warning.or.kr를 가리키거나 헤더 뒤 본문에 warning.or.kr가 있으면 참이다.
fn plain_is_warning(buf: &[u8]) -> bool {
    let Some(end) = find_sub(buf, b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok());
    let redirect_warning = status == Some(302)
        && lines.any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case("location")
                    && value.to_ascii_lowercase().contains("warning.or.kr")
            })
        });
    if redirect_warning {
        return true;
    }
    let body = &buf[end + 4..];
    String::from_utf8_lossy(body).to_ascii_lowercase().contains("warning.or.kr")
}

/// 평문 HTTP 요청 머리와 그 뒤에 받은 바이트를 업스트림에 쓴다. 쓰기가 실패하면 502로 답하고 `false`를 돌려준다.
fn send_plain_request(
    client: &mut TcpStream,
    ctx: &Ctx,
    upstream: &mut impl Write,
    head: &[u8],
    rest: &[u8],
) -> bool {
    if let Err(e) = upstream.write_all(head) {
        reply(client, ctx, "502 Bad Gateway", &format!("요청 전송 실패: {e}"));
        return false;
    }
    BYTES_UP.fetch_add(head.len() as u64, Ordering::Relaxed);
    if let Err(e) = upstream.write_all(rest) {
        reply(client, ctx, "502 Bad Gateway", &format!("요청 전송 실패: {e}"));
        return false;
    }
    BYTES_UP.fetch_add(rest.len() as u64, Ordering::Relaxed);
    true
}

/// `host:port`를 나눈다. IPv6 호스트는 대괄호를 그대로 둔다. 포트가 없거나 잘못되면 `None`이다.
fn parse_authority(target: &str) -> Option<(&str, u16)> {
    let (host, port) = target.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    (!host.is_empty()).then_some((host, port))
}

/// 업스트림 연결이 실패한 사유. 로그 문구를 고르는 데 쓴다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectFailure {
    /// 호스트 이름을 주소로 바꾸지 못했다.
    Dns,
    /// 연결 제한 시간(`CONNECT_TIMEOUT`) 안에 이어지지 않았다.
    Timeout,
    /// 상대가 연결을 거절했다. 보통 그 포트에서 듣는 프로그램이 없다.
    Refused,
    /// 연결 과정에서 상대가 연결을 끊었다.
    Reset,
    /// 위에 없는 오류다. 네트워크에 닿지 않는 경우 등이다.
    Other,
}

impl ConnectFailure {
    /// 로그에 쓰는 이름.
    pub fn label(self) -> &'static str {
        match self {
            ConnectFailure::Dns => "이름 해석 실패",
            ConnectFailure::Timeout => "시간 초과",
            ConnectFailure::Refused => "연결 거부",
            ConnectFailure::Reset => "연결 끊김",
            ConnectFailure::Other => "기타 오류",
        }
    }

    /// 소켓 연결 오류의 종류를 사유로 나눈다.
    pub fn from_io(e: &io::Error) -> Self {
        match e.kind() {
            ErrorKind::TimedOut => ConnectFailure::Timeout,
            ErrorKind::ConnectionRefused => ConnectFailure::Refused,
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => ConnectFailure::Reset,
            _ => ConnectFailure::Other,
        }
    }
}

/// 여러 주소의 실패 사유가 모두 같으면 그 사유, 섞였거나 없으면 `Other`다.
fn common_kind(mut kinds: impl Iterator<Item = ConnectFailure>) -> ConnectFailure {
    let Some(first) = kinds.next() else {
        return ConnectFailure::Other;
    };
    if kinds.all(|k| k == first) {
        first
    } else {
        ConnectFailure::Other
    }
}

/// 연결을 시도할 주소 목록과 출처를 정한다.
/// IPv4 리터럴과 대괄호 IPv6 리터럴은 DNS를 쓰지 않고 바로 주소로 쓴다. 나머지는 해석기를 거친다.
fn candidates(host: &str, port: u16, ctx: &Ctx) -> Result<(Vec<SocketAddr>, Source), (ConnectFailure, String)> {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let ip: Ipv6Addr = inner
            .parse()
            .map_err(|_| (ConnectFailure::Other, format!("잘못된 IPv6 주소 {host}")))?;
        return Ok((vec![SocketAddr::from((ip, port))], Source::Literal));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok((vec![SocketAddr::from((ip, port))], Source::Literal));
    }
    let use_doh = ctx.settings.use_doh.load(Ordering::Relaxed);
    let mut logs = Vec::new();
    match (ctx.resolver)(host, use_doh, &mut logs) {
        Ok((ips, _)) if ips.is_empty() => Err((
            ConnectFailure::Dns,
            format!("이름 해석 결과 주소가 없음 {host}"),
        )),
        Ok((ips, src)) => Ok((
            ips.into_iter().map(|ip| SocketAddr::from((ip, port))).collect(),
            src,
        )),
        Err(e) if logs.is_empty() => Err((ConnectFailure::Dns, format!("이름 해석 실패 {host}: {e}"))),
        Err(e) => Err((
            ConnectFailure::Dns,
            format!("이름 해석 실패 {host}: {e} ({})", logs.join(" · ")),
        )),
    }
}

/// 주소를 happy-eyeballs 간이판으로 시도해 업스트림에 연결한다. (연결, 연결된 주소, 출처)를 돌려준다.
/// 실패하면 사유와 로그 문구를 돌려준다.
fn open_upstream(
    host: &str,
    port: u16,
    ctx: &Ctx,
) -> Result<(TcpStream, SocketAddr, Source), (ConnectFailure, String)> {
    let (addrs, src) = candidates(host, port, ctx)?;
    let connect: Arc<Connector> = Arc::new(|addr: SocketAddr| TcpStream::connect(addr));
    let (stream, addr) = happy_connect(&addrs, &connect, IPV6_FALLBACK_DELAY, CONNECT_TIMEOUT).map_err(
        |failures| {
            let kind = common_kind(failures.iter().map(|(k, _)| *k));
            let details: Vec<String> = failures.into_iter().map(|(_, d)| d).collect();
            (
                kind,
                format!("연결 실패({}) {host}:{port} — {}", kind.label(), details.join(" / ")),
            )
        },
    )?;
    let _ = stream.set_nodelay(true);
    Ok((stream, addr, src))
}

/// 연결 시도 순서를 만든다. 첫 주소 다음에 반대 계열(IPv4면 IPv6)의 첫 주소를 두고, 나머지는 원래 순서대로 둔다.
/// 주소가 한 계열뿐이면 원래 순서와 같다.
fn attempt_order(addrs: &[SocketAddr]) -> VecDeque<SocketAddr> {
    let Some(&first) = addrs.first() else {
        return VecDeque::new();
    };
    let alt = addrs.iter().copied().find(|a| a.is_ipv4() != first.is_ipv4());
    let mut order = VecDeque::from([first]);
    order.extend(alt);
    order.extend(addrs[1..].iter().copied().filter(|a| *a != first && Some(*a) != alt));
    order
}

/// 주소를 간이 happy-eyeballs로 연결한다. 첫 주소를 시도하고, `delay`마다 다음 주소를 병렬로 더 시도한다.
/// 진행 중인 시도가 없으면(앞선 시도가 모두 실패) 기다리지 않고 바로 다음 주소를 시도한다.
/// 시도 하나는 `limit` 안에 이어지지 않으면 시간 초과로 본다. 먼저 이어진 연결과 그 주소를 돌려준다.
/// 모두 실패하면 주소별 (사유, 설명) 목록을 돌려준다.
fn happy_connect(
    addrs: &[SocketAddr],
    connect: &Arc<Connector>,
    delay: Duration,
    limit: Duration,
) -> Result<(TcpStream, SocketAddr), Vec<(ConnectFailure, String)>> {
    let mut queue = attempt_order(addrs);
    let (tx, rx) = mpsc::channel::<(SocketAddr, io::Result<TcpStream>)>();
    // 진행 중인 시도: (주소, 시작 시각).
    let mut inflight: Vec<(SocketAddr, Instant)> = Vec::new();
    let mut failures: Vec<(ConnectFailure, String)> = Vec::new();
    let mut next_at = Instant::now();
    loop {
        let now = Instant::now();
        inflight.retain(|(addr, started)| {
            if now.duration_since(*started) < limit {
                return true;
            }
            let e = io::Error::new(ErrorKind::TimedOut, "연결 제한 시간 초과");
            failures.push((ConnectFailure::from_io(&e), format!("{addr} — {e}")));
            false
        });
        if inflight.is_empty() && queue.is_empty() {
            return Err(failures);
        }
        if inflight.is_empty() || now >= next_at {
            if let Some(addr) = queue.pop_front() {
                let (connect, tx) = (connect.clone(), tx.clone());
                // 스레드를 만들지 못하면 이 주소만 실패로 세고 다음 주소로 넘어간다.
                let spawned = thread::Builder::new().name("proxy-connect".into()).spawn(move || {
                    let _ = tx.send((addr, connect(addr)));
                });
                match spawned {
                    Ok(_) => {
                        inflight.push((addr, now));
                        next_at = now + delay;
                    }
                    Err(e) => failures.push((ConnectFailure::Other, format!("{addr} — 스레드 생성 실패: {e}"))),
                }
            }
        }
        if inflight.is_empty() {
            continue;
        }
        // 다음 시작 시각이나 가장 이른 제한 시간 가운데 먼저 오는 때까지 결과를 기다린다.
        let mut wake = inflight.iter().map(|(_, started)| *started + limit).min().unwrap_or(next_at);
        if !queue.is_empty() {
            wake = wake.min(next_at);
        }
        match rx.recv_timeout(wake.saturating_duration_since(Instant::now())) {
            Ok((addr, Ok(stream))) if inflight.iter().any(|(a, _)| *a == addr) => {
                return Ok((stream, addr));
            }
            Ok((addr, Err(e))) if inflight.iter().any(|(a, _)| *a == addr) => {
                inflight.retain(|(a, _)| *a != addr);
                failures.push((ConnectFailure::from_io(&e), format!("{addr} — {e}")));
            }
            // 시간 초과로 버린 시도가 뒤늦게 이어지면 연결을 닫는다.
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err(failures),
        }
    }
}

/// 로그에 쓰는 주소 표기. IPv6는 대괄호로 감싼다(`[::1]`). IPv4는 그대로다.
fn ip_label(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// 클라이언트에 오류 응답을 보내고 연결을 닫는다. 같은 내용을 로그에도 남긴다.
fn reply(client: &mut TcpStream, ctx: &Ctx, status: &str, msg: &str) {
    ctx.fail(format!("{status}: {msg}"));
    write_status(client, status, msg);
}

/// 광고 도메인이면 업스트림에 연결하지 않고 403을 보내고 닫는다. 정책에 따른 차단이므로 오류 수는 세지 않는다.
fn deny(client: &mut TcpStream, ctx: &Ctx, host: &str) {
    AD_BLOCKS.fetch_add(1, Ordering::Relaxed);
    ctx.say(format!("광고 도메인 차단: {host}"));
    write_status(client, "403 Forbidden", "광고 도메인 차단");
}

/// 상태 줄과 짧은 본문을 보내고 연결을 닫는다. 로그는 남기지 않는다.
fn write_status(client: &mut TcpStream, status: &str, msg: &str) {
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
/// 아무것도 받지 못하고 닫히거나 제한 시간이 지나면 `None`이다.
fn read_head(client: &mut TcpStream) -> Result<Option<(Vec<u8>, Vec<u8>)>, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find_sub(&buf, b"\r\n\r\n") {
            let rest = buf.split_off(pos + 4);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > HEAD_LIMIT {
            return Err("요청 헤더가 너무 깁니다".into());
        }
        let k = match client.read(&mut tmp) {
            Ok(k) => k,
            Err(e) if buf.is_empty() && is_idle(&e) => return Ok(None),
            Err(e) => return Err(format!("클라이언트 읽기 실패: {e}")),
        };
        if k == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("헤더를 끝내기 전에 연결을 닫았습니다".into());
        }
        buf.extend_from_slice(&tmp[..k]);
    }
}

/// 제한 시간이 지나 생긴 읽기 오류인지 본다.
fn is_idle(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

/// 클라이언트의 첫 TLS 레코드(헤더 5바이트 + 길이)를 `deadline`까지 끝까지 읽는다.
/// 반환값은 (받은 바이트, 레코드 뒤에 받은 바이트, TLS 레코드 여부)다.
/// TLS 레코드가 아니면 지금까지 받은 바이트를 그대로 돌려준다.
fn read_first_record(
    client: &mut TcpStream,
    mut buf: Vec<u8>,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<u8>, bool), String> {
    fill(client, &mut buf, 1, deadline)?;
    if buf[0] != 0x16 {
        return Ok((buf, Vec::new(), false));
    }
    fill(client, &mut buf, 5, deadline)?;
    let total = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
    fill(client, &mut buf, total, deadline)?;
    let extra = buf.split_off(total);
    Ok((buf, extra, true))
}

/// `buf`가 `n`바이트 이상이 될 때까지 클라이언트에서 읽어 채운다. `deadline`을 넘기면 실패한다.
fn fill(client: &mut TcpStream, buf: &mut Vec<u8>, n: usize, deadline: Instant) -> Result<(), String> {
    let mut tmp = [0u8; 4096];
    while buf.len() < n {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("제한 시간 안에 받지 못했습니다".into());
        }
        client
            .set_read_timeout(Some(left))
            .map_err(|e| format!("읽기 제한 시간 설정 실패: {e}"))?;
        let k = match client.read(&mut tmp) {
            Ok(k) => k,
            Err(e) if is_idle(&e) => return Err("제한 시간 안에 받지 못했습니다".into()),
            Err(e) => return Err(format!("클라이언트 읽기 실패: {e}")),
        };
        if k == 0 {
            return Err("레코드를 끝내기 전에 클라이언트가 연결을 닫았습니다".into());
        }
        buf.extend_from_slice(&tmp[..k]);
    }
    Ok(())
}

/// 첫 레코드를 실제로 보낼 바이트, TCP 조각 구간, 로그 사유를 정한다. 네트워크를 쓰지 않는 순수 함수다.
/// TLS가 아니면 한 덩어리로 보낸다. TLS면 `record_on`일 때 레코드를 나누고, `split_on`일 때 그 경계로 조각을 나눈다.
fn plan_first(
    first: &[u8],
    is_tls: bool,
    record_on: bool,
    split_on: bool,
) -> (Vec<u8>, Vec<Range<usize>>, String) {
    if !is_tls {
        return (
            first.to_vec(),
            split_plan(first, None, false),
            "TLS 레코드가 아니어서 나누지 않음".into(),
        );
    }
    let plan = first_flight_plan(first, split_on, record_on);
    let head = match (split_on, plan.sni) {
        (false, _) if record_on => "SNI 쪼개기 꺼짐".to_string(),
        (false, _) => "분할 설정이 꺼져 있음".to_string(),
        (true, Some((at, _))) => format!("서버 이름 {at}번 위치"),
        (true, None) => "서버 이름을 찾지 못해 나누지 않음".to_string(),
    };
    let reason = format!(
        "{head} · TLS 레코드 {}개, TCP 조각 {}개",
        plan.records,
        plan.ranges.len()
    );
    (plan.bytes, plan.ranges, reason)
}

/// 구간마다 따로 쓴다. 조각 사이에 `PIECE_GAP`을 쉬어 별도 TCP 세그먼트가 되게 한다.
fn write_pieces<W: Write>(up: &mut W, bytes: &[u8], ranges: &[Range<usize>]) -> Result<(), String> {
    for (i, r) in ranges.iter().enumerate() {
        up.write_all(&bytes[r.start..r.end])
            .map_err(|e| format!("업스트림 쓰기 실패: {e}"))?;
        if i + 1 < ranges.len() {
            thread::sleep(PIECE_GAP);
        }
    }
    Ok(())
}

/// 평문 HTTP 요청 머리를 origin-form으로 바꾸고 (호스트, 포트, 새 머리)를 돌려준다.
/// Proxy-Connection과 Connection, 직접 경로 표시 헤더는 지우고 `Connection: close`를 붙인다.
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
        if name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case(DIRECT_HEADER)
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    Ok((host.to_string(), port, out.into_bytes()))
}

/// 중계 한쪽 끝. 클라이언트 `TcpStream`과 VPN 스트림(`Box<dyn VpnStream>`)을 같은 `relay`로 돌린다.
trait RelayEnd: Read + Write + Send + Sized {
    /// 같은 연결을 가리키는 두 번째 핸들. 읽기 방향과 쓰기 방향 스레드가 하나씩 쥔다.
    fn dup_end(&self) -> io::Result<Self>;
    /// 다음 읽기에 줄 제한 시간.
    fn set_read_wait(&self, dur: Duration) -> io::Result<()>;
    /// 다음 쓰기에 줄 제한 시간. VPN 스트림 계약에는 쓰기 제한 시간이 없어서 아무것도 하지 않는다.
    fn set_write_wait(&self, dur: Duration) -> io::Result<()>;
    /// 쓰기 쪽만 닫는다. 상대에게 EOF를 전한다.
    fn close_write(&self);
    /// 읽기와 쓰기를 모두 닫는다.
    fn close_both(&self);
}

impl RelayEnd for TcpStream {
    fn dup_end(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn set_read_wait(&self, dur: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(dur))
    }

    fn set_write_wait(&self, dur: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(dur))
    }

    fn close_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }

    fn close_both(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

impl RelayEnd for Box<dyn VpnStream> {
    fn dup_end(&self) -> io::Result<Self> {
        self.try_clone_box()
    }

    fn set_read_wait(&self, dur: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(dur))
    }

    fn set_write_wait(&self, _dur: Duration) -> io::Result<()> {
        Ok(())
    }

    fn close_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }

    fn close_both(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

/// 두 끝을 양방향으로 중계하고 두 방향이 모두 끝날 때까지 기다린다.
/// 한쪽이 정상으로 끝나면 반대쪽 쓰기만 닫고, 오류가 나면 양쪽을 모두 닫는다. 처음 난 오류 하나를 돌려준다.
/// 두 방향 모두 `idle` 동안 데이터가 없으면 `TimedOut` 오류로 양쪽을 닫는다.
fn relay<C: RelayEnd + 'static, U: RelayEnd + 'static>(
    mut client: C,
    mut upstream: U,
    idle: Duration,
) -> Option<io::Error> {
    let (Ok(mut c_in), Ok(mut u_in)) = (client.dup_end(), upstream.dup_end()) else {
        kill(&client, &upstream);
        return Some(io::Error::new(ErrorKind::Other, "소켓 복제 실패"));
    };
    let act = Arc::new(Activity::new(idle));
    let failed: Arc<Mutex<Option<io::Error>>> = Arc::new(Mutex::new(None));
    let worker_failed = failed.clone();
    let worker_act = act.clone();
    let worker = thread::spawn(move || {
        if let Err(e) = pipe(&mut c_in, &mut u_in, &worker_act, &BYTES_UP) {
            record(&worker_failed, e);
            kill(&c_in, &u_in);
        }
    });
    if let Err(e) = pipe(&mut upstream, &mut client, &act, &BYTES_DOWN) {
        record(&failed, e);
        kill(&client, &upstream);
    }
    let _ = worker.join();
    let err = failed.lock().unwrap_or_else(|e| e.into_inner()).take();
    err
}

/// 두 방향이 함께 쓰는 마지막 데이터 시각. 어느 방향이든 데이터가 오가면 `touch`로 갱신한다.
struct Activity {
    base: Instant,
    last_ms: AtomicU64,
    limit: Duration,
}

impl Activity {
    fn new(limit: Duration) -> Self {
        Activity {
            base: Instant::now(),
            last_ms: AtomicU64::new(0),
            limit,
        }
    }

    fn elapsed_ms(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }

    /// 데이터가 방금 오갔음을 적는다.
    fn touch(&self) {
        self.last_ms.store(self.elapsed_ms(), Ordering::SeqCst);
    }

    /// 두 방향 모두 데이터가 없었던 시간.
    fn idle(&self) -> Duration {
        let last = self.last_ms.load(Ordering::SeqCst);
        Duration::from_millis(self.elapsed_ms().saturating_sub(last))
    }

    /// 다음 읽기에 줄 제한 시간. 어느 방향이든 움직이면 그만큼 늘어난다.
    fn left(&self) -> Duration {
        self.limit.saturating_sub(self.idle())
    }
}

/// `from`에서 읽어 `to`에 쓴다. `from`이 정상으로 끝나면(EOF) `to`의 쓰기 쪽만 닫는다.
/// 읽기는 두 방향의 마지막 데이터 시각 기준으로 남은 시간만큼만 기다린다. 다 지나면 `TimedOut` 오류다.
fn pipe<R: RelayEnd, W: RelayEnd>(from: &mut R, to: &mut W, act: &Activity, sent: &AtomicU64) -> io::Result<()> {
    let mut buf = vec![0u8; RELAY_BUF];
    to.set_write_wait(act.limit)?;
    loop {
        let left = act.left();
        if left.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "유휴 제한 시간 초과"));
        }
        from.set_read_wait(left)?;
        match from.read(&mut buf) {
            Ok(0) => {
                to.close_write();
                return Ok(());
            }
            Ok(n) => {
                act.touch();
                to.write_all(&buf[..n])?;
                sent.fetch_add(n as u64, Ordering::Relaxed);
            }
            // 제한 시간이 지난 읽기는 오류가 아니다. 위에서 다른 방향의 활동을 보고 다시 판단한다.
            Err(e) if e.kind() == ErrorKind::Interrupted || is_idle(&e) => {}
            Err(e) => return Err(e),
        }
    }
}

/// 첫 오류만 남긴다. 반대 방향의 오류는 이 오류 때문에 생긴 것이다.
fn record(slot: &Mutex<Option<io::Error>>, e: io::Error) {
    let mut s = slot.lock().unwrap_or_else(|p| p.into_inner());
    if s.is_none() {
        *s = Some(e);
    }
}

/// 두 끝을 모두 닫는다. 같은 연결을 가리키는 복제본도 함께 끝난다.
fn kill<A: RelayEnd, B: RelayEnd>(a: &A, b: &B) {
    a.close_both();
    b.close_both();
}

/// 중계를 시작하고 끝까지 기다린다. 정상 종료는 기록하지 않고, 상대가 끊은 것이 아닌 오류만 남긴다.
fn relay_and_log<U: RelayEnd + 'static>(client: TcpStream, upstream: U, ctx: &Ctx) {
    if let Some(e) = relay(client, upstream, IDLE_TIMEOUT) {
        if e.kind() == ErrorKind::TimedOut {
            // 정책에 따른 정리이므로 오류 수는 세지 않는다.
            ctx.say(format!("{}초 동안 데이터가 없어 연결을 닫음", IDLE_TIMEOUT.as_secs()));
        } else if !is_peer_teardown(&e) {
            ctx.fail(format!("중계 오류: {e}"));
        }
    }
}

/// 상대가 연결을 끊어서 생긴 오류인지 본다. 브라우저가 영상을 멈추거나 탭을 닫을 때 흔히 생긴다.
fn is_peer_teardown(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
    )
}

/// 사용자 차단 목록(`%APPDATA%\SNI Browser\blocklist.txt`)에 도메인 한 줄을 더하고, 프록시가 쓰는 목록을 바로 다시 읽는다.
/// 입력은 `normalize_user_domain`으로 정리한다. 이미 있는 도메인이면 파일을 건드리지 않고 `Ok`를 돌려준다.
#[allow(dead_code)]
pub fn add_user_block_domain(host: &str) -> Result<(), String> {
    let path = dns::user_blocklist_path()
        .ok_or_else(|| "APPDATA가 없어 사용자 차단 목록을 쓸 수 없습니다".to_string())?;
    add_user_rule_at(&path, host)
}

/// `path` 파일에 도메인을 더한 뒤 활성 차단 목록을 다시 읽는다. 테스트가 임시 파일로 쓸 수 있게 따로 뺐다.
fn add_user_rule_at(path: &Path, host: &str) -> Result<(), String> {
    append_user_rule(path, host)?;
    let active = ACTIVE_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(blocks) = active {
        blocks.reload(Instant::now());
    }
    Ok(())
}

/// 정규화한 도메인을 `path`에 한 줄로 더한다. 파일이나 폴더가 없으면 만든다. 이미 있으면 아무것도 쓰지 않는다.
/// 파일은 dns::decode_text로 해독해 UTF-8 BOM과 UTF-16 LE/BE BOM을 모두 읽고, 더할 때는 UTF-8(BOM 없음)로
/// 임시 파일에 다시 쓴 뒤 이름을 바꿔 교체한다.
fn append_user_rule(path: &Path, host: &str) -> Result<(), String> {
    let rule = normalize_user_domain(host)?;
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("차단 목록을 읽지 못했습니다: {e}")),
    };
    let text = dns::decode_text(&bytes);
    if dns::parse_rules(&text).contains(&rule) {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("차단 목록 폴더를 만들지 못했습니다: {e}"))?;
    }
    let lead = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
    let mut content = String::with_capacity(text.len() + lead.len() + rule.len() + 1);
    content.push_str(&text);
    content.push_str(lead);
    content.push_str(&rule);
    content.push('\n');
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, content.as_bytes())
        .map_err(|e| format!("차단 목록 임시 파일에 쓰지 못했습니다: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("차단 목록을 바꿔 쓰지 못했습니다: {e}")
    })
}

/// 사용자 차단 목록(`blocklist.txt`)의 도메인 규칙을 파일 순서대로 돌려준다. 파일이 없거나 읽지 못하면 빈 목록이다.
pub fn list_user_block_domains() -> Vec<String> {
    dns::user_blocklist_path()
        .map(|path| user_rules_at(&path))
        .unwrap_or_default()
}

/// `path` 파일의 규칙 목록. 같은 규칙이 여러 줄이면 한 번만 낸다.
fn user_rules_at(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for rule in dns::parse_rules(&dns::decode_text(&bytes)) {
        if !out.contains(&rule) {
            out.push(rule);
        }
    }
    out
}

/// 사용자 차단 목록에서 도메인 규칙을 지우고, 프록시가 쓰는 목록을 바로 다시 읽는다.
/// 그 규칙이 적힌 줄만 지우고 주석과 다른 줄은 그대로 둔다. 없는 도메인이면 파일을 건드리지 않고 `Ok`다.
pub fn remove_user_block_domain(domain: &str) -> Result<(), String> {
    let path = dns::user_blocklist_path()
        .ok_or_else(|| "APPDATA가 없어 사용자 차단 목록을 쓸 수 없습니다".to_string())?;
    remove_user_rule_at(&path, domain)
}

/// `path` 파일에서 규칙을 지운 뒤 활성 차단 목록을 다시 읽는다. 테스트가 임시 파일로 쓸 수 있게 따로 뺐다.
fn remove_user_rule_at(path: &Path, domain: &str) -> Result<(), String> {
    let rule = normalize_user_domain(domain)?;
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("차단 목록을 읽지 못했습니다: {e}")),
    };
    let text = dns::decode_text(&bytes);
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| dns::parse_rules(line).first() != Some(&rule))
        .collect();
    if kept.len() == text.lines().count() {
        return Ok(());
    }
    let mut content = kept.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, content.as_bytes())
        .map_err(|e| format!("차단 목록 임시 파일에 쓰지 못했습니다: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("차단 목록을 바꿔 쓰지 못했습니다: {e}")
    })?;
    let active = ACTIVE_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(blocks) = active {
        blocks.reload(Instant::now());
    }
    Ok(())
}

/// 사용자 입력을 목록 규칙으로 바꾼다. 소문자로 맞추고 앞뒤 공백과 점을 뗀다.
/// 빈 값이거나 가운데 공백·제어 문자, 또는 `/ \ : # ? @ *`가 있으면 거부한다. `:`·`/`는 포트나 주소 형식이고, `#`은 목록의 주석 시작이라 파일 형식을 깨뜨린다.
fn normalize_user_domain(host: &str) -> Result<String, String> {
    let rule = host.trim().trim_matches('.').to_ascii_lowercase();
    if rule.is_empty() {
        return Err("도메인이 비어 있습니다".into());
    }
    if rule.chars().any(|c| c.is_whitespace() || c.is_control() || "/\\:#?@*".contains(c)) {
        return Err(format!("도메인 형식이 아닙니다: {}", host.trim()));
    }
    Ok(rule)
}

/// VPN 목록처럼 출구 풀이 직접 받아야 하는 주소를 가져오는 함수를 만든다. 주소를 받아 200 응답 본문을 돌려준다.
/// 요청은 이 프록시(127.0.0.1:`port`)를 거치되 직접 경로 표시 헤더를 붙이므로, VPN 모드가 켜져 있어도 직접 연결(SNI 분할·DoH)로 나간다.
///
/// 보안 메모(`X-Sni-Direct`): 프록시는 127.0.0.1에만 열려 있어 다른 기기는 이 헤더를 보낼 수 없다.
/// 같은 PC의 다른 프로세스는 헤더 없이도 프록시를 건너뛰고 직접 연결할 수 있으므로, 이 헤더는 새 권한을 주지 않는다.
/// 웹 페이지는 CONNECT에 헤더를 붙일 수 없고, 평문 http 요청에 붙이려면 교차 출처 CORS 허용이 필요하다.
/// 값은 프로세스마다 무작위 토큰이라 페이지가 알아낼 수 없다. 헤더는 원격으로 보내기 전에 프록시가 지운다.
#[allow(dead_code)] // R22 통합에서 연결
pub fn vpn_list_fetcher(port: u16) -> impl Fn(&str) -> Result<String, String> {
    move |url: &str| direct_get(port, url)
}

/// 직접 경로 표시 헤더의 값. 프로세스가 처음 필요할 때 OS 난수로 128비트를 만들어 16진수로 쓴다.
fn direct_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| {
        let mut bytes = [0u8; 16];
        SystemRandom::new().fill(&mut bytes).expect("난수 생성 실패");
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    })
}

/// 요청 머리에 직접 경로 표시 헤더가 맞는 값으로 있는지 본다. 값이 다르면 표시가 없는 것과 같다.
fn direct_request(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    text.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case(DIRECT_HEADER) && value.trim() == direct_token()
        })
    })
}

/// 프록시를 거쳐 `url`(http 또는 https)을 GET해 200 응답 본문을 돌려준다.
/// https는 CONNECT 뒤 rustls로 감싸고, http는 절대 주소 요청으로 보낸다. 두 경우 모두 직접 경로 표시를 붙인다.
#[allow(dead_code)] // R22 통합에서 연결
fn direct_get(port: u16, url: &str) -> Result<String, String> {
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        _ => return Err(format!("지원하지 않는 주소입니다: {url}")),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    let default_port = if https { 443 } else { 80 };
    let (host, target_port) = parse_authority(authority).unwrap_or((authority, default_port));
    let proxy = SocketAddr::from(([127, 0, 0, 1], port));
    let mut sock = TcpStream::connect_timeout(&proxy, LIST_GET_TIMEOUT)
        .map_err(|e| format!("프록시 연결 실패: {e}"))?;
    sock.set_read_timeout(Some(LIST_GET_TIMEOUT))
        .map_err(|e| format!("소켓 설정 실패: {e}"))?;
    sock.set_write_timeout(Some(LIST_GET_TIMEOUT))
        .map_err(|e| format!("소켓 설정 실패: {e}"))?;
    let token = direct_token();
    let raw = if https {
        sock.write_all(
            format!(
                "CONNECT {host}:{target_port} HTTP/1.1\r\nHost: {host}:{target_port}\r\n{DIRECT_HEADER}: {token}\r\n\r\n"
            )
            .as_bytes(),
        )
        .map_err(|e| format!("CONNECT 전송 실패: {e}"))?;
        let reply = read_reply_head(&mut sock)?;
        if !reply.starts_with("HTTP/1.1 200") && !reply.starts_with("HTTP/1.0 200") {
            return Err(format!("프록시 터널 거부: {}", reply.lines().next().unwrap_or("")));
        }
        let name = ServerName::try_from(host.to_string()).map_err(|e| format!("호스트 이름 오류: {e}"))?;
        let conn = ClientConnection::new(crate::tls::build_config(), name)
            .map_err(|e| format!("TLS 준비 실패: {e}"))?;
        let mut tls = rustls::StreamOwned::new(conn, sock);
        tls.write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: unicorn-https-browser\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .map_err(|e| format!("요청 전송 실패: {e}"))?;
        read_until_close(&mut tls)?
    } else {
        sock.write_all(
            format!(
                "GET {url} HTTP/1.1\r\nHost: {host}\r\n{DIRECT_HEADER}: {token}\r\nUser-Agent: unicorn-https-browser\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .map_err(|e| format!("요청 전송 실패: {e}"))?;
        read_until_close(&mut sock)?
    };
    list_body(&raw)
}

/// CONNECT 응답 머리를 한 바이트씩 읽는다. 터널 뒤의 TLS 바이트를 미리 가져가지 않으려고 줄 단위로 읽지 않는다.
#[allow(dead_code)] // R22 통합에서 연결
fn read_reply_head(sock: &mut TcpStream) -> Result<String, String> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        match sock.read(&mut byte) {
            Ok(0) => return Err("프록시가 응답 없이 연결을 닫음".into()),
            Ok(_) => raw.push(byte[0]),
            Err(e) => return Err(format!("프록시 응답 읽기 실패: {e}")),
        }
        if raw.len() > 8192 {
            return Err("프록시 응답 헤더가 너무 깁니다".into());
        }
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// 연결이 닫힐 때까지 읽는다. close_notify 없이 닫힌 TLS는 받은 만큼 돌려주고, 잘림은 `list_body`가 Content-Length로 본다.
#[allow(dead_code)] // R22 통합에서 연결
fn read_until_close<S: Read>(stream: &mut S) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > LIST_MAX_BYTES {
                    return Err("응답이 너무 큽니다".into());
                }
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("응답 읽기 실패: {e}")),
        }
    }
    Ok(raw)
}

/// 200 응답에서 본문을 꺼내 UTF-8 문자열로 돌려준다. 청크 인코딩은 풀고, Content-Length보다 짧으면 잘린 것으로 보고 오류를 낸다.
#[allow(dead_code)] // R22 통합에서 연결
fn list_body(raw: &[u8]) -> Result<String, String> {
    let pos = find_sub(raw, b"\r\n\r\n").ok_or("응답에 헤더가 없습니다")?;
    let head = String::from_utf8_lossy(&raw[..pos]);
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("응답 상태: {status}"));
    }
    let (mut chunked, mut length) = (false, None);
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let (name, value) = (name.trim(), value.trim());
            if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value.to_ascii_lowercase().contains("chunked");
            } else if name.eq_ignore_ascii_case("content-length") {
                length = value.parse::<usize>().ok();
            }
        }
    }
    let body = &raw[pos + 4..];
    let body = if chunked { dechunk(body) } else { body.to_vec() };
    if let Some(len) = length {
        if !chunked && body.len() < len {
            return Err(format!("응답 본문이 잘렸습니다 {}/{len}바이트", body.len()));
        }
    }
    String::from_utf8(body).map_err(|_| "응답이 UTF-8이 아닙니다".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::mpsc::{channel, Receiver};

    use rustls::pki_types::ServerName;
    use rustls::ClientConnection;

    use crate::hello::find_sni;
    use crate::tls::{CHUNK, SNI_HEAD_BYTES};

    /// 프록시를 띄우는 테스트끼리 카운터와 스레드 수를 섞지 않도록 한 번에 하나만 돌린다.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 동적 포트 범위(49152~65535) 아래의 빈 포트에 127.0.0.1 리스너를 연다.
    /// bind(0)은 같은 범위에서 포트를 고르므로 발신 연결의 출발 포트와 겹칠 수 있다.
    /// 겹치면 연결이 10048로 실패하거나 자기 자신에게 이어져 응답이 끝나지 않는다.
    /// 시작 포트를 실행마다 바꿔, 연속 실행 때 같은 포트 쌍이 이전 실행의 TIME_WAIT 연결과 겹치는 일을 줄인다.
    fn low_listener() -> TcpListener {
        bind_low("127.0.0.1").expect("동적 포트 범위 아래에 빈 포트가 없다")
    }

    /// `host`의 동적 포트 범위 아래 빈 포트에 리스너를 연다. 시작 포트는 `low_listener`와 같다.
    fn bind_low(host: &str) -> Option<TcpListener> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let start = 20_000 + nanos % 29_000;
        (start..49_152)
            .chain(20_000..start)
            .find_map(|p| TcpListener::bind((host, p as u16)).ok())
    }

    /// `::1`(IPv6 루프백)의 동적 포트 범위 아래 리스너. 시스템에 IPv6 루프백이 없으면 None이다. 테스트는 None이면 건너뛴다.
    fn low_listener_v6() -> Option<TcpListener> {
        TcpListener::bind(("::1", 0)).ok()?;
        bind_low("::1")
    }

    /// `low_listener`가 고른 빈 포트 번호. 리스너는 바로 닫는다.
    fn low_port() -> u16 {
        low_listener().local_addr().unwrap().port()
    }

    /// 연결 처리 스레드가 모두 끝날 때까지 최대 10초 기다린다. 끝나면 true다.
    fn wait_idle() -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while LIVE.load(Ordering::SeqCst) != 0 {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// 실제 rustls 클라이언트가 만든 ClientHello 바이트.
    fn client_hello(host: &str) -> Vec<u8> {
        let name = ServerName::try_from(host.to_string()).unwrap();
        let mut conn = ClientConnection::new(crate::tls::build_config(), name).unwrap();
        let mut out = Vec::new();
        while conn.write_tls(&mut out).unwrap() > 0 {}
        out
    }

    /// 레코드 분할을 켠 설정(기본값).
    fn settings(split: bool) -> Arc<ProxyConfig> {
        settings_with(split, true)
    }

    fn settings_with(split: bool, record: bool) -> Arc<ProxyConfig> {
        Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(split),
            use_doh: AtomicBool::new(false),
            tls_record_split: AtomicBool::new(record),
            block_ads: AtomicBool::new(false),
            vpn_mode: AtomicBool::new(false),
            vpn: Mutex::new(None),
            routes: Arc::new(site_route::RouteTable::new(site_route::VpnScope::Auto)),
        })
    }

    /// 테스트용 전략 기억. 파일을 읽거나 쓰지 않는다.
    fn test_strategy() -> &'static StrategyMemory {
        static MEM: std::sync::OnceLock<StrategyMemory> = std::sync::OnceLock::new();
        MEM.get_or_init(|| StrategyMemory::new(Duration::from_secs(60)))
    }

    /// 테스트 문맥의 전략 기억 파일 없음.
    static NO_STRATEGY_FILE: Option<PathBuf> = None;

    /// 사용자 파일 없이 기본 목록만 쓰는 차단 목록.
    fn no_user_list() -> Arc<AdBlocklist> {
        Arc::new(AdBlocklist::new(None, Instant::now()))
    }

    /// 광고 차단 설정. 분할은 켜고 DoH는 끈다.
    fn blocking_settings(block: bool) -> Arc<ProxyConfig> {
        Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(true),
            use_doh: AtomicBool::new(false),
            tls_record_split: AtomicBool::new(true),
            block_ads: AtomicBool::new(block),
            vpn_mode: AtomicBool::new(false),
            vpn: Mutex::new(None),
            routes: Arc::new(site_route::RouteTable::new(site_route::VpnScope::Auto)),
        })
    }

    /// 호출 횟수를 세는 해석기. `ok`면 127.0.0.1을 주고, 아니면 실패한다.
    fn counting_resolver(calls: Arc<AtomicU64>, ok: bool) -> Arc<Resolver> {
        Arc::new(
            move |host: &str, _doh: bool, logs: &mut Vec<String>| -> Result<(Vec<IpAddr>, Source), String> {
                calls.fetch_add(1, Ordering::SeqCst);
                logs.push(format!("테스트 해석 {host}"));
                if ok {
                    Ok((vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], Source::System))
                } else {
                    Err("테스트 해석 실패".into())
                }
            },
        )
    }

    /// 어떤 호스트든 127.0.0.1로 해석하는 테스트용 해석기.
    fn loopback_resolver() -> Arc<Resolver> {
        Arc::new(
            |host: &str, _doh: bool, logs: &mut Vec<String>| -> Result<(Vec<IpAddr>, Source), String> {
                logs.push(format!("테스트 해석 {host}"));
                Ok((vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], Source::System))
            },
        )
    }

    /// 연결 하나를 받아 (읽기마다의 크기, 받은 전체 바이트)를 돌려주는 가짜 업스트림.
    fn fake_upstream(expect: usize) -> (u16, JoinHandle<(Vec<usize>, Vec<u8>)>) {
        let listener = low_listener();
        let port = listener.local_addr().unwrap().port();
        (port, fake_upstream_on(listener, expect))
    }

    /// `fake_upstream`과 같지만 이미 연 리스너(IPv6 포함)를 쓴다.
    fn fake_upstream_on(listener: TcpListener, expect: usize) -> JoinHandle<(Vec<usize>, Vec<u8>)> {
        thread::spawn(move || {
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
        })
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
        if !head.starts_with("HTTP/1.1 200") {
            // 502 본문에 실패 사유가 들어 있으므로 메시지에 함께 남긴다.
            let mut body = Vec::new();
            let mut buf = [0u8; 512];
            if let Ok(n) = c.read(&mut buf) {
                body.extend_from_slice(&buf[..n]);
            }
            panic!("응답: {} 본문: {}", head.replace("\r\n", " | "), String::from_utf8_lossy(&body));
        }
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
        let _g = serial();
        let hello = client_hello("www.example.test");
        let (sni_at, _) = find_sni(&hello).expect("SNI 위치");
        let (up_port, upstream) = fake_upstream(hello.len());
        let (tx, rx) = channel();
        // 레코드 분할을 끈 기존 경로: 첫 조각에 SNI 1바이트, 나머지 64바이트 조각.
        let (proxy_port, _h) =
            start_with_resolver(low_port(), loopback_resolver(), settings_with(true, false), no_user_list(), tx).unwrap();

        let mut c = connect_via(proxy_port, &format!("www.example.test:{up_port}"));
        c.write_all(&hello).unwrap();

        let (_sizes, got) = upstream.join().unwrap();
        assert_eq!(got, hello, "업스트림이 받은 바이트가 원본과 다르다");
        // 첫 읽기 크기는 검사하지 않는다. 루프백 TCP는 두 조각을 한 번에 읽을 수 있어 타이밍에 따라 달라진다.
        // 분할 위치는 아래 로그 요약의 "N번 위치"로 확인한다.
        let summary = wait_log(&rx, "조각");
        assert!(summary.contains(&format!("{sni_at}번 위치")), "{summary}");
    }

    /// 쓴 조각을 그대로 모아 두는 가짜 업스트림.
    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
    }

    impl Write for RecordingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes.push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// 분할 계획의 구간마다 write_pieces가 따로 쓰는지 본다. 루프백 상대는 조각을 한 번에 읽을 수 있어
    /// 첫 읽기 크기로는 확인할 수 없으므로, 쓰기 호출 자체를 기록해 확인한다.
    #[test]
    fn write_pieces_writes_each_split_range_separately() {
        let hello = client_hello("www.example.test");
        let (at, _) = find_sni(&hello).unwrap();
        let (bytes, ranges, _) = plan_first(&hello, true, false, true);
        let mut w = RecordingWriter { writes: Vec::new() };
        write_pieces(&mut w, &bytes, &ranges).unwrap();
        assert_eq!(w.writes.len(), ranges.len());
        assert!(w.writes.len() >= 2, "분할 조각이 하나뿐이다");
        assert_eq!(
            w.writes[0].len(),
            at + SNI_HEAD_BYTES,
            "첫 조각은 SNI 첫 바이트까지여야 한다"
        );
        for (piece, range) in w.writes.iter().zip(&ranges) {
            assert_eq!(piece.as_slice(), &bytes[range.clone()]);
        }
        assert_eq!(w.writes.concat(), bytes);
        // 레코드 분할을 켜면 조각 수가 더 늘고 첫 조각은 이름 앞까지다.
        let (bytes2, ranges2, _) = plan_first(&hello, true, true, true);
        let mut w2 = RecordingWriter { writes: Vec::new() };
        write_pieces(&mut w2, &bytes2, &ranges2).unwrap();
        assert_eq!(w2.writes.len(), ranges2.len());
        assert!(w2.writes.len() > w.writes.len());
        assert_eq!(w2.writes[0].len(), at);
        assert_eq!(w2.writes.concat(), bytes2);
    }

    #[test]
    fn split_plan_cuts_after_one_sni_byte_and_covers_all() {
        let hello = client_hello("www.example.test");
        let (at, _) = find_sni(&hello).unwrap();
        let (bytes, ranges, reason) = plan_first(&hello, true, false, true);
        assert_eq!(bytes, hello);
        assert_eq!(ranges[0], 0..at + SNI_HEAD_BYTES);
        assert_eq!(ranges.last().unwrap().end, hello.len());
        assert!(ranges.windows(2).all(|w| w[0].end == w[1].start));
        assert!(ranges[1..].iter().all(|r| r.len() <= CHUNK));
        assert!(reason.contains("번 위치"), "{reason}");
        let (_, whole, _) = plan_first(&hello, true, false, false);
        assert_eq!(whole, vec![0..hello.len()]);
    }

    #[test]
    fn plan_first_splits_records_and_tcp_pieces_at_name_boundaries() {
        let hello = client_hello("www.example.test");
        let (at, _) = find_sni(&hello).unwrap();
        let (bytes, ranges, reason) = plan_first(&hello, true, true, true);
        assert_ne!(bytes, hello, "레코드 분할 뒤에는 바이트가 달라진다");
        assert!(reason.contains("TLS 레코드 3개, TCP 조각"), "{reason}");
        assert!(reason.contains(&format!("{at}번 위치")), "{reason}");
        // 이름 앞, 이름 첫 글자, 그 뒤 순서로 나뉜다.
        assert_eq!(ranges[0], 0..at);
        assert_eq!(ranges[1], at..at + 1);
        assert!(ranges.len() >= 4, "{ranges:?}");
        assert_eq!(ranges.last().unwrap().end, bytes.len());
        assert!(ranges.windows(2).all(|w| w[0].end == w[1].start));
    }

    #[test]
    fn plan_first_with_split_off_sends_records_at_once() {
        let hello = client_hello("www.example.test");
        let (bytes, ranges, reason) = plan_first(&hello, true, true, false);
        assert_eq!(ranges, vec![0..bytes.len()]);
        assert!(reason.contains("SNI 쪼개기 꺼짐"), "{reason}");
        assert!(reason.contains("TLS 레코드 3개, TCP 조각 1개"), "{reason}");
        let raw = b"GET / HTTP/1.1\r\n\r\n";
        let (out, raw_ranges, raw_reason) = plan_first(raw, false, true, true);
        assert_eq!(out, raw.to_vec());
        assert_eq!(raw_ranges, vec![0..raw.len()]);
        assert!(raw_reason.contains("TLS 레코드가 아니어서"), "{raw_reason}");
    }

    /// 레코드 분할 경로로 보낸 ClientHello를 실제 rustls 서버가 끝까지 재조립해 서버 이름을 읽는지 본다.
    #[test]
    fn connect_forwards_record_split_hello_to_tls_server() {
        let _g = serial();
        let hello = client_hello("www.example.test");
        let listener = low_listener();
        let up_port = listener.local_addr().unwrap().port();
        let upstream = crate::tls::sni_server(listener);
        let (tx, rx) = channel();
        let (proxy_port, _h) =
            start_with_resolver(low_port(), loopback_resolver(), settings(true), no_user_list(), tx).unwrap();

        let mut c = connect_via(proxy_port, &format!("www.example.test:{up_port}"));
        c.write_all(&hello).unwrap();

        assert_eq!(upstream.join().unwrap().as_deref(), Some("www.example.test"));
        let summary = wait_log(&rx, "TLS 레코드");
        assert!(summary.contains("TLS 레코드 3개, TCP 조각"), "{summary}");
    }

    #[test]
    fn ip_literals_and_bracketed_ipv6_skip_the_resolver() {
        let calls = Arc::new(AtomicU64::new(0));
        let counter = calls.clone();
        let resolver: Arc<Resolver> = Arc::new(
            move |_host: &str, _doh: bool, _logs: &mut Vec<String>| -> Result<(Vec<IpAddr>, Source), String> {
                counter.fetch_add(1, Ordering::SeqCst);
                Err("해석기를 부르면 안 된다".into())
            },
        );
        let (tx, _rx) = channel::<String>();
        let cfg = settings(false);
        let blocks = no_user_list();
        let ctx = Ctx {
            tag: "test".into(),
            log: &tx,
            resolver: &*resolver,
            settings: &*cfg,
            blocks: &blocks,
            strategy: test_strategy(),
            strategy_file: &NO_STRATEGY_FILE,
        };
        let (v4, src4) = candidates("203.0.113.7", 443, &ctx).unwrap();
        assert_eq!(v4, vec![SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 443))]);
        assert_eq!(src4, Source::Literal);
        let (v6, src6) = candidates("[2001:db8::1]", 443, &ctx).unwrap();
        assert_eq!(v6, vec![SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443))]);
        assert_eq!(src6, Source::Literal);
        assert!(candidates("[bad]", 443, &ctx).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        assert_eq!(parse_authority("www.youtube.com:443"), Some(("www.youtube.com", 443)));
        assert_eq!(parse_authority("[::1]:443"), Some(("[::1]", 443)));
        assert_eq!(parse_authority("[::1]"), None);
        assert_eq!(parse_authority(":443"), None);
    }

    /// 주소 계열마다 다르게 동작하는 연결 함수. IPv4 주소는 `v4`, IPv6 주소는 `v6`가 처리한다.
    fn scripted(
        v4: impl Fn() -> io::Result<TcpStream> + Send + Sync + 'static,
        v6: impl Fn() -> io::Result<TcpStream> + Send + Sync + 'static,
    ) -> Arc<Connector> {
        Arc::new(move |addr: SocketAddr| -> io::Result<TcpStream> {
            if addr.is_ipv4() {
                v4()
            } else {
                v6()
            }
        })
    }

    fn refused() -> io::Error {
        io::Error::new(ErrorKind::ConnectionRefused, "테스트 거절")
    }

    #[test]
    fn attempt_order_puts_first_ipv6_right_after_first_ipv4() {
        let v4a: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v4b: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let v6a: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        assert_eq!(attempt_order(&[v4a, v4b, v6a, v6b]), VecDeque::from([v4a, v6a, v4b, v6b]));
        assert_eq!(attempt_order(&[v6a, v6b]), VecDeque::from([v6a, v6b]));
        assert_eq!(attempt_order(&[v4a, v4b]), VecDeque::from([v4a, v4b]));
        assert!(attempt_order(&[]).is_empty());
    }

    #[test]
    fn ip_label_brackets_only_ipv6() {
        assert_eq!(ip_label(IpAddr::V4(Ipv4Addr::LOCALHOST)), "127.0.0.1");
        assert_eq!(ip_label(IpAddr::V6(Ipv6Addr::LOCALHOST)), "[::1]");
    }

    #[test]
    fn happy_connect_starts_ipv6_after_delay_when_ipv4_stalls() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let target = listener.local_addr().unwrap();
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let connect = scripted(
            || {
                thread::sleep(Duration::from_secs(3));
                Err(io::Error::new(ErrorKind::TimedOut, "멈춘 IPv4"))
            },
            move || TcpStream::connect(target),
        );
        let started = Instant::now();
        let (_s, addr) = happy_connect(&[v4, v6], &connect, IPV6_FALLBACK_DELAY, CONNECT_TIMEOUT).unwrap();
        assert_eq!(addr, v6, "IPv4가 멈추면 IPv6 첫 주소가 이겨야 한다");
        assert!(started.elapsed() >= Duration::from_millis(200), "IPv6는 지연 뒤에 시작해야 한다");
        assert!(started.elapsed() < Duration::from_secs(2), "멈춘 IPv4를 기다리면 안 된다");
    }

    #[test]
    fn happy_connect_keeps_ipv4_when_it_connects_within_delay() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let v4 = listener.local_addr().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6_calls = Arc::new(AtomicU64::new(0));
        let counter = v6_calls.clone();
        let connect = scripted(
            move || TcpStream::connect(v4),
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(refused())
            },
        );
        let (_s, addr) = happy_connect(&[v4, v6], &connect, IPV6_FALLBACK_DELAY, CONNECT_TIMEOUT).unwrap();
        assert_eq!(addr, v4);
        assert_eq!(v6_calls.load(Ordering::SeqCst), 0, "IPv4가 지연 안에 이어지면 IPv6를 시도하지 않는다");
    }

    #[test]
    fn happy_connect_moves_on_at_once_when_ipv4_is_refused() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let target = listener.local_addr().unwrap();
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let connect = scripted(|| Err(refused()), move || TcpStream::connect(target));
        let started = Instant::now();
        // 지연을 10초로 둬서, 기다렸다면 테스트 제한 시간을 넘기게 한다.
        let (_s, addr) = happy_connect(&[v4, v6], &connect, Duration::from_secs(10), CONNECT_TIMEOUT).unwrap();
        assert_eq!(addr, v6);
        assert!(started.elapsed() < Duration::from_secs(5), "거절된 뒤에는 지연을 기다리면 안 된다");
    }

    #[test]
    fn happy_connect_reports_every_failure_when_all_attempts_fail() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let connect = scripted(|| Err(refused()), || Err(refused()));
        let failures = happy_connect(&[v4, v6], &connect, IPV6_FALLBACK_DELAY, CONNECT_TIMEOUT).unwrap_err();
        assert_eq!(failures.len(), 2);
        assert!(failures.iter().all(|(k, _)| *k == ConnectFailure::Refused));
    }

    #[test]
    fn happy_connect_times_out_a_stalled_attempt() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let connect = scripted(
            || {
                thread::sleep(Duration::from_secs(2));
                Err(refused())
            },
            || Err(refused()),
        );
        let failures =
            happy_connect(&[v4], &connect, IPV6_FALLBACK_DELAY, Duration::from_millis(300)).unwrap_err();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0, ConnectFailure::Timeout);
    }

    #[test]
    fn connect_to_bracketed_ipv6_literal_is_forwarded_and_logged_in_brackets() {
        let _g = serial();
        let Some(upstream_listener) = low_listener_v6() else {
            eprintln!("IPv6 루프백(::1)이 없어 건너뜀");
            return;
        };
        let up_port = upstream_listener.local_addr().unwrap().port();
        let hello = client_hello("www.example.test");
        let upstream = fake_upstream_on(upstream_listener, hello.len());
        let (tx, rx) = channel();
        let (proxy_port, _h) =
            start_with_resolver(low_port(), loopback_resolver(), settings_with(true, false), no_user_list(), tx)
                .unwrap();

        let mut c = connect_via(proxy_port, &format!("[::1]:{up_port}"));
        c.write_all(&hello).unwrap();

        let (_, got) = upstream.join().unwrap();
        assert_eq!(got, hello, "업스트림이 받은 바이트가 원본과 다르다");
        let line = wait_log(&rx, "→ [::1]");
        assert!(line.contains("IP 리터럴"), "{line}");
    }

    #[test]
    fn connect_falls_back_to_ipv6_when_ipv4_is_refused_through_proxy() {
        let _g = serial();
        let Some(v6_listener) = low_listener_v6() else {
            eprintln!("IPv6 루프백(::1)이 없어 건너뜀");
            return;
        };
        let port = v6_listener.local_addr().unwrap().port();
        let hello = client_hello("www.example.test");
        // 같은 포트의 127.0.0.1에는 리스너가 없으므로 IPv4 시도는 거절된다.
        let upstream = fake_upstream_on(v6_listener, hello.len());
        let resolver: Arc<Resolver> = Arc::new(
            |host: &str, _doh: bool, logs: &mut Vec<String>| -> Result<(Vec<IpAddr>, Source), String> {
                logs.push(format!("테스트 해석 {host}"));
                Ok((
                    vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)],
                    Source::Doh,
                ))
            },
        );
        let (tx, rx) = channel();
        let (proxy_port, _h) =
            start_with_resolver(low_port(), resolver, settings_with(true, false), no_user_list(), tx).unwrap();

        let mut c = connect_via(proxy_port, &format!("www.example.test:{port}"));
        c.write_all(&hello).unwrap();

        let (_, got) = upstream.join().unwrap();
        assert_eq!(got, hello, "업스트림이 받은 바이트가 원본과 다르다");
        let line = wait_log(&rx, "→ [::1]");
        assert!(line.contains("DoH"), "{line}");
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
        let _g = serial();
        let listener = low_listener();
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
            start_with_resolver(low_port(), loopback_resolver(), settings(true), no_user_list(), tx).unwrap();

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

    /// 동시 CONNECT 50개: 가짜 에코 업스트림이 돌려준 바이트가 모두 맞고, 끝난 뒤 처리 스레드가 남지 않는다.
    #[test]
    fn fifty_concurrent_connects_finish_without_leaking_threads() {
        let _g = serial();
        const N: usize = 50;
        assert!(wait_idle(), "이전 테스트의 연결 처리 스레드가 남아 있다");
        let before = stats();
        let splits_before = split_count();

        let echo = low_listener();
        let up_port = echo.local_addr().unwrap().port();
        let echo_thread = thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..N {
                let (mut s, _) = echo.accept().unwrap();
                handlers.push(thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 || s.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }));
            }
            for h in handlers {
                h.join().unwrap();
            }
        });

        let (tx, _rx) = channel();
        let (proxy_port, _h) =
            start_with_resolver(low_port(), loopback_resolver(), settings(true), no_user_list(), tx).unwrap();

        let clients: Vec<_> = (0..N)
            .map(|i| {
                thread::spawn(move || {
                    // 첫 바이트가 0x16이 아니어야 분할 없이 중계되는 경로를 탄다.
                    let mut payload = format!("load {i} ").into_bytes();
                    payload.extend((0..32 * 1024).map(|k| b'a' + (k % 26) as u8));
                    let expect = payload.clone();
                    let mut c = connect_via(proxy_port, &format!("load{i}.example.test:{up_port}"));
                    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                    let mut w = c.try_clone().unwrap();
                    let writer = thread::spawn(move || {
                        w.write_all(&payload).unwrap();
                        w.shutdown(Shutdown::Write).unwrap();
                    });
                    let mut got = Vec::new();
                    c.read_to_end(&mut got).unwrap();
                    writer.join().unwrap();
                    assert!(got == expect, "연결 {i}의 에코 바이트가 다르다");
                })
            })
            .collect();
        for c in clients {
            c.join().unwrap();
        }
        echo_thread.join().unwrap();

        assert!(wait_idle(), "끝난 뒤에도 연결 처리 스레드가 남아 있다: {}", LIVE.load(Ordering::SeqCst));
        let after = stats();
        assert_eq!(after.connections - before.connections, N as u64, "연결 수");
        assert_eq!(split_count() - splits_before, 0, "분할 수(첫 바이트가 TLS가 아니므로 0이어야 한다)");
        assert_eq!(after.failures - before.failures, 0, "오류 수");
        assert_eq!(after.blocked - before.blocked, 0, "차단 수");
        // 각 연결이 보낸 요청 바이트와 되돌아온 에코 바이트가 모두 통계에 잡혀야 한다.
        let sent: u64 = (0..N).map(|i| format!("load {i} ").len() as u64 + 32 * 1024).sum();
        assert_eq!(after.bytes_up - before.bytes_up, sent, "위로 보낸 바이트");
        assert_eq!(after.bytes_down - before.bytes_down, sent, "아래로 받은 바이트");
    }

    /// 광고 차단을 켜면 CONNECT를 403으로 막고, 호스트를 해석하지도 않는다. 기본 목록의 하위 도메인으로 확인한다.
    #[test]
    fn blocked_connect_gets_403_without_resolving() {
        let _g = serial();
        let calls = Arc::new(AtomicU64::new(0));
        let (tx, rx) = channel();
        let before = ad_block_count();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            blocking_settings(true),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(c, "CONNECT ad.doubleclick.net:443 HTTP/1.1\r\nHost: ad.doubleclick.net:443\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{text}");
        assert!(text.ends_with("광고 도메인 차단"), "{text}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "차단한 호스트는 해석하지 않아야 한다");

        let line = wait_log(&rx, "광고 도메인 차단");
        assert!(line.ends_with("광고 도메인 차단: ad.doubleclick.net"), "{line}");
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
        assert_eq!(ad_block_count() - before, 1);
    }

    /// 평문 HTTP 요청도 같은 규칙으로 403을 받고, 업스트림으로 나가지 않는다.
    #[test]
    fn blocked_plain_http_gets_403_without_resolving() {
        let _g = serial();
        let calls = Arc::new(AtomicU64::new(0));
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            blocking_settings(true),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            c,
            "GET http://pagead2.googlesyndication.com/ad.js HTTP/1.1\r\nHost: pagead2.googlesyndication.com\r\n\r\n"
        )
        .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{text}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "차단한 호스트는 해석하지 않아야 한다");
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    /// 광고 차단을 끄면 같은 호스트도 일반 경로로 해석하러 간다.
    #[test]
    fn ad_host_goes_on_to_resolver_when_block_is_off() {
        let _g = serial();
        let calls = Arc::new(AtomicU64::new(0));
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), false),
            blocking_settings(false),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(c, "CONNECT ad.doubleclick.net:443 HTTP/1.1\r\nHost: ad.doubleclick.net:443\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        // 해석기가 실패하므로 502가 온다. 403이 아닌 것이 핵심이다.
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 502"), "{}", String::from_utf8_lossy(&resp));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    /// 사용자 목록에 있는 도메인은 '광고 도메인 차단'을 꺼도 CONNECT가 403으로 막히고 해석하지 않는다.
    #[test]
    fn user_blocked_connect_gets_403_even_when_block_ads_off() {
        let _g = serial();
        let calls = Arc::new(AtomicU64::new(0));
        let (tx, _rx) = channel();
        let (dir, file) = temp_user_file("always");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "myblock.example.org\n").unwrap();
        let blocks = Arc::new(AdBlocklist::new(Some(file), Instant::now()));
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            blocking_settings(false),
            blocks,
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(c, "CONNECT sub.myblock.example.org:443 HTTP/1.1\r\nHost: sub.myblock.example.org:443\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{text}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "차단한 호스트는 해석하지 않아야 한다");
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
        let _ = fs::remove_dir_all(&dir);
    }

    /// 임시 폴더 아래 `SNI Browser\blocklist.txt` 경로를 만든다. 실제 APPDATA는 건드리지 않는다.
    fn temp_user_file(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("sni-add-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("SNI Browser").join("blocklist.txt");
        (dir, file)
    }

    #[test]
    fn normalize_user_domain_cleans_case_space_and_dots() {
        assert_eq!(normalize_user_domain("  Ads.Example.ORG. ").unwrap(), "ads.example.org");
        assert_eq!(normalize_user_domain(".Track.Example.NET.").unwrap(), "track.example.net");
        assert_eq!(normalize_user_domain("203.0.113.7").unwrap(), "203.0.113.7");
        for bad in ["", "   ", ".", "a b.com", "a.com/x", "https://a.com", "a.com:443", "a.com#메모", "*.a.com", "a.com?x"] {
            assert!(normalize_user_domain(bad).is_err(), "{bad:?}가 통과했다");
        }
    }

    #[test]
    fn remove_user_rule_keeps_comments_and_other_rules() {
        let (dir, file) = temp_user_file("remove");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "# 내 목록\nads.example.org\n.Track.Example.NET. # 메모\nads.example.org\n").unwrap();
        assert_eq!(user_rules_at(&file), vec!["ads.example.org", "track.example.net"]);
        remove_user_rule_at(&file, "track.example.net").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "# 내 목록\nads.example.org\nads.example.org\n");
        remove_user_rule_at(&file, "ADS.example.org").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "# 내 목록\n");
        assert!(user_rules_at(&file).is_empty());
        // 없는 규칙과 없는 파일은 그대로 성공한다.
        remove_user_rule_at(&file, "none.example.org").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "# 내 목록\n");
        let _ = fs::remove_dir_all(&dir);
        remove_user_rule_at(&file, "ads.example.org").unwrap();
        assert!(!file.exists());
        assert!(user_rules_at(&file).is_empty());
    }

    #[test]
    fn invalid_input_is_rejected_and_writes_nothing() {
        let (dir, file) = temp_user_file("reject");
        assert!(add_user_rule_at(&file, "a.example.org:443").is_err());
        assert!(add_user_rule_at(&file, "a b.example.org").is_err());
        assert!(!file.exists(), "거부한 입력으로 파일이 생겼다");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_creates_folder_and_file_with_one_normalized_line() {
        let (dir, file) = temp_user_file("create");
        add_user_rule_at(&file, " Ads.Example.ORG. ").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "ads.example.org\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_keeps_existing_lines_and_adds_missing_newline() {
        let (dir, file) = temp_user_file("append");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "# 메모\nfirst.example.org").unwrap();
        add_user_rule_at(&file, "second.example.org").unwrap();
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "# 메모\nfirst.example.org\nsecond.example.org\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_is_ok_and_leaves_file_unchanged() {
        let (dir, file) = temp_user_file("dup");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let text = "ads.example.org  # 메모\n";
        fs::write(&file, text).unwrap();
        add_user_rule_at(&file, "ADS.example.org.").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 추가한 도메인은 60초를 기다리지 않고 활성 목록에 바로 적용된다.
    #[test]
    fn added_domain_applies_to_active_list_without_waiting() {
        let (dir, file) = temp_user_file("apply");
        let now = Instant::now();
        let list = Arc::new(AdBlocklist::new(Some(file.clone()), now));
        assert!(!list.is_blocked("ads.example.org", now));
        *ACTIVE_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()) = Some(list.clone());
        let result = add_user_rule_at(&file, "ads.example.org");
        *ACTIVE_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()) = None;
        result.unwrap();
        assert!(list.is_blocked("ads.example.org", now), "60초를 기다리지 않고 적용돼야 한다");
        assert!(list.is_blocked("x.ads.example.org", now));
        let _ = fs::remove_dir_all(&dir);
    }

    /// 연결된 TCP 쌍을 만든다. (받아들인 쪽, 연결한 쪽)을 돌려준다.
    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = low_listener();
        let addr = listener.local_addr().unwrap();
        let connected = TcpStream::connect(addr).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        (accepted, connected)
    }

    /// `relay`를 짧은 유휴 시간으로 별도 스레드에서 돌린다. 결과는 (걸린 시간, 오류)로 받는다.
    /// 테스트는 상대 쪽 소켓 두 개를 쥐고 있어 중계가 EOF로 끝나지 않게 한다.
    fn spawn_relay(idle: Duration) -> (Receiver<(Duration, Option<io::Error>)>, TcpStream, TcpStream) {
        let (client, peer_c) = tcp_pair();
        let (upstream, peer_u) = tcp_pair();
        let (tx, rx) = channel();
        thread::spawn(move || {
            let t = Instant::now();
            let r = relay(client, upstream, idle);
            let _ = tx.send((t.elapsed(), r));
        });
        (rx, peer_c, peer_u)
    }

    #[test]
    fn connect_failure_follows_io_error_kind() {
        let kind = |k: ErrorKind| io::Error::new(k, "테스트");
        assert_eq!(ConnectFailure::from_io(&kind(ErrorKind::TimedOut)), ConnectFailure::Timeout);
        assert_eq!(ConnectFailure::from_io(&kind(ErrorKind::ConnectionRefused)), ConnectFailure::Refused);
        assert_eq!(ConnectFailure::from_io(&kind(ErrorKind::ConnectionReset)), ConnectFailure::Reset);
        assert_eq!(ConnectFailure::from_io(&kind(ErrorKind::ConnectionAborted)), ConnectFailure::Reset);
        assert_eq!(ConnectFailure::from_io(&kind(ErrorKind::PermissionDenied)), ConnectFailure::Other);
        assert_eq!(ConnectFailure::Refused.label(), "연결 거부");
        assert_eq!(ConnectFailure::Dns.label(), "이름 해석 실패");
    }

    #[test]
    fn common_kind_needs_one_shared_reason() {
        use ConnectFailure::*;
        assert_eq!(common_kind([Refused, Refused].into_iter()), Refused);
        assert_eq!(common_kind([Refused, Timeout].into_iter()), Other);
        assert_eq!(common_kind(std::iter::empty::<ConnectFailure>()), Other);
    }

    /// 닫힌 포트에 연결하면 사유가 '연결 거부'로 분류되고 로그 문구에 그대로 드러난다.
    /// 127.0.0.2는 이 테스트 말고는 아무도 바인드하지 않아 리스너가 생기지 않는다.
    /// 127.0.0.1의 낮은 포트는 다른 리스너와 겹쳐 연결이 성공하거나 응답 없이 시간 초과되는 일이 있어 쓰지 않는다.
    /// 응답이 없으면 다른 포트로 다시 해 본다.
    #[test]
    fn refused_port_is_reported_as_refused() {
        let _g = serial();
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0) as u64;
        let (tx, _rx) = channel::<String>();
        let cfg = settings(false);
        let blocks = no_user_list();
        let resolver = loopback_resolver();
        let ctx = Ctx {
            tag: "test".into(),
            log: &tx,
            resolver: &*resolver,
            settings: &*cfg,
            blocks: &blocks,
            strategy: test_strategy(),
            strategy_file: &NO_STRATEGY_FILE,
        };
        let mut last = String::new();
        for i in 0..5 {
            let port = 20_000 + ((seed + i * 7_919) % 20_000) as u16;
            match open_upstream("127.0.0.2", port, &ctx) {
                Err((ConnectFailure::Refused, msg)) => {
                    assert!(msg.starts_with("연결 실패(연결 거부) 127.0.0.2:"), "{msg}");
                    return;
                }
                Err((ConnectFailure::Timeout, msg)) => last = msg,
                Ok((_, addr, _)) => last = format!("{addr}에 연결됐다"),
                Err((kind, msg)) => panic!("예상하지 못한 사유 {kind:?}: {msg}"),
            }
        }
        panic!("닫힌 포트에서 연결 거부를 받지 못했다: {last}");
    }

    /// 해석기가 실패하면 사유는 `Dns`이고 해석기가 남긴 기록도 함께 담긴다.
    #[test]
    fn unresolvable_host_is_reported_as_dns() {
        let calls = Arc::new(AtomicU64::new(0));
        let resolver = counting_resolver(calls.clone(), false);
        let (tx, _rx) = channel::<String>();
        let cfg = settings(false);
        let blocks = no_user_list();
        let ctx = Ctx {
            tag: "test".into(),
            log: &tx,
            resolver: &*resolver,
            settings: &*cfg,
            blocks: &blocks,
            strategy: test_strategy(),
            strategy_file: &NO_STRATEGY_FILE,
        };
        let (kind, msg) = open_upstream("nowhere.example.test", 443, &ctx).err().expect("해석됐다");
        assert_eq!(kind, ConnectFailure::Dns, "{msg}");
        assert!(msg.starts_with("이름 해석 실패 nowhere.example.test: "), "{msg}");
        assert!(msg.contains("테스트 해석 nowhere.example.test"), "{msg}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// 해석기가 성공했지만 주소를 하나도 주지 않으면 연결을 시도하지 않고 `Dns`로 실패한다.
    #[test]
    fn empty_resolver_answer_is_dns_failure() {
        let resolver: Arc<Resolver> = Arc::new(
            |_host: &str, _doh: bool, _logs: &mut Vec<String>| -> Result<(Vec<IpAddr>, Source), String> {
                Ok((Vec::new(), Source::System))
            },
        );
        let (tx, _rx) = channel::<String>();
        let cfg = settings(false);
        let blocks = no_user_list();
        let ctx = Ctx {
            tag: "test".into(),
            log: &tx,
            resolver: &*resolver,
            settings: &*cfg,
            blocks: &blocks,
            strategy: test_strategy(),
            strategy_file: &NO_STRATEGY_FILE,
        };
        let (kind, msg) = open_upstream("empty.example.test", 443, &ctx).err().expect("주소가 없다");
        assert_eq!(kind, ConnectFailure::Dns);
        assert!(msg.contains("주소가 없음 empty.example.test"), "{msg}");
    }

    #[test]
    fn activity_left_shrinks_with_idle_and_resets_on_touch() {
        let act = Activity::new(Duration::from_secs(60));
        assert!(act.left() > Duration::from_secs(59));
        act.touch();
        assert!(act.idle() < Duration::from_secs(1));
        let short = Activity::new(Duration::from_millis(1));
        thread::sleep(Duration::from_millis(20));
        assert!(short.left().is_zero(), "제한을 넘긴 뒤에는 남은 시간이 0이어야 한다");
    }

    /// 두 방향 모두 조용하면 제한 시간이 지난 뒤 `TimedOut`으로 닫힌다. 상대 소켓은 살아 있다.
    #[test]
    fn relay_closes_after_idle_when_both_sides_are_silent() {
        let _g = serial();
        let idle = Duration::from_millis(300);
        let (rx, _peer_c, _peer_u) = spawn_relay(idle);
        let (elapsed, err) = rx.recv_timeout(Duration::from_secs(10)).expect("유휴 시간 초과로 닫히지 않았다");
        let err = err.expect("오류 없이 끝났다");
        assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}");
        assert!(elapsed + Duration::from_millis(50) >= idle, "제한 시간 전에 닫혔다: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "너무 늦게 닫혔다: {elapsed:?}");
    }

    /// 업스트림 쪽만 계속 보내면 클라이언트 쪽 읽기는 여러 번 시간이 지나도 연결은 유지된다.
    #[test]
    fn relay_stays_open_while_upstream_keeps_sending() {
        let _g = serial();
        let idle = Duration::from_millis(600);
        let (rx, peer_c, mut peer_u) = spawn_relay(idle);
        for _ in 0..6 {
            peer_u.write_all(b"chunk").unwrap();
            thread::sleep(Duration::from_millis(150));
        }
        // 900ms가 지났지만 간격이 제한보다 짧아서 아직 열려 있어야 한다.
        assert!(rx.try_recv().is_err(), "업스트림이 움직이는 동안 닫혔다");
        // 업스트림을 끊으면 활동이 멈추고, 마지막 데이터 뒤 제한 시간이 지나서 닫힌다.
        drop(peer_u);
        let (_, err) = rx.recv_timeout(Duration::from_secs(10)).expect("멈춘 뒤 닫히지 않았다");
        assert_eq!(err.expect("오류 없이 끝났다").kind(), ErrorKind::TimedOut);
        drop(peer_c);
    }

    /// 클라이언트 쪽만 계속 보내는 경우도 같다. 업스트림 쪽 읽기가 시간을 넘겨도 닫히지 않는다.
    #[test]
    fn relay_stays_open_while_client_keeps_sending() {
        let _g = serial();
        let idle = Duration::from_millis(600);
        let (rx, mut peer_c, peer_u) = spawn_relay(idle);
        for _ in 0..6 {
            peer_c.write_all(b"chunk").unwrap();
            thread::sleep(Duration::from_millis(150));
        }
        assert!(rx.try_recv().is_err(), "클라이언트가 움직이는 동안 닫혔다");
        drop(peer_c);
        let (_, err) = rx.recv_timeout(Duration::from_secs(10)).expect("멈춘 뒤 닫히지 않았다");
        assert_eq!(err.expect("오류 없이 끝났다").kind(), ErrorKind::TimedOut);
        drop(peer_u);
    }

    /// 양쪽이 EOF로 끝나면 오류 없이 끝나고, 각 방향으로 보낸 바이트가 통계에 정확히 잡힌다.
    #[test]
    fn relay_counts_bytes_each_way_and_ends_on_eof() {
        let _g = serial();
        let (rx, mut peer_c, mut peer_u) = spawn_relay(Duration::from_secs(10));
        let before = stats();
        peer_c.write_all(&[7u8; 1000]).unwrap();
        peer_u.write_all(&[9u8; 500]).unwrap();
        peer_c.shutdown(Shutdown::Write).unwrap();
        peer_u.shutdown(Shutdown::Write).unwrap();
        let (_, err) = rx.recv_timeout(Duration::from_secs(10)).expect("EOF로 끝나지 않았다");
        assert!(err.is_none(), "{err:?}");
        let after = stats();
        assert_eq!(after.bytes_up - before.bytes_up, 1000, "위로 보낸 바이트");
        assert_eq!(after.bytes_down - before.bytes_down, 500, "아래로 받은 바이트");
    }

    /// 실제 네트워크 필요. `cargo test -- --ignored`로 실행한다.
    #[test]
    #[ignore = "실제 네트워크 필요: cargo test -- --ignored"]
    fn real_youtube_handshake_through_proxy() {
        let cfg = crate::tls::build_config();
        let settings = Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(true),
            use_doh: AtomicBool::new(true),
            tls_record_split: AtomicBool::new(true),
            block_ads: AtomicBool::new(false),
            vpn_mode: AtomicBool::new(false),
            vpn: Mutex::new(None),
            routes: Arc::new(site_route::RouteTable::new(site_route::VpnScope::Auto)),
        });
        let (tx, rx) = channel();
        let (port, _h) = start(low_port(), cfg.clone(), settings, tx).unwrap();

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

    use crate::vpn_api::VpnStatus;

    /// 테스트용 VPN 출구. `dial`이 불릴 때마다 (호스트, 포트)를 기록한다.
    /// `target`이 있으면 그 주소로 실제 TCP 연결을 열어 VPN 스트림으로 돌려주고, 없으면 `reason`으로 실패한다.
    struct FakeDialer {
        calls: Mutex<Vec<(String, u16)>>,
        target: Option<SocketAddr>,
        reason: &'static str,
    }

    impl FakeDialer {
        fn new(target: Option<SocketAddr>, reason: &'static str) -> Arc<Self> {
            Arc::new(FakeDialer {
                calls: Mutex::new(Vec::new()),
                target,
                reason,
            })
        }

        fn calls(&self) -> Vec<(String, u16)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl VpnDialer for FakeDialer {
        fn dial(&self, host: &str, port: u16, _timeout: Duration) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
            self.calls.lock().unwrap().push((host.to_string(), port));
            match self.target {
                Some(addr) => Ok((Box::new(TcpVpnStream(TcpStream::connect(addr)?)), 7)),
                None => Err(io::Error::new(ErrorKind::ConnectionRefused, self.reason)),
            }
        }

        fn status(&self) -> VpnStatus {
            VpnStatus::default()
        }

        fn shutdown(&self) {}
    }

    /// `TcpStream`을 VPN 스트림으로 감싼 테스트용 출구 연결.
    struct TcpVpnStream(TcpStream);

    impl Read for TcpVpnStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for TcpVpnStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    impl VpnStream for TcpVpnStream {
        fn try_clone_box(&self) -> io::Result<Box<dyn VpnStream>> {
            Ok(Box::new(TcpVpnStream(self.0.try_clone()?)))
        }

        fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.0.shutdown(how)
        }

        fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
            self.0.set_read_timeout(dur)
        }
    }

    /// `Arc<FakeDialer>`를 설정이 받는 `Arc<dyn VpnDialer>`로 바꾼다. 테스트가 호출 기록을 따로 쥐려고 원본을 남긴다.
    fn exit_of(d: &Arc<FakeDialer>) -> Arc<dyn VpnDialer> {
        d.clone()
    }

    /// VPN 모드 설정. 분할·DoH 값은 테스트 기본(DoH 끔)과 같고, VPN 값만 바꾼다.
    fn vpn_settings(vpn_on: bool, exit: Option<Arc<dyn VpnDialer>>, block_ads: bool) -> Arc<ProxyConfig> {
        Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(true),
            use_doh: AtomicBool::new(false),
            tls_record_split: AtomicBool::new(true),
            block_ads: AtomicBool::new(block_ads),
            vpn_mode: AtomicBool::new(vpn_on),
            vpn: Mutex::new(exit),
            // 기존 VPN 모드 테스트는 모든 연결을 출구로 보내는 All 범위다.
            routes: Arc::new(site_route::RouteTable::new(site_route::VpnScope::All)),
        })
    }

    /// CONNECT를 보내고 응답 머리와 본문을 연결이 닫힐 때까지 읽는다. 오류 응답(403·502)에만 쓴다.
    fn connect_raw(proxy: u16, target: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(c, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        String::from_utf8(resp).unwrap()
    }

    /// 연결 하나를 받아 요청 머리(\r\n\r\n까지)를 돌려주는 업스트림. 짧은 200 응답을 보내고 닫는다.
    fn serve_head(listener: TcpListener) -> JoinHandle<String> {
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                assert_eq!(s.read(&mut b).unwrap(), 1, "헤더 중간에 연결이 닫혔다");
                head.push(b[0]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            String::from_utf8(head).unwrap()
        })
    }

    #[test]
    fn vpn_mode_connect_dials_exit_without_resolving_and_relays_both_ways() {
        let _g = serial();
        let hello = client_hello("www.example.test");
        let expect = hello.len();
        let listener = low_listener();
        let target = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut got = vec![0u8; expect];
            s.read_exact(&mut got).unwrap();
            s.write_all(b"PONG").unwrap();
            got
        });
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(Some(target), "");
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            vpn_settings(true, Some(exit_of(&dialer)), false),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = connect_via(proxy_port, "www.example.test:443");
        c.write_all(&hello).unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"PONG", "출구에서 온 응답이 클라이언트로 중계되어야 한다");
        assert_eq!(server.join().unwrap(), hello, "클라이언트 바이트는 나뉘지 않고 출구에 그대로 닿아야 한다");
        assert_eq!(dialer.calls(), vec![("www.example.test".to_string(), 443)]);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "VPN 경로는 이름을 풀지 않는다");
        let line = wait_log(&rx, "VPN 출구");
        assert!(line.ends_with("VPN 출구 7: www.example.test:443"), "{line}");
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn vpn_mode_plain_http_sends_origin_form_through_exit() {
        let _g = serial();
        let listener = low_listener();
        let port = listener.local_addr().unwrap().port();
        let target = listener.local_addr().unwrap();
        let server = serve_head(listener);
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(Some(target), "");
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            vpn_settings(true, Some(exit_of(&dialer)), false),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            c,
            "GET http://plain.example.test:{port}/doc?x=1 HTTP/1.1\r\nHost: plain.example.test:{port}\r\nProxy-Connection: keep-alive\r\n\r\n"
        )
        .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("ok"), "출구 응답이 그대로 와야 한다");
        let head = server.join().unwrap();
        assert_eq!(
            head,
            format!("GET /doc?x=1 HTTP/1.1\r\nHost: plain.example.test:{port}\r\nConnection: close\r\n\r\n")
        );
        assert_eq!(dialer.calls(), vec![("plain.example.test".to_string(), port)]);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "VPN 경로는 이름을 풀지 않는다");
        let line = wait_log(&rx, "VPN 출구");
        assert!(line.ends_with(&format!("VPN 출구 7: plain.example.test:{port}")), "{line}");
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn vpn_dial_failure_replies_502_and_never_connects_directly() {
        let _g = serial();
        let listener = low_listener();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(None, "출구 응답 없음");
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            vpn_settings(true, Some(exit_of(&dialer)), false),
            no_user_list(),
            tx,
        )
        .unwrap();

        let text = connect_raw(proxy_port, &format!("vpn-fail.example.test:{port}"));
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.ends_with("VPN 출구 연결 실패: 출구 응답 없음"), "{text}");
        assert_eq!(dialer.calls(), vec![("vpn-fail.example.test".to_string(), port)]);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "실패 뒤에도 직접 경로로 이름을 풀면 안 된다");
        assert!(
            matches!(listener.accept(), Err(ref e) if e.kind() == ErrorKind::WouldBlock),
            "실패 뒤 직접 연결을 시도하면 안 된다"
        );
        let line = wait_log(&rx, "VPN 연결 실패");
        assert!(line.ends_with("VPN 연결 실패: vpn-fail.example.test 출구 응답 없음"), "{line}");
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn vpn_mode_without_exit_replies_502_and_never_goes_direct() {
        let _g = serial();
        let calls = Arc::new(AtomicU64::new(0));
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            vpn_settings(true, None, false),
            no_user_list(),
            tx,
        )
        .unwrap();

        let text = connect_raw(proxy_port, "no-exit.example.test:443");
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.ends_with("VPN 출구 연결 실패: 출구가 아직 준비되지 않음"), "{text}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "출구 없이 직접 연결하면 안 된다");
        let line = wait_log(&rx, "VPN 연결 실패");
        assert!(line.ends_with("VPN 연결 실패: no-exit.example.test 출구가 아직 준비되지 않음"), "{line}");
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn vpn_mode_applies_block_list_before_exit() {
        let _g = serial();
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(None, "unused");
        let (dir, file) = temp_user_file("vpn-block");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "myblock.example.org\n").unwrap();
        let blocks = Arc::new(AdBlocklist::new(Some(file), Instant::now()));
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            vpn_settings(true, Some(exit_of(&dialer)), true),
            blocks,
            tx,
        )
        .unwrap();

        for host in ["ad.doubleclick.net:443", "sub.myblock.example.org:443"] {
            let text = connect_raw(proxy_port, host);
            assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{host}: {text}");
        }
        assert!(dialer.calls().is_empty(), "차단한 호스트는 출구로도 가면 안 된다");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "차단한 호스트는 해석하지 않아야 한다");
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vpn_mode_off_keeps_direct_path_even_when_an_exit_is_ready() {
        let _g = serial();
        let (port, upstream) = fake_upstream("plain-bytes".len());
        let dialer = FakeDialer::new(None, "unused");
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            loopback_resolver(),
            vpn_settings(false, Some(exit_of(&dialer)), false),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = connect_via(proxy_port, &format!("direct.example.test:{port}"));
        c.write_all(b"plain-bytes").unwrap();
        let (_, got) = upstream.join().unwrap();
        assert_eq!(got, b"plain-bytes");
        assert!(dialer.calls().is_empty(), "VPN 모드가 꺼지면 출구를 쓰면 안 된다");
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn direct_marker_connect_bypasses_vpn_mode() {
        let _g = serial();
        let (port, upstream) = fake_upstream("plain-bytes".len());
        let dialer = FakeDialer::new(None, "unused");
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            loopback_resolver(),
            vpn_settings(true, Some(exit_of(&dialer)), false),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            c,
            "CONNECT direct.example.test:{port} HTTP/1.1\r\nHost: direct.example.test:{port}\r\n{DIRECT_HEADER}: {}\r\n\r\n",
            direct_token()
        )
        .unwrap();
        let head = read_head_text(&mut c);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        c.write_all(b"plain-bytes").unwrap();
        let (_, got) = upstream.join().unwrap();
        assert_eq!(got, b"plain-bytes", "직접 경로 표시가 맞으면 직접 연결해야 한다");
        assert!(dialer.calls().is_empty(), "직접 경로 표시가 있으면 출구를 쓰면 안 된다");
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn direct_marker_is_removed_before_plain_http_is_forwarded() {
        let _g = serial();
        let listener = low_listener();
        let port = listener.local_addr().unwrap().port();
        let server = serve_head(listener);
        let dialer = FakeDialer::new(None, "unused");
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            loopback_resolver(),
            vpn_settings(true, Some(exit_of(&dialer)), false),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            c,
            "GET http://direct.example.test:{port}/list HTTP/1.1\r\nHost: direct.example.test:{port}\r\n{DIRECT_HEADER}: {}\r\n\r\n",
            direct_token()
        )
        .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("ok"));
        let head = server.join().unwrap();
        assert!(!head.contains(DIRECT_HEADER), "표시 헤더는 원격으로 보내면 안 된다: {head}");
        assert_eq!(
            head,
            format!("GET /list HTTP/1.1\r\nHost: direct.example.test:{port}\r\nConnection: close\r\n\r\n")
        );
        assert!(dialer.calls().is_empty(), "직접 경로 표시가 있으면 출구를 쓰면 안 된다");
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn direct_request_needs_the_exact_token() {
        let good = format!("CONNECT a.example:443 HTTP/1.1\r\n{DIRECT_HEADER}: {}\r\n\r\n", direct_token());
        assert!(direct_request(good.as_bytes()));
        assert_eq!(direct_token().len(), 32, "토큰은 128비트 16진수다");
        let wrong = format!("CONNECT a.example:443 HTTP/1.1\r\n{DIRECT_HEADER}: 0\r\n\r\n");
        assert!(!direct_request(wrong.as_bytes()));
        let none = "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example\r\n\r\n";
        assert!(!direct_request(none.as_bytes()));
    }

    #[test]
    fn list_body_reads_plain_and_chunked_and_rejects_truncated_or_failed() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(list_body(plain).unwrap(), "hello");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(list_body(chunked).unwrap(), "hello");
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello";
        assert!(list_body(short).unwrap_err().contains("잘렸습니다"));
        let failed = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        assert!(list_body(failed).unwrap_err().contains("404"));
    }

    /// 직접 경로 표시로 실제 사이트를 받아 메커니즘을 확인하고, VPN Gate 목록은 실측 결과만 출력한다. VPN 모드는 켜 둔다.
    /// VPN Gate 목록은 외부 서비스 상태에 따라 실패할 수 있어 단언하지 않는다.
    /// 실행: cargo test live_vpngate_list -- --ignored --nocapture
    #[test]
    #[ignore = "실제 네트워크 필요: cargo test live_vpngate_list -- --ignored --nocapture"]
    fn live_vpngate_list_through_proxy_direct_path() {
        let _g = serial();
        let cfg = crate::tls::build_config();
        let resolver_cfg = cfg.clone();
        let resolver: Arc<Resolver> = Arc::new(
            move |host: &str, use_doh: bool, logs: &mut Vec<String>| -> Result<(Vec<IpAddr>, Source), String> {
                dns::resolve_addrs_cached(&resolver_cfg, host, use_doh, logs)
            },
        );
        let settings = Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(true),
            use_doh: AtomicBool::new(true),
            tls_record_split: AtomicBool::new(true),
            block_ads: AtomicBool::new(false),
            vpn_mode: AtomicBool::new(true),
            vpn: Mutex::new(None),
            routes: Arc::new(site_route::RouteTable::new(site_route::VpnScope::Auto)),
        });
        let (tx, rx) = channel();
        let (port, _h) = start_with_resolver(low_port(), resolver, settings, no_user_list(), tx).unwrap();
        let fetch = vpn_list_fetcher(port);
        let site = fetch("https://example.com/").expect("직접 경로로 example.com 받기");
        assert!(site.contains("Example Domain"), "{}", &site[..site.len().min(200)]);
        for url in ["https://www.vpngate.net/api/iphone/", "http://www.vpngate.net/api/iphone/"] {
            match fetch(url) {
                Ok(text) => println!("{url}: 본문 {}바이트, 서버 {}개", text.len(), crate::vpngate::parse_list(&text).len()),
                Err(e) => println!("{url}: 실패 {e}"),
            }
        }
        thread::sleep(Duration::from_millis(500));
        while let Ok(m) = rx.try_recv() {
            println!("{m}");
        }
    }

    /// 자동 전환 테스트용 설정. VPN 모드를 켜고 범위는 Auto(직접 먼저, 막히면 VPN)다.
    fn auto_settings(
        exit: Option<Arc<dyn VpnDialer>>,
        routes: Arc<site_route::RouteTable>,
    ) -> Arc<ProxyConfig> {
        Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(true),
            use_doh: AtomicBool::new(false),
            tls_record_split: AtomicBool::new(true),
            block_ads: AtomicBool::new(false),
            vpn_mode: AtomicBool::new(true),
            vpn: Mutex::new(exit),
            routes,
        })
    }

    /// VPN 출구 서버 흉내. count개 연결에서 각각 expect바이트를 읽고 reply로 답한 뒤 닫는다. 받은 바이트 목록을 돌려준다.
    fn vpn_server(
        listener: TcpListener,
        count: usize,
        expect: usize,
        reply: &'static [u8],
    ) -> JoinHandle<Vec<Vec<u8>>> {
        thread::spawn(move || {
            let mut got_all = Vec::new();
            for _ in 0..count {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut got = vec![0u8; expect];
                s.read_exact(&mut got).unwrap();
                s.write_all(reply).unwrap();
                let _ = s.flush();
                got_all.push(got);
            }
            got_all
        })
    }

    /// 파일을 건드리지 않는 경로 표를 만든다.
    fn route_table(scope: site_route::VpnScope) -> Arc<site_route::RouteTable> {
        Arc::new(site_route::RouteTable::new(scope))
    }

    #[test]
    fn auto_route_direct_success_keeps_vpn_unused() {
        let _g = serial();
        let hello = client_hello("direct-ok.example.test");
        let listener = low_listener();
        let target_port = listener.local_addr().unwrap().port();
        let expect = hello.len();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut got = vec![0u8; expect];
            s.read_exact(&mut got).unwrap();
            s.write_all(b"PONG").unwrap();
            // TLS 레코드 분할이 레코드 머리를 더해 hello보다 많이 도착한다. 남은 바이트를 읽지 않고 닫으면
            // RST가 나가 프록시가 PONG을 넘기기 전에 클라이언트 연결이 끊길 수 있으므로, 상대가 닫을 때까지 비운다.
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest);
            got
        });
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(None, "unused");
        let routes = route_table(site_route::VpnScope::Auto);
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = connect_via(proxy_port, &format!("direct-ok.example.test:{target_port}"));
        c.write_all(&hello).unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"PONG");
        drop(c);
        server.join().unwrap();
        assert!(dialer.calls().is_empty(), "직접 성공이면 VPN을 쓰면 안 된다");
        assert!(calls.load(Ordering::SeqCst) >= 1, "직접 경로는 이름을 푼다");
        assert!(routes.learned().is_empty(), "직접 성공은 학습하지 않는다");
        assert_eq!(
            routes.decide("direct-ok.example.test"),
            site_route::Decision::DirectThenVpn
        );
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn auto_route_refused_direct_switches_learns_and_next_connects_vpn() {
        let _g = serial();
        let hello = client_hello("switch.example.test");
        let closed_port = low_port();
        let listener = low_listener();
        let vpn_addr = listener.local_addr().unwrap();
        let vpn = vpn_server(listener, 2, hello.len(), b"PONG");
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(Some(vpn_addr), "");
        let routes = route_table(site_route::VpnScope::Auto);
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = connect_via(proxy_port, &format!("switch.example.test:{closed_port}"));
        c.write_all(&hello).unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"PONG");
        let line = wait_log(&rx, "자동 VPN 전환");
        assert!(
            line.ends_with("자동 VPN 전환: switch.example.test (연결 거부)"),
            "{line}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "첫 연결만 직접 연결을 시도한다");
        assert_eq!(
            dialer.calls(),
            vec![("switch.example.test".to_string(), closed_port)]
        );
        assert_eq!(
            routes.decide("switch.example.test"),
            site_route::Decision::Vpn
        );
        assert_eq!(
            routes.learned(),
            vec![("example.test".to_string(), "연결 거부".to_string())]
        );
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");

        // 두 번째 연결은 학습 덕분에 직접 연결을 시도하지 않고 바로 VPN으로 간다.
        let mut c2 = connect_via(proxy_port, &format!("switch.example.test:{closed_port}"));
        c2.write_all(&hello).unwrap();
        let mut pong2 = [0u8; 4];
        c2.read_exact(&mut pong2).unwrap();
        assert_eq!(&pong2, b"PONG");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "학습된 사이트는 다시 이름을 풀지 않는다"
        );
        assert_eq!(dialer.calls().len(), 2);
        let got = vpn.join().unwrap();
        assert_eq!(got, vec![hello.clone(), hello]);
        drop(c2);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn auto_route_all_strategies_failed_sends_first_record_verbatim_to_vpn() {
        let _g = serial();
        let hello = client_hello("rst.example.test");
        // 직접 서버는 연결을 받은 뒤 응답 없이 닫는다. 전략 네 가지가 모두 실패한다.
        let direct = low_listener();
        let direct_port = direct.local_addr().unwrap().port();
        let direct_server = thread::spawn(move || {
            for _ in 0..4 {
                let (mut s, _) = direct.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_millis(120))).unwrap();
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                let _ = s.shutdown(Shutdown::Both);
            }
        });
        let listener = low_listener();
        let vpn_addr = listener.local_addr().unwrap();
        let vpn = vpn_server(listener, 1, hello.len(), b"PONG");
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(Some(vpn_addr), "");
        let routes = route_table(site_route::VpnScope::Auto);
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = connect_via(proxy_port, &format!("rst.example.test:{direct_port}"));
        c.write_all(&hello).unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"PONG", "같은 클라이언트 연결에서 VPN 응답을 받아야 한다");
        direct_server.join().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 4, "전략마다 직접 연결을 한 번씩 시도한다");
        assert_eq!(
            dialer.calls(),
            vec![("rst.example.test".to_string(), direct_port)]
        );
        assert_eq!(
            vpn.join().unwrap(),
            vec![hello],
            "첫 레코드는 나누지 않고 그대로 VPN에 도착해야 한다"
        );
        let line = wait_log(&rx, "자동 VPN 전환");
        assert!(
            line.ends_with("자동 VPN 전환: rst.example.test (첫 응답 전에 서버가 연결을 닫음)"),
            "{line}"
        );
        assert_eq!(routes.decide("rst.example.test"), site_route::Decision::Vpn);
        assert_eq!(
            routes.learned(),
            vec![(
                "example.test".to_string(),
                "첫 응답 전에 서버가 연결을 닫음".to_string()
            )]
        );
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn auto_route_user_direct_failure_never_uses_vpn_or_learns() {
        let _g = serial();
        let closed_port = low_port();
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(None, "unused");
        let routes = route_table(site_route::VpnScope::Auto);
        routes.set_override("direct-only.example", site_route::SiteRoute::Direct);
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let text = connect_raw(proxy_port, &format!("www.direct-only.example:{closed_port}"));
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(dialer.calls().is_empty(), "직접 지정 사이트는 VPN을 쓰면 안 된다");
        assert!(routes.learned().is_empty(), "직접 지정 사이트는 학습하지 않는다");
        assert_eq!(
            routes.decide("www.direct-only.example"),
            site_route::Decision::Direct
        );
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn learned_site_failing_on_vpn_keeps_learning() {
        let _g = serial();
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(None, "출구 응답 없음");
        let routes = route_table(site_route::VpnScope::Auto);
        routes.learn("www.keep-learning.example", "연결 거부");
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let text = connect_raw(proxy_port, "www.keep-learning.example:443");
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert_eq!(
            dialer.calls(),
            vec![("www.keep-learning.example".to_string(), 443)],
            "학습된 사이트는 바로 VPN으로 간다"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "학습된 사이트는 직접 연결을 시도하지 않는다");
        assert_eq!(
            routes.learned(),
            vec![("keep-learning.example".to_string(), "연결 거부".to_string())],
            "VPN에서도 실패해도 학습은 유지한다"
        );
        assert_eq!(
            routes.decide("www.keep-learning.example"),
            site_route::Decision::Vpn
        );
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn auto_route_without_exit_pool_fails_with_502_when_direct_fails() {
        let _g = serial();
        let closed_port = low_port();
        let calls = Arc::new(AtomicU64::new(0));
        let routes = route_table(site_route::VpnScope::Auto);
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(None, routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let text = connect_raw(proxy_port, &format!("no-pool.example.test:{closed_port}"));
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(
            text.ends_with("VPN 출구 연결 실패: 출구가 아직 준비되지 않음"),
            "{text}"
        );
        let line = wait_log(&rx, "VPN 연결 실패");
        assert!(
            line.ends_with("VPN 연결 실패: no-pool.example.test 출구가 아직 준비되지 않음"),
            "{line}"
        );
        assert!(routes.learned().is_empty(), "전환하지 못하면 학습하지 않는다");
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn auto_route_plain_http_warning_redirect_retries_via_vpn_and_learns() {
        let _g = serial();
        let direct = low_listener();
        let direct_port = direct.local_addr().unwrap().port();
        let direct_server = thread::spawn(move || {
            let (mut s, _) = direct.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while find_sub(&buf, b"\r\n\r\n").is_none() {
                let n = s.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            s.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://warning.or.kr/?url=x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });
        let listener = low_listener();
        let vpn_addr = listener.local_addr().unwrap();
        let vpn = serve_head(listener);
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(Some(vpn_addr), "");
        let routes = route_table(site_route::VpnScope::Auto);
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            c,
            "GET http://warn.example.test:{direct_port}/check HTTP/1.1\r\nHost: warn.example.test:{direct_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
        )
        .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp).into_owned();
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "차단 안내를 버리고 VPN 응답을 보내야 한다: {text}"
        );
        assert!(text.ends_with("ok"), "{text}");
        let direct_head = direct_server.join().unwrap();
        assert!(direct_head.contains("GET /check HTTP/1.1"), "{direct_head}");
        let vpn_head = vpn.join().unwrap();
        assert_eq!(vpn_head, direct_head, "두 경로에 같은 origin-form 요청이 가야 한다");
        let line = wait_log(&rx, "자동 VPN 전환");
        assert!(
            line.ends_with("자동 VPN 전환: warn.example.test (차단 안내(warning.or.kr))"),
            "{line}"
        );
        assert_eq!(
            dialer.calls(),
            vec![("warn.example.test".to_string(), direct_port)]
        );
        assert_eq!(
            routes.learned(),
            vec![(
                "example.test".to_string(),
                "차단 안내(warning.or.kr)".to_string()
            )]
        );
        assert_eq!(routes.decide("warn.example.test"), site_route::Decision::Vpn);
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn auto_route_plain_http_direct_failure_retries_via_vpn() {
        let _g = serial();
        let closed_port = low_port();
        let listener = low_listener();
        let vpn_addr = listener.local_addr().unwrap();
        let vpn = serve_head(listener);
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(Some(vpn_addr), "");
        let routes = route_table(site_route::VpnScope::Auto);
        let (tx, rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            c,
            "GET http://plainfall.example.test:{closed_port}/doc HTTP/1.1\r\nHost: plainfall.example.test\r\n\r\n"
        )
        .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("ok"));
        let head = vpn.join().unwrap();
        assert!(head.starts_with("GET /doc HTTP/1.1"), "{head}");
        let line = wait_log(&rx, "자동 VPN 전환");
        assert!(
            line.ends_with("자동 VPN 전환: plainfall.example.test (연결 거부)"),
            "{line}"
        );
        assert_eq!(
            dialer.calls(),
            vec![("plainfall.example.test".to_string(), closed_port)]
        );
        assert_eq!(
            routes.learned(),
            vec![("example.test".to_string(), "연결 거부".to_string())]
        );
        drop(c);
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }

    #[test]
    fn plain_warning_detection_checks_302_location_and_body() {
        assert!(plain_is_warning(
            b"HTTP/1.1 302 Found\r\nLocation: http://warning.or.kr/\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(plain_is_warning(
            b"HTTP/1.1 302 Moved\r\nLocation: https://www.warning.or.kr/?url=x\r\n\r\n"
        ));
        assert!(plain_is_warning(
            b"HTTP/1.1 200 OK\r\nContent-Length: 26\r\n\r\n<html>warning.or.kr</html>"
        ));
        assert!(!plain_is_warning(
            b"HTTP/1.1 302 Found\r\nLocation: http://example.com/\r\n\r\n"
        ));
        assert!(!plain_is_warning(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        ));
        assert!(!plain_is_warning(
            b"HTTP/1.1 200 OK\r\nLocation: http://warning.or.kr/\r\n\r\n"
        ));
        assert!(!plain_is_warning(b"HTTP/1.1 302 Found\r\nLocation: http://warning"));
    }

    /// 열린 터널 목록의 (도메인, 경로)를 복사한다.
    fn open_tunnels() -> Vec<(String, TunnelPath)> {
        OPEN_TUNNELS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|e| (e.domain.clone(), e.path))
            .collect()
    }

    /// 열린 터널 목록이 원하는 개수가 될 때까지 최대 5초 기다린다.
    fn wait_open_count(want: usize) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let n = OPEN_TUNNELS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len();
            if n == want || Instant::now() >= deadline {
                return n == want;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// 받은 바이트를 그대로 돌려보내는 테스트 업스트림. count개 연결을 각각 EOF까지 echo한다.
    fn echo_server(listener: TcpListener, count: usize) -> JoinHandle<()> {
        thread::spawn(move || {
            let mut workers = Vec::new();
            for _ in 0..count {
                let (mut s, _) = listener.accept().unwrap();
                workers.push(thread::spawn(move || {
                    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                    let mut buf = [0u8; 1024];
                    loop {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }));
            }
            for w in workers {
                let _ = w.join();
            }
        })
    }

    /// 클라이언트 쪽에서 읽었을 때 연결이 닫혔는지 본다. 제한 시간 초과는 열려 있는 것으로 본다.
    fn client_closed(c: &mut TcpStream) -> bool {
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0u8; 16];
        match c.read(&mut b) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) if is_idle(&e) => false,
            Err(_) => true,
        }
    }

    #[test]
    fn close_site_connections_closes_only_matching_site_tunnels() {
        let _g = serial();
        let listener = low_listener();
        let upstream_port = listener.local_addr().unwrap().port();
        let upstream = echo_server(listener, 3);
        let dialer = FakeDialer::new(
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port))),
            "",
        );
        let routes = route_table(site_route::VpnScope::Auto);
        routes.set_override("conn-a.example", site_route::SiteRoute::Direct);
        routes.set_override("conn-b.example", site_route::SiteRoute::Vpn);
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            loopback_resolver(),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        // 같은 사이트(conn-a.example) 터널 두 개와 다른 사이트(conn-b.example) 터널 하나를 연다.
        let mut a1 = connect_via(proxy_port, &format!("www.conn-a.example:{upstream_port}"));
        a1.write_all(b"one").unwrap();
        let mut got = [0u8; 3];
        a1.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"one");
        let mut a2 = connect_via(proxy_port, &format!("api.conn-a.example:{upstream_port}"));
        a2.write_all(b"two").unwrap();
        a2.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"two");
        let mut b1 = connect_via(proxy_port, "www.conn-b.example:443");
        b1.write_all(b"vpn").unwrap();
        b1.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"vpn");

        let mut list = open_tunnels();
        list.sort();
        assert_eq!(
            list,
            vec![
                ("conn-a.example".to_string(), TunnelPath::Direct),
                ("conn-a.example".to_string(), TunnelPath::Direct),
                ("conn-b.example".to_string(), TunnelPath::Vpn),
            ]
        );

        // 등록 도메인으로 정규화해 같은 사이트의 터널 두 개만 닫는다.
        assert_eq!(close_site_connections("www.conn-a.example"), 2);
        assert!(client_closed(&mut a1), "첫 번째 conn-a 터널이 닫혀야 한다");
        assert!(client_closed(&mut a2), "두 번째 conn-a 터널이 닫혀야 한다");
        assert_eq!(
            open_tunnels(),
            vec![("conn-b.example".to_string(), TunnelPath::Vpn)],
            "다른 사이트 터널은 남아 있어야 한다"
        );
        // 남은 터널은 계속 데이터가 오간다.
        b1.write_all(b"more").unwrap();
        let mut got4 = [0u8; 4];
        b1.read_exact(&mut got4).unwrap();
        assert_eq!(&got4, b"more");

        assert_eq!(close_site_connections("conn-b.example"), 1);
        assert!(client_closed(&mut b1));
        assert!(
            wait_open_count(0),
            "닫힌 터널은 목록에서 빠져야 한다: {:?}",
            open_tunnels()
        );
        drop((a1, a2, b1));
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
        upstream.join().unwrap();
    }

    #[test]
    fn finished_tunnel_is_removed_from_list_and_close_all_closes_every_site() {
        let _g = serial();
        let listener = low_listener();
        let upstream_port = listener.local_addr().unwrap().port();
        let upstream = echo_server(listener, 3);
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(None, "unused");
        let routes = route_table(site_route::VpnScope::Auto);
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();
        assert_eq!(close_site_connections("none.example"), 0);
        assert_eq!(close_all_connections(), 0);

        // 첫 터널: 클라이언트가 닫아 정상 종료하면 목록에서 빠진다.
        let mut c1 = connect_via(proxy_port, &format!("done-one.example:{upstream_port}"));
        c1.write_all(b"a").unwrap();
        let mut one = [0u8; 1];
        c1.read_exact(&mut one).unwrap();
        assert_eq!(
            open_tunnels(),
            vec![("done-one.example".to_string(), TunnelPath::Direct)]
        );
        drop(c1);
        assert!(
            wait_open_count(0),
            "끝난 터널이 목록에 남았다: {:?}",
            open_tunnels()
        );
        assert_eq!(
            close_site_connections("done-one.example"),
            0,
            "끝난 터널은 다시 닫지 않는다"
        );

        // 두 사이트 터널을 연 뒤 close_all_connections가 모두 닫는다.
        let mut c2 = connect_via(proxy_port, &format!("all-one.example:{upstream_port}"));
        c2.write_all(b"b").unwrap();
        c2.read_exact(&mut one).unwrap();
        let mut c3 = connect_via(proxy_port, &format!("all-two.example:{upstream_port}"));
        c3.write_all(b"c").unwrap();
        c3.read_exact(&mut one).unwrap();
        assert_eq!(open_tunnels().len(), 2);
        assert_eq!(close_all_connections(), 2);
        assert!(client_closed(&mut c2));
        assert!(client_closed(&mut c3));
        assert!(wait_open_count(0), "{:?}", open_tunnels());
        drop((c2, c3));
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
        upstream.join().unwrap();
    }

    #[test]
    fn auto_switched_tunnel_updates_path_to_vpn_in_open_list() {
        let _g = serial();
        let hello = client_hello("switchpath.example");
        let closed_port = low_port();
        let listener = low_listener();
        let vpn_addr = listener.local_addr().unwrap();
        let vpn = vpn_server(listener, 1, hello.len(), b"PONG");
        let calls = Arc::new(AtomicU64::new(0));
        let dialer = FakeDialer::new(Some(vpn_addr), "");
        let routes = route_table(site_route::VpnScope::Auto);
        let (tx, _rx) = channel();
        let (proxy_port, _h) = start_with_resolver(
            low_port(),
            counting_resolver(calls.clone(), true),
            auto_settings(Some(exit_of(&dialer)), routes.clone()),
            no_user_list(),
            tx,
        )
        .unwrap();

        let mut c = connect_via(proxy_port, &format!("switchpath.example:{closed_port}"));
        c.write_all(&hello).unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"PONG");
        assert_eq!(
            open_tunnels(),
            vec![("switchpath.example".to_string(), TunnelPath::Vpn)],
            "자동 전환한 터널의 경로는 VPN으로 바뀌어야 한다"
        );
        vpn.join().unwrap();
        drop(c);
        assert!(wait_open_count(0), "{:?}", open_tunnels());
        assert!(wait_idle(), "연결 처리 스레드가 남아 있다");
    }
}
