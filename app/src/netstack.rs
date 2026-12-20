//! VPN 터널(IP 패킷 장치) 위에서 smoltcp로 TCP 연결과 UDP 질의를 돌리는 사용자 공간 네트워크 스택이다.
//!
//! R22 프록시 연결 하나가 여기의 `NetTcpStream` 하나를 그대로 쓸 수 있도록 `Read + Write` 블로킹 스트림을 제공한다.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};

/// 터널 MTU 기본값. VPN 캡슐화 여유를 두고 1400바이트를 쓴다.
pub const DEFAULT_MTU: usize = 1400;
/// 허용하는 최소 MTU(IPv4 최소 재조립 버퍼).
pub const MIN_MTU: usize = 576;
/// 허용하는 최대 MTU.
pub const MAX_MTU: usize = 9000;
/// 스트림 소켓 버퍼 기본값 1 MiB. 한 연결의 처리량 상한은 창 크기 ÷ RTT다(R23 실측: RTT 100ms에서 256 KiB는
/// 1.7~1.9 MiB/s, 1 MiB는 4.6~5.6 MiB/s). 연결 하나가 송신·수신 버퍼를 각각 가지므로 연결당 2 MiB를 쓴다.
pub const DEFAULT_BUFFER_SIZE: usize = 1024 * 1024;
/// 허용하는 최소 소켓 버퍼.
pub const MIN_BUFFER_SIZE: usize = 1024;
/// 허용하는 최대 소켓 버퍼.
pub const MAX_BUFFER_SIZE: usize = 16 * 1024 * 1024;

/// 터널 recv 대기 상한. 이 시간마다 명령 채널과 smoltcp 타이머를 확인한다.
const MAX_WAIT: Duration = Duration::from_millis(1);
/// NetTcpStream이 버려진 뒤 상대가 닫지 않아도 소켓을 정리하기까지 기다리는 시간.
const DROP_GRACE: Duration = Duration::from_secs(5);
/// 응답 채널을 기다릴 때 스택 자체 제한 시간에 더 주는 여유.
const REPLY_GRACE: Duration = Duration::from_millis(250);
/// UDP 소켓 하나가 보관하는 패킷 수.
const UDP_PACKET_SLOTS: usize = 8;
/// UDP 질의 한 건의 페이로드 버퍼 크기.
const UDP_BUFFER_SIZE: usize = 4096;
/// 로컬 임시 포트 범위 시작(49152..=65535).
const EPHEMERAL_START: u32 = 49152;
const EPHEMERAL_COUNT: u32 = 65536 - EPHEMERAL_START;

/// L3(IP) 패킷을 주고받는 터널 장치. OpenVPN 데이터 채널이나 테스트용 메모리 파이프가 구현한다.
pub trait PacketTunnel: Send {
    /// IP 패킷 하나를 터널로 보낸다.
    fn send(&mut self, ip_packet: &[u8]) -> io::Result<()>;
    /// 최대 `timeout` 동안 다음 IP 패킷을 기다린다. 시간이 지나면 `Ok(None)`이다.
    /// 구현은 `timeout`을 지켜야 한다. 0이면 기다리지 않고 바로 돌아와야 하고, 그렇지 않으면 스택 루프가
    /// 매번 그만큼 멈춘다(R23 실험: 최소 20ms를 기다리는 터널에서 0.2초짜리 4 MiB 업로드가 118초 걸렸다).
    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>>;
}

/// 네트워크 스택 연결 상태.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetStats {
    /// 지금 살아 있는 TCP/UDP 소켓 수(핸드셰이크 중과 닫는 중 포함).
    pub open_sockets: usize,
    /// 터널에서 받은 IP 패킷 바이트 합계.
    pub bytes_in: u64,
    /// 터널로 보낸 IP 패킷 바이트 합계.
    pub bytes_out: u64,
}

/// TCP 혼잡 제어 알고리즘 선택. smoltcp의 `socket-tcp-reno`·`socket-tcp-cubic` 기능으로 켠다.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CongestionControl {
    /// 혼잡 제어 없음. 창은 수신 창과 소켓 버퍼로만 제한된다(R24 이전 동작).
    #[default]
    None,
    /// Reno. ACK마다 MSS 하나씩 늘리고 재전송·중복 ACK에 창을 줄인다.
    Reno,
    /// Cubic. RFC 8312 세제곱 곡선으로 창을 키운다.
    Cubic,
}

/// NetStack 기본 혼잡 제어. R24 실측 결과에 따라 정한다.
const DEFAULT_CONGESTION_CONTROL: CongestionControl = CongestionControl::None;

/// 혼잡 제어 이름(`none`|`reno`|`cubic`)을 해석한다. 모르는 값이면 None이다.
pub fn parse_congestion_control(value: &str) -> Option<CongestionControl> {
    match value {
        "none" => Some(CongestionControl::None),
        "reno" => Some(CongestionControl::Reno),
        "cubic" => Some(CongestionControl::Cubic),
        _ => None,
    }
}

/// 환경 변수 `SNI_NS_CC`(none|reno|cubic)를 읽는다. 없거나 빈 값이면 기본값, 모르는 값이면 기본값이다.
/// R24 실험 테스트(`netstack_experiment`)와 `vpn_bench --cc`가 이 변수로 알고리즘을 고른다.
pub fn congestion_control_from_env() -> CongestionControl {
    match std::env::var("SNI_NS_CC").ok().as_deref() {
        None | Some("") => DEFAULT_CONGESTION_CONTROL,
        Some(value) => parse_congestion_control(value).unwrap_or(DEFAULT_CONGESTION_CONTROL),
    }
}

/// smoltcp TCP 소켓에 혼잡 제어를 적용한다. 기능이 켜져 있으면 smoltcp 기본값이 Cubic이므로
/// None도 반드시 명시적으로 설정해야 R24 이전 동작이 유지된다.
fn apply_congestion_control(socket: &mut tcp::Socket<'_>, congestion_control: CongestionControl) {
    socket.set_congestion_control(match congestion_control {
        CongestionControl::None => tcp::CongestionControl::None,
        CongestionControl::Reno => tcp::CongestionControl::Reno,
        CongestionControl::Cubic => tcp::CongestionControl::Cubic,
    });
}

/// NetStack 설정. 로컬 IP와 프리픽스는 필수이고 MTU·버퍼 크기·혼잡 제어는 바꿀 수 있다.
#[derive(Debug, Clone, Copy)]
pub struct NetStackConfig {
    /// 터널 인터페이스에 붙일 로컬 IPv4 주소.
    pub local_ip: Ipv4Addr,
    /// 로컬 서브넷 프리픽스 길이(1..=32).
    pub prefix_len: u8,
    /// 터널 IP MTU(기본 1400).
    pub mtu: usize,
    /// TCP 소켓 버퍼와 스트림 대기 큐 크기(기본 1 MiB).
    pub buffer_size: usize,
    /// TCP 혼잡 제어 알고리즘(기본 `None`).
    pub congestion_control: CongestionControl,
}

impl NetStackConfig {
    /// 기본 MTU(1400), 기본 버퍼(1 MiB), 기본 혼잡 제어로 설정을 만든다.
    /// 혼잡 제어는 환경 변수 `SNI_NS_CC`가 있으면 그 값으로 바꾼다(없으면 기본값).
    pub fn new(local_ip: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            local_ip,
            prefix_len,
            mtu: DEFAULT_MTU,
            buffer_size: DEFAULT_BUFFER_SIZE,
            congestion_control: congestion_control_from_env(),
        }
    }

    /// MTU를 바꾼다.
    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }

    /// 소켓 버퍼 크기를 바꾼다.
    pub fn with_buffer_size(mut self, buffer_size: usize) -> Self {
        self.buffer_size = buffer_size;
        self
    }

    /// TCP 혼잡 제어 알고리즘을 바꾼다.
    pub fn with_congestion_control(mut self, congestion_control: CongestionControl) -> Self {
        self.congestion_control = congestion_control;
        self
    }

    fn validate(&self) -> io::Result<()> {
        if self.local_ip.is_unspecified()
            || self.local_ip.is_broadcast()
            || self.local_ip.is_multicast()
        {
            return Err(invalid_input("로컬 IP가 유니캐스트 주소가 아닙니다"));
        }
        if self.prefix_len == 0 || self.prefix_len > 32 {
            return Err(invalid_input("프리픽스 길이는 1..=32여야 합니다"));
        }
        if self.mtu < MIN_MTU || self.mtu > MAX_MTU {
            return Err(invalid_input("MTU가 허용 범위를 벗어났습니다"));
        }
        if self.buffer_size < MIN_BUFFER_SIZE || self.buffer_size > MAX_BUFFER_SIZE {
            return Err(invalid_input("소켓 버퍼 크기가 허용 범위를 벗어났습니다"));
        }
        Ok(())
    }
}

fn invalid_input(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn stream_error(kind: io::ErrorKind) -> io::Error {
    let msg = match kind {
        io::ErrorKind::ConnectionReset => "연결이 원격에서 재설정되었습니다",
        io::ErrorKind::BrokenPipe => "네트워크 터널이 끊겼습니다",
        io::ErrorKind::TimedOut => "스트림 작업 시간 초과",
        _ => "네트워크 스트림 오류",
    };
    io::Error::new(kind, msg)
}

fn tunnel_error_kind(err: &io::Error) -> io::ErrorKind {
    match err.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected
        | io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionAborted => err.kind(),
        _ => io::ErrorKind::BrokenPipe,
    }
}

fn checked_deadline(now: Instant, after: Duration) -> Instant {
    now.checked_add(after)
        .unwrap_or_else(|| now + Duration::from_secs(365 * 24 * 3600))
}

fn smoltcp_now(start: Instant) -> SmolInstant {
    let micros = start.elapsed().as_micros().min(i64::MAX as u128) as i64;
    SmolInstant::from_micros(micros)
}

fn smoltcp_v4(ip: Ipv4Addr) -> Ipv4Address {
    let o = ip.octets();
    Ipv4Address::new(o[0], o[1], o[2], o[3])
}

fn poll_wait(delay: Option<SmolDuration>) -> Duration {
    match delay {
        Some(d) => Duration::from_micros(d.total_micros()).min(MAX_WAIT),
        None => MAX_WAIT,
    }
}

struct StatsState {
    open: AtomicUsize,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

impl StatsState {
    fn new() -> Self {
        Self {
            open: AtomicUsize::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        }
    }
}

struct TunnelRx {
    packet: Vec<u8>,
}

impl RxToken for TunnelRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

struct TunnelTx<'a> {
    tunnel: &'a mut (dyn PacketTunnel + 'a),
    buf: &'a mut Vec<u8>,
    bytes_out: &'a AtomicU64,
    error: &'a mut Option<io::Error>,
}

impl TxToken for TunnelTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        self.buf.resize(len, 0);
        let result = f(&mut self.buf[..len]);
        if self.error.is_none() {
            match self.tunnel.send(&self.buf[..len]) {
                Ok(()) => {
                    self.bytes_out.fetch_add(len as u64, Ordering::Relaxed);
                }
                Err(e) => *self.error = Some(e),
            }
        }
        result
    }
}

struct TunnelDevice<'a> {
    tunnel: &'a mut (dyn PacketTunnel + 'a),
    mtu: usize,
    stats: Arc<StatsState>,
    first_recv: bool,
    recv_wait: Duration,
    tx_buf: Vec<u8>,
    rx_error: Option<io::Error>,
    tx_error: Option<io::Error>,
}

impl<'a> TunnelDevice<'a> {
    fn new(tunnel: &'a mut (dyn PacketTunnel + 'a), mtu: usize, stats: Arc<StatsState>) -> Self {
        Self {
            tunnel,
            mtu,
            stats,
            first_recv: false,
            recv_wait: Duration::ZERO,
            tx_buf: Vec::new(),
            rx_error: None,
            tx_error: None,
        }
    }

    fn prepare_recv(&mut self, wait: Duration) {
        self.recv_wait = wait;
        self.first_recv = true;
    }

    fn take_error(&mut self) -> Option<io::Error> {
        let err = self.rx_error.take().or_else(|| self.tx_error.take());
        self.rx_error = None;
        err
    }
}

impl<'a> Device for TunnelDevice<'a> {
    type RxToken<'b>
        = TunnelRx
    where
        Self: 'b;
    type TxToken<'b>
        = TunnelTx<'b>
    where
        Self: 'b;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let wait = if self.first_recv {
            self.first_recv = false;
            self.recv_wait
        } else {
            Duration::ZERO
        };
        let packet = match self.tunnel.recv(wait) {
            Ok(Some(packet)) => packet,
            Ok(None) => return None,
            Err(e) => {
                self.rx_error = Some(e);
                return None;
            }
        };
        self.stats
            .bytes_in
            .fetch_add(packet.len() as u64, Ordering::Relaxed);
        let tunnel = &mut *self.tunnel;
        let tx_buf = &mut self.tx_buf;
        let bytes_out = &self.stats.bytes_out;
        let error = &mut self.tx_error;
        Some((
            TunnelRx { packet },
            TunnelTx {
                tunnel,
                buf: tx_buf,
                bytes_out,
                error,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        let tunnel = &mut *self.tunnel;
        let buf = &mut self.tx_buf;
        let bytes_out = &self.stats.bytes_out;
        let error = &mut self.tx_error;
        Some(TunnelTx {
            tunnel,
            buf,
            bytes_out,
            error,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = None;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

struct StreamState {
    rx: VecDeque<u8>,
    tx: VecDeque<u8>,
    rx_eof: bool,
    error: Option<io::ErrorKind>,
    tx_closed: bool,
    shutdown_read: bool,
    dropped: bool,
    read_timeout: Option<Duration>,
    /// 이 연결을 가리키는 살아 있는 `NetTcpStream` 핸들 수. 0이 되어야 연결을 닫는다.
    handles: usize,
}

struct StreamShared {
    id: u64,
    tx_limit: usize,
    state: Mutex<StreamState>,
    condvar: Condvar,
}

impl StreamShared {
    fn new(id: u64, tx_limit: usize) -> Self {
        Self {
            id,
            tx_limit,
            state: Mutex::new(StreamState {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                rx_eof: false,
                error: None,
                tx_closed: false,
                shutdown_read: false,
                dropped: false,
                read_timeout: None,
                handles: 1,
            }),
            condvar: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, StreamState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fail(&self, kind: io::ErrorKind) {
        let mut st = self.lock();
        if st.error.is_none() {
            st.error = Some(kind);
        }
        st.tx.clear();
        self.condvar.notify_all();
    }
}

struct TcpConn {
    handle: SocketHandle,
    shared: Arc<StreamShared>,
    port: u16,
    connect_deadline: Option<Instant>,
    reply: Option<SyncSender<io::Result<()>>>,
    drop_deadline: Option<Instant>,
}

struct UdpQuery {
    handle: SocketHandle,
    port: u16,
    dst: SocketAddrV4,
    deadline: Instant,
    reply: Option<SyncSender<io::Result<Vec<u8>>>>,
}

enum Command {
    Connect {
        dst: SocketAddrV4,
        timeout: Duration,
        shared: Arc<StreamShared>,
        reply: SyncSender<io::Result<()>>,
    },
    Udp {
        dst: SocketAddrV4,
        payload: Vec<u8>,
        timeout: Duration,
        reply: SyncSender<io::Result<Vec<u8>>>,
    },
    Shutdown,
}

struct PortAllocator {
    used: HashSet<u16>,
    next: u32,
}

impl PortAllocator {
    fn new() -> Self {
        Self {
            used: HashSet::new(),
            next: 0,
        }
    }

    fn alloc(&mut self) -> Option<u16> {
        for _ in 0..EPHEMERAL_COUNT {
            let port = (EPHEMERAL_START + (self.next % EPHEMERAL_COUNT)) as u16;
            self.next = (self.next + 1) % EPHEMERAL_COUNT;
            if self.used.insert(port) {
                return Some(port);
            }
        }
        None
    }

    fn release(&mut self, port: u16) {
        self.used.remove(&port);
    }
}

/// 터널 하나를 받아 smoltcp Medium::Ip 인터페이스를 전용 스레드에서 돌리는 네트워크 스택.
pub struct NetStack {
    cmd_tx: Sender<Command>,
    stats: Arc<StatsState>,
    join: Option<JoinHandle<()>>,
    buffer_size: usize,
    next_id: AtomicU64,
}

impl NetStack {
    /// 기본 설정(MTU 1400, 버퍼 1 MiB)으로 스택 스레드를 시작한다.
    pub fn new(
        tunnel: Box<dyn PacketTunnel>,
        local_ip: Ipv4Addr,
        prefix_len: u8,
        mtu: usize,
    ) -> io::Result<Self> {
        Self::with_config(
            tunnel,
            NetStackConfig::new(local_ip, prefix_len).with_mtu(mtu),
        )
    }

    /// 설정을 지정해 스택 스레드를 시작한다.
    pub fn with_config(tunnel: Box<dyn PacketTunnel>, config: NetStackConfig) -> io::Result<Self> {
        config.validate()?;
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let stats = Arc::new(StatsState::new());
        let thread_stats = Arc::clone(&stats);
        let join = thread::Builder::new()
            .name("sni-netstack".to_string())
            .spawn(move || run_stack(tunnel, config, cmd_rx, thread_stats))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("네트워크 스택 스레드 시작 실패: {e}")))?;
        Ok(Self {
            cmd_tx,
            stats,
            join: Some(join),
            buffer_size: config.buffer_size,
            next_id: AtomicU64::new(1),
        })
    }

    /// 대상 주소로 TCP 연결을 맺고 핸드셰이크가 끝난 스트림을 돌려준다.
    ///
    /// RST를 받으면 ConnectionRefused, 제한 시간 안에 이어지지 않으면 TimedOut이다.
    pub fn connect(&self, dst: SocketAddrV4, timeout: Duration) -> io::Result<NetTcpStream> {
        validate_destination(dst)?;
        if timeout.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "연결 시간 초과"));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let shared = Arc::new(StreamShared::new(id, self.buffer_size));
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(Command::Connect {
                dst,
                timeout,
                shared: Arc::clone(&shared),
                reply: reply_tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "네트워크 스택이 종료되었습니다"))?;
        recv_reply(&reply_rx, timeout)?;
        Ok(NetTcpStream { shared })
    }

    /// 한 번 보내고 응답 하나를 기다리는 UDP 질의(DNS용).
    pub fn udp_query(
        &self,
        dst: SocketAddrV4,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        validate_destination(dst)?;
        if payload.len() > UDP_BUFFER_SIZE {
            return Err(invalid_input("UDP 질의가 버퍼보다 큽니다"));
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(Command::Udp {
                dst,
                payload: payload.to_vec(),
                timeout,
                reply: reply_tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "네트워크 스택이 종료되었습니다"))?;
        recv_reply(&reply_rx, timeout)
    }

    /// 현재 열린 소켓 수와 터널 입출력 바이트를 돌려준다.
    pub fn stats(&self) -> NetStats {
        NetStats {
            open_sockets: self.stats.open.load(Ordering::Relaxed),
            bytes_in: self.stats.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.stats.bytes_out.load(Ordering::Relaxed),
        }
    }
}

impl Drop for NetStack {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(Command::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn validate_destination(dst: SocketAddrV4) -> io::Result<()> {
    if dst.port() == 0 {
        return Err(invalid_input("대상 포트가 0입니다"));
    }
    if dst.ip().is_unspecified() || dst.ip().is_broadcast() || dst.ip().is_multicast() {
        return Err(invalid_input("대상 IP가 유니캐스트 주소가 아닙니다"));
    }
    Ok(())
}

fn recv_reply<T>(rx: &Receiver<io::Result<T>>, timeout: Duration) -> io::Result<T> {
    let wait = timeout.checked_add(REPLY_GRACE);
    let received = match wait {
        Some(wait) => rx.recv_timeout(wait),
        None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
    };
    match received {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "네트워크 스택 응답 시간 초과",
        )),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "네트워크 스택이 종료되었습니다",
        )),
    }
}

/// `Read + Write` 블로킹 TCP 스트림. 버려지면 스택이 FIN을 보내고 소켓을 정리한다.
pub struct NetTcpStream {
    shared: Arc<StreamShared>,
}

impl NetTcpStream {
    /// 쓰기 방향을 닫아 상대에게 EOF(FIN)를 보내게 한다. `Shutdown::Both`는 읽기도 함께 닫는다.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let mut st = self.shared.lock();
        match how {
            Shutdown::Read => {
                st.shutdown_read = true;
                st.rx.clear();
            }
            Shutdown::Write => {
                st.tx_closed = true;
            }
            Shutdown::Both => {
                st.tx_closed = true;
                st.shutdown_read = true;
                st.rx.clear();
            }
        }
        self.shared.condvar.notify_all();
        Ok(())
    }

    /// 읽기 제한 시간을 정한다. `None`이면 무한히 기다린다. 0은 InvalidInput이다.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        if let Some(d) = dur {
            if d.is_zero() {
                return Err(invalid_input("읽기 제한 시간은 0보다 커야 합니다"));
            }
        }
        self.shared.lock().read_timeout = dur;
        Ok(())
    }

    /// 현재 읽기 제한 시간을 돌려준다.
    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(self.shared.lock().read_timeout)
    }

    /// 같은 연결을 가리키는 두 번째 핸들을 만든다. 모든 핸들이 버려져야 스택이 연결을 닫는다.
    pub fn try_clone(&self) -> io::Result<NetTcpStream> {
        let mut st = self.shared.lock();
        if st.dropped {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "연결이 이미 닫혔습니다"));
        }
        st.handles += 1;
        Ok(NetTcpStream {
            shared: Arc::clone(&self.shared),
        })
    }
}

impl Read for NetTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let shared = &self.shared;
        let mut st = shared.lock();
        let deadline = st
            .read_timeout
            .map(|timeout| checked_deadline(Instant::now(), timeout));
        loop {
            if !st.rx.is_empty() {
                let n = st.rx.len().min(buf.len());
                for (dst, src) in buf[..n].iter_mut().zip(st.rx.drain(..n)) {
                    *dst = src;
                }
                return Ok(n);
            }
            if let Some(kind) = st.error {
                return Err(stream_error(kind));
            }
            if st.rx_eof || st.shutdown_read {
                return Ok(0);
            }
            if let Some(deadline) = deadline {
                let now = Instant::now();
                if now >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "읽기 시간 초과"));
                }
                let (next, _) = shared
                    .condvar
                    .wait_timeout(st, deadline - now)
                    .unwrap_or_else(|e| e.into_inner());
                st = next;
            } else {
                st = shared.condvar.wait(st).unwrap_or_else(|e| e.into_inner());
            }
        }
    }
}

impl Write for NetTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let shared = &self.shared;
        let mut st = shared.lock();
        loop {
            if let Some(kind) = st.error {
                return Err(stream_error(kind));
            }
            if st.tx_closed || st.dropped {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "쓰기 방향이 닫혔습니다",
                ));
            }
            let space = shared.tx_limit.saturating_sub(st.tx.len());
            if space > 0 {
                let n = space.min(buf.len());
                st.tx.extend(buf[..n].iter().copied());
                return Ok(n);
            }
            st = shared.condvar.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for NetTcpStream {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        st.handles = st.handles.saturating_sub(1);
        if st.handles > 0 {
            return;
        }
        st.dropped = true;
        st.tx_closed = true;
        st.rx.clear();
        self.shared.condvar.notify_all();
    }
}

fn build_conn(
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    ports: &mut PortAllocator,
    buffer_size: usize,
    congestion_control: CongestionControl,
    dst: SocketAddrV4,
    timeout: Duration,
    shared: Arc<StreamShared>,
    now: Instant,
) -> io::Result<TcpConn> {
    let port = ports
        .alloc()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "로컬 포트가 부족합니다"))?;
    let rx = tcp::SocketBuffer::new(vec![0u8; buffer_size]);
    let tx = tcp::SocketBuffer::new(vec![0u8; buffer_size]);
    let mut socket = tcp::Socket::new(rx, tx);
    socket.set_nagle_enabled(false);
    apply_congestion_control(&mut socket, congestion_control);
    let remote = IpEndpoint::new(IpAddress::Ipv4(smoltcp_v4(*dst.ip())), dst.port());
    if socket.connect(iface.context(), remote, port).is_err() {
        ports.release(port);
        return Err(invalid_input("연결할 수 없는 대상 주소입니다"));
    }
    let handle = sockets.add(socket);
    Ok(TcpConn {
        handle,
        shared,
        port,
        connect_deadline: Some(checked_deadline(now, timeout)),
        reply: None,
        drop_deadline: None,
    })
}

fn build_udp_query(
    sockets: &mut SocketSet<'static>,
    ports: &mut PortAllocator,
    dst: SocketAddrV4,
    payload: &[u8],
    timeout: Duration,
    now: Instant,
) -> io::Result<UdpQuery> {
    let port = ports
        .alloc()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "로컬 포트가 부족합니다"))?;
    let rx = udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; UDP_PACKET_SLOTS],
        vec![0u8; UDP_BUFFER_SIZE],
    );
    let tx = udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; UDP_PACKET_SLOTS],
        vec![0u8; UDP_BUFFER_SIZE],
    );
    let mut socket = udp::Socket::new(rx, tx);
    if socket.bind(port).is_err() {
        ports.release(port);
        return Err(io::Error::new(io::ErrorKind::AddrInUse, "UDP 로컬 포트를 묶지 못했습니다"));
    }
    let remote = IpEndpoint::new(IpAddress::Ipv4(smoltcp_v4(*dst.ip())), dst.port());
    if socket.send_slice(payload, remote).is_err() {
        ports.release(port);
        return Err(invalid_input("UDP 질의를 보낼 수 없습니다"));
    }
    let handle = sockets.add(socket);
    Ok(UdpQuery {
        handle,
        port,
        dst,
        deadline: checked_deadline(now, timeout),
        reply: None,
    })
}

fn next_stack_seed() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5eed_1234_abcd_ef01);
    nanos ^ COUNTER
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

fn run_stack(
    tunnel: Box<dyn PacketTunnel>,
    config: NetStackConfig,
    cmd_rx: Receiver<Command>,
    stats: Arc<StatsState>,
) {
    let mut tunnel = tunnel;
    let mut device = TunnelDevice::new(tunnel.as_mut(), config.mtu, Arc::clone(&stats));

    let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
    iface_config.random_seed = next_stack_seed();
    let mut iface = Interface::new(iface_config, &mut device, SmolInstant::ZERO);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(smoltcp_v4(config.local_ip)),
            config.prefix_len,
        ));
    });
    // Medium::Ip에서는 이웃 해석이 없어 게이트웨이는 라우트 존재 확인용이다.
    // 기본 라우트가 없으면 서브넷 밖(인터넷) 목적지로 보내는 소켓이 poll되지 않는다.
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(smoltcp_v4(config.local_ip));

    let start = Instant::now();
    let mut sockets: SocketSet<'static> = SocketSet::new(vec![]);
    let mut conns: HashMap<u64, TcpConn> = HashMap::new();
    let mut udp_queries: Vec<UdpQuery> = Vec::new();
    let mut ports = PortAllocator::new();

    'stack: loop {
        let now = Instant::now();

        // 1. 명령 채널 처리
        loop {
            match cmd_rx.try_recv() {
                Ok(Command::Connect {
                    dst,
                    timeout,
                    shared,
                    reply,
                }) => {
                    let id = shared.id;
                    match build_conn(
                        &mut iface,
                        &mut sockets,
                        &mut ports,
                        config.buffer_size,
                        config.congestion_control,
                        dst,
                        timeout,
                        shared,
                        now,
                    ) {
                        Ok(mut conn) => {
                            conn.reply = Some(reply);
                            conns.insert(id, conn);
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                Ok(Command::Udp {
                    dst,
                    payload,
                    timeout,
                    reply,
                }) => match build_udp_query(
                    &mut sockets,
                    &mut ports,
                    dst,
                    &payload,
                    timeout,
                    now,
                ) {
                    Ok(mut query) => {
                        query.reply = Some(reply);
                        udp_queries.push(query);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                Ok(Command::Shutdown) => {
                    fail_all(&mut conns, &mut udp_queries, io::ErrorKind::BrokenPipe);
                    break 'stack;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    fail_all(&mut conns, &mut udp_queries, io::ErrorKind::BrokenPipe);
                    break 'stack;
                }
            }
        }
        stats
            .open
            .store(conns.len() + udp_queries.len(), Ordering::Relaxed);

        // 2. 소켓 -> 앱 데이터 이동, 핸드셰이크 결과, UDP 응답, 상태 정리
        pump_sockets(
            &mut sockets,
            &mut conns,
            &mut udp_queries,
            &mut ports,
            Instant::now(),
        );
        stats
            .open
            .store(conns.len() + udp_queries.len(), Ordering::Relaxed);

        // 3. 앱 -> 소켓 데이터 이동과 close(FIN) 요청 반영
        pump_app_tx(&mut sockets, &mut conns, Instant::now());

        // 4. smoltcp poll. 보낼 일이 없으면 터널 recv로 잠깐 쉬며 패킷과 명령을 함께 기다린다.
        let smol_now = smoltcp_now(start);
        let wait = poll_wait(iface.poll_delay(smol_now, &sockets));
        device.prepare_recv(wait);
        iface.poll(smoltcp_now(start), &mut device, &mut sockets);
        if let Some(err) = device.take_error() {
            let kind = tunnel_error_kind(&err);
            fail_all(&mut conns, &mut udp_queries, kind);
            break 'stack;
        }
    }

    stats.open.store(0, Ordering::Relaxed);
}

fn fail_all(
    conns: &mut HashMap<u64, TcpConn>,
    udp_queries: &mut Vec<UdpQuery>,
    kind: io::ErrorKind,
) {
    for (_, conn) in conns.drain() {
        match conn.reply {
            Some(reply) => {
                let _ = reply.send(Err(io::Error::new(kind, "네트워크 터널이 끊겼습니다")));
            }
            None => conn.shared.fail(kind),
        }
    }
    for query in udp_queries.drain(..) {
        if let Some(reply) = query.reply {
            let _ = reply.send(Err(io::Error::new(kind, "네트워크 터널이 끊겼습니다")));
        }
    }
}

fn pump_sockets(
    sockets: &mut SocketSet<'static>,
    conns: &mut HashMap<u64, TcpConn>,
    udp_queries: &mut Vec<UdpQuery>,
    ports: &mut PortAllocator,
    now: Instant,
) {
    let mut remove_ids: Vec<u64> = Vec::new();

    for (&id, conn) in conns.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(conn.handle);
        let state = sock.state();

        if conn.reply.is_some() {
            match state {
                tcp::State::Established => {
                    conn.connect_deadline = None;
                    let reply = conn.reply.take().expect("reply 확인함");
                    if reply.send(Ok(())).is_err() {
                        sock.abort();
                        remove_ids.push(id);
                        continue;
                    }
                }
                tcp::State::Closed => {
                    let reply = conn.reply.take().expect("reply 확인함");
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "연결이 거부되었습니다",
                    )));
                    remove_ids.push(id);
                    continue;
                }
                _ => {
                    if conn.connect_deadline.map_or(false, |deadline| now >= deadline) {
                        sock.abort();
                        let reply = conn.reply.take().expect("reply 확인함");
                        let _ = reply.send(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "연결 시간 초과",
                        )));
                        remove_ids.push(id);
                    }
                    continue;
                }
            }
        }

        let shared = &conn.shared;
        let mut st = shared.lock();
        let dropped = st.dropped;
        let shutdown_read = st.shutdown_read;

        // 소켓 수신 버퍼를 앱 대기 큐로 옮긴다. 버려진 스트림이나 읽기 닫힌 스트림은 버린다.
        if dropped || shutdown_read {
            if !st.rx.is_empty() {
                st.rx.clear();
                shared.condvar.notify_all();
            }
            while sock.can_recv() {
                match sock.recv(|buf| (buf.len(), buf.len())) {
                    Ok(n) if n > 0 => {}
                    _ => break,
                }
            }
        } else if sock.can_recv() && st.rx.len() < shared.tx_limit {
            let mut moved = 0usize;
            loop {
                let room = shared.tx_limit.saturating_sub(st.rx.len());
                if room == 0 || !sock.can_recv() {
                    break;
                }
                let result = sock.recv(|buf| {
                    let n = buf.len().min(room);
                    st.rx.extend(buf[..n].iter().copied());
                    (n, n)
                });
                match result {
                    Ok(n) if n > 0 => moved += n,
                    _ => break,
                }
            }
            if moved > 0 {
                shared.condvar.notify_all();
            }
        }

        if state == tcp::State::Closed {
            if !dropped && !st.rx_eof && st.error.is_none() {
                st.error = Some(io::ErrorKind::ConnectionReset);
            }
            st.tx.clear();
            shared.condvar.notify_all();
            drop(st);
            remove_ids.push(id);
            continue;
        }
        if state == tcp::State::TimeWait {
            if !st.rx_eof {
                st.rx_eof = true;
            }
            shared.condvar.notify_all();
            drop(st);
            remove_ids.push(id);
            continue;
        }
        if !dropped && !shutdown_read && !sock.may_recv() && !st.rx_eof && st.error.is_none() {
            st.rx_eof = true;
            shared.condvar.notify_all();
        }
        if dropped {
            let deadline = *conn
                .drop_deadline
                .get_or_insert_with(|| checked_deadline(now, DROP_GRACE));
            if now >= deadline {
                sock.abort();
                drop(st);
                remove_ids.push(id);
                continue;
            }
        }
    }

    for id in remove_ids {
        if let Some(conn) = conns.remove(&id) {
            sockets.remove(conn.handle);
            ports.release(conn.port);
        }
    }

    let mut index = 0usize;
    while index < udp_queries.len() {
        let query = &mut udp_queries[index];
        let sock = sockets.get_mut::<udp::Socket>(query.handle);
        let mut outcome: Option<io::Result<Vec<u8>>> = None;
        loop {
            match sock.recv() {
                Ok((data, meta)) => {
                    let from_dst = meta.endpoint.addr == IpAddress::Ipv4(smoltcp_v4(*query.dst.ip()))
                        && meta.endpoint.port == query.dst.port();
                    if from_dst {
                        outcome = Some(Ok(data.to_vec()));
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if outcome.is_none() && now >= query.deadline {
            outcome = Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "UDP 응답 시간 초과",
            )));
        }
        if let Some(result) = outcome {
            if let Some(reply) = query.reply.take() {
                let _ = reply.send(result);
            }
        }
        if query.reply.is_none() {
            let query = udp_queries.swap_remove(index);
            sockets.remove(query.handle);
            ports.release(query.port);
        } else {
            index += 1;
        }
    }
}

fn pump_app_tx(sockets: &mut SocketSet<'static>, conns: &mut HashMap<u64, TcpConn>, now: Instant) {
    for conn in conns.values_mut() {
        if conn.reply.is_some() {
            continue;
        }
        let shared = &conn.shared;
        let mut st = shared.lock();
        if st.dropped && conn.drop_deadline.is_none() {
            conn.drop_deadline = Some(checked_deadline(now, DROP_GRACE));
        }
        let sock = sockets.get_mut::<tcp::Socket>(conn.handle);
        let mut moved = false;
        while sock.can_send() && !st.tx.is_empty() {
            let result = sock.send(|buf| {
                let (front, back) = st.tx.as_slices();
                let mut written = 0usize;
                let first = front.len().min(buf.len());
                if first > 0 {
                    buf[..first].copy_from_slice(&front[..first]);
                    written += first;
                }
                if written < buf.len() && !back.is_empty() {
                    let second = back.len().min(buf.len() - written);
                    buf[written..written + second].copy_from_slice(&back[..second]);
                    written += second;
                }
                (written, written)
            });
            match result {
                Ok(n) if n > 0 => {
                    st.tx.drain(..n);
                    moved = true;
                }
                _ => break,
            }
        }
        if moved {
            shared.condvar.notify_all();
        }
        if st.tx_closed && st.tx.is_empty() && sock.may_send() {
            sock.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 211, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 211, 0, 2);
    const PREFIX: u8 = 16;
    const ECHO_PORT: u16 = 8080;
    const SINK_PORT: u16 = 8081;
    const SOURCE_PORT: u16 = 8082;
    const UDP_PORT: u16 = 8053;
    const RST_PORT: u16 = 9;
    const LARGE_LEN: usize = 4 * 1024 * 1024;
    const CONCURRENT_CONNS: usize = 64;
    const SERVER_LISTENERS: usize = 72;
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    const IO_TIMEOUT: Duration = Duration::from_secs(30);

    #[derive(Clone, Copy, Debug)]
    enum ServerMode {
        Echo,
        Sink,
        Source,
    }

    struct MemoryTunnel {
        tx: Sender<Vec<u8>>,
        rx: Receiver<Vec<u8>>,
    }

    impl MemoryTunnel {
        fn pair() -> (Box<dyn PacketTunnel>, Box<dyn PacketTunnel>) {
            let (a_tx, b_rx) = mpsc::channel();
            let (b_tx, a_rx) = mpsc::channel();
            (
                Box::new(Self { tx: a_tx, rx: a_rx }),
                Box::new(Self { tx: b_tx, rx: b_rx }),
            )
        }
    }

    impl PacketTunnel for MemoryTunnel {
        fn send(&mut self, ip_packet: &[u8]) -> io::Result<()> {
            self.tx.send(ip_packet.to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "메모리 파이프 반대편이 닫혔습니다")
            })
        }

        fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
            if timeout.is_zero() {
                match self.rx.try_recv() {
                    Ok(packet) => Ok(Some(packet)),
                    Err(TryRecvError::Empty) => Ok(None),
                    Err(TryRecvError::Disconnected) => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "메모리 파이프 반대편이 닫혔습니다",
                    )),
                }
            } else {
                match self.rx.recv_timeout(timeout) {
                    Ok(packet) => Ok(Some(packet)),
                    Err(RecvTimeoutError::Timeout) => Ok(None),
                    Err(RecvTimeoutError::Disconnected) => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "메모리 파이프 반대편이 닫혔습니다",
                    )),
                }
            }
        }
    }

    /// 손실 파이프가 버린 패킷 수(양방향 합계). 실험 테스트가 재전송 횟수를 가늠할 때 쓴다.
    static DROPPED: AtomicU64 = AtomicU64::new(0);

    struct FaultyTunnel {
        inner: Box<dyn PacketTunnel>,
        drop_percent: u32,
        delay: Duration,
        rng: u64,
    }

    impl FaultyTunnel {
        fn wrap(inner: Box<dyn PacketTunnel>, drop_percent: u32, delay: Duration) -> Box<dyn PacketTunnel> {
            Box::new(Self {
                inner,
                drop_percent,
                delay,
                rng: 0x1234_5678_9abc_def1,
            })
        }

        fn next_rand(&mut self) -> u64 {
            self.rng = self
                .rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.rng >> 33
        }
    }

    impl PacketTunnel for FaultyTunnel {
        fn send(&mut self, ip_packet: &[u8]) -> io::Result<()> {
            if self.drop_percent > 0 && (self.next_rand() % 100) < self.drop_percent as u64 {
                DROPPED.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            if !self.delay.is_zero() {
                thread::sleep(self.delay);
            }
            self.inner.send(ip_packet)
        }

        fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
            self.inner.recv(timeout)
        }
    }

    struct TestServer {
        shutdown: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    struct ServerSlot {
        handle: SocketHandle,
        pending: VecDeque<u8>,
        count: u64,
        hash: u64,
        sent: u64,
        closing: bool,
    }

    impl ServerSlot {
        fn reset(&mut self) {
            self.pending.clear();
            self.count = 0;
            self.hash = fnv1a_init();
            self.sent = 0;
            self.closing = false;
        }
    }

    fn fnv1a_init() -> u64 {
        0xcbf2_9ce4_8422_2325
    }

    fn fnv1a_update(mut hash: u64, data: &[u8]) -> u64 {
        for &byte in data {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    fn pattern_byte(index: usize) -> u8 {
        let x = index as u64;
        ((x.wrapping_mul(131) ^ (x >> 5)) & 0xff) as u8
    }

    fn fill_pattern(offset: usize, buf: &mut [u8]) {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = pattern_byte(offset + i);
        }
    }

    fn pattern_hash(len: usize) -> u64 {
        let mut hash = fnv1a_init();
        let mut chunk = vec![0u8; 8192];
        let mut offset = 0usize;
        while offset < len {
            let n = (len - offset).min(chunk.len());
            fill_pattern(offset, &mut chunk[..n]);
            hash = fnv1a_update(hash, &chunk[..n]);
            offset += n;
        }
        hash
    }

    fn spawn_server(
        mode: ServerMode,
        tunnel: Box<dyn PacketTunnel>,
        mtu: usize,
        buffer_size: usize,
    ) -> TestServer {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let join = thread::Builder::new()
            .name("netstack-test-server".to_string())
            .spawn(move || run_server(mode, tunnel, mtu, buffer_size, flag))
            .expect("테스트 서버 스레드");
        TestServer {
            shutdown,
            join: Some(join),
        }
    }

    fn send_from_queue(sock: &mut tcp::Socket<'_>, queue: &mut VecDeque<u8>) -> bool {
        let mut moved = false;
        while sock.can_send() && !queue.is_empty() {
            let result = sock.send(|buf| {
                let (front, back) = queue.as_slices();
                let mut written = 0usize;
                let first = front.len().min(buf.len());
                if first > 0 {
                    buf[..first].copy_from_slice(&front[..first]);
                    written += first;
                }
                if written < buf.len() && !back.is_empty() {
                    let second = back.len().min(buf.len() - written);
                    buf[written..written + second].copy_from_slice(&back[..second]);
                    written += second;
                }
                (written, written)
            });
            match result {
                Ok(n) if n > 0 => {
                    queue.drain(..n);
                    moved = true;
                }
                _ => break,
            }
        }
        moved
    }

    fn recv_to_queue(sock: &mut tcp::Socket<'_>, queue: &mut VecDeque<u8>, limit: usize) {
        while sock.can_recv() && queue.len() < limit {
            let room = limit - queue.len();
            let result = sock.recv(|buf| {
                let n = buf.len().min(room);
                queue.extend(buf[..n].iter().copied());
                (n, n)
            });
            match result {
                Ok(n) if n > 0 => {}
                _ => break,
            }
        }
    }

    fn run_server(
        mode: ServerMode,
        tunnel: Box<dyn PacketTunnel>,
        mtu: usize,
        buffer_size: usize,
        shutdown: Arc<AtomicBool>,
    ) {
        let mut tunnel = tunnel;
        let stats = Arc::new(StatsState::new());
        let mut device = TunnelDevice::new(tunnel.as_mut(), mtu, Arc::clone(&stats));
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = 0x5eed_5eed_1234_5678;
        let mut iface = Interface::new(iface_config, &mut device, SmolInstant::ZERO);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(smoltcp_v4(SERVER_IP)),
                PREFIX,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(smoltcp_v4(SERVER_IP));

        let listen_port = match mode {
            ServerMode::Echo => ECHO_PORT,
            ServerMode::Sink => SINK_PORT,
            ServerMode::Source => SOURCE_PORT,
        };
        let mut sockets: SocketSet<'static> = SocketSet::new(vec![]);
        let mut slots: Vec<ServerSlot> = Vec::with_capacity(SERVER_LISTENERS);
        for _ in 0..SERVER_LISTENERS {
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; buffer_size]),
                tcp::SocketBuffer::new(vec![0u8; buffer_size]),
            );
            socket.set_nagle_enabled(false);
            apply_congestion_control(&mut socket, congestion_control_from_env());
            socket.listen(listen_port).expect("테스트 서버 listen");
            let handle = sockets.add(socket);
            slots.push(ServerSlot {
                handle,
                pending: VecDeque::new(),
                count: 0,
                hash: fnv1a_init(),
                sent: 0,
                closing: false,
            });
        }
        let udp_handle = {
            let rx = udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_PACKET_SLOTS],
                vec![0u8; UDP_BUFFER_SIZE],
            );
            let tx = udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_PACKET_SLOTS],
                vec![0u8; UDP_BUFFER_SIZE],
            );
            let mut socket = udp::Socket::new(rx, tx);
            socket.bind(UDP_PORT).expect("테스트 서버 UDP bind");
            sockets.add(socket)
        };

        let start = Instant::now();
        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            for slot in slots.iter_mut() {
                let sock = sockets.get_mut::<tcp::Socket>(slot.handle);
                let state = sock.state();
                if !sock.is_open() && !sock.is_listening() {
                    slot.reset();
                    let _ = sock.listen(listen_port);
                    continue;
                }
                if sock.is_listening() {
                    continue;
                }
                match mode {
                    ServerMode::Echo => {
                        recv_to_queue(sock, &mut slot.pending, buffer_size);
                        let _ = send_from_queue(sock, &mut slot.pending);
                        if !sock.may_recv() && slot.pending.is_empty() && sock.may_send() {
                            sock.close();
                        }
                    }
                    ServerMode::Sink => {
                        while sock.can_recv() {
                            let result = sock.recv(|buf| {
                                slot.count += buf.len() as u64;
                                slot.hash = fnv1a_update(slot.hash, buf);
                                (buf.len(), buf.len())
                            });
                            match result {
                                Ok(n) if n > 0 => {}
                                _ => break,
                            }
                        }
                        if state == tcp::State::CloseWait && !sock.may_recv() && !slot.closing {
                            slot.pending.extend(slot.count.to_le_bytes());
                            slot.pending.extend(slot.hash.to_le_bytes());
                            slot.closing = true;
                        }
                        let _ = send_from_queue(sock, &mut slot.pending);
                        if slot.closing && slot.pending.is_empty() && sock.may_send() {
                            sock.close();
                        }
                    }
                    ServerMode::Source => {
                        while sock.can_send() && slot.sent < LARGE_LEN as u64 {
                            let result = sock.send(|buf| {
                                let remaining = (LARGE_LEN as u64 - slot.sent) as usize;
                                let n = buf.len().min(remaining);
                                fill_pattern(slot.sent as usize, &mut buf[..n]);
                                slot.sent += n as u64;
                                (n, n)
                            });
                            match result {
                                Ok(n) if n > 0 => {}
                                _ => break,
                            }
                        }
                        if slot.sent >= LARGE_LEN as u64 && sock.may_send() {
                            sock.close();
                        }
                    }
                }
            }
            {
                let udp_sock = sockets.get_mut::<udp::Socket>(udp_handle);
                loop {
                    match udp_sock.recv() {
                        Ok((data, meta)) => {
                            let payload = data.to_vec();
                            let _ = udp_sock.send_slice(&payload, meta.endpoint);
                        }
                        Err(_) => break,
                    }
                }
            }
            let now = smoltcp_now(start);
            let wait = poll_wait(iface.poll_delay(now, &sockets));
            device.prepare_recv(wait);
            iface.poll(smoltcp_now(start), &mut device, &mut sockets);
            if device.take_error().is_some() {
                break;
            }
        }
    }

    fn addr(ip: Ipv4Addr, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(ip, port)
    }

    fn client_stack(tunnel: Box<dyn PacketTunnel>) -> NetStack {
        NetStack::new(tunnel, CLIENT_IP, PREFIX, DEFAULT_MTU).expect("클라이언트 NetStack")
    }

    fn wait_until(mut condition: impl FnMut() -> bool, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if condition() {
                return true;
            }
            if Instant::now() >= deadline {
                return condition();
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn upload_to_sink(stack: &NetStack, port: u16, total: usize, io_timeout: Duration) -> io::Result<()> {
        let mut stream = stack.connect(addr(SERVER_IP, port), CONNECT_TIMEOUT)?;
        stream.set_read_timeout(Some(io_timeout))?;
        let mut chunk = vec![0u8; 64 * 1024];
        let mut sent = 0usize;
        let mut expected_hash = fnv1a_init();
        while sent < total {
            let n = (total - sent).min(chunk.len());
            fill_pattern(sent, &mut chunk[..n]);
            expected_hash = fnv1a_update(expected_hash, &chunk[..n]);
            stream.write_all(&chunk[..n])?;
            sent += n;
        }
        stream.shutdown(Shutdown::Write)?;
        let mut reply = [0u8; 16];
        stream.read_exact(&mut reply)?;
        let got_len = u64::from_le_bytes(reply[0..8].try_into().unwrap());
        let got_hash = u64::from_le_bytes(reply[8..16].try_into().unwrap());
        assert_eq!(got_len, total as u64, "서버가 받은 바이트 수");
        assert_eq!(got_hash, expected_hash, "서버가 계산한 해시");
        Ok(())
    }

    fn download_from_source(stack: &NetStack, port: u16, total: usize) -> io::Result<()> {
        let mut stream = stack.connect(addr(SERVER_IP, port), CONNECT_TIMEOUT)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        let expected_hash = pattern_hash(total);
        let mut got_hash = fnv1a_init();
        let mut got = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            got += n;
            got_hash = fnv1a_update(got_hash, &buf[..n]);
        }
        assert_eq!(got, total, "서버에서 받은 바이트 수");
        assert_eq!(got_hash, expected_hash, "서버에서 받은 데이터 해시");
        Ok(())
    }

    #[test]
    fn types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        fn assert_send<T: Send>() {}
        assert_send_sync::<NetStack>();
        assert_send::<NetTcpStream>();
    }

    #[test]
    fn connect_and_echo() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Echo, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let mut stream = stack
            .connect(addr(SERVER_IP, ECHO_PORT), CONNECT_TIMEOUT)
            .expect("연결");
        stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        stream.write_all(b"hello netstack").unwrap();
        let mut buf = [0u8; 14];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello netstack");
        let stats = stack.stats();
        assert!(stats.open_sockets >= 1, "열린 소켓 수: {}", stats.open_sockets);
        assert!(stats.bytes_in > 0 && stats.bytes_out > 0);
        stream.shutdown(Shutdown::Write).unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    }

    #[test]
    fn try_clone_keeps_connection_until_last_handle_drops() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Echo, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let first = stack
            .connect(addr(SERVER_IP, ECHO_PORT), CONNECT_TIMEOUT)
            .expect("연결");
        first.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        let mut second = first.try_clone().expect("두 번째 핸들");
        drop(first);
        assert!(stack.stats().open_sockets >= 1, "첫 핸들이 버려져도 연결은 살아 있어야 한다");
        second.write_all(b"still open").unwrap();
        let mut buf = [0u8; 10];
        second.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"still open");
        drop(second);
        assert!(
            wait_until(|| stack.stats().open_sockets == 0, IO_TIMEOUT),
            "모든 핸들이 버려지면 소켓이 닫혀야 한다"
        );
    }

    #[test]
    fn large_transfer_integrity_4mib() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Sink, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        upload_to_sink(&stack, SINK_PORT, LARGE_LEN, IO_TIMEOUT).expect("4 MiB 업로드");
        assert!(wait_until(
            || stack.stats().open_sockets == 0,
            Duration::from_secs(3)
        ));
        drop(stack);

        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Source, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        download_from_source(&stack, SOURCE_PORT, LARGE_LEN).expect("4 MiB 다운로드");
        assert!(wait_until(
            || stack.stats().open_sockets == 0,
            Duration::from_secs(3)
        ));
    }

    #[test]
    fn concurrent_64_connections() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Echo, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = Arc::new(client_stack(client_tunnel));
        let mut streams = Vec::with_capacity(CONCURRENT_CONNS);
        for index in 0..CONCURRENT_CONNS {
            let stream = stack
                .connect(addr(SERVER_IP, ECHO_PORT), CONNECT_TIMEOUT)
                .unwrap_or_else(|e| panic!("연결 {index} 실패: {e}"));
            streams.push(stream);
        }
        assert!(
            wait_until(
                || stack.stats().open_sockets >= CONCURRENT_CONNS,
                Duration::from_secs(2)
            ),
            "열린 소켓 수 {}",
            stack.stats().open_sockets
        );
        let barrier = Arc::new(Barrier::new(CONCURRENT_CONNS));
        let handles: Vec<JoinHandle<()>> = streams
            .into_iter()
            .enumerate()
            .map(|(index, mut stream)| {
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
                    barrier.wait();
                    let message = format!("연결-{index:02}-데이터");
                    stream.write_all(message.as_bytes()).unwrap();
                    stream.shutdown(Shutdown::Write).unwrap();
                    let mut echoed = Vec::new();
                    stream.read_to_end(&mut echoed).unwrap();
                    assert_eq!(echoed, message.as_bytes());
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("클라이언트 스레드");
        }
        assert!(
            wait_until(|| stack.stats().open_sockets == 0, Duration::from_secs(3)),
            "닫힌 소켓 정리 실패: {:?}",
            stack.stats()
        );
    }

    #[test]
    fn rst_gives_connection_refused() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Echo, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let err = match stack.connect(addr(SERVER_IP, RST_PORT), CONNECT_TIMEOUT) {
            Ok(_) => panic!("RST를 받은 연결은 실패해야 한다"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{err}");
        assert!(wait_until(
            || stack.stats().open_sockets == 0,
            Duration::from_secs(2)
        ));
    }

    #[test]
    fn connect_timeout() {
        let (client_tunnel, _server_tunnel) = MemoryTunnel::pair();
        let stack = client_stack(client_tunnel);
        let started = Instant::now();
        let err = match stack.connect(addr(Ipv4Addr::new(10, 211, 0, 99), 80), Duration::from_millis(200)) {
            Ok(_) => panic!("응답 없는 대상은 시간 초과여야 한다"),
            Err(err) => err,
        };
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(elapsed >= Duration::from_millis(170), "너무 빨리 실패: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "너무 늦게 실패: {elapsed:?}");
        assert!(wait_until(
            || stack.stats().open_sockets == 0,
            Duration::from_secs(1)
        ));
    }

    #[test]
    fn read_timeout_returns_timed_out() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Echo, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let mut stream = stack
            .connect(addr(SERVER_IP, ECHO_PORT), CONNECT_TIMEOUT)
            .expect("연결");
        assert_eq!(
            stream.set_read_timeout(Some(Duration::ZERO)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        stream.set_read_timeout(Some(Duration::from_millis(120))).unwrap();
        assert_eq!(stream.read_timeout().unwrap(), Some(Duration::from_millis(120)));
        let mut buf = [0u8; 8];
        let started = Instant::now();
        let err = stream.read(&mut buf).expect_err("데이터가 없으면 시간 초과");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(started.elapsed() >= Duration::from_millis(100));
    }

    #[test]
    fn close_write_gives_eof() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Echo, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let mut stream = stack
            .connect(addr(SERVER_IP, ECHO_PORT), CONNECT_TIMEOUT)
            .expect("연결");
        stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        stream.write_all(b"close-eof-check").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).unwrap();
        assert_eq!(echoed, b"close-eof-check");
        let mut one = [0u8; 1];
        assert_eq!(stream.read(&mut one).unwrap(), 0);
        let err = stream.write(b"late").expect_err("shutdown 뒤 쓰기 실패");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "{err}");
    }

    #[test]
    fn udp_query_round_trip_and_timeout() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Echo, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let payload = b"\x12\x34dns-query-payload";
        let reply = stack
            .udp_query(addr(SERVER_IP, UDP_PORT), payload, Duration::from_secs(2))
            .expect("UDP 응답");
        assert_eq!(reply, payload);
        assert!(wait_until(
            || stack.stats().open_sockets == 0,
            Duration::from_secs(1)
        ));
        let err = stack
            .udp_query(addr(SERVER_IP, 8054), b"no-answer", Duration::from_millis(150))
            .expect_err("응답 없는 UDP는 시간 초과");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(wait_until(
            || stack.stats().open_sockets == 0,
            Duration::from_secs(1)
        ));
    }

    #[test]
    fn lossy_pipe_512kib_integrity() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let client_tunnel = FaultyTunnel::wrap(client_tunnel, 5, Duration::ZERO);
        let server_tunnel = FaultyTunnel::wrap(server_tunnel, 5, Duration::ZERO);
        let _server = spawn_server(ServerMode::Sink, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let started = Instant::now();
        upload_to_sink(&stack, SINK_PORT, 512 * 1024, IO_TIMEOUT).expect("손실 파이프 512 KiB 업로드");
        eprintln!("5% 손실 파이프 512 KiB 업로드 완료: {:.2?}", started.elapsed());
    }

    /// 5% 양방향 손실에서 4 MiB 업로드는 재전송 때문에 약 200초 걸린다(실측 204초).
    /// 기본 실행에서 빼고 `cargo test lossy_pipe_4mib -- --ignored`로 따로 돌린다.
    #[test]
    #[ignore = "5% 손실 4 MiB는 약 200초 걸리는 수동 실행 테스트"]
    fn lossy_pipe_4mib_integrity() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let client_tunnel = FaultyTunnel::wrap(client_tunnel, 5, Duration::ZERO);
        let server_tunnel = FaultyTunnel::wrap(server_tunnel, 5, Duration::ZERO);
        let _server = spawn_server(ServerMode::Sink, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let started = Instant::now();
        upload_to_sink(&stack, SINK_PORT, LARGE_LEN, Duration::from_secs(600)).expect("손실 파이프 4 MiB 업로드");
        eprintln!("5% 손실 파이프 4 MiB 업로드 완료: {:.2?}", started.elapsed());
    }

    #[test]
    fn delayed_pipe_integrity() {
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let client_tunnel = FaultyTunnel::wrap(client_tunnel, 0, Duration::from_millis(1));
        let server_tunnel = FaultyTunnel::wrap(server_tunnel, 0, Duration::from_millis(1));
        let _server = spawn_server(ServerMode::Sink, server_tunnel, DEFAULT_MTU, 64 * 1024);
        let stack = NetStack::with_config(
            client_tunnel,
            NetStackConfig::new(CLIENT_IP, PREFIX).with_buffer_size(64 * 1024),
        )
        .expect("지연 파이프 스택");
        upload_to_sink(&stack, SINK_PORT, 64 * 1024, IO_TIMEOUT).expect("지연 파이프 64 KiB 업로드");
    }

    #[test]
    #[ignore = "처리량 측정용 수동 실행 테스트"]
    fn throughput_memory_pipe() {
        const TOTAL: usize = 8 * 1024 * 1024;
        let (client_tunnel, server_tunnel) = MemoryTunnel::pair();
        let _server = spawn_server(ServerMode::Sink, server_tunnel, DEFAULT_MTU, DEFAULT_BUFFER_SIZE);
        let stack = client_stack(client_tunnel);
        let mut stream = stack
            .connect(addr(SERVER_IP, SINK_PORT), CONNECT_TIMEOUT)
            .expect("연결");
        stream.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut sent = 0usize;
        let mut expected_hash = fnv1a_init();
        let started = Instant::now();
        while sent < TOTAL {
            let n = (TOTAL - sent).min(chunk.len());
            fill_pattern(sent, &mut chunk[..n]);
            expected_hash = fnv1a_update(expected_hash, &chunk[..n]);
            stream.write_all(&chunk[..n]).unwrap();
            sent += n;
        }
        stream.shutdown(Shutdown::Write).unwrap();
        let mut reply = [0u8; 16];
        stream.read_exact(&mut reply).unwrap();
        let elapsed = started.elapsed();
        let got_len = u64::from_le_bytes(reply[0..8].try_into().unwrap());
        let got_hash = u64::from_le_bytes(reply[8..16].try_into().unwrap());
        assert_eq!(got_len, TOTAL as u64);
        assert_eq!(got_hash, expected_hash);
        let mib_per_sec = (TOTAL as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
        let mb_per_sec = (TOTAL as f64 / 1_000_000.0) / elapsed.as_secs_f64();
        eprintln!(
            "NETSTACK_THROUGHPUT: {:.2} MiB/s ({:.2} MB/s), {} bytes in {:.3} s, MTU {}, buffer {} KiB",
            mib_per_sec,
            mb_per_sec,
            TOTAL,
            elapsed.as_secs_f64(),
            DEFAULT_MTU,
            DEFAULT_BUFFER_SIZE / 1024
        );
    }

    /// 한 방향 지연을 흉내 낸다. 보내는 쪽이 도착 시각(ns, 프로세스 기준)을 패킷 앞 8바이트에 적고,
    /// 받는 쪽은 그 시각이 되기 전까지 패킷을 붙잡아 둔다. 양쪽에 씌우면 RTT는 2 × delay다.
    struct LatencyTunnel {
        inner: Box<dyn PacketTunnel>,
        delay: Duration,
        held: VecDeque<(u64, Vec<u8>)>,
    }

    impl LatencyTunnel {
        fn wrap(inner: Box<dyn PacketTunnel>, delay: Duration) -> Box<dyn PacketTunnel> {
            Box::new(Self {
                inner,
                delay,
                held: VecDeque::new(),
            })
        }
    }

    fn epoch_nanos() -> u64 {
        static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }

    impl PacketTunnel for LatencyTunnel {
        fn send(&mut self, ip_packet: &[u8]) -> io::Result<()> {
            let due = epoch_nanos() + self.delay.as_nanos() as u64;
            let mut framed = Vec::with_capacity(8 + ip_packet.len());
            framed.extend_from_slice(&due.to_le_bytes());
            framed.extend_from_slice(ip_packet);
            self.inner.send(&framed)
        }

        fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
            let deadline = Instant::now() + timeout;
            loop {
                let now = epoch_nanos();
                if let Some((due, _)) = self.held.front() {
                    if *due <= now {
                        return Ok(self.held.pop_front().map(|(_, packet)| packet));
                    }
                }
                let mut wait = deadline.saturating_duration_since(Instant::now());
                if let Some((due, _)) = self.held.front() {
                    wait = wait.min(Duration::from_nanos(due.saturating_sub(now)));
                }
                if let Some(framed) = self.inner.recv(wait)? {
                    let due = u64::from_le_bytes(framed[..8].try_into().expect("8바이트 머리"));
                    self.held.push_back((due, framed[8..].to_vec()));
                }
                if Instant::now() >= deadline
                    && self.held.front().map_or(true, |(due, _)| *due > epoch_nanos())
                {
                    return Ok(None);
                }
            }
        }
    }

    /// `recv`가 요청한 timeout보다 최소 `min_wait`만큼 기다리는 터널. ovpn 세션이 TCP 읽기 20ms 제한 때문에
    /// 짧은 timeout을 무시하는 동작을 흉내 낸다(실험용).
    struct MinWaitTunnel {
        inner: Box<dyn PacketTunnel>,
        min_wait: Duration,
    }

    impl PacketTunnel for MinWaitTunnel {
        fn send(&mut self, ip_packet: &[u8]) -> io::Result<()> {
            self.inner.send(ip_packet)
        }

        fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
            self.inner.recv(timeout.max(self.min_wait))
        }
    }

    fn env_usize(name: &str, default: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// `SNI_NS_CC`를 읽는다. 값이 잘못되면 실험을 위해 바로 실패한다.
    fn experiment_congestion_control() -> CongestionControl {
        match std::env::var("SNI_NS_CC").ok() {
            None => DEFAULT_CONGESTION_CONTROL,
            Some(value) if value.is_empty() => DEFAULT_CONGESTION_CONTROL,
            Some(value) => parse_congestion_control(&value)
                .unwrap_or_else(|| panic!("SNI_NS_CC 값을 알 수 없습니다: {value} (none|reno|cubic)")),
        }
    }

    fn congestion_control_name(cc: CongestionControl) -> &'static str {
        match cc {
            CongestionControl::None => "none",
            CongestionControl::Reno => "reno",
            CongestionControl::Cubic => "cubic",
        }
    }

    /// 조건을 환경 변수로 받는 수동 전송 실험. 한 줄 결과(`NETSTACK_EXP`)를 낸다.
    /// `SNI_NS_TOTAL`(바이트), `SNI_NS_DROP`(%, 양방향), `SNI_NS_DELAY_MS`(한 방향 ms), `SNI_NS_BUF`(소켓 버퍼 바이트),
    /// `SNI_NS_DIR`(up|down), `SNI_NS_CC`(none|reno|cubic). 300초를 넘으면 timeout=1로 끝난다.
    /// 예: `SNI_NS_CC=reno SNI_NS_DROP=5 SNI_NS_DELAY_MS=50 cargo test netstack_experiment -- --ignored --nocapture`
    #[test]
    #[ignore = "수동 실험: 환경 변수로 손실·지연·버퍼·혼잡 제어를 바꿔 전송 시간을 잰다"]
    fn netstack_experiment() {
        const LIMIT: Duration = Duration::from_secs(300);
        let total = env_usize("SNI_NS_TOTAL", 4 * 1024 * 1024);
        let drop_percent = env_usize("SNI_NS_DROP", 0) as u32;
        let delay = Duration::from_millis(env_usize("SNI_NS_DELAY_MS", 0) as u64);
        let buffer = env_usize("SNI_NS_BUF", DEFAULT_BUFFER_SIZE);
        let download = std::env::var("SNI_NS_DIR").map_or(false, |v| v == "down");
        let cc = experiment_congestion_control();
        let cc_name = congestion_control_name(cc);

        let (client_raw, server_raw) = MemoryTunnel::pair();
        let min_wait = Duration::from_millis(env_usize("SNI_NS_MINWAIT_MS", 0) as u64);
        let client_inner = LatencyTunnel::wrap(client_raw, delay);
        let client_inner: Box<dyn PacketTunnel> = Box::new(MinWaitTunnel { inner: client_inner, min_wait });
        let client_tunnel = FaultyTunnel::wrap(client_inner, drop_percent, Duration::ZERO);
        let server_tunnel = FaultyTunnel::wrap(LatencyTunnel::wrap(server_raw, delay), drop_percent, Duration::ZERO);
        DROPPED.store(0, Ordering::Relaxed);
        let mode = if download { ServerMode::Source } else { ServerMode::Sink };
        let server = spawn_server(mode, server_tunnel, DEFAULT_MTU, buffer);
        let stack = NetStack::with_config(
            client_tunnel,
            NetStackConfig::new(CLIENT_IP, PREFIX)
                .with_buffer_size(buffer)
                .with_congestion_control(cc),
        )
        .expect("클라이언트 NetStack");

        let (done_tx, done_rx) = mpsc::channel::<Result<String, String>>();
        let worker = thread::Builder::new()
            .name("netstack-exp".to_string())
            .spawn(move || {
                let _server = server;
                let result = if download {
                    experiment_download_line(&stack, cc_name, buffer, drop_percent, delay)
                } else {
                    experiment_upload_line(&stack, cc_name, total, buffer, drop_percent, delay)
                };
                let _ = done_tx.send(result);
            })
            .expect("실험 스레드");
        match done_rx.recv_timeout(LIMIT) {
            Ok(Ok(line)) => eprintln!("{line}"),
            Ok(Err(e)) => panic!("{e}"),
            Err(RecvTimeoutError::Timeout) => eprintln!(
                "NETSTACK_EXP cc={cc_name} dir={} total={total}B drop={drop_percent}% rtt={}ms buf={}KiB secs={:.2} mib_s=0.00 dropped_pkts={} timeout=1",
                if download { "down" } else { "up" },
                delay.as_millis() * 2,
                buffer / 1024,
                LIMIT.as_secs_f64(),
                DROPPED.load(Ordering::Relaxed),
            ),
            Err(RecvTimeoutError::Disconnected) => panic!("실험 스레드가 결과 없이 끝났습니다"),
        }
        // 타임아웃이면 실험 스레드는 프로세스 종료와 함께 사라진다.
        drop(worker);
    }

    /// `netstack_experiment`의 업로드 방향. 클라이언트(수신 창 1 MiB)가 `total`을 보내고 해시를 확인한다.
    fn experiment_upload_line(
        stack: &NetStack,
        cc_name: &str,
        total: usize,
        buffer: usize,
        drop_percent: u32,
        delay: Duration,
    ) -> Result<String, String> {
        let mut stream = stack
            .connect(addr(SERVER_IP, SINK_PORT), CONNECT_TIMEOUT)
            .map_err(|e| format!("연결 실패: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(900))).unwrap();

        let mut chunk = vec![0u8; 64 * 1024];
        let mut sent = 0usize;
        let mut expected_hash = fnv1a_init();
        let mut stalls = 0u32;
        let mut stall_total = Duration::ZERO;
        let mut stall_max = Duration::ZERO;
        let started = Instant::now();
        while sent < total {
            let n = (total - sent).min(chunk.len());
            fill_pattern(sent, &mut chunk[..n]);
            expected_hash = fnv1a_update(expected_hash, &chunk[..n]);
            let write_started = Instant::now();
            stream.write_all(&chunk[..n]).map_err(|e| format!("업로드 실패: {e}"))?;
            let blocked = write_started.elapsed();
            if blocked >= Duration::from_millis(20) {
                stalls += 1;
                stall_total += blocked;
                stall_max = stall_max.max(blocked);
            }
            sent += n;
        }
        stream.shutdown(Shutdown::Write).unwrap();
        let mut reply = [0u8; 16];
        stream.read_exact(&mut reply).map_err(|e| format!("응답 읽기 실패: {e}"))?;
        let elapsed = started.elapsed();
        let got_len = u64::from_le_bytes(reply[0..8].try_into().unwrap());
        let got_hash = u64::from_le_bytes(reply[8..16].try_into().unwrap());
        if got_len != total as u64 || got_hash != expected_hash {
            return Err(format!("해시 불일치: len={got_len} hash={got_hash:016x}"));
        }
        let secs = elapsed.as_secs_f64();
        Ok(format!(
            "NETSTACK_EXP cc={cc_name} dir=up total={total}B drop={drop_percent}% rtt={}ms buf={}KiB secs={:.2} mib_s={:.2} dropped_pkts={} client_out={}B write_stalls={} stall_total={:.2}s stall_max={:.0}ms",
            delay.as_millis() * 2,
            buffer / 1024,
            secs,
            (total as f64 / (1024.0 * 1024.0)) / secs,
            DROPPED.load(Ordering::Relaxed),
            stack.stats().bytes_out,
            stalls,
            stall_total.as_secs_f64(),
            stall_max.as_millis(),
        ))
    }

    /// `netstack_experiment`의 다운로드 방향. 서버(Source 모드)가 `LARGE_LEN`을 보내고 읽기 정지 시간을 잰다.
    fn experiment_download_line(
        stack: &NetStack,
        cc_name: &str,
        buffer: usize,
        drop_percent: u32,
        delay: Duration,
    ) -> Result<String, String> {
        let mut stream = stack
            .connect(addr(SERVER_IP, SOURCE_PORT), CONNECT_TIMEOUT)
            .map_err(|e| format!("연결 실패: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(900))).unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        let mut hash = fnv1a_init();
        let mut stalls = 0u32;
        let mut stall_total = Duration::ZERO;
        let mut stall_max = Duration::ZERO;
        let started = Instant::now();
        loop {
            let read_started = Instant::now();
            let n = stream.read(&mut buf).map_err(|e| format!("다운로드 실패: {e}"))?;
            let blocked = read_started.elapsed();
            if blocked >= Duration::from_millis(20) {
                stalls += 1;
                stall_total += blocked;
                stall_max = stall_max.max(blocked);
            }
            if n == 0 {
                break;
            }
            hash = fnv1a_update(hash, &buf[..n]);
            got += n;
        }
        let secs = started.elapsed().as_secs_f64();
        if got != LARGE_LEN || hash != pattern_hash(LARGE_LEN) {
            return Err(format!("다운로드 불일치: got={got} hash={hash:016x}"));
        }
        Ok(format!(
            "NETSTACK_EXP cc={cc_name} dir=down total={got}B drop={drop_percent}% rtt={}ms buf={}KiB secs={:.2} mib_s={:.2} dropped_pkts={} client_out={}B read_stalls={} stall_total={:.2}s stall_max={:.0}ms",
            delay.as_millis() * 2,
            buffer / 1024,
            secs,
            (got as f64 / (1024.0 * 1024.0)) / secs,
            DROPPED.load(Ordering::Relaxed),
            stack.stats().bytes_out,
            stalls,
            stall_total.as_secs_f64(),
            stall_max.as_millis(),
        ))
    }
}
