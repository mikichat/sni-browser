//! OpenVPN TCP·UDP 세션: 하드 리셋, TLS 핸드셰이크, key-method 2, PUSH_REQUEST/PUSH_REPLY 파싱, 데이터 채널 송수신과 keepalive를 조립한다.

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::data::{DataChannel, PING_STRING};
use super::keys::{self, ClientKeySource, ServerKeyMethod2};
use super::packet::{
    decode_control, decode_data, encode_control, encode_data, is_control_opcode, is_data_opcode, opcode_of, ControlPacket,
    MAX_ACKS_DEDICATED, MAX_ACKS_PIGGYBACK, P_ACK_V1, P_CONTROL_HARD_RESET_CLIENT_V2, P_CONTROL_HARD_RESET_SERVER_V2,
    P_CONTROL_SOFT_RESET_V1, P_CONTROL_V1,
};
use super::reliable::Reliable;
use super::tls::TlsChannel;
use super::transport::{is_timeout, Transport, TransportKind};

/// 읽기 한 번에 기다리는 최대 시간. 제어 채널 ACK와 재전송 타이머를 이 주기로 처리한다.
const POLL_INTERVAL: Duration = Duration::from_millis(20);
/// P_CONTROL_V1 패킷 하나에 싣는 TLS 바이트 상한. SoftEther 제어 패킷 데이터 상한 1200과 UDP 제어 패킷 상한 1250보다 여유를 둔다.
pub const MAX_CONTROL_PAYLOAD: usize = 1000;
/// 터널 IP MTU 권장값. 1400바이트 IP 패킷도 데이터 채널 헤더(최대 약 57바이트)와 UDP/IP 헤더 28바이트를 더해
/// 1500바이트를 넘지 않아 UDP 데이터그램이 IP 단편화되지 않는다.
pub const RECOMMENDED_MTU: usize = 1400;
/// PUSH_REQUEST를 다시 보내는 간격.
pub const PUSH_REQUEST_INTERVAL: Duration = Duration::from_secs(1);

/// VPN Gate 서버 설정에서 뽑은 연결 정보. 다른 모듈에 의존하지 않고 이 모듈 안에서 정의한다.
#[derive(Debug, Clone)]
pub struct OvpnLink {
    /// 접속할 서버 주소(TCP 또는 UDP).
    pub remote: SocketAddr,
    /// 인라인 `<ca>` PEM. 서버 인증서 체인 검증에 쓴다.
    pub ca_pem: String,
    /// 인라인 `<cert>` PEM. TLS 클라이언트 인증서로 제출한다.
    pub cert_pem: String,
    /// 인라인 `<key>` PEM. PKCS#1(RSA PRIVATE KEY) 등을 받는다.
    pub key_pem: String,
    /// 데이터 채널 암호. 지금은 AES-128-CBC만 지원한다.
    pub cipher: String,
    /// 데이터 채널 HMAC. 지금은 SHA1만 지원한다.
    pub auth: String,
}

impl OvpnLink {
    /// VPN Gate 기본값(AES-128-CBC, SHA1)으로 빈 인증서 자리를 채운 연결 정보를 만든다.
    pub fn new(remote: SocketAddr) -> Self {
        Self {
            remote,
            ca_pem: String::new(),
            cert_pem: String::new(),
            key_pem: String::new(),
            cipher: "AES-128-CBC".to_string(),
            auth: "SHA1".to_string(),
        }
    }
}

/// 서버 PUSH_REPLY에서 뽑은 터널 설정.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PushReply {
    /// 서버가 보낸 옵션을 다시 합친 원문(`PUSH_REPLY,...`).
    pub raw: String,
    /// `ifconfig <ip> <mask|remote>`. topology subnet이면 두 번째 값이 서브넷 마스크다.
    pub ifconfig: Option<(String, String)>,
    /// `ifconfig-ipv6 <local> <remote-prefix>`.
    pub ifconfig_ipv6: Option<(String, String)>,
    pub topology: Option<String>,
    pub route_gateway: Option<String>,
    /// `dhcp-option DNS <addr>`로 받은 DNS 서버 목록.
    pub dns: Vec<String>,
    /// `dhcp-option DOMAIN <name>`.
    pub domain: Option<String>,
    /// `ping <초>`.
    pub ping: Option<u32>,
    /// `ping-restart <초>`.
    pub ping_restart: Option<u32>,
    pub cipher: Option<String>,
    pub peer_id: Option<u32>,
    /// `comp-lzo`/`compress`가 압축을 켠 경우 그 토큰. 켜져 있으면 이 클라이언트는 데이터를 풀 수 없다.
    pub compression: Option<String>,
    /// `redirect-gateway` 인자(예: `def1`).
    pub redirect_gateway: Option<String>,
    /// `route <net> <mask> [gateway]`.
    pub routes: Vec<(String, String, Option<String>)>,
    /// 위에서 다루지 않은 나머지 옵션 토큰.
    pub other: Vec<String>,
}

impl PushReply {
    /// 터널 안 IPv4 주소.
    pub fn tunnel_ip(&self) -> Option<&str> {
        self.ifconfig.as_ref().map(|(ip, _)| ip.as_str())
    }

    /// ifconfig의 두 번째 값(서브넷 마스크 또는 net30 원격 주소).
    pub fn tunnel_mask(&self) -> Option<&str> {
        self.ifconfig.as_ref().map(|(_, mask)| mask.as_str())
    }

    /// PUSH_REPLY로 받은 DNS 서버 목록.
    pub fn dns_servers(&self) -> &[String] {
        &self.dns
    }
}

/// OpenVPN 세션 하나(TCP 또는 UDP).
pub struct Session {
    transport: Transport,
    tls: TlsChannel,
    reliable: Reliable,
    client_sid: [u8; 8],
    server_sid: Option<[u8; 8]>,
    key_source: Option<ClientKeySource>,
    key_method_sent: bool,
    server_key: Option<ServerKeyMethod2>,
    keys: Option<DataChannel>,
    cipher: String,
    auth: String,
    tls_plain: Vec<u8>,
    tls_dirty: bool,
    ip_queue: VecDeque<Vec<u8>>,
    push_options: Vec<String>,
    push_expected_more: bool,
    push_reply: Option<PushReply>,
    last_push_request: Option<Instant>,
    ping_interval: Option<Duration>,
    ping_restart: Option<Duration>,
    last_send: Instant,
    last_recv: Instant,
    data_decrypt_errors: u64,
    last_data_error: Option<String>,
    /// 보낸 제어 패킷 수(재전송 포함).
    control_tx: u64,
    /// 받은 제어 패킷 수(중복 포함).
    control_rx: u64,
    stage: &'static str,
    last_error: Option<String>,
}

impl Session {
    /// UDP(`proto udp`) 서버에 하드 리셋 → TLS → key-method 2 → PUSH_REPLY까지 마친다. 이후 `send_ip`·`recv_ip`는 TCP와 같다.
    /// `cfg.remote`로 `0.0.0.0:0` 소켓을 연결해 사용하며, timeout은 하드 리셋부터 PUSH_REPLY까지 전체 제한 시간이다.
    pub fn connect_udp(cfg: &OvpnLink, timeout: Duration) -> Result<Session, String> {
        validate_crypto(cfg)?;
        let transport = Transport::connect_udp(cfg.remote)?;
        Self::connect_transport(cfg, transport, timeout)
    }

    /// 이미 TCP로 연결된 소켓 위에서 하드 리셋 → TLS 핸드셰이크 → key-method 2 → PUSH_REQUEST/PUSH_REPLY까지 마친다.
    /// timeout은 이 전체 과정의 제한 시간이다.
    pub fn connect(cfg: &OvpnLink, tcp: TcpStream, timeout: Duration) -> Result<Session, String> {
        validate_crypto(cfg)?;
        if let Err(e) = tcp.set_nodelay(true) {
            return Err(format!("TCP_NODELAY 설정 실패: {e}"));
        }
        let transport = Transport::from_tcp(tcp);
        Self::connect_transport(cfg, transport, timeout)
    }

    /// 전송 계층(TCP 또는 UDP) 위에서 핸드셰이크와 PUSH_REPLY까지 진행한다.
    fn connect_transport(cfg: &OvpnLink, transport: Transport, timeout: Duration) -> Result<Session, String> {
        let start = Instant::now();
        let deadline = start + timeout;
        let client_sid = keys::random_session_id()?;
        let key_source = ClientKeySource::generate()?;
        let tls = TlsChannel::new(&cfg.ca_pem, &cfg.cert_pem, &cfg.key_pem)?;

        let mut s = Session {
            transport,
            tls,
            reliable: Reliable::new(),
            client_sid,
            server_sid: None,
            key_source: Some(key_source),
            key_method_sent: false,
            server_key: None,
            keys: None,
            cipher: cfg.cipher.clone(),
            auth: cfg.auth.clone(),
            tls_plain: Vec::new(),
            tls_dirty: false,
            ip_queue: VecDeque::new(),
            push_options: Vec::new(),
            push_expected_more: false,
            push_reply: None,
            last_push_request: None,
            ping_interval: None,
            ping_restart: None,
            last_send: start,
            last_recv: start,
            data_decrypt_errors: 0,
            last_data_error: None,
            control_tx: 0,
            control_rx: 0,
            stage: "hard-reset",
            last_error: None,
        };

        // 1. P_CONTROL_HARD_RESET_CLIENT_V2(packet-id 0)를 보내고 서버의 HARD_RESET_SERVER_V2를 기다린다.
        let now = Instant::now();
        s.reliable.queue_send(P_CONTROL_HARD_RESET_CLIENT_V2, Vec::new(), now);
        s.tick(now)?;
        loop {
            let now = Instant::now();
            s.pump(now, POLL_INTERVAL)?;
            if s.server_sid.is_some() {
                break;
            }
            if now >= deadline {
                let msg = format!(
                    "서버 HARD_RESET 응답이 없습니다({timeout:?} 초과, 제어 송신 {}회, 수신 {}회)",
                    s.control_tx, s.control_rx
                );
                return Err(s.error(msg));
            }
        }

        // 2. 서버 세션 ID를 알았으니 TLS ClientHello부터 핸드셰이크를 진행한다.
        s.stage = "tls";
        loop {
            let now = Instant::now();
            s.pump(now, POLL_INTERVAL)?;
            if !s.tls.is_handshaking() && s.key_method_sent {
                break;
            }
            if now >= deadline {
                let msg = format!(
                    "TLS 핸드셰이크가 끝나지 않았습니다({timeout:?} 초과, 제어 송신 {}회, 수신 {}회)",
                    s.control_tx, s.control_rx
                );
                return Err(s.error(msg));
            }
        }

        // 3. key-method 2 교환과 PUSH_REQUEST → PUSH_REPLY를 기다린다.
        loop {
            let now = Instant::now();
            s.pump(now, POLL_INTERVAL)?;
            if s.push_reply.is_some() {
                break;
            }
            if now >= deadline {
                let msg = format!(
                    "PUSH_REPLY를 받지 못했습니다({timeout:?} 초과, 키 준비={}, 제어 송신 {}회, 수신 {}회)",
                    s.keys.is_some(),
                    s.control_tx,
                    s.control_rx
                );
                return Err(s.error(msg));
            }
        }
        s.stage = "data";
        Ok(s)
    }

    /// 지금 단계 이름. 오류 보고용이다.
    pub fn stage(&self) -> &'static str {
        self.stage
    }

    /// 마지막 오류. 연결이 끊긴 뒤 recv_ip가 None을 돌려준 이유를 알려준다.
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// 클라이언트 제어 채널 세션 ID.
    pub fn client_sid(&self) -> [u8; 8] {
        self.client_sid
    }

    /// 서버 제어 채널 세션 ID. 핸드셰이크 전에는 None.
    pub fn server_sid(&self) -> Option<[u8; 8]> {
        self.server_sid
    }

    /// 서버가 보낸 key-method 2 정보(options·peer-info 등).
    pub fn server_key(&self) -> Option<&ServerKeyMethod2> {
        self.server_key.as_ref()
    }

    /// PUSH_REPLY 파싱 결과.
    pub fn push_reply(&self) -> Option<&PushReply> {
        self.push_reply.as_ref()
    }

    /// 데이터 패킷 복호화 실패(HMAC 불일치·재생 등) 횟수.
    pub fn data_decrypt_errors(&self) -> u64 {
        self.data_decrypt_errors
    }

    /// 마지막 데이터 패킷 복호화 실패 사유.
    pub fn last_data_error(&self) -> Option<&str> {
        self.last_data_error.as_deref()
    }

    /// 지금까지 보낸 제어 패킷 수(재전송 포함).
    pub fn control_packets_sent(&self) -> u64 {
        self.control_tx
    }

    /// 지금까지 받은 제어 패킷 수(중복 포함).
    pub fn control_packets_recv(&self) -> u64 {
        self.control_rx
    }

    /// 서버 주소.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.transport.peer_addr().ok()
    }

    /// 이 터널에 권장하는 IP MTU. UDP 데이터그램이 IP 단편화되지 않도록 1400 이하로 둔다.
    pub fn recommended_mtu(&self) -> usize {
        RECOMMENDED_MTU
    }

    /// IPv4/IPv6 패킷 하나를 데이터 채널로 암호화해 보낸다.
    pub fn send_ip(&mut self, pkt: &[u8]) -> Result<(), String> {
        match pkt.first().map(|b| b >> 4) {
            Some(4) | Some(6) => {}
            _ => return Err(self.error(format!("IP 패킷이 아닙니다({}바이트)", pkt.len()))),
        }
        let now = Instant::now();
        self.send_data_payload(pkt, now)
    }

    /// timeout 동안 데이터 채널로 들어온 IP 패킷을 하나 돌려준다. ping 매직 패킷은 걸러낸다.
    /// 시간이 다 되거나 연결이 끊기면 None. 연결이 끊긴 이유는 last_error에 남는다.
    pub fn recv_ip(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        if let Some(pkt) = self.ip_queue.pop_front() {
            return Some(pkt);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            // 남은 시간만큼만 TCP를 기다린다. 고정 20ms 대기는 짧은 timeout과 0을 어긴다.
            let wait = deadline.saturating_duration_since(now).min(POLL_INTERVAL);
            if self.pump(now, wait).is_err() {
                return None;
            }
            if let Some(pkt) = self.ip_queue.pop_front() {
                return Some(pkt);
            }
            let now = Instant::now();
            if let Some(limit) = self.ping_restart {
                if now.duration_since(self.last_recv) >= limit {
                    let msg = format!("ping-restart({}초) 동안 서버 응답이 없습니다", limit.as_secs());
                    let _ = self.error(msg);
                    return None;
                }
            }
            if now >= deadline {
                return None;
            }
        }
    }

    /// 오류 문자열을 단계 이름과 함께 만들고 last_error에도 남긴다.
    fn error(&mut self, msg: impl Into<String>) -> String {
        let text = format!("{} 단계: {}", self.stage, msg.into());
        self.last_error = Some(text.clone());
        text
    }

    /// 도착한 패킷(완전한 TCP 프레임 또는 UDP 데이터그램)을 모두 처리하고, TLS 출력·제어 재전송·keepalive를 진행한다.
    /// 읽기는 `wait`만큼만 기다린다(0이면 기다리지 않는다).
    fn pump(&mut self, now: Instant, wait: Duration) -> Result<(), String> {
        match self.transport.read_packets(wait) {
            Ok(packets) => {
                for body in packets {
                    self.process_packet(body, now)?;
                }
            }
            Err(e) if is_timeout(&e) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(self.error(e.to_string())),
            Err(e) => return Err(self.error(format!("{} 읽기 오류: {e}", self.transport.label()))),
        }
        let now = Instant::now();
        if self.server_sid.is_some() {
            self.flush_tls(now)?;
        }
        self.tick(now)
    }

    /// 패킷 본문 하나(TCP 길이 필드·UDP 데이터그램 경계를 뺀 것)를 제어 패킷·데이터 패킷으로 나눠 처리한다.
    fn process_packet(&mut self, body: Vec<u8>, now: Instant) -> Result<(), String> {
        let Some(&first) = body.first() else {
            return Ok(());
        };
        let opcode = opcode_of(first);
        if is_control_opcode(opcode) {
            let pkt = match decode_control(&body) {
                Ok(p) => p,
                Err(e) => return Err(self.error(format!("제어 패킷 디코드 실패: {e}"))),
            };
            self.handle_control(pkt, now)?;
        } else if is_data_opcode(opcode) {
            if self.keys.is_none() {
                return Ok(());
            }
            let dp = match decode_data(&body) {
                Ok(p) => p,
                Err(e) => {
                    self.data_decrypt_errors += 1;
                    self.last_data_error = Some(e);
                    return Ok(());
                }
            };
            let result = self.keys.as_mut().map(|dc| dc.decrypt(&dp));
            match result {
                Some(Ok(payload)) => {
                    self.last_recv = now;
                    if payload.as_slice() != PING_STRING {
                        self.ip_queue.push_back(payload);
                    }
                }
                Some(Err(e)) => {
                    self.data_decrypt_errors += 1;
                    self.last_data_error = Some(e);
                }
                None => {}
            }
        }
        Ok(())
    }

    /// 제어 패킷 하나를 처리한다: 세션 ID 확인 → ACK 적용 → 신뢰 계층 수신 → TLS 입력.
    fn handle_control(&mut self, pkt: ControlPacket, now: Instant) -> Result<(), String> {
        // 서버가 되돌려 보낸 우리 세션 ID 패킷은 무시한다.
        if pkt.session_id == self.client_sid {
            return Ok(());
        }
        match self.server_sid {
            None => {
                if matches!(pkt.opcode, P_CONTROL_HARD_RESET_SERVER_V2 | P_CONTROL_V1 | P_ACK_V1) {
                    self.server_sid = Some(pkt.session_id);
                } else {
                    return Ok(());
                }
            }
            Some(sid) => {
                if pkt.session_id != sid {
                    return Ok(());
                }
            }
        }
        self.last_recv = now;
        self.control_rx += 1;
        if !pkt.acks.is_empty() && pkt.ack_session_id == Some(self.client_sid) {
            self.reliable.handle_ack(&pkt.acks);
        }
        if pkt.opcode == P_ACK_V1 {
            return Ok(());
        }
        let Some(packet_id) = pkt.packet_id else {
            return Ok(());
        };
        if !self.reliable.on_receive(pkt.opcode, packet_id, pkt.payload) {
            return Ok(());
        }
        let ordered = self.reliable.take_in_order();
        for msg in ordered {
            match msg.opcode {
                P_CONTROL_V1 => {
                    let mut data: &[u8] = &msg.payload;
                    while !data.is_empty() {
                        let r = self.tls.read_tls(&mut data);
                        match r {
                            Ok(0) => break,
                            Ok(_) => self.tls_dirty = true,
                            Err(e) => return Err(self.error(e)),
                        }
                    }
                }
                P_CONTROL_HARD_RESET_SERVER_V2 => {}
                P_CONTROL_SOFT_RESET_V1 => {
                    return Err(self.error("서버가 SOFT_RESET(재키)을 보냈지만 아직 지원하지 않습니다"));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// TLS 입력을 처리하고, 핸드셰이크가 끝났으면 key-method 2를 보내고, 나온 출력을 제어 패킷으로 큐에 넣는다.
    fn flush_tls(&mut self, now: Instant) -> Result<(), String> {
        if self.tls_dirty {
            self.tls_dirty = false;
            let r = self.tls.process();
            if let Err(e) = r {
                return Err(self.error(e));
            }
            let r = self.tls.read_plaintext();
            match r {
                Ok(plain) => self.tls_plain.extend_from_slice(&plain),
                Err(e) => return Err(self.error(e)),
            }
        }
        if !self.tls.is_handshaking() && !self.key_method_sent {
            let built = match self.key_source.as_ref() {
                Some(ks) => {
                    let udp = self.transport.kind() == TransportKind::Udp;
                    let options = keys::options_string_for(udp, &self.cipher, &self.auth);
                    let peer_info = keys::peer_info_string(&self.cipher);
                    keys::build_client_key_method2(ks, &options, &peer_info)
                }
                None => Err("클라이언트 키 원천 자료가 없습니다".to_string()),
            };
            let msg = match built {
                Ok(m) => m,
                Err(e) => return Err(self.error(e)),
            };
            let r = self.tls.write_plaintext(&msg);
            if let Err(e) = r {
                return Err(self.error(e));
            }
            self.key_method_sent = true;
            self.stage = "key-method";
        }
        if self.key_method_sent {
            self.handle_plaintext(now)?;
        }
        self.queue_tls_outgoing(now)
    }

    /// TLS 평문에서 서버 key-method 2와 PUSH_REPLY 메시지를 꺼내 처리한다.
    fn handle_plaintext(&mut self, now: Instant) -> Result<(), String> {
        loop {
            if self.keys.is_none() {
                let parsed = match keys::parse_server_key_method2(&self.tls_plain) {
                    Ok(v) => v,
                    Err(e) => return Err(self.error(format!("서버 key-method 2 파싱 실패: {e}"))),
                };
                let Some((server_msg, used)) = parsed else {
                    return Ok(());
                };
                self.tls_plain.drain(..used);
                let Some(server_sid) = self.server_sid else {
                    return Err(self.error("서버 세션 ID가 없습니다"));
                };
                let derived = match self.key_source.as_ref() {
                    Some(ks) => keys::derive_data_keys(ks, &server_msg.random1, &server_msg.random2, &self.client_sid, &server_sid),
                    None => return Err(self.error("클라이언트 키 원천 자료가 없습니다")),
                };
                self.keys = Some(DataChannel::new(derived));
                self.key_source = None;
                self.server_key = Some(server_msg);
                self.stage = "push";
                let r = self.tls.write_plaintext(b"PUSH_REQUEST\0");
                if let Err(e) = r {
                    return Err(self.error(e));
                }
                self.last_push_request = Some(now);
                continue;
            }
            let Some(nul) = self.tls_plain.iter().position(|&b| b == 0) else {
                return Ok(());
            };
            let raw = self.tls_plain[..nul].to_vec();
            self.tls_plain.drain(..=nul);
            let text = String::from_utf8_lossy(&raw).into_owned();
            self.handle_server_message(&text)?;
        }
    }

    /// NUL로 끝난 서버 평문 메시지 하나를 처리한다(AUTH_FAILED·HALT·PUSH_REPLY 조각).
    fn handle_server_message(&mut self, text: &str) -> Result<(), String> {
        let trimmed = text.trim_end_matches('\0').trim();
        if self.push_reply.is_some() && trimmed.starts_with("PUSH_REPLY") && !self.push_expected_more {
            // 이미 완성한 PUSH_REPLY의 재전송은 버린다.
            return Ok(());
        }
        let res = accumulate_push_reply(&mut self.push_options, &mut self.push_expected_more, text);
        let raw = match res {
            Ok(Some(raw)) => raw,
            Ok(None) => return Ok(()),
            Err(e) => return Err(self.error(e)),
        };
        let parsed = parse_push_reply(&raw);
        if let Some(c) = &parsed.cipher {
            if !c.eq_ignore_ascii_case(&self.cipher) {
                let msg = format!("서버가 다른 데이터 암호를 지정했습니다: {c}(지원: {})", self.cipher);
                return Err(self.error(msg));
            }
        }
        if let Some(comp) = &parsed.compression {
            let msg = format!("서버가 압축을 지정했지만 이 클라이언트는 지원하지 않습니다: {comp}");
            return Err(self.error(msg));
        }
        self.ping_interval = parsed.ping.map(|s| Duration::from_secs(u64::from(s)));
        self.ping_restart = parsed.ping_restart.map(|s| Duration::from_secs(u64::from(s)));
        self.push_reply = Some(parsed);
        self.stage = "data";
        Ok(())
    }

    /// rustls가 내놓은 TLS 바이트를 1000바이트 이하 P_CONTROL_V1 조각으로 큐에 넣는다.
    fn queue_tls_outgoing(&mut self, now: Instant) -> Result<(), String> {
        let chunks = match self.tls.take_outgoing(MAX_CONTROL_PAYLOAD) {
            Ok(c) => c,
            Err(e) => return Err(self.error(e)),
        };
        for chunk in chunks {
            if !chunk.is_empty() {
                self.reliable.queue_send(P_CONTROL_V1, chunk, now);
            }
        }
        Ok(())
    }

    /// 타이머 작업: PUSH_REQUEST 재전송, keepalive ping, 제어 패킷 재전송·ACK 전송.
    fn tick(&mut self, now: Instant) -> Result<(), String> {
        if self.keys.is_some() && self.push_reply.is_none() {
            let due = self
                .last_push_request
                .map_or(true, |t| now.duration_since(t) >= PUSH_REQUEST_INTERVAL);
            if due {
                let r = self.tls.write_plaintext(b"PUSH_REQUEST\0");
                if let Err(e) = r {
                    return Err(self.error(e));
                }
                self.last_push_request = Some(now);
                self.queue_tls_outgoing(now)?;
            }
        }
        if let Some(interval) = self.ping_interval {
            if now.duration_since(self.last_send) >= interval {
                self.send_data_payload(&PING_STRING, now)?;
            }
        }
        self.send_due(now)
    }

    /// 보낼 때가 된 제어 메시지를 ACK를 곁들여 보내고, 남은 ACK는 P_ACK_V1로 보낸다.
    fn send_due(&mut self, now: Instant) -> Result<(), String> {
        let server_sid = self.server_sid;
        let due = self.reliable.due(now);
        for out in due {
            let acks = if server_sid.is_some() {
                self.reliable.take_acks(MAX_ACKS_PIGGYBACK)
            } else {
                Vec::new()
            };
            let ack_session_id = if acks.is_empty() { None } else { server_sid };
            let pkt = ControlPacket {
                opcode: out.opcode,
                key_id: 0,
                session_id: self.client_sid,
                acks,
                ack_session_id,
                packet_id: Some(out.packet_id),
                payload: out.payload,
            };
            self.write_control(&pkt)?;
        }
        if let Some(sid) = server_sid {
            while self.reliable.has_pending_acks() {
                let acks = self.reliable.take_acks(MAX_ACKS_DEDICATED);
                if acks.is_empty() {
                    break;
                }
                let pkt = ControlPacket {
                    opcode: P_ACK_V1,
                    key_id: 0,
                    session_id: self.client_sid,
                    acks,
                    ack_session_id: Some(sid),
                    packet_id: None,
                    payload: Vec::new(),
                };
                self.write_control(&pkt)?;
            }
        }
        Ok(())
    }

    fn write_control(&mut self, pkt: &ControlPacket) -> Result<(), String> {
        let body = match encode_control(pkt) {
            Ok(b) => b,
            Err(e) => return Err(self.error(e)),
        };
        let r = self.transport.send(&body);
        match r {
            Ok(()) => {
                self.control_tx += 1;
                Ok(())
            }
            Err(e) => Err(self.error(e)),
        }
    }

    /// 데이터 채널로 페이로드 하나를 암호화해 보낸다(IP 패킷 또는 ping 매직).
    fn send_data_payload(&mut self, payload: &[u8], now: Instant) -> Result<(), String> {
        let enc = match self.keys.as_mut() {
            Some(dc) => dc.encrypt(payload),
            None => return Err(self.error("데이터 채널 키가 아직 준비되지 않았습니다")),
        };
        let dp = match enc {
            Ok(p) => p,
            Err(e) => return Err(self.error(e)),
        };
        let body = match encode_data(&dp) {
            Ok(b) => b,
            Err(e) => return Err(self.error(e)),
        };
        let r = self.transport.send(&body);
        match r {
            Ok(()) => {
                self.last_send = now;
                Ok(())
            }
            Err(e) => Err(self.error(e)),
        }
    }
}

/// 데이터 채널 암호·인증 방식이 지원 범위인지 확인한다.
fn validate_crypto(cfg: &OvpnLink) -> Result<(), String> {
    if !cfg.cipher.eq_ignore_ascii_case("AES-128-CBC") {
        return Err(format!("지원하지 않는 데이터 암호입니다: {} (AES-128-CBC만 지원)", cfg.cipher));
    }
    if !cfg.auth.eq_ignore_ascii_case("SHA1") {
        return Err(format!("지원하지 않는 인증 방식입니다: {} (SHA1만 지원)", cfg.auth));
    }
    Ok(())
}

/// 쉼표로 토큰을 나누되 백슬래시로 이스케이프한 문자는 그대로 담는다.
fn split_push_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            ',' => out.push(std::mem::take(&mut cur)),
            other => cur.push(other),
        }
    }
    out.push(cur);
    out
}

/// PUSH_REPLY 메시지 한 조각을 누적기에 더한다.
/// "PUSH_REPLY,..." 조각과 "push-continuation 2"(계속)/"push-continuation 1"(끝)을 이어 붙인다.
/// 응답이 완성되면 "PUSH_REPLY,..." 원문을 Ok(Some)으로, 더 기다려야 하거나 모르는 메시지면 Ok(None)을 돌려준다.
fn accumulate_push_reply(options: &mut Vec<String>, expected_more: &mut bool, text: &str) -> Result<Option<String>, String> {
    let trimmed = text.trim_end_matches('\0').trim();
    if trimmed.starts_with("AUTH_FAILED") {
        return Err(format!("서버 인증 실패: {trimmed}"));
    }
    if trimmed.starts_with("HALT") {
        return Err(format!("서버가 세션을 종료했습니다: {trimmed}"));
    }
    if !trimmed.starts_with("PUSH_REPLY") && !*expected_more {
        return Ok(None);
    }
    let tokens = split_push_tokens(trimmed);
    let mut continuation = 0u8;
    for (i, tok) in tokens.iter().enumerate() {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if i == 0 && t.starts_with("PUSH_REPLY") {
            let rest = t["PUSH_REPLY".len()..].trim_start_matches(',').trim();
            if !rest.is_empty() {
                options.push(rest.to_string());
            }
            continue;
        }
        if let Some(arg) = t.strip_prefix("push-continuation") {
            continuation = arg.trim().parse::<u8>().unwrap_or(0);
            continue;
        }
        options.push(t.to_string());
    }
    if continuation == 2 {
        *expected_more = true;
        return Ok(None);
    }
    *expected_more = false;
    let raw = if options.is_empty() {
        "PUSH_REPLY".to_string()
    } else {
        format!("PUSH_REPLY,{}", options.join(","))
    };
    Ok(Some(raw))
}

/// 서버 PUSH_REPLY 문자열에서 터널 설정을 뽑는다.
pub fn parse_push_reply(reply: &str) -> PushReply {
    let trimmed = reply.trim_end_matches('\0').trim();
    let mut push = PushReply {
        raw: trimmed.to_string(),
        ..PushReply::default()
    };
    for token in split_push_tokens(trimmed) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix("PUSH_REPLY") {
            let rest = rest.trim_start_matches(',').trim();
            if rest.is_empty() {
                continue;
            }
            push_option(&mut push, rest);
            continue;
        }
        push_option(&mut push, t);
    }
    push
}

fn push_option(push: &mut PushReply, token: &str) {
    let parts: Vec<&str> = token.split_whitespace().collect();
    if parts.is_empty() {
        return;
    }
    match parts[0].to_ascii_lowercase().as_str() {
        "push-continuation" => {}
        "ifconfig" => {
            if parts.len() >= 3 {
                push.ifconfig = Some((parts[1].to_string(), parts[2].to_string()));
            } else {
                push.other.push(token.to_string());
            }
        }
        "ifconfig-ipv6" => {
            if parts.len() >= 3 {
                push.ifconfig_ipv6 = Some((parts[1].to_string(), parts[2].to_string()));
            } else {
                push.other.push(token.to_string());
            }
        }
        "topology" => {
            if parts.len() >= 2 {
                push.topology = Some(parts[1].to_string());
            } else {
                push.other.push(token.to_string());
            }
        }
        "route-gateway" => {
            if parts.len() >= 2 {
                push.route_gateway = Some(parts[1].to_string());
            } else {
                push.other.push(token.to_string());
            }
        }
        "dhcp-option" => {
            if parts.len() >= 3 && parts[1].eq_ignore_ascii_case("DNS") {
                push.dns.push(parts[2].to_string());
            } else if parts.len() >= 3 && parts[1].eq_ignore_ascii_case("DOMAIN") {
                push.domain = Some(parts[2].to_string());
            } else {
                push.other.push(token.to_string());
            }
        }
        "ping" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(v) => push.ping = Some(v),
            None => push.other.push(token.to_string()),
        },
        "ping-restart" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(v) => push.ping_restart = Some(v),
            None => push.other.push(token.to_string()),
        },
        "cipher" => {
            if parts.len() >= 2 {
                push.cipher = Some(parts[1].to_string());
            } else {
                push.other.push(token.to_string());
            }
        }
        "peer-id" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(v) => push.peer_id = Some(v),
            None => push.other.push(token.to_string()),
        },
        "comp-lzo" => {
            let value = parts.get(1).copied().unwrap_or("yes");
            if !value.eq_ignore_ascii_case("no") {
                push.compression = Some(token.to_string());
            }
        }
        "compress" => {
            let value = parts.get(1).copied().unwrap_or("yes");
            if !value.eq_ignore_ascii_case("no") {
                push.compression = Some(token.to_string());
            }
        }
        "redirect-gateway" => {
            push.redirect_gateway = Some(parts[1..].join(" "));
        }
        "route" => {
            if parts.len() >= 3 {
                push.routes.push((
                    parts[1].to_string(),
                    parts[2].to_string(),
                    parts.get(3).map(|s| s.to_string()),
                ));
            } else {
                push.other.push(token.to_string());
            }
        }
        _ => push.other.push(token.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_softether_like_push_reply() {
        let reply = "PUSH_REPLY,ping 10,ping-restart 60,topology subnet,ifconfig 10.20.30.40 255.255.255.0,dhcp-option DOMAIN vpngate.net,dhcp-option DNS 10.20.30.1,dhcp-option DNS 10.20.30.2,route-gateway 10.20.30.1,redirect-gateway def1,block-outside-dns";
        let p = parse_push_reply(reply);
        assert_eq!(p.raw, reply);
        assert_eq!(p.ping, Some(10));
        assert_eq!(p.ping_restart, Some(60));
        assert_eq!(p.topology.as_deref(), Some("subnet"));
        assert_eq!(p.ifconfig, Some(("10.20.30.40".to_string(), "255.255.255.0".to_string())));
        assert_eq!(p.tunnel_ip(), Some("10.20.30.40"));
        assert_eq!(p.tunnel_mask(), Some("255.255.255.0"));
        assert_eq!(p.domain.as_deref(), Some("vpngate.net"));
        assert_eq!(p.dns_servers(), &["10.20.30.1".to_string(), "10.20.30.2".to_string()]);
        assert_eq!(p.route_gateway.as_deref(), Some("10.20.30.1"));
        assert_eq!(p.redirect_gateway.as_deref(), Some("def1"));
        assert_eq!(p.compression, None);
        assert_eq!(p.cipher, None);
        assert_eq!(p.peer_id, None);
        assert_eq!(p.other, vec!["block-outside-dns".to_string()]);
    }

    #[test]
    fn parse_net30_cipher_compression_routes_and_unknown() {
        let reply = "PUSH_REPLY,topology net30,ifconfig 10.8.0.6 10.8.0.5,cipher AES-256-CBC,peer-id 3,comp-lzo adaptive,route 10.0.0.0 255.0.0.0 10.8.0.1,route 192.168.9.0 255.255.255.0,ping-exit 30";
        let p = parse_push_reply(reply);
        assert_eq!(p.topology.as_deref(), Some("net30"));
        assert_eq!(p.ifconfig, Some(("10.8.0.6".to_string(), "10.8.0.5".to_string())));
        assert_eq!(p.cipher.as_deref(), Some("AES-256-CBC"));
        assert_eq!(p.peer_id, Some(3));
        assert_eq!(p.compression.as_deref(), Some("comp-lzo adaptive"));
        assert_eq!(
            p.routes,
            vec![
                ("10.0.0.0".to_string(), "255.0.0.0".to_string(), Some("10.8.0.1".to_string())),
                ("192.168.9.0".to_string(), "255.255.255.0".to_string(), None),
            ]
        );
        assert_eq!(p.other, vec!["ping-exit 30".to_string()]);
    }

    #[test]
    fn parse_comp_lzo_no_is_not_compression() {
        let p = parse_push_reply("PUSH_REPLY,comp-lzo no,compress no,ifconfig 10.0.0.2 255.255.255.0");
        assert_eq!(p.compression, None);
        assert_eq!(p.tunnel_ip(), Some("10.0.0.2"));
    }

    #[test]
    fn split_tokens_handles_escaped_comma() {
        assert_eq!(
            split_push_tokens("PUSH_REPLY,dhcp-option DOMAIN a\\,b,ping 10"),
            vec!["PUSH_REPLY", "dhcp-option DOMAIN a,b", "ping 10"]
        );
    }

    #[test]
    fn accumulate_multi_part_push_reply_like_softether() {
        let mut options = Vec::new();
        let mut more = false;
        // SoftEther는 긴 PUSH_REPLY를 여러 "PUSH_REPLY,...,push-continuation 2" 조각과 마지막 "...,push-continuation 1"로 보낸다.
        assert_eq!(
            accumulate_push_reply(&mut options, &mut more, "PUSH_REPLY,ping 10,ping-restart 60,topology subnet,push-continuation 2\0").unwrap(),
            None
        );
        assert!(more);
        assert_eq!(
            accumulate_push_reply(&mut options, &mut more, "PUSH_REPLY,ifconfig 10.1.2.3 255.255.255.0,dhcp-option DNS 10.1.2.1,push-continuation 1\0").unwrap(),
            Some("PUSH_REPLY,ping 10,ping-restart 60,topology subnet,ifconfig 10.1.2.3 255.255.255.0,dhcp-option DNS 10.1.2.1".to_string())
        );
        assert!(!more);
        let p = parse_push_reply(&options.join(","));
        assert_eq!(p.ping, Some(10));
        assert_eq!(p.ifconfig, Some(("10.1.2.3".to_string(), "255.255.255.0".to_string())));
        assert_eq!(p.dns_servers(), &["10.1.2.1".to_string()]);
    }

    #[test]
    fn accumulate_continuation_without_prefix_and_single_message() {
        let mut options = Vec::new();
        let mut more = false;
        // 첫 조각이 계속을 알리면 다음 조각은 PUSH_REPLY 접두 없이 와도 이어 붙인다.
        assert_eq!(accumulate_push_reply(&mut options, &mut more, "PUSH_REPLY,ping 15,push-continuation 2").unwrap(), None);
        assert_eq!(accumulate_push_reply(&mut options, &mut more, "ifconfig 10.9.0.2 255.255.255.0,route-gateway 10.9.0.1").unwrap(), Some("PUSH_REPLY,ping 15,ifconfig 10.9.0.2 255.255.255.0,route-gateway 10.9.0.1".to_string()));
        let p = parse_push_reply("PUSH_REPLY,ping 15,ifconfig 10.9.0.2 255.255.255.0,route-gateway 10.9.0.1");
        assert_eq!(p.route_gateway.as_deref(), Some("10.9.0.1"));

        // 한 조각짜리 응답은 바로 완성된다.
        let mut options2 = Vec::new();
        let mut more2 = false;
        assert_eq!(
            accumulate_push_reply(&mut options2, &mut more2, "PUSH_REPLY,ping 5,ifconfig 10.0.0.9 255.255.255.0").unwrap(),
            Some("PUSH_REPLY,ping 5,ifconfig 10.0.0.9 255.255.255.0".to_string())
        );
    }

    #[test]
    fn accumulate_reports_auth_failed_halt_and_ignores_unknown() {
        let mut options = Vec::new();
        let mut more = false;
        let e = accumulate_push_reply(&mut options, &mut more, "AUTH_FAILED\0").unwrap_err();
        assert!(e.contains("인증 실패"), "e={e}");
        let e = accumulate_push_reply(&mut options, &mut more, "HALT too many connections\0").unwrap_err();
        assert!(e.contains("종료"), "e={e}");
        assert_eq!(accumulate_push_reply(&mut options, &mut more, "SOMETHING_ELSE\0").unwrap(), None);
        assert!(options.is_empty());
        assert!(!more);
        assert_eq!(parse_push_reply("PUSH_REPLY").raw, "PUSH_REPLY");
    }

    /// 테스트용: 픽스처 VPN Gate 설정의 CA·클라이언트 인증서·키를 꺼낸다.
    fn fixture_certs() -> (String, String, String) {
        use base64::Engine as _;
        let csv = include_str!("../../tests/fixtures/vpngate_sample.csv");
        let line = csv.lines().find(|l| l.starts_with("public-vpn-221,")).unwrap();
        let b64 = line.rsplit(',').next().unwrap();
        let text = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b64.trim()).unwrap()).unwrap();
        let block = |tag: &str| -> String {
            let open = format!("<{tag}>");
            let close = format!("</{tag}>");
            let s = text.find(&open).unwrap() + open.len();
            let e = text[s..].find(&close).unwrap() + s;
            text[s..e].trim().to_string()
        };
        (block("ca"), block("cert"), block("key"))
    }

    #[test]
    fn recv_ip_udp_respects_timeout_and_control_chunks_fit_udp_limit() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let transport = Transport::connect_udp(silent.local_addr().unwrap()).unwrap();
        let (ca, cert, key) = fixture_certs();
        let tls = TlsChannel::new(&ca, &cert, &key).unwrap();
        let start = Instant::now();
        let mut s = Session {
            transport,
            tls,
            reliable: Reliable::new(),
            client_sid: keys::random_session_id().unwrap(),
            server_sid: None,
            key_source: Some(ClientKeySource::generate().unwrap()),
            key_method_sent: false,
            server_key: None,
            keys: None,
            cipher: "AES-128-CBC".to_string(),
            auth: "SHA1".to_string(),
            tls_plain: Vec::new(),
            tls_dirty: false,
            ip_queue: VecDeque::new(),
            push_options: Vec::new(),
            push_expected_more: false,
            push_reply: None,
            last_push_request: None,
            ping_interval: None,
            ping_restart: None,
            last_send: start,
            last_recv: start,
            data_decrypt_errors: 0,
            last_data_error: None,
            control_tx: 0,
            control_rx: 0,
            stage: "data",
            last_error: None,
        };
        assert_eq!(s.recommended_mtu(), RECOMMENDED_MTU);
        assert!(s.recommended_mtu() <= 1400);

        // timeout 0은 기다리지 않는다.
        let t0 = Instant::now();
        assert!(s.recv_ip(Duration::ZERO).is_none());
        assert!(t0.elapsed() < Duration::from_millis(120), "{:?}", t0.elapsed());
        // 80ms 제한은 대략 그만큼만 기다린다(20ms 고정 대기 때문에 늘어나지 않는다).
        let t1 = Instant::now();
        assert!(s.recv_ip(Duration::from_millis(80)).is_none());
        let waited = t1.elapsed();
        assert!(waited >= Duration::from_millis(40), "waited={waited:?}");
        assert!(waited < Duration::from_millis(500), "waited={waited:?}");
        assert!(s.last_error().is_none(), "타임아웃은 오류가 아니다");

        // UDP 제어 패킷 하나는 최대 ACK 4개를 실어도 1250바이트 이하이다.
        let pkt = ControlPacket {
            opcode: P_CONTROL_V1,
            key_id: 0,
            session_id: [1u8; 8],
            acks: vec![1, 2, 3, 4],
            ack_session_id: Some([2u8; 8]),
            packet_id: Some(0),
            payload: vec![0u8; MAX_CONTROL_PAYLOAD],
        };
        let body = encode_control(&pkt).unwrap();
        assert!(body.len() <= 1250, "control body={}바이트", body.len());
    }
}
