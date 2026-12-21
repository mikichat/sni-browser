//! OpenVPN 전송 계층: TCP는 2바이트 길이 프레이밍 스트림으로, UDP는 데이터그램 하나를 패킷 하나로 주고받는다.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use super::packet::tcp_frame;

/// UDP 데이터그램 수신 버퍼 크기(최대 UDP 페이로드).
const UDP_BUFFER_SIZE: usize = 65535;
/// 한 번에 논블로킹으로 더 꺼내는 UDP 데이터그램 상한. 한 pump가 오래 붙잡히지 않게 한다.
const UDP_DRAIN_LIMIT: usize = 64;
/// UDP 소켓 보내기 제한 시간. 영원히 막히지 않게 한다.
const UDP_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// TCP 소켓 쓰기 제한 시간. 서버가 읽지 않아(수신 창 0) 쓰기가 막히면 이 시간 뒤 세션 실패로 바꾼다.
/// 없으면 netstack 스레드가 영원히 막혀 ping-restart 검사도 돌지 않는다.
const TCP_WRITE_TIMEOUT: Duration = if cfg!(test) { Duration::from_millis(300) } else { Duration::from_secs(5) };

/// 전송 계층 종류.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Tcp,
    Udp,
}

enum Inner {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

/// TCP 스트림 또는 연결된 UDP 소켓을 감싼 전송 계층.
/// `send`는 TCP면 2바이트 길이 프레임을 붙이고 UDP면 본문을 데이터그램 하나로 보낸다.
/// `read_packets`는 TCP면 길이 프레이밍으로 패킷 경계를 복원하고 UDP면 데이터그램 경계를 그대로 패킷으로 돌려준다.
pub struct Transport {
    inner: Inner,
    /// TCP 스트림 조립 버퍼.
    rx_buf: Vec<u8>,
    /// UDP 데이터그램 수신 버퍼.
    datagram_buf: Vec<u8>,
}

impl Transport {
    /// 이미 연결된 TCP 스트림으로 전송 계층을 만든다. 쓰기 제한 시간(`TCP_WRITE_TIMEOUT`)을 건다.
    pub fn from_tcp(stream: TcpStream) -> Self {
        let _ = stream.set_write_timeout(Some(TCP_WRITE_TIMEOUT));
        Self {
            inner: Inner::Tcp(stream),
            rx_buf: Vec::new(),
            datagram_buf: Vec::new(),
        }
    }

    /// UDP 소켓을 `0.0.0.0:0`에 바인드하고 `remote`로 연결한다.
    pub fn connect_udp(remote: SocketAddr) -> Result<Self, String> {
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("UDP 소켓 바인드 실패: {e}"))?;
        socket.connect(remote).map_err(|e| format!("UDP 연결 실패({remote}): {e}"))?;
        let _ = socket.set_write_timeout(Some(UDP_WRITE_TIMEOUT));
        Ok(Self {
            inner: Inner::Udp(socket),
            rx_buf: Vec::new(),
            datagram_buf: vec![0u8; UDP_BUFFER_SIZE],
        })
    }

    /// 테스트용: 이미 바인드된 UDP 소켓을 그대로 감싼다.
    #[cfg(test)]
    fn from_udp(socket: UdpSocket) -> Self {
        let _ = socket.set_nonblocking(false);
        Self {
            inner: Inner::Udp(socket),
            rx_buf: Vec::new(),
            datagram_buf: vec![0u8; UDP_BUFFER_SIZE],
        }
    }

    /// TCP인지 UDP인지.
    pub fn kind(&self) -> TransportKind {
        match &self.inner {
            Inner::Tcp(_) => TransportKind::Tcp,
            Inner::Udp(_) => TransportKind::Udp,
        }
    }

    /// 오류 문구에 쓰는 전송 이름.
    pub fn label(&self) -> &'static str {
        match self.kind() {
            TransportKind::Tcp => "TCP",
            TransportKind::Udp => "UDP",
        }
    }

    /// 연결된 상대 주소.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match &self.inner {
            Inner::Tcp(stream) => stream.peer_addr(),
            Inner::Udp(socket) => socket.peer_addr(),
        }
    }

    /// 패킷 본문 하나를 보낸다. TCP는 2바이트 길이 프레임을 붙이고, UDP는 데이터그램 하나로 보낸다.
    pub fn send(&mut self, body: &[u8]) -> Result<(), String> {
        match &mut self.inner {
            Inner::Tcp(stream) => {
                let frame = tcp_frame(body)?;
                stream.write_all(&frame).map_err(|e| {
                    // 프레임 일부만 나갔을 수 있어 길이 프레이밍이 깨진다. 읽기 시간 초과와 달리 다시 쓰지 않도록
                    // 소켓을 닫아 이후 보내기와 읽기도 실패하게 한다(세션 실패).
                    let _ = stream.shutdown(Shutdown::Both);
                    if is_timeout(&e) {
                        format!("TCP 쓰기 시간 초과({}ms 동안 서버가 읽지 않음): {e}", TCP_WRITE_TIMEOUT.as_millis())
                    } else {
                        format!("TCP 쓰기 오류: {e}")
                    }
                })
            }
            Inner::Udp(socket) => {
                if body.is_empty() {
                    return Err("빈 UDP 데이터그램은 보낼 수 없습니다".to_string());
                }
                let n = socket.send(body).map_err(|e| format!("UDP 쓰기 오류: {e}"))?;
                if n != body.len() {
                    return Err(format!("UDP 데이터그램을 일부만 보냈습니다({n}/{}바이트)", body.len()));
                }
                Ok(())
            }
        }
    }

    /// `wait`만큼 기다려 도착한 패킷 본문을 모두 돌려준다(없으면 빈 Vec).
    /// `wait`이 0이면 기다리지 않는다. TCP는 길이 프레이밍으로 완전한 패킷만 꺼내고 남은 부분은 다음 호출을 위해 보관한다.
    /// TCP가 EOF에 도달하면 UnexpectedEof 오류다.
    pub fn read_packets(&mut self, wait: Duration) -> io::Result<Vec<Vec<u8>>> {
        let Self {
            inner,
            rx_buf,
            datagram_buf,
        } = self;
        let mut out = Vec::new();
        match inner {
            Inner::Tcp(stream) => {
                let mut tmp = [0u8; 8192];
                let r = if wait.is_zero() {
                    stream.set_nonblocking(true)?;
                    let r = stream.read(&mut tmp);
                    stream.set_nonblocking(false)?;
                    r
                } else {
                    stream.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
                    stream.read(&mut tmp)
                };
                match r {
                    Ok(0) => {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "서버가 TCP 연결을 닫았습니다"));
                    }
                    Ok(n) => rx_buf.extend_from_slice(&tmp[..n]),
                    Err(e) if is_timeout(&e) => return Ok(out),
                    Err(e) => return Err(e),
                }
                loop {
                    if rx_buf.len() < 2 {
                        break;
                    }
                    let len = u16::from_be_bytes([rx_buf[0], rx_buf[1]]) as usize;
                    if len == 0 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "길이가 0인 TCP 프레임을 받았습니다"));
                    }
                    if rx_buf.len() < 2 + len {
                        break;
                    }
                    out.push(rx_buf[2..2 + len].to_vec());
                    rx_buf.drain(..2 + len);
                }
            }
            Inner::Udp(socket) => {
                let first = if wait.is_zero() {
                    socket.set_nonblocking(true)?;
                    let r = socket.recv(datagram_buf);
                    socket.set_nonblocking(false)?;
                    r
                } else {
                    socket.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
                    socket.recv(datagram_buf)
                };
                match first {
                    Ok(n) => {
                        if n > 0 {
                            out.push(datagram_buf[..n].to_vec());
                        }
                    }
                    Err(e) if is_timeout(&e) => return Ok(out),
                    Err(e) => return Err(e),
                }
                // 첫 데이터그램 뒤에 함께 도착한 것을 논블로킹으로 더 꺼낸다.
                socket.set_nonblocking(true)?;
                while out.len() < UDP_DRAIN_LIMIT {
                    match socket.recv(datagram_buf) {
                        Ok(n) => {
                            if n > 0 {
                                out.push(datagram_buf[..n].to_vec());
                            }
                        }
                        Err(e) if is_timeout(&e) => break,
                        Err(e) => {
                            let _ = socket.set_nonblocking(false);
                            return Err(e);
                        }
                    }
                }
                socket.set_nonblocking(false)?;
            }
        }
        Ok(out)
    }
}

/// Windows `ERROR_IO_PENDING`. 읽기 제한 시간이 끝난 소켓 읽기가 가끔 이 값으로 돌아온다(실사용 기록에서 출구 하나를 잃었다).
const ERROR_IO_PENDING: i32 = 997;

/// 읽기 제한 시간(또는 논블로킹 읽기에서 데이터 없음)을 나타내는 오류인지.
pub fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    ) || (cfg!(windows) && e.raw_os_error() == Some(ERROR_IO_PENDING))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ovpn::data::DataChannel;
    use crate::ovpn::keys::DirectionalKeys;
    use crate::ovpn::packet::{
        decode_control, decode_data, encode_control, encode_data, ControlPacket, P_ACK_V1, P_CONTROL_HARD_RESET_CLIENT_V2,
        P_CONTROL_HARD_RESET_SERVER_V2, P_DATA_V1,
    };
    use crate::ovpn::reliable::{Outgoing, Reliable, INITIAL_RETRY};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    fn sid(seed: u8) -> [u8; 8] {
        [seed, seed + 1, seed + 2, seed + 3, seed + 4, seed + 5, seed + 6, seed + 7]
    }

    #[test]
    fn io_pending_read_error_counts_as_timeout_on_windows() {
        let pending = io::Error::from_raw_os_error(ERROR_IO_PENDING);
        assert_eq!(is_timeout(&pending), cfg!(windows), "Windows의 997은 읽기 제한 시간으로 본다");
        assert!(!is_timeout(&io::Error::from(io::ErrorKind::ConnectionReset)));
        assert!(is_timeout(&io::Error::from(io::ErrorKind::TimedOut)));
    }

    #[test]
    fn udp_control_loss_retransmits_then_ack_stops_and_duplicate_is_ignored() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let server_addr = server.local_addr().unwrap();
        let mut client = Transport::connect_udp(server_addr).unwrap();
        assert_eq!(client.kind(), TransportKind::Udp);
        assert_eq!(client.label(), "UDP");

        let client_sid = sid(0x10);
        let server_sid = sid(0x20);
        let t0 = Instant::now();
        let mut rel = Reliable::new();
        let reset = rel.queue_send(P_CONTROL_HARD_RESET_CLIENT_V2, Vec::new(), t0);
        let send_control = |transport: &mut Transport, out: &Outgoing| {
            let pkt = ControlPacket {
                opcode: out.opcode,
                key_id: 0,
                session_id: client_sid,
                acks: Vec::new(),
                ack_session_id: None,
                packet_id: Some(out.packet_id),
                payload: out.payload.clone(),
            };
            transport.send(&encode_control(&pkt).unwrap()).unwrap();
        };
        let first = rel.due(t0);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].packet_id, reset.packet_id);
        send_control(&mut client, &first[0]);

        // 모의 서버: 첫 하드 리셋을 버린다(손실 주입).
        let mut buf = vec![0u8; 2048];
        let (n, client_addr) = server.recv_from(&mut buf).unwrap();
        let dropped = decode_control(&buf[..n]).unwrap();
        assert_eq!(dropped.opcode, P_CONTROL_HARD_RESET_CLIENT_V2);
        assert_eq!(dropped.packet_id, Some(0));

        // 재전송 간격(2초) 전에는 다시 보내지 않고, 시간이 지나면 같은 packet-id를 다시 보낸다.
        assert!(rel.due(t0 + Duration::from_millis(1500)).is_empty());
        let retry = rel.due(t0 + INITIAL_RETRY);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0], reset);
        send_control(&mut client, &retry[0]);
        let (n, _) = server.recv_from(&mut buf).unwrap();
        let received = decode_control(&buf[..n]).unwrap();
        assert_eq!(received.session_id, client_sid);
        assert_eq!(received.packet_id, Some(0));

        // 서버가 하드 리셋을 ACK하고 자기 하드 리셋을 보낸다.
        let ack = ControlPacket {
            opcode: P_ACK_V1,
            key_id: 0,
            session_id: server_sid,
            acks: vec![0],
            ack_session_id: Some(client_sid),
            packet_id: None,
            payload: Vec::new(),
        };
        server.send_to(&encode_control(&ack).unwrap(), client_addr).unwrap();
        let server_reset = ControlPacket {
            opcode: P_CONTROL_HARD_RESET_SERVER_V2,
            key_id: 0,
            session_id: server_sid,
            acks: vec![0],
            ack_session_id: Some(client_sid),
            packet_id: Some(0),
            payload: Vec::new(),
        };
        server.send_to(&encode_control(&server_reset).unwrap(), client_addr).unwrap();

        let packets = client.read_packets(Duration::from_millis(500)).unwrap();
        assert_eq!(packets.len(), 2);
        for body in packets {
            let pkt = decode_control(&body).unwrap();
            assert_eq!(pkt.session_id, server_sid);
            if pkt.opcode == P_ACK_V1 {
                assert_eq!(pkt.ack_session_id, Some(client_sid));
                rel.handle_ack(&pkt.acks);
                continue;
            }
            // 하드 리셋에 piggyback된 ACK도 처리한다.
            if !pkt.acks.is_empty() {
                assert_eq!(pkt.ack_session_id, Some(client_sid));
                rel.handle_ack(&pkt.acks);
            }
            assert!(rel.on_receive(pkt.opcode, pkt.packet_id.unwrap(), pkt.payload));
        }
        // ACK를 받았으니 재전송이 멈추고, 서버 패킷은 순서대로 꺼내진다.
        assert_eq!(rel.unacked_count(), 0);
        assert!(rel.due(t0 + INITIAL_RETRY * 10).is_empty());
        assert_eq!(rel.take_in_order().len(), 1);

        // 서버 하드 리셋을 ACK한다(즉시 보낼 ACK 대기열).
        let acks = rel.take_acks(8);
        assert_eq!(acks, vec![0]);
        let client_ack = ControlPacket {
            opcode: P_ACK_V1,
            key_id: 0,
            session_id: client_sid,
            acks,
            ack_session_id: Some(server_sid),
            packet_id: None,
            payload: Vec::new(),
        };
        client.send(&encode_control(&client_ack).unwrap()).unwrap();
        let (n, _) = server.recv_from(&mut buf).unwrap();
        let server_got = decode_control(&buf[..n]).unwrap();
        assert_eq!(server_got.opcode, P_ACK_V1);
        assert_eq!(server_got.acks, vec![0]);
        assert_eq!(server_got.ack_session_id, Some(server_sid));

        // 같은 하드 리셋이 중복 도착하면 다시 전달하지 않고 ACK만 다시 보낸다.
        assert!(!rel.on_receive(P_CONTROL_HARD_RESET_SERVER_V2, 0, Vec::new()));
        assert_eq!(rel.take_acks(8), vec![0]);
    }

    #[test]
    fn udp_out_of_order_data_packets_are_accepted_once() {
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        recv_sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let mut sender = Transport::connect_udp(recv_addr).unwrap();
        let mut receiver = Transport::from_udp(recv_sock);

        let keys = DirectionalKeys {
            send_cipher: [1u8; 16],
            send_hmac: [2u8; 20],
            recv_cipher: [3u8; 16],
            recv_hmac: [4u8; 20],
        };
        let mut tx = DataChannel::new(keys.clone());
        let mut rx = DataChannel::new(DirectionalKeys {
            send_cipher: keys.recv_cipher,
            send_hmac: keys.recv_hmac,
            recv_cipher: keys.send_cipher,
            recv_hmac: keys.send_hmac,
        });
        let p1 = tx.encrypt(b"first").unwrap();
        let p2 = tx.encrypt(b"second").unwrap();
        let p3 = tx.encrypt(b"third").unwrap();
        // 3 → 1 → 2 순서로 데이터그램을 보낸다(UDP에서 생기는 재정렬).
        sender.send(&encode_data(&p3).unwrap()).unwrap();
        sender.send(&encode_data(&p1).unwrap()).unwrap();
        sender.send(&encode_data(&p2).unwrap()).unwrap();

        let packets = receiver.read_packets(Duration::from_millis(500)).unwrap();
        assert_eq!(packets.len(), 3);
        let mut got = Vec::new();
        for body in &packets {
            let dp = decode_data(body).unwrap();
            assert_eq!(dp.opcode, P_DATA_V1);
            got.push(rx.decrypt(&dp).unwrap());
        }
        assert_eq!(got, vec![b"third".to_vec(), b"first".to_vec(), b"second".to_vec()]);
        // 같은 데이터그램을 다시 보내면 재생으로 거부된다.
        let p1_again = decode_data(&packets[1]).unwrap();
        assert!(rx.decrypt(&p1_again).unwrap_err().contains("재생"));
    }

    #[test]
    fn udp_read_packets_respects_zero_wait_and_timeout() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client = Transport::connect_udp(silent.local_addr().unwrap()).unwrap();
        let t0 = Instant::now();
        assert!(client.read_packets(Duration::ZERO).unwrap().is_empty());
        assert!(t0.elapsed() < Duration::from_millis(120), "{:?}", t0.elapsed());
        let t1 = Instant::now();
        assert!(client.read_packets(Duration::from_millis(80)).unwrap().is_empty());
        let waited = t1.elapsed();
        assert!(waited >= Duration::from_millis(40), "waited={waited:?}");
        assert!(waited < Duration::from_millis(500), "waited={waited:?}");
    }

    #[test]
    fn tcp_transport_assembles_frames_across_reads() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // 클라이언트가 보낸 TCP 프레임을 읽는다.
            let mut head = [0u8; 2];
            s.read_exact(&mut head).unwrap();
            let len = u16::from_be_bytes(head) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            assert_eq!(body, b"hello");
            // 두 프레임을 나눠 보낸다(먼저 길이 헤더만, 다음 나머지와 두 번째 프레임).
            let f1 = tcp_frame(b"one").unwrap();
            let f2 = tcp_frame(b"two").unwrap();
            s.write_all(&f1[..2]).unwrap();
            s.flush().unwrap();
            thread::sleep(Duration::from_millis(30));
            s.write_all(&f1[2..]).unwrap();
            s.write_all(&f2).unwrap();
            s.flush().unwrap();
            thread::sleep(Duration::from_millis(100));
        });
        let stream = TcpStream::connect(addr).unwrap();
        let mut transport = Transport::from_tcp(stream);
        transport.send(b"hello").unwrap();
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while got.len() < 2 && Instant::now() < deadline {
            got.extend(transport.read_packets(Duration::from_millis(50)).unwrap());
        }
        assert_eq!(got, vec![b"one".to_vec(), b"two".to_vec()]);
        handle.join().unwrap();
    }

    // ---- r26-fill ----

    #[test]
    fn tcp_send_fails_within_write_timeout_when_server_stops_reading() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        // 모의 서버: 연결을 받기만 하고 읽지 않는다(수신 창 0).
        let server = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(10));
            drop(s);
        });
        let mut transport = Transport::from_tcp(TcpStream::connect(addr).unwrap());
        // 보내기는 다른 스레드에서 한다. 제한 시간이 없어 영원히 막혀도 테스트가 멈추지 않고 실패하게 한다.
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let body = vec![0x45u8; 60_000];
            let started = Instant::now();
            let mut last_ok = Instant::now();
            let err = loop {
                match transport.send(&body) {
                    Ok(()) => last_ok = Instant::now(),
                    Err(e) => break e,
                }
                if started.elapsed() > Duration::from_secs(10) {
                    let _ = result_tx.send(Err("보내기가 끝없이 성공한다".to_string()));
                    return;
                }
            };
            let blocked = last_ok.elapsed();
            // 프레이밍이 깨졌으므로 다음 보내기도 바로 실패해야 한다(읽기 시간 초과처럼 다시 쓰지 않는다).
            let again = Instant::now();
            let next_failed = transport.send(b"x").is_err();
            let _ = result_tx.send(Ok((err, blocked, next_failed, again.elapsed())));
        });
        let (err, blocked, next_failed, next_took) = result_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("막힌 TCP 쓰기가 제한 시간 안에 끝나야 한다")
            .unwrap();
        assert!(
            blocked < TCP_WRITE_TIMEOUT + Duration::from_secs(2),
            "막힌 쓰기는 제한 시간 안에 실패한다: {blocked:?} ({err})"
        );
        assert!(err.contains("TCP 쓰기 시간 초과"), "{err}");
        assert!(next_failed, "쓰기 시간 초과 뒤 보내기는 계속 실패한다");
        assert!(next_took < Duration::from_millis(200), "{next_took:?}");
        let _ = done_tx.send(());
        server.join().unwrap();
    }
}
