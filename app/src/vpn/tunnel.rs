//! OpenVPN 세션을 netstack의 `PacketTunnel`로 감싸는 어댑터. 세션 실패 사유는 출구 풀이 보도록 공유 칸에 남긴다.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::netstack::PacketTunnel;
use crate::ovpn::session::Session;

/// 세션 실패 사유를 출구 풀과 나누는 공유 칸. 처음 실패한 사유만 남긴다.
pub type FailureSlot = Arc<Mutex<Option<String>>>;

/// OpenVPN 데이터 채널을 IP 패킷 장치로 보인다. NetStack 스레드가 send/recv를 부른다.
/// keepalive ping과 ping-restart 검사는 `Session::recv_ip`가 맡으므로 recv 경로에서 함께 돈다.
pub struct SessionTunnel {
    session: Session,
    failed: FailureSlot,
}

impl SessionTunnel {
    pub fn new(session: Session, failed: FailureSlot) -> Self {
        Self { session, failed }
    }

    /// 실패 사유를 공유 칸에 남기고, NetStack이 연결들을 실패로 바꾸도록 오류를 돌려준다.
    fn fail(&self, msg: String) -> io::Error {
        let mut slot = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(msg.clone());
        }
        io::Error::new(io::ErrorKind::ConnectionAborted, msg)
    }
}

impl PacketTunnel for SessionTunnel {
    fn send(&mut self, ip_packet: &[u8]) -> io::Result<()> {
        self.session.send_ip(ip_packet).map_err(|e| self.fail(e))
    }

    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        if let Some(pkt) = self.session.recv_ip(timeout) {
            return Ok(Some(pkt));
        }
        // recv_ip가 None을 돌려줄 때 last_error가 있으면 세션이 끊긴 것이고, 없으면 시간만 다 된 것이다.
        match self.session.last_error().map(str::to_string) {
            Some(msg) => Err(self.fail(msg)),
            None => Ok(None),
        }
    }
}
