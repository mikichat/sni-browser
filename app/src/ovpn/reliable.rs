//! OpenVPN 제어 채널의 신뢰 계층: 송신 packet-id 부여, 수신 순서 정렬, ACK 목록, 재전송 타이머를 맡는다.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// 처음 재전송을 기다리는 시간.
pub const INITIAL_RETRY: Duration = Duration::from_secs(2);
/// 재전송 간격의 상한(두 배씩 늘어난다).
pub const MAX_RETRY: Duration = Duration::from_secs(16);
/// 순서가 어긋난 수신 패킷을 받아 둘 수 있는 packet-id 범위.
pub const RECV_WINDOW: u32 = 64;
/// 대기 중인 ACK 목록의 최대 길이. 중복·재생 패킷이 쌓지 못하게 막는다.
const PENDING_ACK_LIMIT: usize = 256;

/// 보낼 제어 메시지 하나.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub packet_id: u32,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PendingSend {
    packet: Outgoing,
    next_try: Instant,
    timeout: Duration,
}

/// 순서대로 꺼낼 수 있게 정렬된 수신 제어 메시지.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    pub packet_id: u32,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// 제어 채널 신뢰 계층 상태.
#[derive(Debug)]
pub struct Reliable {
    next_send_id: u32,
    sent: Vec<PendingSend>,
    recv_next: u32,
    received: BTreeMap<u32, Incoming>,
    pending_acks: VecDeque<u32>,
}

impl Reliable {
    pub fn new() -> Self {
        Self {
            next_send_id: 0,
            sent: Vec::new(),
            recv_next: 0,
            received: BTreeMap::new(),
            pending_acks: VecDeque::new(),
        }
    }

    /// 다음에 보낼 packet-id.
    pub fn next_send_id(&self) -> u32 {
        self.next_send_id
    }

    /// 다음에 순서대로 내보낼 수신 packet-id.
    pub fn recv_next(&self) -> u32 {
        self.recv_next
    }

    /// 아직 ACK를 받지 못한 보낸 메시지 수.
    pub fn unacked_count(&self) -> usize {
        self.sent.len()
    }

    /// 보낼 제어 메시지를 큐에 넣고 packet-id를 부여한다. now에 바로 보낼 수 있게 된다.
    pub fn queue_send(&mut self, opcode: u8, payload: Vec<u8>, now: Instant) -> Outgoing {
        let packet_id = self.next_send_id;
        self.next_send_id = self.next_send_id.wrapping_add(1);
        let packet = Outgoing {
            packet_id,
            opcode,
            payload,
        };
        self.sent.push(PendingSend {
            packet: packet.clone(),
            next_try: now,
            timeout: INITIAL_RETRY,
        });
        packet
    }

    /// 지금 보내야 할 메시지(새 메시지 포함)를 꺼내고 다음 재전송 시각을 미룬다.
    /// 재전송 간격은 보낼 때마다 두 배로 늘어 MAX_RETRY에서 멈춘다.
    pub fn due(&mut self, now: Instant) -> Vec<Outgoing> {
        let mut out = Vec::new();
        for entry in &mut self.sent {
            if now >= entry.next_try {
                out.push(entry.packet.clone());
                entry.next_try = now + entry.timeout;
                entry.timeout = (entry.timeout * 2).min(MAX_RETRY);
            }
        }
        out
    }

    /// 상대가 보낸 ACK 목록으로 보낸 메시지를 정리한다.
    pub fn handle_ack(&mut self, acks: &[u32]) {
        if acks.is_empty() {
            return;
        }
        self.sent.retain(|e| !acks.contains(&e.packet.packet_id));
    }

    /// 받은 제어 패킷을 기록한다. 새 패킷이면 true, 중복·재생·창 밖이면 false.
    /// 받은 패킷은 ACK 대기열에 넣는다. 중복으로 다시 온 패킷도 다시 ACK한다.
    pub fn on_receive(&mut self, opcode: u8, packet_id: u32, payload: Vec<u8>) -> bool {
        if packet_id < self.recv_next {
            // 이미 처리한 패킷의 재전송: 다시 처리하지 않고 ACK만 다시 보낸다.
            self.note_ack(packet_id);
            return false;
        }
        if packet_id >= self.recv_next.saturating_add(RECV_WINDOW) {
            return false;
        }
        if self.received.contains_key(&packet_id) {
            self.note_ack(packet_id);
            return false;
        }
        self.note_ack(packet_id);
        self.received.insert(
            packet_id,
            Incoming {
                packet_id,
                opcode,
                payload,
            },
        );
        true
    }

    fn note_ack(&mut self, packet_id: u32) {
        if !self.pending_acks.contains(&packet_id) && self.pending_acks.len() < PENDING_ACK_LIMIT {
            self.pending_acks.push_back(packet_id);
        }
    }

    /// recv_next부터 연속된 수신 메시지를 꺼낸다.
    pub fn take_in_order(&mut self) -> Vec<Incoming> {
        let mut out = Vec::new();
        while let Some(item) = self.received.remove(&self.recv_next) {
            self.recv_next = self.recv_next.wrapping_add(1);
            out.push(item);
        }
        out
    }

    /// ACK 대기열 앞에서 최대 max개를 꺼낸다.
    pub fn take_acks(&mut self, max: usize) -> Vec<u32> {
        let n = max.min(self.pending_acks.len());
        self.pending_acks.drain(..n).collect()
    }

    /// 보내지 않은 ACK가 남았는지.
    pub fn has_pending_acks(&self) -> bool {
        !self.pending_acks.is_empty()
    }

    /// 아직 보내지 않은 ACK 수.
    pub fn pending_ack_count(&self) -> usize {
        self.pending_acks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(n: u8) -> Vec<u8> {
        vec![n, n.wrapping_add(1)]
    }

    #[test]
    fn send_ids_increase_and_due_respects_timers() {
        let t0 = Instant::now();
        let mut rel = Reliable::new();
        let a = rel.queue_send(4, payload(1), t0);
        let b = rel.queue_send(4, payload(2), t0);
        assert_eq!(a.packet_id, 0);
        assert_eq!(b.packet_id, 1);
        assert_eq!(rel.next_send_id(), 2);
        assert_eq!(rel.unacked_count(), 2);

        let first = rel.due(t0);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0], a);
        // 아직 시간이 지나지 않았으면 다시 보내지 않는다.
        assert!(rel.due(t0 + Duration::from_millis(500)).is_empty());

        let retry = rel.due(t0 + INITIAL_RETRY);
        assert_eq!(retry.len(), 2);
        assert_eq!(retry[0].packet_id, 0);
        // 두 번째 재전송 간격은 두 배.
        assert!(rel.due(t0 + INITIAL_RETRY + Duration::from_millis(1500)).is_empty());
        let retry2 = rel.due(t0 + INITIAL_RETRY * 3);
        assert_eq!(retry2.len(), 2);
        // 상한까지 커지고 더 커지지 않는다.
        let much_later = t0 + INITIAL_RETRY * 100;
        assert_eq!(rel.due(much_later).len(), 2);
        assert_eq!(rel.due(much_later + MAX_RETRY).len(), 2);
        assert!(rel.due(much_later + MAX_RETRY + MAX_RETRY - Duration::from_millis(1)).is_empty());
    }

    #[test]
    fn ack_purges_sent_packets_only_for_matching_ids() {
        let t0 = Instant::now();
        let mut rel = Reliable::new();
        rel.queue_send(4, payload(0), t0);
        rel.queue_send(4, payload(1), t0);
        rel.queue_send(4, payload(2), t0);
        rel.handle_ack(&[1, 99]);
        assert_eq!(rel.unacked_count(), 2);
        rel.handle_ack(&[0, 2]);
        assert_eq!(rel.unacked_count(), 0);
        assert!(rel.due(t0 + INITIAL_RETRY).is_empty());
        // 이미 지운 packet-id를 다시 ACK해도 아무 일 없다.
        rel.handle_ack(&[0]);
        assert_eq!(rel.unacked_count(), 0);
    }

    #[test]
    fn receive_reorders_and_acks_all_received() {
        let mut rel = Reliable::new();
        // 순서가 어긋난 새 패킷도 받아 두고 바로 ACK 대상으로 기록한다.
        assert!(rel.on_receive(4, 2, payload(2)));
        assert!(rel.on_receive(4, 0, payload(0)));
        assert!(rel.on_receive(4, 1, payload(1)));
        assert_eq!(rel.recv_next(), 0);
        // 0, 1, 2가 모였으므로 한 번에 순서대로 나온다.
        let ordered: Vec<u32> = rel.take_in_order().into_iter().map(|i| i.packet_id).collect();
        assert_eq!(ordered, vec![0, 1, 2]);
        assert_eq!(rel.recv_next(), 3);
        // 받은 순서대로 ACK 대기열에 들어 있다.
        assert_eq!(rel.take_acks(16), vec![2, 0, 1]);
        assert!(!rel.has_pending_acks());
    }

    #[test]
    fn duplicate_replay_and_window_overflow_are_rejected() {
        let mut rel = Reliable::new();
        assert!(rel.on_receive(4, 0, payload(0)));
        // 아직 소비하지 않은 같은 packet-id가 또 오면 버리고 ACK만 다시 보낸다.
        assert!(!rel.on_receive(4, 0, payload(9)));
        assert_eq!(rel.take_acks(8), vec![0]);
        let out = rel.take_in_order();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, payload(0));
        assert_eq!(rel.recv_next(), 1);
        // 이미 소비한 패킷의 재전송은 전달하지 않고 ACK만 다시 보낸다.
        assert!(!rel.on_receive(4, 0, payload(7)));
        assert_eq!(rel.take_acks(8), vec![0]);
        assert!(rel.take_in_order().is_empty());
        // 창 밖(너무 먼 미래) 패킷은 버리고 ACK하지도 않는다.
        assert!(!rel.on_receive(4, 1 + RECV_WINDOW, payload(1)));
        assert!(rel.take_acks(8).is_empty());
        assert_eq!(rel.recv_next(), 1);
    }

    #[test]
    fn take_acks_respects_limit_and_keeps_rest() {
        let mut rel = Reliable::new();
        for pid in 0..10 {
            assert!(rel.on_receive(4, pid, payload(pid as u8)));
        }
        assert_eq!(rel.pending_ack_count(), 10);
        assert_eq!(rel.take_acks(4), vec![0, 1, 2, 3]);
        assert_eq!(rel.take_acks(4), vec![4, 5, 6, 7]);
        assert!(rel.has_pending_acks());
        assert_eq!(rel.take_acks(8), vec![8, 9]);
        assert!(!rel.has_pending_acks());
        assert!(rel.take_acks(4).is_empty());
    }
}
