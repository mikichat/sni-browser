//! OpenVPN 데이터 채널(P_DATA_V1/P_DATA_V2): HMAC-SHA1 || IV || AES-128-CBC(packet-id || IP 패킷)과 재생 방지 창을 구현한다.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;

use super::keys::{DirectionalKeys, CIPHER_KEY_LEN, HMAC_KEY_LEN};
use super::packet::{DataPacket, P_DATA_V1, P_DATA_V2};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha1 = Hmac<Sha1>;

/// HMAC-SHA1 출력 크기.
pub const HMAC_LEN: usize = HMAC_KEY_LEN;
/// AES-CBC 초기화 벡터 크기.
pub const IV_LEN: usize = 16;
/// AES 블록 크기.
pub const BLOCK_SIZE: usize = 16;
/// 암호문 안의 packet-id 크기(4바이트 빅엔디언, CBC TLS 모드의 짧은 형식).
pub const PACKET_ID_LEN: usize = 4;
/// 재생 방지 창 크기(패킷 수).
pub const REPLAY_WINDOW: u32 = 64;

/// OpenVPN keepalive ping 매직 바이트(16바이트). 데이터 채널로 암호화되어 온다.
pub const PING_STRING: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7,
    0x48,
];

/// 데이터 채널 packet-id 재생 방지 창.
/// 가장 큰 packet-id(max)와 그 이하 최근 REPLAY_WINDOW개를 비트로 기억한다.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayWindow {
    max: u32,
    bits: u64,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// packet-id가 새것인지(재생·창 밖이 아닌지) 확인만 한다.
    pub fn check(&self, packet_id: u32) -> bool {
        if packet_id == 0 {
            return false;
        }
        if self.max == 0 || packet_id > self.max {
            return true;
        }
        let diff = self.max - packet_id;
        diff < REPLAY_WINDOW && (self.bits & (1u64 << diff)) == 0
    }

    /// 새 packet-id면 창에 기록하고 true, 재생·창 밖·0이면 false.
    pub fn check_and_update(&mut self, packet_id: u32) -> bool {
        if !self.check(packet_id) {
            return false;
        }
        if self.max == 0 {
            self.max = packet_id;
            self.bits = 1;
            return true;
        }
        if packet_id > self.max {
            let shift = packet_id - self.max;
            if shift >= REPLAY_WINDOW {
                self.bits = 1;
            } else {
                self.bits = (self.bits << shift) | 1;
            }
            self.max = packet_id;
        } else {
            let diff = self.max - packet_id;
            self.bits |= 1u64 << diff;
        }
        true
    }

    /// 지금까지 받은 가장 큰 packet-id. 아직 없으면 0.
    pub fn highest(&self) -> u32 {
        self.max
    }
}

/// 데이터 채널 암복호화 상태.
#[derive(Debug)]
pub struct DataChannel {
    send_cipher: [u8; CIPHER_KEY_LEN],
    send_hmac: [u8; HMAC_KEY_LEN],
    recv_cipher: [u8; CIPHER_KEY_LEN],
    recv_hmac: [u8; HMAC_KEY_LEN],
    send_packet_id: u32,
    replay: ReplayWindow,
    rng: ring::rand::SystemRandom,
}

impl DataChannel {
    /// 방향별 키를 받아 만든다. send_packet_id는 OpenVPN처럼 1부터 시작한다.
    pub fn new(keys: DirectionalKeys) -> Self {
        Self {
            send_cipher: keys.send_cipher,
            send_hmac: keys.send_hmac,
            recv_cipher: keys.recv_cipher,
            recv_hmac: keys.recv_hmac,
            send_packet_id: 1,
            replay: ReplayWindow::new(),
            rng: ring::rand::SystemRandom::new(),
        }
    }

    /// 지금까지 받은 가장 큰 수신 packet-id.
    pub fn highest_recv_packet_id(&self) -> u32 {
        self.replay.highest()
    }

    /// 다음에 보낼 packet-id.
    pub fn next_send_packet_id(&self) -> u32 {
        self.send_packet_id
    }

    /// IP 패킷을 암호화해 P_DATA_V1 패킷으로 만든다.
    /// 평문 = packet-id(4) || payload. HMAC-SHA1은 IV || 암호문 위에 계산한다.
    pub fn encrypt(&mut self, payload: &[u8]) -> Result<DataPacket, String> {
        use ring::rand::SecureRandom;
        if self.send_packet_id == 0 || self.send_packet_id == u32::MAX {
            return Err(format!("데이터 채널 packet-id를 더 쓸 수 없습니다: {}", self.send_packet_id));
        }
        let pid = self.send_packet_id;
        let mut plain = Vec::with_capacity(PACKET_ID_LEN + payload.len() + BLOCK_SIZE);
        plain.extend_from_slice(&pid.to_be_bytes());
        plain.extend_from_slice(payload);
        let msg_len = plain.len();
        let pad = BLOCK_SIZE - (msg_len % BLOCK_SIZE);
        plain.resize(msg_len + pad, 0);

        let mut iv = [0u8; IV_LEN];
        self.rng
            .fill(&mut iv)
            .map_err(|e| format!("데이터 채널 IV 난수 생성 실패: {e:?}"))?;

        let ciphertext = Aes128CbcEnc::new(&self.send_cipher.into(), &iv.into())
            .encrypt_padded_mut::<Pkcs7>(&mut plain, msg_len)
            .map_err(|e| format!("AES-128-CBC 암호화 실패: {e:?}"))?;

        let mut mac = HmacSha1::new_from_slice(&self.send_hmac).expect("HMAC-SHA1 키 길이는 제한이 없다");
        mac.update(&iv);
        mac.update(ciphertext);
        let tag = mac.finalize().into_bytes();

        let mut body = Vec::with_capacity(HMAC_LEN + IV_LEN + ciphertext.len());
        body.extend_from_slice(&tag);
        body.extend_from_slice(&iv);
        body.extend_from_slice(ciphertext);
        self.send_packet_id += 1;
        Ok(DataPacket {
            opcode: P_DATA_V1,
            key_id: 0,
            peer_id: None,
            body,
        })
    }

    /// 데이터 패킷을 검증·복호화해 IP 패킷을 돌려준다.
    /// HMAC 불일치, 패딩 오류, 재생·중복·창 밖 packet-id는 Err다.
    pub fn decrypt(&mut self, packet: &DataPacket) -> Result<Vec<u8>, String> {
        if packet.opcode != P_DATA_V1 && packet.opcode != P_DATA_V2 {
            return Err(format!("데이터 채널 opcode가 아닙니다: {}", packet.opcode));
        }
        if packet.opcode == P_DATA_V1 && packet.key_id != 0 {
            return Err(format!("데이터 채널 key_id {}는 이 세션에 없습니다", packet.key_id));
        }
        let body = &packet.body;
        if body.len() < HMAC_LEN + IV_LEN + BLOCK_SIZE {
            return Err(format!("데이터 패킷이 너무 짧습니다({}바이트)", body.len()));
        }
        let (tag, rest) = body.split_at(HMAC_LEN);
        let (iv, ciphertext) = rest.split_at(IV_LEN);
        if ciphertext.len() % BLOCK_SIZE != 0 {
            return Err(format!("데이터 암호문 길이가 블록 크기의 배수가 아닙니다: {}", ciphertext.len()));
        }
        let mut mac = HmacSha1::new_from_slice(&self.recv_hmac).expect("HMAC-SHA1 키 길이는 제한이 없다");
        mac.update(iv);
        mac.update(ciphertext);
        mac.verify_slice(tag).map_err(|_| "데이터 패킷 HMAC 검증 실패".to_string())?;

        let iv_arr: [u8; IV_LEN] = iv.try_into().expect("IV 길이는 16바이트");
        let mut buf = ciphertext.to_vec();
        let plain = Aes128CbcDec::new(&self.recv_cipher.into(), &iv_arr.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|_| "데이터 패킷 AES-128-CBC 복호화·패딩 검증 실패".to_string())?;
        if plain.len() < PACKET_ID_LEN {
            return Err("데이터 평문이 packet-id보다 짧습니다".to_string());
        }
        let pid = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
        let payload = plain[PACKET_ID_LEN..].to_vec();
        if !self.replay.check_and_update(pid) {
            return Err(format!("데이터 패킷 재생·중복·창 밖 packet-id: {pid}"));
        }
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_keys() -> DirectionalKeys {
        DirectionalKeys {
            send_cipher: [1u8; 16],
            send_hmac: [2u8; 20],
            recv_cipher: [3u8; 16],
            recv_hmac: [4u8; 20],
        }
    }

    fn server_keys() -> DirectionalKeys {
        let c = client_keys();
        DirectionalKeys {
            send_cipher: c.recv_cipher,
            send_hmac: c.recv_hmac,
            recv_cipher: c.send_cipher,
            recv_hmac: c.send_hmac,
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_both_directions() {
        let mut client = DataChannel::new(client_keys());
        let mut server = DataChannel::new(server_keys());
        let ip = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 8, 8, 8, 8, 10, 0, 0, 2];
        let p1 = client.encrypt(&ip).unwrap();
        // P_DATA_V1 opcode/key_id = 0x30, 본문 = HMAC 20 + IV 16 + 블록 배수.
        assert_eq!(p1.opcode, P_DATA_V1);
        assert_eq!(p1.key_id, 0);
        assert_eq!(p1.body.len(), HMAC_LEN + IV_LEN + 32); // 4+20 = 24 평문 + 8 패딩 = 32
        assert_eq!(server.decrypt(&p1).unwrap(), ip);
        assert_eq!(client.next_send_packet_id(), 2);

        // 반대 방향은 서버 키로 암호화하고 클라이언트 키로 복호화한다.
        let reply = b"reply-bytes".to_vec();
        let p2 = server.encrypt(&reply).unwrap();
        assert_eq!(client.decrypt(&p2).unwrap(), reply);
        assert_eq!(client.highest_recv_packet_id(), 1);
        assert_eq!(server.highest_recv_packet_id(), 1);
    }

    #[test]
    fn empty_and_block_aligned_payloads_roundtrip() {
        let mut client = DataChannel::new(client_keys());
        let mut server = DataChannel::new(server_keys());
        for payload in [vec![], vec![0u8; 11], vec![0u8; 12], vec![0u8; 28]] {
            let p = client.encrypt(&payload).unwrap();
            // packet-id 4바이트 + payload가 블록 경계여도 한 블록 패딩이 붙는다.
            let pt_len = PACKET_ID_LEN + payload.len();
            let padded = pt_len + (BLOCK_SIZE - pt_len % BLOCK_SIZE);
            assert_eq!(p.body.len(), HMAC_LEN + IV_LEN + padded);
            assert_eq!(server.decrypt(&p).unwrap(), payload);
        }
    }

    #[test]
    fn tampered_hmac_iv_or_ciphertext_is_rejected() {
        let mut client = DataChannel::new(client_keys());
        let mut server = DataChannel::new(server_keys());
        let original = client.encrypt(b"ip-packet").unwrap();

        let mut bad_tag = original.clone();
        bad_tag.body[0] ^= 1;
        assert!(server.decrypt(&bad_tag).unwrap_err().contains("HMAC"));

        let mut bad_iv = original.clone();
        bad_iv.body[HMAC_LEN] ^= 1;
        assert!(server.decrypt(&bad_iv).is_err());

        let mut bad_ct = original.clone();
        let last = bad_ct.body.len() - 1;
        bad_ct.body[last] ^= 0x80;
        assert!(server.decrypt(&bad_ct).is_err());

        // 변조 시도는 재생 창을 소비하지 않으므로 원본은 아직 받을 수 있다.
        assert_eq!(server.decrypt(&original).unwrap(), b"ip-packet");
    }

    #[test]
    fn replay_and_duplicate_packet_ids_are_rejected() {
        let mut client = DataChannel::new(client_keys());
        let mut server = DataChannel::new(server_keys());
        let p1 = client.encrypt(b"one").unwrap();
        let p2 = client.encrypt(b"two").unwrap();
        assert_eq!(server.decrypt(&p1).unwrap(), b"one");
        let err = server.decrypt(&p1).unwrap_err();
        assert!(err.contains("재생"), "err={err}");
        assert_eq!(server.decrypt(&p2).unwrap(), b"two");
        // 재전송으로 같은 패킷이 한 번 더 와도 거부한다.
        assert!(server.decrypt(&p2).is_err());
    }

    #[test]
    fn out_of_order_within_window_is_accepted_once() {
        let mut client = DataChannel::new(client_keys());
        let mut server = DataChannel::new(server_keys());
        let p1 = client.encrypt(b"one").unwrap();
        let p2 = client.encrypt(b"two").unwrap();
        let p3 = client.encrypt(b"three").unwrap();
        // 3번이 먼저 오고 1, 2번이 뒤따라 온다.
        assert_eq!(server.decrypt(&p3).unwrap(), b"three");
        assert_eq!(server.decrypt(&p1).unwrap(), b"one");
        assert_eq!(server.decrypt(&p2).unwrap(), b"two");
        assert!(server.decrypt(&p1).is_err());
        assert!(server.decrypt(&p2).is_err());
        assert!(server.decrypt(&p3).is_err());
        assert_eq!(server.highest_recv_packet_id(), 3);
    }

    #[test]
    fn wrong_direction_key_fails() {
        let mut client = DataChannel::new(client_keys());
        let mut wrong = DataChannel::new(client_keys()); // 같은 방향 키로 복호화 시도
        let p = client.encrypt(b"x").unwrap();
        assert!(wrong.decrypt(&p).is_err());
    }

    #[test]
    fn replay_window_edges() {
        let mut w = ReplayWindow::new();
        assert!(!w.check_and_update(0));
        assert!(w.check(1));
        assert!(w.check_and_update(1));
        assert!(!w.check_and_update(1));
        // 큰 값으로 건너뛰면 창을 비우고 새 기준으로 삼는다.
        assert!(w.check_and_update(100));
        assert!(!w.check_and_update(1));
        assert!(!w.check(100 - REPLAY_WINDOW));
        assert!(w.check(100 - REPLAY_WINDOW + 1));
        assert!(w.check_and_update(100 - REPLAY_WINDOW + 1));
        assert!(!w.check_and_update(100 - REPLAY_WINDOW + 1));
        // 연속 증가.
        let mut w2 = ReplayWindow::new();
        for pid in 1..=200u32 {
            assert!(w2.check_and_update(pid));
        }
        for pid in 137..=200u32 {
            assert!(!w2.check_and_update(pid));
        }
        assert!(!w2.check_and_update(136));
        assert!(!w2.check_and_update(135));
    }
}
