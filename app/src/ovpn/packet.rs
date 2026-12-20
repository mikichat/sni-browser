//! OpenVPN TCP 패킷의 와이어 형식(2바이트 길이 프레이밍, opcode/key_id, 세션 ID, ACK 배열, packet-id)을 인코드·디코드한다.

/// TCP 모드에서 패킷 앞에 붙는 2바이트 길이 필드의 크기.
pub const TCP_LEN_SIZE: usize = 2;
/// 세션 ID 크기.
pub const SESSION_ID_LEN: usize = 8;
/// ACK 하나의 크기(packet-id, 빅엔디언 4바이트).
pub const ACK_ID_LEN: usize = 4;
/// ACK가 아닌 제어 패킷에 실을 수 있는 최대 ACK 수. SoftEther는 4개를 넘는 ACK가 든 패킷을 버린다.
pub const MAX_ACKS_PIGGYBACK: usize = 4;
/// P_ACK_V1 전용 패킷에 실을 수 있는 최대 ACK 수(SoftEther 상수 OPENVPN_MAX_NUMACK와 같다).
pub const MAX_ACKS_DEDICATED: usize = 8;

/// P_CONTROL_HARD_RESET_CLIENT_V1 (key-method 1, 지원하지 않음).
pub const P_CONTROL_HARD_RESET_CLIENT_V1: u8 = 1;
/// P_CONTROL_HARD_RESET_SERVER_V1 (key-method 1, 지원하지 않음).
pub const P_CONTROL_HARD_RESET_SERVER_V1: u8 = 2;
/// P_CONTROL_SOFT_RESET_V1 (재키 협상).
pub const P_CONTROL_SOFT_RESET_V1: u8 = 3;
/// P_CONTROL_V1 (TLS 제어 데이터).
pub const P_CONTROL_V1: u8 = 4;
/// P_ACK_V1 (전용 ACK 패킷).
pub const P_ACK_V1: u8 = 5;
/// P_DATA_V1 (데이터 채널).
pub const P_DATA_V1: u8 = 6;
/// P_CONTROL_HARD_RESET_CLIENT_V2 (key-method 2 클라이언트 연결 요청).
pub const P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
/// P_CONTROL_HARD_RESET_SERVER_V2 (key-method 2 서버 응답).
pub const P_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
/// P_DATA_V2 (peer-id가 붙은 데이터 채널).
pub const P_DATA_V2: u8 = 9;

/// opcode가 들어 있는 상위 5비트의 이동량.
pub const P_OPCODE_SHIFT: u8 = 3;
/// key_id(또는 P_DATA_V2의 peer-id 상위 비트)를 꺼내는 하위 3비트 마스크.
pub const P_KEY_ID_MASK: u8 = 0x07;

/// 제어 채널 패킷. TCP 길이 필드는 포함하지 않는다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPacket {
    pub opcode: u8,
    pub key_id: u8,
    /// 보내는 쪽(자신)의 세션 ID.
    pub session_id: [u8; SESSION_ID_LEN],
    /// 상대 제어 패킷의 packet-id 목록을 받았다고 알리는 ACK.
    pub acks: Vec<u32>,
    /// ACK가 있을 때만 있는 상대(받는 쪽)의 세션 ID.
    pub ack_session_id: Option<[u8; SESSION_ID_LEN]>,
    /// P_ACK_V1이 아니면 있는 이 메시지의 신뢰 계층 packet-id.
    pub packet_id: Option<u32>,
    /// P_CONTROL_V1이면 TLS 암호문 조각, 하드 리셋이면 비어 있다.
    pub payload: Vec<u8>,
}

/// 데이터 채널 패킷. opcode 바이트와 P_DATA_V2의 peer-id 헤더를 뺀 본문만 담는다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPacket {
    pub opcode: u8,
    /// P_DATA_V1의 key_id. P_DATA_V2에서는 0으로 둔다.
    pub key_id: u8,
    /// P_DATA_V2의 24비트 peer-id. P_DATA_V1이면 None.
    pub peer_id: Option<u32>,
    /// HMAC || IV || 암호문 (또는 암호화되지 않은 원시 데이터).
    pub body: Vec<u8>,
}

/// 첫 바이트에서 opcode(상위 5비트)를 읽는다.
pub fn opcode_of(first: u8) -> u8 {
    first >> P_OPCODE_SHIFT
}

/// 첫 바이트에서 key_id(하위 3비트)를 읽는다.
pub fn key_id_of(first: u8) -> u8 {
    first & P_KEY_ID_MASK
}

/// 제어 채널 opcode인지. P_DATA_V1(6)은 제어 채널이 아니므로 제외한다.
pub fn is_control_opcode(opcode: u8) -> bool {
    matches!(opcode, P_CONTROL_HARD_RESET_CLIENT_V1..=P_ACK_V1)
        || matches!(opcode, P_CONTROL_HARD_RESET_CLIENT_V2 | P_CONTROL_HARD_RESET_SERVER_V2)
}

/// 데이터 채널 opcode인지.
pub fn is_data_opcode(opcode: u8) -> bool {
    opcode == P_DATA_V1 || opcode == P_DATA_V2
}

/// TCP 모드 프레임을 만든다: 2바이트 빅엔디언 길이 + 본문.
pub fn tcp_frame(payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.is_empty() {
        return Err("빈 TCP 프레임은 보낼 수 없습니다".to_string());
    }
    if payload.len() > u16::MAX as usize {
        return Err(format!("TCP 프레임이 너무 큽니다: {}바이트", payload.len()));
    }
    let mut out = Vec::with_capacity(TCP_LEN_SIZE + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// 제어 패킷을 TCP 길이 필드 없는 본문으로 인코드한다.
/// ACK 수가 상한을 넘으면 앞에서부터 상한만큼만 싣는다(남은 ACK는 호출자가 따로 보낸다).
pub fn encode_control(pkt: &ControlPacket) -> Result<Vec<u8>, String> {
    if !is_control_opcode(pkt.opcode) {
        return Err(format!("제어 패킷 opcode가 아닙니다: {}", pkt.opcode));
    }
    if pkt.key_id > P_KEY_ID_MASK {
        return Err(format!("key_id가 3비트를 넘습니다: {}", pkt.key_id));
    }
    let max_acks = if pkt.opcode == P_ACK_V1 {
        MAX_ACKS_DEDICATED
    } else {
        MAX_ACKS_PIGGYBACK
    };
    let ack_count = pkt.acks.len().min(max_acks);
    let mut out = Vec::with_capacity(1 + SESSION_ID_LEN + 1 + ack_count * ACK_ID_LEN + SESSION_ID_LEN + 4 + pkt.payload.len());
    out.push((pkt.opcode << P_OPCODE_SHIFT) | pkt.key_id);
    out.extend_from_slice(&pkt.session_id);
    out.push(ack_count as u8);
    for ack in &pkt.acks[..ack_count] {
        out.extend_from_slice(&ack.to_be_bytes());
    }
    if ack_count > 0 {
        let sid = pkt
            .ack_session_id
            .ok_or_else(|| "ACK가 있는데 상대 세션 ID가 없습니다".to_string())?;
        out.extend_from_slice(&sid);
    }
    if pkt.opcode == P_ACK_V1 {
        if !pkt.payload.is_empty() {
            return Err("P_ACK_V1 패킷에 페이로드가 있습니다".to_string());
        }
    } else {
        let pid = pkt
            .packet_id
            .ok_or_else(|| "제어 패킷에 packet-id가 없습니다".to_string())?;
        out.extend_from_slice(&pid.to_be_bytes());
        out.extend_from_slice(&pkt.payload);
    }
    Ok(out)
}

/// TCP 길이 필드를 뺀 제어 패킷 본문을 디코드한다.
pub fn decode_control(body: &[u8]) -> Result<ControlPacket, String> {
    if body.len() < 1 + SESSION_ID_LEN + 1 {
        return Err(format!("제어 패킷이 너무 짧습니다({}바이트)", body.len()));
    }
    let opcode = opcode_of(body[0]);
    let key_id = key_id_of(body[0]);
    if !is_control_opcode(opcode) {
        return Err(format!("제어 채널 opcode가 아닙니다: {opcode}"));
    }
    let mut session_id = [0u8; SESSION_ID_LEN];
    session_id.copy_from_slice(&body[1..1 + SESSION_ID_LEN]);
    let mut pos = 1 + SESSION_ID_LEN;
    let ack_count = body[pos] as usize;
    pos += 1;
    if ack_count > MAX_ACKS_DEDICATED {
        return Err(format!("ACK 개수가 너무 많습니다: {ack_count}"));
    }
    let acks_len = ack_count * ACK_ID_LEN + if ack_count > 0 { SESSION_ID_LEN } else { 0 };
    if body.len() < pos + acks_len {
        return Err("제어 패킷의 ACK 부분이 잘렸습니다".to_string());
    }
    let mut acks = Vec::with_capacity(ack_count);
    for _ in 0..ack_count {
        let v = u32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        acks.push(v);
        pos += ACK_ID_LEN;
    }
    let ack_session_id = if ack_count > 0 {
        let mut sid = [0u8; SESSION_ID_LEN];
        sid.copy_from_slice(&body[pos..pos + SESSION_ID_LEN]);
        pos += SESSION_ID_LEN;
        Some(sid)
    } else {
        None
    };
    if opcode == P_ACK_V1 {
        if pos != body.len() {
            return Err("P_ACK_V1 패킷 뒤에 예상 밖의 바이트가 있습니다".to_string());
        }
        return Ok(ControlPacket {
            opcode,
            key_id,
            session_id,
            acks,
            ack_session_id,
            packet_id: None,
            payload: Vec::new(),
        });
    }
    if body.len() < pos + 4 {
        return Err("제어 패킷의 packet-id가 잘렸습니다".to_string());
    }
    let packet_id = u32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
    pos += 4;
    Ok(ControlPacket {
        opcode,
        key_id,
        session_id,
        acks,
        ack_session_id,
        packet_id: Some(packet_id),
        payload: body[pos..].to_vec(),
    })
}

/// 데이터 패킷을 TCP 길이 필드 없는 본문으로 인코드한다.
pub fn encode_data(pkt: &DataPacket) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(3 + pkt.body.len());
    match pkt.opcode {
        P_DATA_V1 => {
            if pkt.peer_id.is_some() {
                return Err("P_DATA_V1 패킷에 peer-id가 있습니다".to_string());
            }
            if pkt.key_id > P_KEY_ID_MASK {
                return Err(format!("key_id가 3비트를 넘습니다: {}", pkt.key_id));
            }
            out.push((P_DATA_V1 << P_OPCODE_SHIFT) | pkt.key_id);
        }
        P_DATA_V2 => {
            let peer = pkt.peer_id.ok_or_else(|| "P_DATA_V2 패킷에 peer-id가 없습니다".to_string())?;
            if peer > 0x00ff_ffff {
                return Err(format!("peer-id가 24비트를 넘습니다: {peer}"));
            }
            if pkt.key_id > P_KEY_ID_MASK {
                return Err(format!("key_id가 3비트를 넘습니다: {}", pkt.key_id));
            }
            // 헤더는 4바이트: opcode<<3 | key_id, 그다음 peer-id 24비트.
            out.push((P_DATA_V2 << P_OPCODE_SHIFT) | pkt.key_id);
            out.extend_from_slice(&peer.to_be_bytes()[1..]);
        }
        other => return Err(format!("데이터 채널 opcode가 아닙니다: {other}")),
    }
    out.extend_from_slice(&pkt.body);
    Ok(out)
}

/// TCP 길이 필드를 뺀 데이터 패킷 본문을 디코드한다.
pub fn decode_data(body: &[u8]) -> Result<DataPacket, String> {
    if body.is_empty() {
        return Err("데이터 패킷이 비어 있습니다".to_string());
    }
    let opcode = opcode_of(body[0]);
    let low = key_id_of(body[0]);
    match opcode {
        P_DATA_V1 => Ok(DataPacket {
            opcode,
            key_id: low,
            peer_id: None,
            body: body[1..].to_vec(),
        }),
        P_DATA_V2 => {
            if body.len() < 4 {
                return Err("P_DATA_V2 헤더가 짧습니다".to_string());
            }
            let peer = u32::from_be_bytes([0, body[1], body[2], body[3]]);
            Ok(DataPacket {
                opcode,
                key_id: low,
                peer_id: Some(peer),
                body: body[4..].to_vec(),
            })
        }
        other => Err(format!("데이터 채널 opcode가 아닙니다: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(seed: u8) -> [u8; 8] {
        [seed, seed + 1, seed + 2, seed + 3, seed + 4, seed + 5, seed + 6, seed + 7]
    }

    #[test]
    fn hard_reset_client_v2_wire_layout() {
        // 패킷 ID 0, ACK 없음, 페이로드 없음: 1 + 8 + 1 + 4 = 14바이트 본문.
        let pkt = ControlPacket {
            opcode: P_CONTROL_HARD_RESET_CLIENT_V2,
            key_id: 0,
            session_id: sid(1),
            acks: Vec::new(),
            ack_session_id: None,
            packet_id: Some(0),
            payload: Vec::new(),
        };
        let body = encode_control(&pkt).unwrap();
        assert_eq!(body.len(), 14);
        assert_eq!(body[0], 0x38);
        assert_eq!(&body[1..9], &sid(1));
        assert_eq!(body[9], 0);
        assert_eq!(&body[10..14], &[0, 0, 0, 0]);
        let framed = tcp_frame(&body).unwrap();
        assert_eq!(&framed[..2], &[0x00, 0x0e]);
        let back = decode_control(&body).unwrap();
        assert_eq!(back, pkt);
    }

    #[test]
    fn control_v1_with_ack_and_payload_roundtrip() {
        let pkt = ControlPacket {
            opcode: P_CONTROL_V1,
            key_id: 0,
            session_id: sid(10),
            acks: vec![0, 3, 7],
            ack_session_id: Some(sid(50)),
            packet_id: Some(5),
            payload: vec![1, 2, 3, 4, 5],
        };
        let body = encode_control(&pkt).unwrap();
        // 1 + 8 + 1 + 3*4 + 8 + 4 + 5 = 39
        assert_eq!(body.len(), 39);
        assert_eq!(body[0], (P_CONTROL_V1 << 3) | 0);
        assert_eq!(body[9], 3);
        assert_eq!(&body[10..14], &0u32.to_be_bytes());
        assert_eq!(&body[22..30], &sid(50));
        assert_eq!(&body[30..34], &5u32.to_be_bytes());
        assert_eq!(&body[34..], &[1, 2, 3, 4, 5]);
        assert_eq!(decode_control(&body).unwrap(), pkt);
    }

    #[test]
    fn ack_v1_has_no_packet_id_or_payload() {
        let pkt = ControlPacket {
            opcode: P_ACK_V1,
            key_id: 0,
            session_id: sid(2),
            acks: vec![4, 9],
            ack_session_id: Some(sid(20)),
            packet_id: None,
            payload: Vec::new(),
        };
        let body = encode_control(&pkt).unwrap();
        // 1 + 8 + 1 + 2*4 + 8 = 26
        assert_eq!(body.len(), 26);
        assert_eq!(body[0], P_ACK_V1 << 3);
        let back = decode_control(&body).unwrap();
        assert_eq!(back, pkt);
        assert!(back.packet_id.is_none());
    }

    #[test]
    fn ack_count_is_capped_per_packet_kind() {
        let mut pkt = ControlPacket {
            opcode: P_CONTROL_V1,
            key_id: 0,
            session_id: sid(0),
            acks: vec![1, 2, 3, 4, 5, 6],
            ack_session_id: Some(sid(9)),
            packet_id: Some(1),
            payload: vec![0xaa],
        };
        let body = encode_control(&pkt).unwrap();
        let parsed = decode_control(&body).unwrap();
        assert_eq!(parsed.acks, vec![1, 2, 3, 4]);

        pkt.opcode = P_ACK_V1;
        pkt.packet_id = None;
        pkt.payload.clear();
        let body = encode_control(&pkt).unwrap();
        let parsed = decode_control(&body).unwrap();
        assert_eq!(parsed.acks, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn encode_rejects_missing_parts_and_bad_opcode() {
        let no_sid = ControlPacket {
            opcode: P_CONTROL_V1,
            key_id: 0,
            session_id: sid(0),
            acks: vec![1],
            ack_session_id: None,
            packet_id: Some(1),
            payload: Vec::new(),
        };
        assert!(encode_control(&no_sid).is_err());

        let no_pid = ControlPacket {
            opcode: P_CONTROL_V1,
            key_id: 0,
            session_id: sid(0),
            acks: Vec::new(),
            ack_session_id: None,
            packet_id: None,
            payload: Vec::new(),
        };
        assert!(encode_control(&no_pid).is_err());

        let wrong = ControlPacket {
            opcode: P_DATA_V1,
            key_id: 0,
            session_id: sid(0),
            acks: Vec::new(),
            ack_session_id: None,
            packet_id: Some(0),
            payload: Vec::new(),
        };
        assert!(encode_control(&wrong).is_err());
    }

    #[test]
    fn decode_rejects_truncated_and_unknown() {
        assert!(decode_control(&[0x38, 1, 2]).is_err());
        let mut body = vec![(P_CONTROL_V1 << 3), 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(decode_control(&body).is_err()); // packet-id 없음
        body.extend_from_slice(&[0, 0, 0, 1]);
        assert!(decode_control(&body).is_ok());
        body[0] = P_DATA_V1 << 3;
        assert!(decode_control(&body).is_err());
        let mut bad_ack = vec![(P_ACK_V1 << 3), 0, 0, 0, 0, 0, 0, 0, 0, 9];
        bad_ack.extend_from_slice(&[0u8; 64]);
        assert!(decode_control(&bad_ack).is_err());
    }

    #[test]
    fn data_v1_roundtrip_and_v2_peer_id() {
        let pkt = DataPacket {
            opcode: P_DATA_V1,
            key_id: 0,
            peer_id: None,
            body: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let body = encode_data(&pkt).unwrap();
        assert_eq!(body[0], P_DATA_V1 << 3);
        assert_eq!(decode_data(&body).unwrap(), pkt);

        let v2 = DataPacket {
            opcode: P_DATA_V2,
            key_id: 0,
            peer_id: Some(0x12_3456),
            body: vec![9, 8, 7],
        };
        let body = encode_data(&v2).unwrap();
        assert_eq!(body.len(), 4 + 3);
        assert_eq!(&body[..4], &[P_DATA_V2 << 3, 0x12, 0x34, 0x56]);
        let parsed = decode_data(&body).unwrap();
        assert_eq!(parsed.opcode, P_DATA_V2);
        assert_eq!(parsed.peer_id, Some(0x12_3456));
        assert_eq!(parsed.body, vec![9, 8, 7]);
    }

    #[test]
    fn data_encode_rejects_bad_inputs() {
        let v1_with_peer = DataPacket {
            opcode: P_DATA_V1,
            key_id: 0,
            peer_id: Some(1),
            body: Vec::new(),
        };
        assert!(encode_data(&v1_with_peer).is_err());
        let v2_no_peer = DataPacket {
            opcode: P_DATA_V2,
            key_id: 0,
            peer_id: None,
            body: Vec::new(),
        };
        assert!(encode_data(&v2_no_peer).is_err());
        assert!(decode_data(&[]).is_err());
        assert!(decode_data(&[0x30, 1]).is_err() == false); // V1 본문은 1바이트도 허용
        assert!(decode_data(&[(P_DATA_V2 << 3), 0]).is_err());
        assert!(decode_data(&[0x38]).is_err());
    }

    #[test]
    fn tcp_frame_rejects_empty_and_too_large() {
        assert!(tcp_frame(&[]).is_err());
        assert!(tcp_frame(&vec![0u8; 70000]).is_err());
        let f = tcp_frame(&[1, 2, 3]).unwrap();
        assert_eq!(f, vec![0, 3, 1, 2, 3]);
    }
}
