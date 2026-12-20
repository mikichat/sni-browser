//! key-method 2 키 교환과 OpenVPN TLS 1.0 PRF 키 확장(P_MD5 XOR P_SHA1)을 구현한다.

use hmac::{Hmac, Mac};
use md5::Md5;
use ring::rand::{SecureRandom, SystemRandom};
use sha1::Sha1;

type HmacMd5 = Hmac<Md5>;
type HmacSha1 = Hmac<Sha1>;

/// key-method 번호 2.
pub const KEY_METHOD_2: u8 = 2;
/// key-method 바이트에서 아래 3비트만 메서드 번호다.
pub const KEY_METHOD_MASK: u8 = 0x07;
/// 클라이언트가 만드는 pre-master secret 크기.
pub const PRE_MASTER_LEN: usize = 48;
/// random1·random2 크기.
pub const RANDOM_LEN: usize = 32;
/// master secret 크기.
pub const MASTER_SECRET_LEN: usize = 48;

/// OpenVPN `struct key` 하나의 크기: cipher 64바이트 + hmac 64바이트.
pub const KEY_STRUCT_LEN: usize = 128;
/// key expansion 결과(key2.keys[2]) 크기.
pub const KEY_BLOCK_LEN: usize = KEY_STRUCT_LEN * 2;
/// `struct key` 안 cipher 키의 오프셋.
pub const CIPHER_OFFSET_IN_KEY: usize = 0;
/// `struct key` 안 hmac 키의 오프셋.
pub const HMAC_OFFSET_IN_KEY: usize = 64;
/// AES-128-CBC 키 길이.
pub const CIPHER_KEY_LEN: usize = 16;
/// HMAC-SHA1 키 길이.
pub const HMAC_KEY_LEN: usize = 20;
/// 옵션 문자열 최대 길이(수신 측 파싱 방어용).
const OPTIONS_LIMIT: usize = 1024;
/// 사용자 이름·비밀번호 문자열 최대 길이.
const USER_PASS_LIMIT: usize = 128;
/// peer-info 문자열 최대 길이.
const PEER_INFO_LIMIT: usize = 4096;

/// OpenVPN PRF 라벨(마스터 시크릿).
pub const LABEL_MASTER_SECRET: &str = "OpenVPN master secret";
/// OpenVPN PRF 라벨(키 확장).
pub const LABEL_KEY_EXPANSION: &str = "OpenVPN key expansion";

/// 클라이언트가 만드는 키 원천 자료.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientKeySource {
    pub pre_master: [u8; PRE_MASTER_LEN],
    pub random1: [u8; RANDOM_LEN],
    pub random2: [u8; RANDOM_LEN],
}

impl ClientKeySource {
    /// 운영체제 난수원으로 pre-master secret과 random1·random2를 만든다.
    pub fn generate() -> Result<Self, String> {
        let mut src = Self {
            pre_master: [0u8; PRE_MASTER_LEN],
            random1: [0u8; RANDOM_LEN],
            random2: [0u8; RANDOM_LEN],
        };
        fill_random(&mut src.pre_master)?;
        fill_random(&mut src.random1)?;
        fill_random(&mut src.random2)?;
        Ok(src)
    }
}

/// 시스템 난수원(ring)으로 버퍼를 채운다.
pub fn fill_random(dst: &mut [u8]) -> Result<(), String> {
    SystemRandom::new()
        .fill(dst)
        .map_err(|e| format!("시스템 난수 생성 실패: {e:?}"))
}

/// 0바이트가 아닌 8바이트 세션 ID를 만든다.
pub fn random_session_id() -> Result<[u8; 8], String> {
    let mut sid = [0u8; 8];
    loop {
        fill_random(&mut sid)?;
        if sid.iter().any(|&b| b != 0) {
            return Ok(sid);
        }
    }
}

/// 클라이언트 제어 채널 옵션 문자열(OCC)을 만든다.
/// link-mtu 1559는 tun-mtu 1500 + CBC packet-id 4 + TCP 프레임 2 + opcode 1 + HMAC 20 + IV 16 + 블록 16을 더한 값이다.
pub fn options_string(cipher: &str, auth: &str) -> String {
    options_string_for(false, cipher, auth)
}

/// 전송 계층에 맞는 제어 채널 옵션 문자열(OCC)을 만든다.
/// UDP(`udp=true`)는 TCP 프레임 2바이트가 없어 link-mtu가 2 작고(1557), proto 이름도 UDPv4_CLIENT다.
pub fn options_string_for(udp: bool, cipher: &str, auth: &str) -> String {
    if udp {
        format!(
            "V4,dev-type tun,link-mtu 1557,tun-mtu 1500,proto UDPv4_CLIENT,cipher {cipher},auth {auth},keysize 128,key-method 2,tls-client"
        )
    } else {
        format!(
            "V4,dev-type tun,link-mtu 1559,tun-mtu 1500,proto TCPv4_CLIENT,cipher {cipher},auth {auth},keysize 128,key-method 2,tls-client"
        )
    }
}

/// 클라이언트가 보내는 peer-info 문자열(각 줄 끝에 \n, 마지막 줄 포함).
pub fn peer_info_string(cipher: &str) -> String {
    format!("IV_VER=2.4.12\nIV_PLAT=win\nIV_PROTO=2\nIV_CIPHERS={cipher}\n")
}

/// u16 길이(널 포함) + 바이트 + 끝 NUL로 C 문자열을 쓴다(OpenVPN write_string).
fn write_cstr(out: &mut Vec<u8>, s: &str) -> Result<(), String> {
    let bytes = s.as_bytes();
    let len = bytes.len() + 1;
    if len > u16::MAX as usize {
        return Err(format!("문자열이 너무 깁니다: {len}바이트"));
    }
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    Ok(())
}

/// 클라이언트 key-method 2 평문 메시지를 만든다.
/// [u32 0][메서드 2][pre_master 48][random1 32][random2 32][옵션 문자열][빈 사용자 이름][빈 비밀번호][peer-info]
pub fn build_client_key_method2(
    client: &ClientKeySource,
    options: &str,
    peer_info: &str,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(4 + 1 + PRE_MASTER_LEN + RANDOM_LEN * 2 + 2 + options.len() + 4 + 2 + peer_info.len() + 1);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(KEY_METHOD_2);
    out.extend_from_slice(&client.pre_master);
    out.extend_from_slice(&client.random1);
    out.extend_from_slice(&client.random2);
    write_cstr(&mut out, options)?;
    // auth-user-pass가 없으므로 사용자 이름·비밀번호는 빈 문자열(u16 0)로 보낸다.
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    write_cstr(&mut out, peer_info)?;
    Ok(out)
}

/// 서버가 보낸 key-method 2 평문 메시지.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerKeyMethod2 {
    pub random1: [u8; RANDOM_LEN],
    pub random2: [u8; RANDOM_LEN],
    pub options: String,
    pub username: String,
    pub password: String,
    pub peer_info: String,
}

/// u16 길이 접두 C 문자열 하나를 읽는다. 아직 바이트가 모자라면 Ok(None).
fn read_cstr(data: &[u8], pos: usize, limit: usize) -> Result<Option<(String, usize)>, String> {
    if data.len() < pos + 2 {
        return Ok(None);
    }
    let len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    if len == 0 {
        return Ok(Some((String::new(), pos + 2)));
    }
    if len > limit {
        return Err(format!("문자열 길이가 상한({limit})을 넘습니다: {len}"));
    }
    let end = pos + 2 + len;
    if data.len() < end {
        return Ok(None);
    }
    let mut bytes = &data[pos + 2..end];
    while let Some((&0, rest)) = bytes.split_last() {
        bytes = rest;
    }
    Ok(Some((String::from_utf8_lossy(bytes).into_owned(), end)))
}

/// 서버 key-method 2 평문을 파싱한다.
/// 아직 전체가 오지 않았으면 Ok(None), 형식이 틀리면 Err. 성공하면 메시지와 소비한 바이트 수를 돌려준다.
/// 서버 메시지에는 pre-master secret이 없다(클라이언트만 보낸다).
pub fn parse_server_key_method2(data: &[u8]) -> Result<Option<(ServerKeyMethod2, usize)>, String> {
    if data.len() < 5 {
        return Ok(None);
    }
    let method = data[4];
    if method & KEY_METHOD_MASK != KEY_METHOD_2 {
        return Err(format!("서버 key-method가 2가 아닙니다: {}", method & KEY_METHOD_MASK));
    }
    let fixed = 4 + 1 + RANDOM_LEN * 2;
    if data.len() < fixed {
        return Ok(None);
    }
    let mut random1 = [0u8; RANDOM_LEN];
    let mut random2 = [0u8; RANDOM_LEN];
    random1.copy_from_slice(&data[5..5 + RANDOM_LEN]);
    random2.copy_from_slice(&data[5 + RANDOM_LEN..fixed]);
    let mut pos = fixed;
    let Some((options, p)) = read_cstr(data, pos, OPTIONS_LIMIT)? else {
        return Ok(None);
    };
    pos = p;
    let Some((username, p)) = read_cstr(data, pos, USER_PASS_LIMIT)? else {
        return Ok(None);
    };
    pos = p;
    let Some((password, p)) = read_cstr(data, pos, USER_PASS_LIMIT)? else {
        return Ok(None);
    };
    pos = p;
    let Some((peer_info, p)) = read_cstr(data, pos, PEER_INFO_LIMIT)? else {
        return Ok(None);
    };
    pos = p;
    Ok(Some((
        ServerKeyMethod2 {
            random1,
            random2,
            options,
            username,
            password,
            peer_info,
        },
        pos,
    )))
}

/// 클라이언트 쪽 방향별 데이터 채널 키. OpenVPN key2의 keys[0](송신)·keys[1](수신)에서 꺼낸다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectionalKeys {
    pub send_cipher: [u8; CIPHER_KEY_LEN],
    pub send_hmac: [u8; HMAC_KEY_LEN],
    pub recv_cipher: [u8; CIPHER_KEY_LEN],
    pub recv_hmac: [u8; HMAC_KEY_LEN],
}

impl DirectionalKeys {
    /// 256바이트 key expansion 결과에서 direction별 키를 꺼낸다.
    /// keys[0](0..128)은 클라이언트→서버, keys[1](128..256)은 서버→클라이언트다.
    /// 각 key는 cipher 64바이트(앞 16바이트 사용) + hmac 64바이트(앞 20바이트 사용)다.
    pub fn from_key_block(block: &[u8; KEY_BLOCK_LEN]) -> Self {
        let send_key = &block[0..KEY_STRUCT_LEN];
        let recv_key = &block[KEY_STRUCT_LEN..KEY_BLOCK_LEN];
        let mut send_cipher = [0u8; CIPHER_KEY_LEN];
        let mut send_hmac = [0u8; HMAC_KEY_LEN];
        let mut recv_cipher = [0u8; CIPHER_KEY_LEN];
        let mut recv_hmac = [0u8; HMAC_KEY_LEN];
        send_cipher.copy_from_slice(&send_key[CIPHER_OFFSET_IN_KEY..CIPHER_OFFSET_IN_KEY + CIPHER_KEY_LEN]);
        send_hmac.copy_from_slice(&send_key[HMAC_OFFSET_IN_KEY..HMAC_OFFSET_IN_KEY + HMAC_KEY_LEN]);
        recv_cipher.copy_from_slice(&recv_key[CIPHER_OFFSET_IN_KEY..CIPHER_OFFSET_IN_KEY + CIPHER_KEY_LEN]);
        recv_hmac.copy_from_slice(&recv_key[HMAC_OFFSET_IN_KEY..HMAC_OFFSET_IN_KEY + HMAC_KEY_LEN]);
        Self {
            send_cipher,
            send_hmac,
            recv_cipher,
            recv_hmac,
        }
    }
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = HmacMd5::new_from_slice(key).expect("HMAC은 임의 길이 키를 받는다");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut r = [0u8; 16];
    r.copy_from_slice(&out);
    r
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC은 임의 길이 키를 받는다");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut r = [0u8; 20];
    r.copy_from_slice(&out);
    r
}

/// RFC 2246 P_MD5: A(1)=HMAC(secret, seed), 출력 = HMAC(secret, A(i)+seed) 이어 붙이기.
fn p_hash_md5(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 16);
    let mut a = hmac_md5(secret, seed);
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(a.len() + seed.len());
        msg.extend_from_slice(&a);
        msg.extend_from_slice(seed);
        out.extend_from_slice(&hmac_md5(secret, &msg));
        a = hmac_md5(secret, &a);
    }
    out.truncate(out_len);
    out
}

/// RFC 2246 P_SHA1.
fn p_hash_sha1(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 20);
    let mut a = hmac_sha1(secret, seed);
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(a.len() + seed.len());
        msg.extend_from_slice(&a);
        msg.extend_from_slice(seed);
        out.extend_from_slice(&hmac_sha1(secret, &msg));
        a = hmac_sha1(secret, &a);
    }
    out.truncate(out_len);
    out
}

/// TLS 1.0 PRF: PRF(secret, label, seed) = P_MD5(S1, label+seed) XOR P_SHA1(S2, label+seed).
/// secret은 반으로 나눈다. 홀수 길이면 가운데 바이트를 양쪽이 함께 쓴다.
pub fn tls1_prf(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let half = (secret.len() + 1) / 2;
    let s1 = &secret[..half];
    let s2 = &secret[secret.len().saturating_sub(half)..];
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);
    let md5_part = p_hash_md5(s1, &label_seed, out_len);
    let sha1_part = p_hash_sha1(s2, &label_seed, out_len);
    md5_part.into_iter().zip(sha1_part).map(|(a, b)| a ^ b).collect()
}

/// OpenVPN `openvpn_PRF`: 시드 = 라벨 + client_seed + server_seed + [client_sid] + [server_sid].
pub fn openvpn_prf(
    secret: &[u8],
    label: &str,
    client_seed: &[u8],
    server_seed: &[u8],
    client_sid: Option<&[u8; 8]>,
    server_sid: Option<&[u8; 8]>,
    out_len: usize,
) -> Vec<u8> {
    let mut seed = Vec::with_capacity(client_seed.len() + server_seed.len() + 16);
    seed.extend_from_slice(client_seed);
    seed.extend_from_slice(server_seed);
    if let Some(sid) = client_sid {
        seed.extend_from_slice(sid);
    }
    if let Some(sid) = server_sid {
        seed.extend_from_slice(sid);
    }
    tls1_prf(secret, label.as_bytes(), &seed, out_len)
}

/// master secret(48바이트)을 만든다: PRF(pre_master, "OpenVPN master secret", client.random1, server.random1).
pub fn derive_master_secret(client: &ClientKeySource, server_random1: &[u8; RANDOM_LEN]) -> [u8; MASTER_SECRET_LEN] {
    let out = openvpn_prf(
        &client.pre_master,
        LABEL_MASTER_SECRET,
        &client.random1,
        server_random1,
        None,
        None,
        MASTER_SECRET_LEN,
    );
    let mut master = [0u8; MASTER_SECRET_LEN];
    master.copy_from_slice(&out);
    master
}

/// key expansion(256바이트)을 만든다.
/// PRF(master, "OpenVPN key expansion", client.random2, server.random2, client_sid, server_sid).
pub fn derive_key_block(
    master: &[u8; MASTER_SECRET_LEN],
    client_random2: &[u8; RANDOM_LEN],
    server_random2: &[u8; RANDOM_LEN],
    client_sid: &[u8; 8],
    server_sid: &[u8; 8],
) -> [u8; KEY_BLOCK_LEN] {
    let out = openvpn_prf(
        master,
        LABEL_KEY_EXPANSION,
        client_random2,
        server_random2,
        Some(client_sid),
        Some(server_sid),
        KEY_BLOCK_LEN,
    );
    let mut block = [0u8; KEY_BLOCK_LEN];
    block.copy_from_slice(&out);
    block
}

/// 클라이언트 키 원천 자료와 서버 random1·random2, 두 세션 ID로 데이터 채널 키를 유도한다.
pub fn derive_data_keys(
    client: &ClientKeySource,
    server_random1: &[u8; RANDOM_LEN],
    server_random2: &[u8; RANDOM_LEN],
    client_sid: &[u8; 8],
    server_sid: &[u8; 8],
) -> DirectionalKeys {
    let master = derive_master_secret(client, server_random1);
    let block = derive_key_block(&master, &client.random2, server_random2, client_sid, server_sid);
    DirectionalKeys::from_key_block(&block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(clean.len() % 2 == 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn tls1_prf_matches_gnutls_generated_master_secret_vectors() {
        // Go crypto/tls prf_test.go의 GnuTLS 생성 TLS 1.0 벡터(라벨 "master secret").
        let cases = [
            (
                "0302cac83ad4b1db3b9ab49ad05957de2a504a634a386fc600889321e1a971f57479466830ac3e6f468e87f5385fa0c5",
                "4ae66303755184a3917fcb44880605fcc53baa01912b22ed94473fc69cebd558",
                "4ae663020ec16e6bb5130be918cfcafd4d765979a3136a5d50c593446e4e44db",
                "3d851bab6e5556e959a16bc36d66cfae32f672bfa9ecdef6096cbb1b23472df1da63dbbd9827606413221d149ed08ceb",
            ),
            (
                "03023f7527316bc12cbcd69e4b9e8275d62c028f27e65c745cfcddc7ce01bd3570a111378b63848127f1c36e5f9e4890",
                "4ae66364b5ea56b20ce4e25555aed2d7e67f42788dd03f3fee4adae0459ab106",
                "4ae66363ab815cbf6a248b87d6b556184e945e9b97fbdf247858b0bdafacfa1c",
                "7d64be7c80c59b740200b4b9c26d0baaa1c5ae56705acbcf2307fe62beb4728c19392c83f20483801cce022c77645460",
            ),
        ];
        for (pre, client_random, server_random, want_master) in cases {
            let pre = hex(pre);
            let client_random = hex(client_random);
            let server_random = hex(server_random);
            let mut seed = Vec::new();
            seed.extend_from_slice(&client_random);
            seed.extend_from_slice(&server_random);
            let master = tls1_prf(&pre, b"master secret", &seed, 48);
            assert_eq!(to_hex(&master), want_master);
        }
    }

    #[test]
    fn tls1_prf_key_expansion_multi_block_vector() {
        // 같은 GnuTLS 벡터의 키 블록(72바이트): clientMAC 20 + serverMAC 20 + clientKey 16 + serverKey 16.
        // TLS 키 블록의 시드는 server_random + client_random 순서다.
        let master = hex("3d851bab6e5556e959a16bc36d66cfae32f672bfa9ecdef6096cbb1b23472df1da63dbbd9827606413221d149ed08ceb");
        let client_random = hex("4ae66303755184a3917fcb44880605fcc53baa01912b22ed94473fc69cebd558");
        let server_random = hex("4ae663020ec16e6bb5130be918cfcafd4d765979a3136a5d50c593446e4e44db");
        let mut seed = Vec::new();
        seed.extend_from_slice(&server_random);
        seed.extend_from_slice(&client_random);
        let block = tls1_prf(&master, b"key expansion", &seed, 72);
        let want = concat!(
            "805aaa19b3d2c0a0759a4b6c9959890e08480119",
            "2d22f9fe519c075c16448305ceee209fc24ad109",
            "d50b5771244f850cd8117a9ccafe2cf1",
            "e076e33206b30507a85c32855acd0919"
        );
        assert_eq!(to_hex(&block), want);
    }

    #[test]
    fn tls1_prf_splits_odd_length_secret_with_overlapping_middle_byte() {
        // RFC 2246: 홀수 길이면 S1의 마지막 바이트와 S2의 첫 바이트가 같다.
        let secret = [1u8, 2, 3, 4, 5];
        let half = (secret.len() + 1) / 2;
        let s1 = &secret[..half];
        let s2 = &secret[secret.len() - half..];
        assert_eq!(s1, &[1, 2, 3]);
        assert_eq!(s2, &[3, 4, 5]);
        let label_seed = b"labelseed";
        let a = p_hash_md5(s1, label_seed, 40);
        let b = p_hash_sha1(s2, label_seed, 40);
        let combined: Vec<u8> = a.iter().zip(b).map(|(x, y)| x ^ y).collect();
        assert_eq!(tls1_prf(&secret, b"label", b"seed", 40), combined);
        // 빈 secret도 패닉하지 않는다.
        let empty = tls1_prf(&[], b"l", b"s", 16);
        assert_eq!(empty.len(), 16);
    }

    #[test]
    fn key_block_slice_positions_match_openvpn_key2() {
        let mut block = [0u8; KEY_BLOCK_LEN];
        for (i, b) in block.iter_mut().enumerate() {
            *b = i as u8;
        }
        let keys = DirectionalKeys::from_key_block(&block);
        let want = |start: usize, n: usize| -> Vec<u8> { (start..start + n).map(|v| v as u8).collect() };
        assert_eq!(keys.send_cipher.to_vec(), want(0, 16));
        assert_eq!(keys.send_hmac.to_vec(), want(64, 20));
        assert_eq!(keys.recv_cipher.to_vec(), want(128, 16));
        assert_eq!(keys.recv_hmac.to_vec(), want(192, 20));
        // 구조체 크기 상수 확인.
        assert_eq!(KEY_STRUCT_LEN, 128);
        assert_eq!(KEY_BLOCK_LEN, 256);
        assert_eq!(HMAC_OFFSET_IN_KEY, 64);
    }

    #[test]
    fn openvpn_prf_appends_label_seeds_and_session_ids_in_order() {
        let secret = b"secret";
        let client_seed = b"c-seed";
        let server_seed = b"s-seed";
        let csid = [0xaau8; 8];
        let ssid = [0xbbu8; 8];
        let got = openvpn_prf(secret, "OpenVPN key expansion", client_seed, server_seed, Some(&csid), Some(&ssid), 64);
        let mut seed = Vec::new();
        seed.extend_from_slice(client_seed);
        seed.extend_from_slice(server_seed);
        seed.extend_from_slice(&csid);
        seed.extend_from_slice(&ssid);
        let want = tls1_prf(secret, b"OpenVPN key expansion", &seed, 64);
        assert_eq!(got, want);
        // 세션 ID가 없으면 시드가 더 짧아 결과가 달라진다.
        let no_sid = openvpn_prf(secret, "OpenVPN key expansion", client_seed, server_seed, None, None, 64);
        assert_ne!(got, no_sid);
    }

    #[test]
    fn derive_data_keys_is_deterministic_and_direction_sensitive() {
        let client = ClientKeySource {
            pre_master: [7u8; PRE_MASTER_LEN],
            random1: [8u8; RANDOM_LEN],
            random2: [9u8; RANDOM_LEN],
        };
        let k1 = derive_data_keys(&client, &[10u8; RANDOM_LEN], &[11u8; RANDOM_LEN], &[1u8; 8], &[2u8; 8]);
        let k2 = derive_data_keys(&client, &[10u8; RANDOM_LEN], &[11u8; RANDOM_LEN], &[1u8; 8], &[2u8; 8]);
        assert_eq!(k1, k2);
        let k3 = derive_data_keys(&client, &[10u8; RANDOM_LEN], &[11u8; RANDOM_LEN], &[2u8; 8], &[1u8; 8]);
        assert_ne!(k1, k3);
        assert_ne!(k1.send_cipher, k1.recv_cipher);
        assert_ne!(k1.send_hmac, k1.recv_hmac);
    }

    #[test]
    fn client_key_method2_layout_and_roundtrip_strings() {
        let client = ClientKeySource {
            pre_master: [0x11u8; PRE_MASTER_LEN],
            random1: [0x22u8; RANDOM_LEN],
            random2: [0x33u8; RANDOM_LEN],
        };
        let options = options_string("AES-128-CBC", "SHA1");
        assert!(options.starts_with("V4,dev-type tun,link-mtu 1559,tun-mtu 1500,proto TCPv4_CLIENT,"));
        assert!(options.ends_with(",cipher AES-128-CBC,auth SHA1,keysize 128,key-method 2,tls-client"));
        let peer = peer_info_string("AES-128-CBC");
        assert_eq!(peer, "IV_VER=2.4.12\nIV_PLAT=win\nIV_PROTO=2\nIV_CIPHERS=AES-128-CBC\n");

        let msg = build_client_key_method2(&client, &options, &peer).unwrap();
        assert_eq!(&msg[0..4], &[0, 0, 0, 0]);
        assert_eq!(msg[4], 2);
        assert_eq!(&msg[5..53], &client.pre_master);
        assert_eq!(&msg[53..85], &client.random1);
        assert_eq!(&msg[85..117], &client.random2);
        // 옵션 문자열: 길이 = options.len()+1, 끝에 NUL.
        let opt_len = u16::from_be_bytes([msg[117], msg[118]]) as usize;
        assert_eq!(opt_len, options.len() + 1);
        assert_eq!(&msg[119..119 + options.len()], options.as_bytes());
        assert_eq!(msg[119 + options.len()], 0);
        // 빈 사용자 이름·비밀번호.
        let p = 119 + opt_len;
        assert_eq!(&msg[p..p + 4], &[0, 0, 0, 0]);
        let peer_len = u16::from_be_bytes([msg[p + 4], msg[p + 5]]) as usize;
        assert_eq!(peer_len, peer.len() + 1);
        assert_eq!(&msg[p + 6..p + 6 + peer.len()], peer.as_bytes());
        assert_eq!(msg.last(), Some(&0));

        // 이 클라이언트 메시지를 서버 파서로 읽으면 pre_master 위치가 random으로 해석되므로,
        // 서버 형식(random1·random2부터 시작) 메시지를 따로 만들어 파서를 검증한다.
        let mut server = Vec::new();
        server.extend_from_slice(&0u32.to_be_bytes());
        server.push(2);
        server.extend_from_slice(&[0x44u8; RANDOM_LEN]);
        server.extend_from_slice(&[0x55u8; RANDOM_LEN]);
        write_cstr(&mut server, "V4,dev-type tun,tls-server").unwrap();
        server.extend_from_slice(&0u16.to_be_bytes());
        server.extend_from_slice(&0u16.to_be_bytes());
        write_cstr(&mut server, "").unwrap();
        // 전체가 올 때까지는 Ok(None), 전체가 오면 정확히 파싱한다.
        for cut in 0..server.len() {
            assert_eq!(parse_server_key_method2(&server[..cut]).unwrap(), None, "cut={cut}");
        }
        let (parsed, used) = parse_server_key_method2(&server).unwrap().unwrap();
        assert_eq!(used, server.len());
        assert_eq!(parsed.random1, [0x44u8; RANDOM_LEN]);
        assert_eq!(parsed.random2, [0x55u8; RANDOM_LEN]);
        assert_eq!(parsed.options, "V4,dev-type tun,tls-server");
        assert_eq!(parsed.username, "");
        assert_eq!(parsed.password, "");
        assert_eq!(parsed.peer_info, "");
        // 뒤에 다른 문자열이 붙어 있으면 소비한 길이만 돌려준다.
        server.extend_from_slice(b"PUSH_REQUEST\0");
        let (parsed2, used2) = parse_server_key_method2(&server).unwrap().unwrap();
        assert_eq!(parsed2, parsed);
        assert_eq!(used2, used);
    }

    #[test]
    fn parse_server_key_method2_rejects_wrong_method_and_oversized_string() {
        let mut bad = vec![0, 0, 0, 0, 1];
        bad.extend_from_slice(&[0u8; 64 + 8]);
        assert!(parse_server_key_method2(&bad).is_err());

        let mut huge = vec![0, 0, 0, 0, 2];
        huge.extend_from_slice(&[0u8; 64]);
        huge.extend_from_slice(&2000u16.to_be_bytes());
        huge.extend_from_slice(&vec![b'a'; 2000]);
        assert!(parse_server_key_method2(&huge).is_err());
    }

    #[test]
    fn options_string_uses_udp_proto_and_link_mtu() {
        let udp = options_string_for(true, "AES-128-CBC", "SHA1");
        assert_eq!(
            udp,
            "V4,dev-type tun,link-mtu 1557,tun-mtu 1500,proto UDPv4_CLIENT,cipher AES-128-CBC,auth SHA1,keysize 128,key-method 2,tls-client"
        );
        assert!(options_string("AES-128-CBC", "SHA1").contains("proto TCPv4_CLIENT,"));
        assert!(!options_string("AES-128-CBC", "SHA1").contains("UDP"));
    }

    #[test]
    fn session_id_is_nonzero() {
        let sid = random_session_id().unwrap();
        assert!(sid.iter().any(|&b| b != 0));
    }
}
