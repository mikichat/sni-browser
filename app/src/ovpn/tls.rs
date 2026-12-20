//! rustls 클라이언트를 OpenVPN 제어 채널 위에서 돌린다.
//! 서버 인증서는 설정의 `<ca>`로 체인만 검증하고 호스트 이름은 보지 않는다(OpenVPN 기본 동작).

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_cert_signed_by_trust_anchor, ResolvesClientCert};
use rustls::sign::CertifiedKey;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

/// OpenVPN 제어 채널에서 rustls 연결을 돌리는 래퍼.
#[derive(Debug)]
pub struct TlsChannel {
    conn: ClientConnection,
    diag: Arc<Mutex<Option<String>>>,
}

impl TlsChannel {
    /// 설정의 CA·클라이언트 인증서·키(모두 PEM)로 TLS 연결을 만든다.
    /// 클라이언트 키는 PKCS#1(RSA PRIVATE KEY)과 PKCS#8(PRIVATE KEY), SEC1(EC PRIVATE KEY)을 받는다.
    pub fn new(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        let ca_blocks = decode_pem_blocks(ca_pem, &["CERTIFICATE"])?;
        if ca_blocks.is_empty() {
            return Err("CA 인증서(<ca>)가 비어 있습니다".to_string());
        }
        let mut roots = RootCertStore::empty();
        for (_, der) in ca_blocks {
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| format!("CA 인증서를 신뢰 저장소에 넣지 못했습니다: {e}"))?;
        }

        let cert_blocks = decode_pem_blocks(cert_pem, &["CERTIFICATE"])?;
        if cert_blocks.is_empty() {
            return Err("클라이언트 인증서(<cert>)가 비어 있습니다".to_string());
        }
        let certs: Vec<CertificateDer<'static>> = cert_blocks
            .into_iter()
            .map(|(_, der)| CertificateDer::from(der))
            .collect();

        let key_blocks = decode_pem_blocks(key_pem, &["RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY"])?;
        let (key_label, key_der) = key_blocks
            .into_iter()
            .next()
            .ok_or_else(|| "클라이언트 키(<key>)가 비어 있습니다".to_string())?;
        let key = match key_label.as_str() {
            "RSA PRIVATE KEY" => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(key_der)),
            "PRIVATE KEY" => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            "EC PRIVATE KEY" => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key_der)),
            other => return Err(format!("지원하지 않는 클라이언트 키 형식입니다: {other}")),
        };

        #[allow(deprecated)] // 기존 tls.rs와 같다: ring 기본 제공자는 아직 deprecated 표시가 붙어 있다.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let diag = Arc::new(Mutex::new(None));
        let verifier = Arc::new(CaOnlyVerifier {
            roots,
            provider: provider.clone(),
            diag: diag.clone(),
        });
        // VPN Gate 클라이언트 인증서는 X.509 v1이라 rustls의 `with_client_auth_cert`(키·인증서 일치 검사가 v1을 거부한다)를 쓰지 않는다.
        // 키는 제공자로 읽고 CertifiedKey를 직접 만들어 그대로 제출한다. 서버가 이 인증서를 검증하는 쪽이다.
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|e| format!("클라이언트 키 로드 실패: {e}"))?;
        let client_key = Arc::new(CertifiedKey::new(certs, signing_key));
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 기본 버전 설정 실패: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(Arc::new(FixedClientCert(client_key)));
        // 서버 호스트 이름은 검증하지 않으므로(CA 체인만 봄) 아무 이름이나 넘긴다.
        let server_name = ServerName::try_from("openvpn.vpngate.invalid")
            .map_err(|e| format!("TLS 서버 이름 생성 실패: {e}"))?;
        let conn = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("TLS 연결 생성 실패: {e}"))?;
        Ok(Self { conn, diag })
    }

    /// TLS 핸드셰이크가 아직 진행 중인지.
    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    /// 제어 채널에서 받은 TLS 암호문 바이트를 rustls로 읽혀 들인다.
    pub fn read_tls(&mut self, data: &mut &[u8]) -> Result<usize, String> {
        self.conn
            .read_tls(data)
            .map_err(|e| format!("TLS 입력 읽기 실패: {e}"))
    }

    /// 읽혀 둔 TLS 레코드를 처리한다. 인증서 검증 실패 등은 진단 문자열을 붙여 돌려준다.
    pub fn process(&mut self) -> Result<(), String> {
        self.conn.process_new_packets().map(|_| ()).map_err(|e| {
            let detail = self.diag.lock().ok().and_then(|g| g.clone());
            match detail {
                Some(d) => format!("TLS 처리 실패: {e} ({d})"),
                None => format!("TLS 처리 실패: {e}"),
            }
        })
    }

    /// rustls가 내보낼 TLS 레코드 바이트를 모두 꺼내 max_chunk 이하 조각으로 나눠 돌려준다.
    pub fn take_outgoing(&mut self, max_chunk: usize) -> Result<Vec<Vec<u8>>, String> {
        let mut all = Vec::new();
        loop {
            let mut buf = Vec::new();
            match self.conn.write_tls(&mut buf) {
                Ok(0) => break,
                Ok(_) => all.extend_from_slice(&buf),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(format!("TLS 출력 쓰기 실패: {e}")),
            }
        }
        Ok(split_outgoing_chunks(&all, max_chunk))
    }

    /// 제어 채널 평문(TLS 응용 데이터)을 보낸다.
    pub fn write_plaintext(&mut self, data: &[u8]) -> Result<(), String> {
        self.conn
            .writer()
            .write_all(data)
            .map_err(|e| format!("TLS 평문 쓰기 실패: {e}"))
    }

    /// 지금까지 도착한 TLS 평문을 모두 꺼낸다.
    pub fn read_plaintext(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.conn.reader().read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(format!("TLS 평문 읽기 실패: {e}")),
            }
        }
        Ok(out)
    }
}

/// TLS 출력 바이트를 제어 패킷 하나에 실을 수 있는 크기 이하 조각으로 나눈다.
/// 큰 TLS 레코드(예: 서버 인증서 체인)도 여러 P_CONTROL_V1 패킷으로 나뉘어 UDP 데이터그램 크기 상한을 넘지 않는다.
fn split_outgoing_chunks(all: &[u8], max_chunk: usize) -> Vec<Vec<u8>> {
    if all.is_empty() {
        return Vec::new();
    }
    all.chunks(max_chunk.max(16)).map(|c| c.to_vec()).collect()
}

/// 항상 같은 클라이언트 인증서·키를 내놓는 리졸버.
#[derive(Debug)]
struct FixedClientCert(Arc<CertifiedKey>);

impl ResolvesClientCert for FixedClientCert {
    fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// 설정의 CA로 체인 서명·유효기간만 검증하고 호스트 이름은 보지 않는 인증서 검증기.
struct CaOnlyVerifier {
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
    diag: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for CaOnlyVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CaOnlyVerifier")
    }
}

impl ServerCertVerifier for CaOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let parsed = match ParsedCertificate::try_from(end_entity) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("서버 인증서를 해석하지 못했습니다: {e}");
                self.report(&msg);
                return Err(Error::General(msg));
            }
        };
        match verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        ) {
            Ok(()) => Ok(ServerCertVerified::assertion()),
            Err(e) => {
                let (subject, issuer) = match cert_names(end_entity) {
                    Some((s, i)) => (s, i),
                    None => ("(이름을 해석하지 못함)".to_string(), "(이름을 해석하지 못함)".to_string()),
                };
                let msg = format!(
                    "서버 인증서 체인 검증 실패: {e}; subject=[{subject}], issuer=[{issuer}], 중간 인증서 {}개",
                    intermediates.len()
                );
                self.report(&msg);
                Err(Error::General(msg))
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

impl CaOnlyVerifier {
    fn report(&self, msg: &str) {
        eprintln!("[ovpn] {msg}");
        if let Ok(mut g) = self.diag.lock() {
            *g = Some(msg.to_string());
        }
    }
}

/// PEM 문서에서 지정한 라벨의 블록만 골라 (라벨, DER 바이트) 목록으로 돌려준다.
fn decode_pem_blocks(pem: &str, wanted: &[&str]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut lines = pem.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("-----BEGIN ") else {
            continue;
        };
        let Some(label) = rest.strip_suffix("-----") else {
            continue;
        };
        let label = label.to_string();
        let end_marker = format!("-----END {label}-----");
        let mut b64 = String::new();
        let mut closed = false;
        for l in lines.by_ref() {
            let l = l.trim();
            if l == end_marker {
                closed = true;
                break;
            }
            if l.starts_with("-----END ") {
                return Err(format!("PEM 블록({label})의 끝 표시가 맞지 않습니다: {l}"));
            }
            b64.push_str(l);
        }
        if !closed {
            return Err(format!("PEM 블록({label})의 끝을 찾지 못했습니다"));
        }
        if !wanted.contains(&label.as_str()) {
            continue;
        }
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| format!("PEM 블록({label}) base64 해독 실패: {e}"))?;
        out.push((label, der));
    }
    Ok(out)
}

/// DER TLV 하나를 읽는 최소 리더. X.509 이름 추출에만 쓴다.
struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.data.get(self.pos)?;
        self.pos += 1;
        let first = *self.data.get(self.pos)?;
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            let mut v = 0usize;
            for _ in 0..n {
                v = (v << 8) | *self.data.get(self.pos)? as usize;
                self.pos += 1;
            }
            v
        };
        let end = self.pos.checked_add(len)?;
        let val = self.data.get(self.pos..end)?;
        self.pos = end;
        Some((tag, val))
    }
}

/// X.509 Name의 내용(SET OF { SEQUENCE { OID, 값 } } 목록)에서 CN·O·OU·C·L·ST만 뽑아 문자열로 만든다.
/// 바깥 SEQUENCE 헤더는 벗긴 내용을 받는다.
fn name_to_string(name_body: &[u8]) -> String {
    let mut out = Vec::new();
    let mut sets = DerReader::new(name_body);
    while let Some((tag, set_body)) = sets.read() {
        if tag != 0x31 {
            continue;
        }
        let mut set = DerReader::new(set_body);
        while let Some((tag, seq_body)) = set.read() {
            if tag != 0x30 {
                continue;
            }
            let mut seq = DerReader::new(seq_body);
            let Some((0x06, oid)) = seq.read() else {
                continue;
            };
            let Some((_vt, val)) = seq.read() else {
                continue;
            };
            let key = match oid {
                [0x55, 0x04, 0x03] => "CN",
                [0x55, 0x04, 0x0a] => "O",
                [0x55, 0x04, 0x0b] => "OU",
                [0x55, 0x04, 0x06] => "C",
                [0x55, 0x04, 0x07] => "L",
                [0x55, 0x04, 0x08] => "ST",
                _ => continue,
            };
            out.push(format!("{key}={}", String::from_utf8_lossy(val)));
        }
    }
    out.join(", ")
}

/// 서버 인증서 DER에서 (subject, issuer) 문자열을 꺼낸다. 로그·진단용이다.
fn cert_names(cert_der: &[u8]) -> Option<(String, String)> {
    let mut top = DerReader::new(cert_der);
    let (tag, cert_body) = top.read()?;
    if tag != 0x30 {
        return None;
    }
    let mut cert = DerReader::new(cert_body);
    let (tag, tbs) = cert.read()?;
    if tag != 0x30 {
        return None;
    }
    let mut t = DerReader::new(tbs);
    let (mut tag, mut val) = t.read()?;
    if tag == 0xa0 {
        // [0] EXPLICIT Version
        let (t2, v2) = t.read()?;
        tag = t2;
        val = v2;
    }
    if tag != 0x02 {
        return None;
    }
    let _ = val; // serialNumber
    let (tag, _sig_alg) = t.read()?;
    if tag != 0x30 {
        return None;
    }
    let (tag, issuer) = t.read()?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _validity) = t.read()?;
    if tag != 0x30 {
        return None;
    }
    let (tag, subject) = t.read()?;
    if tag != 0x30 {
        return None;
    }
    Some((name_to_string(subject), name_to_string(issuer)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        assert!(body.len() < 128);
        let mut out = vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    fn name_entry(oid: &[u8], value_tag: u8, value: &[u8]) -> Vec<u8> {
        let mut seq_body = tlv(0x06, oid);
        seq_body.extend_from_slice(&tlv(value_tag, value));
        let seq = tlv(0x30, &seq_body);
        tlv(0x31, &seq)
    }

    #[test]
    fn pem_blocks_are_decoded_and_filtered() {
        let der = vec![0x30, 0x03, 0x01, 0x02, 0x03];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let pem = format!(
            "설명 줄\r\n-----BEGIN CERTIFICATE-----\r\n{}\r\n-----END CERTIFICATE-----\r\n-----BEGIN RSA PRIVATE KEY-----\r\nAQID\r\n-----END RSA PRIVATE KEY-----\r\n",
            b64
        );
        let blocks = decode_pem_blocks(&pem, &["CERTIFICATE"]).unwrap();
        assert_eq!(blocks, vec![("CERTIFICATE".to_string(), der)]);
        let keys = decode_pem_blocks(&pem, &["RSA PRIVATE KEY"]).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].0, "RSA PRIVATE KEY");
        assert_eq!(keys[0].1, vec![1, 2, 3]);
        assert!(decode_pem_blocks("-----BEGIN CERTIFICATE-----\nAAAA", &["CERTIFICATE"]).is_err());
    }

    #[test]
    fn x509_name_and_cert_names_are_extracted() {
        let cn = name_entry(&[0x55, 0x04, 0x03], 0x0c, b"server.example");
        let org = name_entry(&[0x55, 0x04, 0x0a], 0x13, b"Example Org");
        let mut name_body = cn;
        name_body.extend_from_slice(&org);
        assert_eq!(name_to_string(&name_body), "CN=server.example, O=Example Org");
        let name = tlv(0x30, &name_body);

        // 최소 TBSCertificate: [0] version, serial, sigalg, issuer, validity, subject
        let mut tbs_body = tlv(0xa0, &tlv(0x02, &[2]));
        tbs_body.extend_from_slice(&tlv(0x02, &[1]));
        tbs_body.extend_from_slice(&tlv(0x30, &[]));
        tbs_body.extend_from_slice(&name);
        tbs_body.extend_from_slice(&tlv(0x30, &[]));
        tbs_body.extend_from_slice(&name);
        let tbs = tlv(0x30, &tbs_body);
        let mut cert_body = tbs;
        cert_body.extend_from_slice(&tlv(0x30, &[]));
        cert_body.extend_from_slice(&tlv(0x03, &[0]));
        let cert = tlv(0x30, &cert_body);
        let (subject, issuer) = cert_names(&cert).unwrap();
        assert_eq!(subject, "CN=server.example, O=Example Org");
        assert_eq!(issuer, subject);
        assert!(cert_names(&[0x30, 0x00]).is_none());
    }

    #[test]
    fn large_tls_record_splits_into_bounded_control_chunks() {
        // 5000바이트 TLS 레코드(서버 인증서 체인 등)가 1000바이트 조각 5개로 나뉜다.
        let record: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let chunks = split_outgoing_chunks(&record, 1000);
        assert_eq!(chunks.len(), 5);
        assert!(chunks.iter().all(|c| c.len() == 1000));
        assert_eq!(chunks.concat(), record);
        assert!(split_outgoing_chunks(&[], 1000).is_empty());
        // 16바이트 밑으로는 자르지 않는다.
        assert_eq!(split_outgoing_chunks(&[1, 2, 3], 1), vec![vec![1, 2, 3]]);
    }

    #[test]
    fn tls_channel_rejects_empty_material() {
        assert!(TlsChannel::new("", "", "").is_err());
        let cert = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        assert!(TlsChannel::new(cert, cert, "").is_err());
        assert!(TlsChannel::new(cert, cert, cert).is_err()); // CA로 쓸 수 없는 DER
    }
}
