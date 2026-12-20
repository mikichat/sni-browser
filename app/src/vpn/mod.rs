//! VPN 모드 모듈: 출구 선택 정책(`router`), 출구 풀(`pool`), OpenVPN 세션 어댑터(`tunnel`), 연결 스트림 구현(`stream`).

pub mod pool;
pub mod router;
pub mod stream;
pub mod tunnel;
