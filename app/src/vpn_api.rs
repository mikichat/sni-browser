//! VPN 모드 모듈 사이의 계약(R22). 프록시·출구 풀·라우터·UI가 이 타입만 보고 서로를 모른 채 만들어진다.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::time::Duration;

/// VPN 출구를 지나는 양방향 연결 하나. 프록시 relay가 읽기·쓰기 방향을 두 스레드로 나눠 쓴다.
pub trait VpnStream: Read + Write + Send {
    /// 같은 연결을 가리키는 두 번째 핸들. 모든 핸들이 버려져야 연결이 닫힌다.
    fn try_clone_box(&self) -> io::Result<Box<dyn VpnStream>>;
    fn shutdown(&self, how: Shutdown) -> io::Result<()>;
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
}

/// 출구 하나의 식별자. 풀 안에서 유일하고, 출구가 교체되면 새 값을 받는다.
pub type ExitId = u32;

/// 라우터가 판단에 쓰는 출구 상태.
#[derive(Debug, Clone, PartialEq)]
pub struct ExitView {
    pub id: ExitId,
    /// VPN Gate 국가 약자(JP, KR …).
    pub country: String,
    /// 최근 연결 수립 시간의 이동 평균(ms). 아직 측정 전이면 None.
    pub latency_ms: Option<f64>,
    /// 지금 열려 있는 연결 수.
    pub open_streams: u32,
    pub healthy: bool,
    /// 출구 자체의 왕복 시간(ms). 부팅 때 잰 서버 지연으로 시작하고 터널 탐침으로 갱신한다.
    /// 목적지 거리가 섞이지 않아 출구끼리 비교하는 데 쓴다. 모르면 None.
    pub rtt_ms: Option<f64>,
    /// 부하로 치는 연결 수: 최근 데이터가 오간 연결과 진행 중인 연결 시도의 합.
    /// 유휴 keep-alive 연결은 세지 않는다.
    pub busy_streams: u32,
}

/// 라우터가 한 연결에 대해 내리는 결정.
#[derive(Debug, Clone, PartialEq)]
pub enum RouteDecision {
    /// 이 출구 하나로만 연결한다(사이트 고정이 이미 있는 경우 등).
    Single(ExitId),
    /// 후보 출구들에 동시에 연결해 먼저 성공한 것을 쓰고, 이긴 출구를 사이트에 고정한다.
    Race(Vec<ExitId>),
    /// 출구가 하나도 쓸 수 없다. 이유를 기록에 남긴다.
    NoExit(String),
}

/// 연결 단위 출구 선택 정책. 순수 로직이라 네트워크 없이 테스트한다.
pub trait Router: Send + Sync {
    /// `host`(CONNECT 대상 호스트 이름)로 가는 새 연결의 출구를 고른다.
    fn route(&self, host: &str, exits: &[ExitView]) -> RouteDecision;
    /// Race 결과나 Single 연결 성공을 알린다. 사이트 고정은 여기서 기록한다.
    fn report_success(&self, host: &str, exit: ExitId, connect_ms: f64);
    /// 연결 실패를 알린다. 고정된 출구가 계속 실패하면 고정을 푼다.
    fn report_failure(&self, host: &str, exit: ExitId);
    /// 출구가 풀에서 빠졌다. 그 출구에 고정된 사이트를 모두 푼다.
    fn forget_exit(&self, exit: ExitId);
    /// UI 표시용: 사이트(등록 도메인) → 고정 출구.
    fn pins(&self) -> Vec<(String, ExitId)>;
}

/// 출구 하나의 UI 표시 정보.
#[derive(Debug, Clone, PartialEq)]
pub struct ExitStatus {
    pub id: ExitId,
    pub server_host: String,
    pub country: String,
    /// "연결 중", "정상", "실패: <이유>" 같은 사람이 읽는 상태.
    pub state: String,
    pub tunnel_ip: Option<String>,
    pub latency_ms: Option<f64>,
    pub open_streams: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// VPN 모드 전체 상태(UI 표시용 스냅샷).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct VpnStatus {
    pub running: bool,
    /// "목록 받는 중", "출구 3/3 연결됨" 같은 한 줄 요약.
    pub summary: String,
    pub exits: Vec<ExitStatus>,
    pub pins: Vec<(String, ExitId)>,
}

/// 프록시가 VPN 모드에서 업스트림을 여는 입구. 출구 풀이 구현한다.
pub trait VpnDialer: Send + Sync {
    /// `host:port`로 가는 연결을 출구를 통해 연다. 이름 풀이도 출구 안(터널 DNS)에서 한다.
    /// 성공하면 쓴 출구 id를 함께 돌려준다.
    fn dial(&self, host: &str, port: u16, timeout: Duration) -> io::Result<(Box<dyn VpnStream>, ExitId)>;
    /// `country`(VPN Gate 국가 약자, 대문자)가 있으면 그 나라 출구로만 연다. 그 나라 출구가 없으면 필요할 때 붙이고,
    /// 끝내 없으면 오류다(다른 나라로 넘어가지 않는다). `None`이면 `dial`과 같다.
    fn dial_in(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
        country: Option<&str>,
    ) -> io::Result<(Box<dyn VpnStream>, ExitId)> {
        let _ = country;
        self.dial(host, port, timeout)
    }
    fn status(&self) -> VpnStatus;
    /// 풀을 멈추고 모든 출구 세션을 닫는다. 이후 dial은 오류를 돌려준다.
    fn shutdown(&self);
}
