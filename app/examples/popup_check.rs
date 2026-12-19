// 새 창 요청 차단 정책을 실제 웹뷰에서 검증하는 예제. 차단 중 최상위 주소 유지, SameView 이동, 재생 시나리오, 쿠키 확인 시나리오를 본다.
//
// 사용법: cargo run --example popup_check [-- --allow-pending]
//   --allow-pending: FakeOpen 기대(재생 표시가 서야 함)나 Background 기대(쿠키 시나리오에서 재생 표시가 서야 함)가 안 맞으면
//   실패 대신 FAKEOPEN_PENDING, BACKGROUND_PENDING으로 남기고 종료 코드 0을 낸다. 기본은 엄격하다.
// 결과 줄은 POPUP_CHECK_OK, POPUP_CHECK_FAIL, FAKEOPEN_PENDING, BACKGROUND_PENDING 중 하나이고, 마지막에 RESULT_JSON을 낸다.
// 검증 페이지는 임시 폴더에 쓰고 127.0.0.1 로컬 HTTP 서버로 제공한다(wry가 file:// 페이지의 IPC를 버리므로 HTTP 출처에서 검증한다).
// 쿠키 시나리오: /ad가 Set-Cookie로 cap=1을 심고, 버튼은 window.open('/ad') 뒤 /cap으로 쿠키를 확인한다. 1이면 PLAY_STARTED다.

#[allow(dead_code)]
#[path = "../src/webview.rs"]
mod webview;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use webview::{BrowserView, PopupPolicy, WebEvent};

/// 로드가 끝난 뒤 스크립트가 자리 잡을 때까지 기다리는 시간
const SETTLE: Duration = Duration::from_millis(1000);
/// 차단 클릭 뒤 새 창 요청이 처리될 때까지 기다리는 시간
const BLOCK_WAIT: Duration = Duration::from_millis(2000);
/// SameView 클릭 뒤 주소가 바뀌기를 기다리는 시간
const NAVIGATE_WAIT: Duration = Duration::from_millis(8000);
/// 쿠키 시나리오에서 버튼을 누르는 간격
const CAP_CLICK_GAP: Duration = Duration::from_millis(1500);
/// 쿠키 시나리오 버튼을 누르는 최대 횟수
const CAP_CLICKS: u32 = 3;
/// 마지막 클릭 뒤 쿠키 확인 결과가 쌓이기를 기다리는 시간. 페이지가 클릭 뒤 1초 뒤에 /cap을 부른다.
const CAP_WAIT: Duration = Duration::from_millis(2500);
/// 검증 전체 제한 시간. 재생 시나리오 6건과 쿠키 시나리오 6건을 더해 150초에서 늘렸다.
const TOTAL_LIMIT: Duration = Duration::from_secs(210);

/// 검증 페이지. 버튼 셋(window.open, target=_blank, about:blank)과 iframe을 둔다.
const PAGE_HTML: &str = r#"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>popup check</title></head>
<body>
<button id="open-btn" onclick="window.open('https://example.com')">window.open</button>
<a id="blank-link" href="https://example.com/blank" target="_blank">target=_blank</a>
<button id="blank-open" onclick="var w = window.open(''); try { w.location = 'https://example.com/late'; } catch (e) {}">about:blank</button>
<iframe id="frame" src="frame.html"></iframe>
</body></html>"#;

/// iframe 안의 검증 버튼. 부모가 보낸 'click' 메시지를 받으면 버튼을 누른다.
const FRAME_HTML: &str = r#"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>frame</title></head>
<body>
<button id="frame-btn" onclick="window.open('https://example.com/frame')">iframe window.open</button>
<script>
window.addEventListener('message', function (e) {
  if (e.data === 'click') document.getElementById('frame-btn').click();
});
</script>
</body></html>"#;

/// 재생 시나리오 페이지. 최상위 버튼과 iframe 안 버튼이 같은 play()를 부른다.
/// play()는 광고 창을 열고, 창 객체가 살아 있으면 PLAY_STARTED 제목을 세운다.
const PLAY_HTML: &str = r#"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>play check</title></head>
<body>
<button id="play-btn" onclick="play()">재생</button>
<iframe id="play-frame" src="play-frame.html"></iframe>
<script>
function play() {
  var w = window.open('https://example.com/ad');
  if (w && !w.closed) { document.title = 'PLAY_STARTED' }
}
// iframe 안 재생 결과를 받아 최상위 제목으로 알린다. 앱은 제목 변화를 받아 읽는다.
window.addEventListener('message', function (e) {
  var d = e.data;
  if (d && d.sni_check === 'play') {
    document.title = d.started ? 'FRAME_PLAY_STARTED' : 'FRAME_PLAY_NONE';
  }
});
</script>
</body></html>"#;

/// 재생 시나리오의 iframe 안 페이지. 부모가 보낸 'click'을 받으면 play()를 부르고 결과를 부모에 알린다.
const PLAY_FRAME_HTML: &str = r#"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>play frame</title></head>
<body>
<button id="frame-play-btn" onclick="play()">iframe 재생</button>
<script>
function play() {
  var w = window.open('https://example.com/ad');
  if (w && !w.closed) { document.title = 'PLAY_STARTED' }
}
window.addEventListener('message', function (e) {
  if (e.data !== 'click') return;
  play();
  window.parent.postMessage({ sni_check: 'play', started: document.title === 'PLAY_STARTED' }, '*');
});
</script>
</body></html>"#;

/// 쿠키 시나리오 페이지. 버튼과 iframe은 재생 시나리오와 같은 id를 써서 Target::click_js를 그대로 쓴다.
/// 검증마다 쿠키를 지우고, 버튼은 window.open('/ad')로 광고를 연 뒤 1초 뒤 /cap으로 쿠키를 확인한다.
const CAP_HTML: &str = r#"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>cap check</title></head>
<body>
<button id="play-btn" onclick="capPlay()">재생</button>
<iframe id="play-frame" src="cap-frame.html"></iframe>
<script>
document.cookie = 'cap=; Max-Age=0; path=/';
function capPlay() {
  window.open('/ad');
  setTimeout(function () {
    fetch('/cap', { cache: 'no-store' }).then(function (r) { return r.text(); }).then(function (t) {
      if (t.trim() === '1') document.title = 'PLAY_STARTED';
    });
  }, 1000);
}
// iframe이 확인한 결과를 받아 최상위 제목에 반영한다.
window.addEventListener('message', function (e) {
  var d = e.data;
  if (d && d.sni_check === 'cap' && d.ok) document.title = 'PLAY_STARTED';
});
</script>
</body></html>"#;

/// 쿠키 시나리오의 iframe 안 페이지. 부모가 보낸 'click'을 받으면 광고를 열고, 결과를 부모에 알린다.
const CAP_FRAME_HTML: &str = r#"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>cap frame</title></head>
<body>
<button id="frame-cap-btn" onclick="capPlay()">iframe 재생</button>
<script>
function capPlay() {
  window.open('/ad');
  setTimeout(function () {
    fetch('/cap', { cache: 'no-store' }).then(function (r) { return r.text(); }).then(function (t) {
      window.parent.postMessage({ sni_check: 'cap', ok: t.trim() === '1' }, '*');
    });
  }, 1000);
}
window.addEventListener('message', function (e) {
  if (e.data === 'click') capPlay();
});
</script>
</body></html>"#;

/// /ad 응답 본문. 이 페이지가 로드되면 서버가 Set-Cookie: cap=1을 함께 보낸다.
const AD_HTML: &str = r#"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>ad</title></head>
<body>ad</body></html>"#;

/// 차단 검증 클릭: 버튼 셋을 프로그램으로 누르고 iframe에는 메시지로 클릭을 보낸다.
const BLOCK_CLICKS_JS: &str = "(function () {
  document.getElementById('open-btn').click();
  document.getElementById('blank-link').click();
  document.getElementById('blank-open').click();
  document.getElementById('frame').contentWindow.postMessage('click', '*');
  return 'clicked';
})()";

/// SameView 검증 클릭: window.open 버튼만 누른다.
const SAME_VIEW_CLICK_JS: &str =
    "(function () { document.getElementById('open-btn').click(); return 'clicked'; })()";

/// 재생 버튼이 있는 프레임
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// 최상위 문서의 버튼
    Top,
    /// iframe 안의 버튼
    Frame,
}

impl Target {
    fn label(self) -> &'static str {
        match self {
            Target::Top => "최상위",
            Target::Frame => "iframe",
        }
    }

    /// 재생 표시가 섰을 때 최상위 제목에 나타나는 값
    fn marker(self) -> &'static str {
        match self {
            Target::Top => "PLAY_STARTED",
            Target::Frame => "FRAME_PLAY_STARTED",
        }
    }

    /// 이 프레임의 재생 버튼을 누르는 스크립트
    fn click_js(self) -> &'static str {
        match self {
            Target::Top => {
                "(function () { document.getElementById('play-btn').click(); return 'clicked'; })()"
            }
            Target::Frame => {
                "(function () { document.getElementById('play-frame').contentWindow.postMessage('click', '*'); return 'clicked'; })()"
            }
        }
    }
}

/// 재생 시나리오 한 건: 정책과 누를 버튼
#[derive(Debug, Clone, Copy)]
struct PlayCase {
    policy: PopupPolicy,
    target: Target,
}

/// 재생 시나리오 목록. 정책마다 최상위 버튼과 iframe 버튼을 한 번씩 누른다.
const PLAY_CASES: [PlayCase; 6] = [
    PlayCase { policy: PopupPolicy::FakeOpen, target: Target::Top },
    PlayCase { policy: PopupPolicy::FakeOpen, target: Target::Frame },
    PlayCase { policy: PopupPolicy::Block, target: Target::Top },
    PlayCase { policy: PopupPolicy::Block, target: Target::Frame },
    PlayCase { policy: PopupPolicy::SameView, target: Target::Top },
    PlayCase { policy: PopupPolicy::SameView, target: Target::Frame },
];

/// 쿠키 시나리오가 최상위 제목에 세우는 값. iframe의 결과도 최상위 제목에 같은 값으로 반영한다.
const CAP_STARTED: &str = "PLAY_STARTED";

/// 쿠키 시나리오 목록. 정책마다 최상위 버튼과 iframe 버튼을 한 번씩 누른다. 재생 표시는 Background만 서야 한다.
const CAP_CASES: [PlayCase; 6] = [
    PlayCase { policy: PopupPolicy::Background, target: Target::Top },
    PlayCase { policy: PopupPolicy::Background, target: Target::Frame },
    PlayCase { policy: PopupPolicy::FakeOpen, target: Target::Top },
    PlayCase { policy: PopupPolicy::FakeOpen, target: Target::Frame },
    PlayCase { policy: PopupPolicy::Block, target: Target::Top },
    PlayCase { policy: PopupPolicy::Block, target: Target::Frame },
];

/// 재생 시나리오 한 건의 관찰 결과
struct PlayResult {
    /// 재생 표시 제목이 섰는지
    started: bool,
    /// 검사 시점의 최상위 주소
    url: String,
    /// 이 시나리오 동안 차단 목록에 쌓인 주소
    blocked: Vec<String>,
}

/// 정책 기대와 어긋난 항목을 돌려준다. 기대대로면 빈 목록이다.
/// Block과 FakeOpen은 주소가 그대로이고 차단 목록이 1건이어야 한다. 재생 표시는 FakeOpen만 서야 한다.
/// SameView는 주소가 example.com으로 바뀌어야 한다.
fn play_mismatches(policy: PopupPolicy, result: &PlayResult) -> Vec<String> {
    let mut out = Vec::new();
    match policy {
        PopupPolicy::SameView => {
            if !result.url.starts_with("https://example.com") {
                out.push(format!(
                    "주소가 example.com으로 바뀌지 않았다: {}",
                    result.url
                ));
            }
        }
        PopupPolicy::Block | PopupPolicy::FakeOpen | PopupPolicy::Background | PopupPolicy::Tab => {
            let want_started = policy == PopupPolicy::FakeOpen;
            if result.started != want_started {
                out.push(if want_started {
                    "재생 표시가 서야 하는데 서지 않았다".to_string()
                } else {
                    "재생 표시가 서면 안 되는데 섰다".to_string()
                });
            }
            if !result.url.ends_with("play.html") {
                out.push(format!("최상위 주소가 바뀌었다: {}", result.url));
            }
            let listed_once =
                result.blocked.len() == 1 && result.blocked[0].contains("example.com/ad");
            if !listed_once {
                out.push(format!("차단 목록이 1건이 아니다: {:?}", result.blocked));
            }
        }
    }
    out
}

/// 검증 단계
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// 차단 정책으로 검증 페이지가 로드되기를 기다린다.
    BlockPage,
    /// 차단 정책으로 버튼과 iframe 버튼을 누른다.
    BlockClicks,
    /// 차단 결과가 쌓이기를 기다린 뒤 검사한다.
    BlockWait,
    /// SameView 정책으로 검증 페이지를 다시 연다.
    SameViewPage,
    /// SameView 정책에서 window.open 버튼을 누른다.
    SameViewClick,
    /// 주소가 바뀌기를 기다린 뒤 검사한다.
    SameViewWait,
    /// 재생 시나리오 페이지가 열리기를 기다린다.
    PlayLoad,
    /// 재생 시나리오에서 재생 버튼을 누른다.
    PlayClick,
    /// 결과가 쌓이기를 기다린 뒤 검사한다.
    PlayWait,
    /// 쿠키 시나리오 페이지가 열리기를 기다린다.
    CapLoad,
    /// 쿠키 시나리오에서 버튼을 최대 CAP_CLICKS번 누른다. 제목이 서면 바로 넘어간다.
    CapClick,
    /// 쿠키 확인 결과가 쌓이기를 기다린 뒤 검사한다.
    CapWait,
    /// 검증이 끝났다.
    Done,
}

/// 검증 결과. 창이 닫힌 뒤 main이 읽는다.
#[derive(Default)]
struct Report {
    failures: Vec<String>,
    /// 실패가 난 시나리오 이름(중복 없이, 처음 난 순서대로)
    failed_scenarios: Vec<String>,
    /// --allow-pending으로 실패 대신 남긴 FakeOpen 기대 미달
    pending: Vec<String>,
    /// --allow-pending으로 실패 대신 남긴 Background 기대 미달
    background_pending: Vec<String>,
    finished: bool,
}

/// 검증을 진행하는 eframe 앱
struct Check {
    view: BrowserView,
    page_url: String,
    /// 재생 시나리오 페이지 주소
    play_url: String,
    /// 쿠키 시나리오 페이지 주소
    cap_url: String,
    /// 지금 실행 중인 재생 시나리오 번호(PLAY_CASES 안)
    case_index: usize,
    /// 지금 실행 중인 쿠키 시나리오 번호(CAP_CASES 안)
    cap_index: usize,
    /// 지금 쿠키 시나리오에서 누른 버튼 수
    cap_clicks: u32,
    /// 검증 중 hidden_popup_count()의 최댓값
    hidden_max: usize,
    /// FakeOpen 기대 미달을 실패 대신 보류로 남길지
    allow_pending: bool,
    stage: Stage,
    stage_started: Instant,
    started: Instant,
    /// 현재 검증 페이지의 로드 완료 시각. 정책 바꾼 뒤 페이지를 열면 비운다.
    page_loaded: Option<Instant>,
    /// 검증 중 쌓인 차단 목록
    blocked: Vec<String>,
    /// 현재 재생 시나리오 동안 받은 제목
    titles: Vec<String>,
    report: Arc<Mutex<Report>>,
}

impl Check {
    fn go(&mut self, stage: Stage) {
        self.stage = stage;
        self.stage_started = Instant::now();
    }

    /// 시나리오가 특정되지 않은 실패를 남긴다.
    fn fail(&mut self, msg: String) {
        self.fail_in("공통", msg);
    }

    /// 실패를 시나리오 이름과 함께 남긴다. 이름은 중복 없이 모아 FAILED_SCENARIOS 줄로 낸다.
    fn fail_in(&mut self, scenario: &str, msg: String) {
        println!("[실패] {msg}");
        let mut report = self.report.lock().unwrap();
        if !report.failed_scenarios.iter().any(|s| s == scenario) {
            report.failed_scenarios.push(scenario.to_string());
        }
        report.failures.push(msg);
    }

    /// 주소를 연다. 로드 완료 기록을 비운다.
    fn load_page(&mut self, url: &str) {
        self.page_loaded = None;
        if let Err(e) = self.view.navigate(url) {
            self.fail(format!("페이지 열기 실패: {e}"));
        }
    }

    /// 페이지에서 스크립트를 실행하고 결과를 출력한다.
    fn run_js(&mut self, js: &str, label: &str) {
        let tag = label.to_string();
        if let Err(e) = self
            .view
            .eval_with_callback(js, move |json| println!("[{tag}] 결과 {json}"))
        {
            self.fail(format!("{label} 실행 실패: {e}"));
        }
    }

    /// 차단 검사: 최상위 주소가 그대로이고, 목록에 네 종류 항목이 모두 있어야 한다.
    fn check_block(&mut self) {
        let url = self.view.url().unwrap_or_default();
        println!("[차단] 최상위 주소 {url}");
        println!("[차단] 차단 목록 {:?}", self.blocked);
        if !url.ends_with("index.html") {
            self.fail_in("차단", format!("차단 중 최상위 주소가 바뀌었다: {url}"));
        }
        let blocked = &self.blocked;
        let checks: [(&'static str, bool); 4] = [
            (
                "window.open 버튼(https://example.com)",
                blocked
                    .iter()
                    .any(|u| u.trim_end_matches('/') == "https://example.com"),
            ),
            (
                "target=_blank 링크",
                blocked.iter().any(|u| u.contains("/blank")),
            ),
            (
                "iframe 안 window.open",
                blocked.iter().any(|u| u.contains("/frame")),
            ),
            (
                "about:blank 팝업(빈 주소)",
                blocked.iter().any(|u| u == "(빈 주소)"),
            ),
        ];
        let missing: Vec<&'static str> = checks
            .iter()
            .filter(|(_, found)| !*found)
            .map(|(name, _)| *name)
            .collect();
        for name in missing {
            self.fail_in("차단", format!("차단 목록에 {name} 항목이 없다"));
        }
    }

    /// SameView 검사: 최상위 주소가 example.com으로 바뀌어야 한다.
    fn check_same_view(&mut self) {
        let url = self.view.url().unwrap_or_default();
        println!("[SameView] 최상위 주소 {url}");
        if !url.starts_with("https://example.com") {
            self.fail_in("SameView", format!("SameView인데 최상위 주소가 바뀌지 않았다: {url}"));
        }
    }

    /// 재생 시나리오 한 건의 결과를 출력하고 정책 기대와 비교한다.
    /// FakeOpen의 기대 미달은 --allow-pending이면 보류로, 아니면 실패로 남긴다.
    fn check_play(&mut self) {
        let case = PLAY_CASES[self.case_index];
        let url = self.view.url().unwrap_or_default();
        let started = self.titles.iter().any(|t| t == case.target.marker());
        println!(
            "[재생] {:?} · {} · 재생 표시 {} · 주소 {url} · 차단 목록 {}건",
            case.policy,
            case.target.label(),
            if started { "있음" } else { "없음" },
            self.blocked.len()
        );
        let result = PlayResult {
            started,
            url,
            blocked: self.blocked.clone(),
        };
        let scenario = format!("{:?}·{}", case.policy, case.target.label());
        for reason in play_mismatches(case.policy, &result) {
            let msg = format!("{scenario}: {reason}");
            if case.policy == PopupPolicy::FakeOpen && self.allow_pending {
                println!("[보류] {msg}");
                self.report.lock().unwrap().pending.push(msg);
            } else {
                self.fail_in(&scenario, msg);
            }
        }
    }

    /// 현재 재생 시나리오의 정책을 맞추고 검증 페이지를 연다.
    fn start_play_case(&mut self) {
        let case = PLAY_CASES[self.case_index];
        self.view.set_popup_policy(case.policy);
        self.blocked.clear();
        self.titles.clear();
        let url = self.play_url.clone();
        self.load_page(&url);
        self.go(Stage::PlayLoad);
    }

    /// 쿠키 시나리오 한 건의 결과를 출력하고 기대와 비교한다.
    /// 재생 표시는 Background만 서야 한다. 세 정책 모두 최상위 주소는 cap.html 그대로여야 한다.
    /// Background의 기대 미달은 --allow-pending이면 보류로, 아니면 실패로 남긴다.
    fn check_cap(&mut self) {
        let case = CAP_CASES[self.cap_index];
        let url = self.view.url().unwrap_or_default();
        let started = self.titles.iter().any(|t| t == CAP_STARTED);
        println!(
            "[쿠키] {:?} · {} · 재생 표시 {} · 주소 {url}",
            case.policy,
            case.target.label(),
            if started { "있음" } else { "없음" }
        );
        let scenario = format!("쿠키 {:?}·{}", case.policy, case.target.label());
        let want_started = case.policy == PopupPolicy::Background;
        let mut reasons = Vec::new();
        if started != want_started {
            reasons.push(if want_started {
                "재생 표시가 서야 하는데 서지 않았다".to_string()
            } else {
                "재생 표시가 서면 안 되는데 섰다".to_string()
            });
        }
        if !url.ends_with("cap.html") {
            reasons.push(format!("최상위 주소가 바뀌었다: {url}"));
        }
        for reason in reasons {
            let msg = format!("{scenario}: {reason}");
            if case.policy == PopupPolicy::Background && self.allow_pending {
                println!("[보류] {msg}");
                self.report.lock().unwrap().background_pending.push(msg);
            } else {
                self.fail_in(&scenario, msg);
            }
        }
    }

    /// 현재 쿠키 시나리오의 정책을 맞추고 쿠키 검증 페이지를 연다. 쿠키는 페이지 로드 때 지운다.
    fn start_cap_case(&mut self) {
        let case = CAP_CASES[self.cap_index];
        self.view.set_popup_policy(case.policy);
        self.blocked.clear();
        self.titles.clear();
        self.cap_clicks = 0;
        let url = self.cap_url.clone();
        self.load_page(&url);
        self.go(Stage::CapLoad);
    }

    /// 결과를 판정 줄과 RESULT_JSON으로 출력하고 검증을 끝낸다.
    fn finish(&mut self) {
        let hidden_max = self.hidden_max;
        let mut report = self.report.lock().unwrap();
        report.finished = true;
        if !report.pending.is_empty() {
            println!("FAKEOPEN_PENDING: {}", report.pending.join(" / "));
        }
        if !report.background_pending.is_empty() {
            println!("BACKGROUND_PENDING: {}", report.background_pending.join(" / "));
        }
        let verdict = if !report.failures.is_empty() {
            println!("POPUP_CHECK_FAIL: {}", report.failures.join(" / "));
            println!("FAILED_SCENARIOS: {}", report.failed_scenarios.join(", "));
            "FAIL"
        } else if !report.pending.is_empty() || !report.background_pending.is_empty() {
            "PENDING"
        } else {
            println!("POPUP_CHECK_OK");
            "OK"
        };
        println!(
            "RESULT_JSON {}",
            result_json(
                verdict,
                hidden_max,
                &report.failed_scenarios,
                &report.pending,
                &report.background_pending
            )
        );
    }

    /// 현재 단계의 조건이 갖춰졌는지 보고 다음 단계로 넘긴다.
    fn tick(&mut self) {
        match self.stage {
            Stage::BlockPage => {
                if self.page_loaded.is_some_and(|t| t.elapsed() >= SETTLE) {
                    self.go(Stage::BlockClicks);
                }
            }
            Stage::BlockClicks => {
                if self.stage_started.elapsed() >= SETTLE {
                    self.run_js(BLOCK_CLICKS_JS, "차단 클릭");
                    self.go(Stage::BlockWait);
                }
            }
            Stage::BlockWait => {
                if self.stage_started.elapsed() >= BLOCK_WAIT {
                    self.check_block();
                    self.view.set_popup_policy(PopupPolicy::SameView);
                    let url = self.page_url.clone();
                    self.load_page(&url);
                    self.go(Stage::SameViewPage);
                }
            }
            Stage::SameViewPage => {
                if self.page_loaded.is_some_and(|t| t.elapsed() >= SETTLE) {
                    self.go(Stage::SameViewClick);
                }
            }
            Stage::SameViewClick => {
                if self.stage_started.elapsed() >= SETTLE {
                    self.run_js(SAME_VIEW_CLICK_JS, "SameView 클릭");
                    self.go(Stage::SameViewWait);
                }
            }
            Stage::SameViewWait => {
                if self.stage_started.elapsed() >= NAVIGATE_WAIT {
                    self.check_same_view();
                    self.start_play_case();
                }
            }
            Stage::PlayLoad => {
                // 이전 주소의 로드 완료가 늦게 와도, 재생 검증 페이지가 열린 뒤에만 누른다.
                let loaded = self.page_loaded.is_some_and(|t| t.elapsed() >= SETTLE);
                let on_play = self.view.url().is_some_and(|u| u.ends_with("play.html"));
                if loaded && on_play {
                    self.go(Stage::PlayClick);
                }
            }
            Stage::PlayClick => {
                if self.stage_started.elapsed() >= SETTLE {
                    let case = PLAY_CASES[self.case_index];
                    self.run_js(case.target.click_js(), "재생 클릭");
                    self.go(Stage::PlayWait);
                }
            }
            Stage::PlayWait => {
                let case = PLAY_CASES[self.case_index];
                let wait = if case.policy == PopupPolicy::SameView {
                    NAVIGATE_WAIT
                } else {
                    BLOCK_WAIT
                };
                if self.stage_started.elapsed() >= wait {
                    self.check_play();
                    self.case_index += 1;
                    if self.case_index < PLAY_CASES.len() {
                        self.start_play_case();
                    } else {
                        self.cap_index = 0;
                        self.start_cap_case();
                    }
                }
            }
            Stage::CapLoad => {
                let loaded = self.page_loaded.is_some_and(|t| t.elapsed() >= SETTLE);
                let on_cap = self.view.url().is_some_and(|u| u.ends_with("cap.html"));
                if loaded && on_cap {
                    self.go(Stage::CapClick);
                }
            }
            Stage::CapClick => {
                let started = self.titles.iter().any(|t| t == CAP_STARTED);
                if started || self.cap_clicks == CAP_CLICKS {
                    self.go(Stage::CapWait);
                } else if self.stage_started.elapsed() >= CAP_CLICK_GAP * self.cap_clicks {
                    let case = CAP_CASES[self.cap_index];
                    self.run_js(case.target.click_js(), "쿠키 재생 클릭");
                    self.cap_clicks += 1;
                }
            }
            Stage::CapWait => {
                let started = self.titles.iter().any(|t| t == CAP_STARTED);
                if started || self.stage_started.elapsed() >= CAP_WAIT {
                    self.check_cap();
                    self.cap_index += 1;
                    if self.cap_index < CAP_CASES.len() {
                        self.start_cap_case();
                    } else {
                        self.finish();
                        self.go(Stage::Done);
                    }
                }
            }
            Stage::Done => {}
        }
    }
}

impl eframe::App for Check {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.stage == Stage::Done {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.started.elapsed() >= TOTAL_LIMIT {
            self.fail(format!(
                "제한 시간 {}초 초과(단계 {:?})",
                TOTAL_LIMIT.as_secs(),
                self.stage
            ));
            self.finish();
            self.go(Stage::Done);
            return;
        }
        // 이벤트가 없어도 단계 시간을 검사하도록 주기적으로 다시 그린다.
        ctx.request_repaint_after(Duration::from_millis(100));

        egui::TopBottomPanel::top("status")
            .exact_height(32.0)
            .show(ctx, |ui| {
                ui.label(format!("검증 단계: {:?}", self.stage));
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show(ctx, |ui| {
                if let Err(e) = self.view.set_rect(ui.max_rect(), ctx.pixels_per_point()) {
                    eprintln!("웹뷰 위치 설정 실패: {e}");
                }
            });

        // poll_events가 SameView 이동을 실행하므로 매 프레임 호출한다.
        for event in self.view.poll_events() {
            if let WebEvent::TitleChanged(title) = &event {
                self.titles.push(title.clone());
            }
            if event == WebEvent::LoadFinished && self.page_loaded.is_none() {
                self.page_loaded = Some(Instant::now());
            }
        }
        self.blocked.extend(self.view.poll_blocked_popups());
        self.hidden_max = self.hidden_max.max(self.view.hidden_popup_count());
        self.tick();
    }
}

/// 검증 페이지 여섯 개(파일 이름과 내용). /ad와 /cap은 파일이 아니라 handle_page가 직접 답한다.
const PAGES: [(&str, &str); 6] = [
    ("index.html", PAGE_HTML),
    ("frame.html", FRAME_HTML),
    ("play.html", PLAY_HTML),
    ("play-frame.html", PLAY_FRAME_HTML),
    ("cap.html", CAP_HTML),
    ("cap-frame.html", CAP_FRAME_HTML),
];

/// 검증 페이지를 임시 폴더에 쓴다.
fn write_pages(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (name, html) in PAGES {
        std::fs::write(dir.join(name), html)?;
    }
    Ok(())
}

/// 검증 페이지를 127.0.0.1의 빈 포트로 제공하고 기본 주소를 돌려준다.
/// wry는 file:// 페이지가 보낸 IPC를 URI 파싱 단계에서 버리므로, 페이지를 HTTP로 열어야 차단 목록과 제목이 전달된다.
fn serve_pages(dir: &Path) -> std::io::Result<String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let dir = dir.to_path_buf();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // 연결마다 따로 처리한다. 요청을 보내지 않고 기다리는 연결이 있어도 /cap, /ad 요청이 막히지 않는다.
            let dir = dir.clone();
            std::thread::spawn(move || {
                let _ = handle_page(&mut stream, &dir);
            });
        }
    });
    Ok(format!("http://127.0.0.1:{port}"))
}

/// 요청 한 건에 답한다. /ad는 Set-Cookie로 cap=1을 심고, /cap은 요청의 쿠키로 1 또는 0을 답한다.
/// 목록에 없는 경로는 404다.
fn handle_page(stream: &mut std::net::TcpStream, dir: &Path) -> std::io::Result<()> {
    let request = read_request(stream)?;
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let name = path.trim_start_matches('/');
    if name == "ad" {
        return respond(stream, "200 OK", "text/html; charset=utf-8", Some("cap=1; Path=/"), AD_HTML.as_bytes());
    }
    if name == "cap" {
        let body: &[u8] = if has_cap_cookie(&request) { b"1" } else { b"0" };
        return respond(stream, "200 OK", "text/plain; charset=utf-8", None, body);
    }
    if !PAGES.iter().any(|(page, _)| *page == name) {
        return respond(stream, "404 Not Found", "text/plain; charset=utf-8", None, b"not found");
    }
    let body = std::fs::read(dir.join(name))?;
    respond(stream, "200 OK", "text/html; charset=utf-8", None, &body)
}

/// 요청 머리를 빈 줄까지 읽는다(최대 16KB). 머리가 여러 조각으로 와도 Cookie 줄을 빠뜨리지 않는다.
fn read_request(stream: &mut std::net::TcpStream) -> std::io::Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while buf.len() < 16 * 1024 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// 요청 머리의 Cookie 줄에 cap=1이 있는지 본다.
fn has_cap_cookie(request: &str) -> bool {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(key, value)| {
            key.trim().eq_ignore_ascii_case("cookie")
                && value.split(';').any(|pair| pair.trim() == "cap=1")
        })
}

/// 상태, 형식, 선택적 Set-Cookie, 본문을 보내고 연결을 닫는다.
fn respond(
    stream: &mut std::net::TcpStream,
    status: &str,
    content_type: &str,
    set_cookie: Option<&str>,
    body: &[u8],
) -> std::io::Result<()> {
    use std::io::Write;
    let cookie = set_cookie.map(|c| format!("Set-Cookie: {c}\r\n")).unwrap_or_default();
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{cookie}Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

/// 판정 결과를 한 줄 JSON으로 만든다. 외부 크레이트 없이 문자열을 직접 이스케이프한다.
fn result_json(
    verdict: &str,
    hidden_max: usize,
    failed: &[String],
    fakeopen_pending: &[String],
    background_pending: &[String],
) -> String {
    let list = |items: &[String]| items.iter().map(|s| json_str(s)).collect::<Vec<_>>().join(",");
    format!(
        "{{\"verdict\":{},\"hidden_popup_count_max\":{hidden_max},\"failed_scenarios\":[{}],\"fakeopen_pending\":[{}],\"background_pending\":[{}]}}",
        json_str(verdict),
        list(failed),
        list(fakeopen_pending),
        list(background_pending)
    )
}

/// 문자열을 JSON 문자열 리터럴로 쓴다. 따옴표, 역슬래시, 제어 문자만 이스케이프한다.
fn json_str(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let allow_pending = std::env::args().any(|a| a == "--allow-pending");
    let dir = std::env::temp_dir().join("sni-popup-check");
    if let Err(e) = write_pages(&dir) {
        println!("POPUP_CHECK_FAIL: 검증 페이지 쓰기 실패 {e}");
        std::process::exit(1);
    }
    let base = match serve_pages(&dir) {
        Ok(base) => base,
        Err(e) => {
            println!("POPUP_CHECK_FAIL: 검증 페이지 서버 실패 {e}");
            std::process::exit(1);
        }
    };
    let page_url = format!("{base}/index.html");
    let play_url = format!("{base}/play.html");
    let cap_url = format!("{base}/cap.html");
    println!("[검증] 페이지 {page_url}");
    if allow_pending {
        println!("[검증] --allow-pending: FakeOpen·Background 기대 미달은 보류로 남긴다");
    }

    let report = Arc::new(Mutex::new(Report::default()));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 700.0])
            .with_title("popup check"),
        ..Default::default()
    };

    let result = eframe::run_native(
        "popup-check",
        options,
        Box::new({
            let report = report.clone();
            let page_url = page_url.clone();
            let play_url = play_url.clone();
            let cap_url = cap_url.clone();
            move |cc| {
                // 처음 위치는 임시값이다. 첫 프레임의 set_rect가 패널 영역에 맞춘다.
                let placeholder =
                    egui::Rect::from_min_size(egui::pos2(0.0, 40.0), egui::vec2(800.0, 600.0));
                // 기본 정책은 Block이다. 검증 중에 SameView나 FakeOpen으로 바꾼다.
                let view = BrowserView::new(
                    cc,
                    &page_url,
                    None,
                    placeholder,
                    cc.egui_ctx.pixels_per_point(),
                )?;
                view.set_repaint_context(cc.egui_ctx.clone());
                Ok(Box::new(Check {
                    view,
                    page_url,
                    play_url,
                    cap_url,
                    case_index: 0,
                    cap_index: 0,
                    cap_clicks: 0,
                    hidden_max: 0,
                    allow_pending,
                    stage: Stage::BlockPage,
                    stage_started: Instant::now(),
                    started: Instant::now(),
                    page_loaded: None,
                    blocked: Vec::new(),
                    titles: Vec::new(),
                    report,
                }))
            }
        }),
    );

    let report = report.lock().unwrap();
    match result {
        Err(e) => {
            println!("POPUP_CHECK_FAIL: 창 실행 실패 {e}");
            std::process::exit(1);
        }
        Ok(()) if !report.finished => {
            println!("POPUP_CHECK_FAIL: 검증이 끝나기 전에 창이 닫혔다");
            std::process::exit(1);
        }
        Ok(()) => std::process::exit(if report.failures.is_empty() { 0 } else { 1 }),
    }
}
