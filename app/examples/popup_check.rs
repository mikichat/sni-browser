// 새 창 요청 차단 정책을 실제 웹뷰에서 검증하는 예제. 차단 중 최상위 주소 유지와 SameView 이동을 확인한다.
//
// 사용법: cargo run --example popup_check
// 출력의 마지막 줄은 POPUP_CHECK_OK 또는 POPUP_CHECK_FAIL이다. 검증 페이지는 임시 폴더에 쓴다.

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
/// 검증 전체 제한 시간
const TOTAL_LIMIT: Duration = Duration::from_secs(120);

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
    /// 검증이 끝났다.
    Done,
}

/// 검증 결과. 창이 닫힌 뒤 main이 읽는다.
#[derive(Default)]
struct Report {
    failures: Vec<String>,
    finished: bool,
}

/// 검증을 진행하는 eframe 앱
struct Check {
    view: BrowserView,
    page_url: String,
    stage: Stage,
    stage_started: Instant,
    started: Instant,
    /// 현재 검증 페이지의 로드 완료 시각. 정책 바꾼 뒤 페이지를 열면 비운다.
    page_loaded: Option<Instant>,
    /// 검증 중 쌓인 차단 목록
    blocked: Vec<String>,
    report: Arc<Mutex<Report>>,
}

impl Check {
    fn go(&mut self, stage: Stage) {
        self.stage = stage;
        self.stage_started = Instant::now();
    }

    fn fail(&mut self, msg: String) {
        println!("[실패] {msg}");
        self.report.lock().unwrap().failures.push(msg);
    }

    /// 검증 페이지를 연다. 로드 완료 기록을 비운다.
    fn load_page(&mut self) {
        self.page_loaded = None;
        if let Err(e) = self.view.navigate(&self.page_url) {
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
            self.fail(format!("차단 중 최상위 주소가 바뀌었다: {url}"));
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
            self.fail(format!("차단 목록에 {name} 항목이 없다"));
        }
    }

    /// SameView 검사: 최상위 주소가 example.com으로 바뀌어야 한다.
    fn check_same_view(&mut self) {
        let url = self.view.url().unwrap_or_default();
        println!("[SameView] 최상위 주소 {url}");
        if !url.starts_with("https://example.com") {
            self.fail(format!("SameView인데 최상위 주소가 바뀌지 않았다: {url}"));
        }
    }

    /// 결과를 한 줄로 출력하고 검증을 끝낸다.
    fn finish(&mut self) {
        let mut report = self.report.lock().unwrap();
        report.finished = true;
        if report.failures.is_empty() {
            println!("POPUP_CHECK_OK");
        } else {
            println!("POPUP_CHECK_FAIL: {}", report.failures.join(" / "));
        }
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
                    self.load_page();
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
                    self.finish();
                    self.go(Stage::Done);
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
            if event == WebEvent::LoadFinished && self.page_loaded.is_none() {
                self.page_loaded = Some(Instant::now());
            }
        }
        self.blocked.extend(self.view.poll_blocked_popups());
        self.tick();
    }
}

/// 검증 페이지 두 개를 임시 폴더에 쓴다.
fn write_pages(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("index.html"), PAGE_HTML)?;
    std::fs::write(dir.join("frame.html"), FRAME_HTML)
}

/// 로컬 경로를 file:// 주소로 바꾼다. 공백만 %20으로 바꾸고 나머지는 그대로 둔다.
fn file_url(path: &Path) -> String {
    format!(
        "file:///{}",
        path.display().to_string().replace('\\', "/").replace(' ', "%20")
    )
}

fn main() {
    let dir = std::env::temp_dir().join("sni-popup-check");
    if let Err(e) = write_pages(&dir) {
        println!("POPUP_CHECK_FAIL: 검증 페이지 쓰기 실패 {e}");
        std::process::exit(1);
    }
    let page_url = file_url(&dir.join("index.html"));
    println!("[검증] 페이지 {page_url}");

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
            move |cc| {
                // 처음 위치는 임시값이다. 첫 프레임의 set_rect가 패널 영역에 맞춘다.
                let placeholder =
                    egui::Rect::from_min_size(egui::pos2(0.0, 40.0), egui::vec2(800.0, 600.0));
                // 기본 정책은 Block이다. 검증 중에 SameView로 바꾼다.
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
                    stage: Stage::BlockPage,
                    stage_started: Instant::now(),
                    started: Instant::now(),
                    page_loaded: None,
                    blocked: Vec::new(),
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
