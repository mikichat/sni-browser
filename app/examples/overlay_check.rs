// 가림막·레이어 광고 제거를 실제 웹뷰에서 검증하는 예제. 제거 켬은 첫 클릭 재생, 제거 끔은 가림막이 남는 대조를 본다.
//
// 사용법: cargo run --example overlay_check [-- --allow-pending]
//   시나리오 A(제거 켬): 페이지를 열고 플레이어 Play 버튼의 최상위 문서 좌표에 실제 마우스 메시지를 한 번 보낸다.
//     기대: 첫 클릭에 재생, 팝업 0, 가림막과 레이어 요소(iframe형과 1초 뒤 video가 붙는 video형)가 DOM에 없음, 헤더·모달 유지,
//           제거 보고에 catcher와 layer가 각각 1개 이상.
//   시나리오 B(제거 끔, set_remove_overlays(false)): 같은 클릭은 재생되지 않고 팝업이 열리며,
//     가림막과 레이어가 남고 제거 보고가 없어야 한다. 대조군이다.
//   --allow-pending: 시나리오 A의 기대 미달을 실패 대신 OVERLAY_PENDING으로 남기고 종료 코드 0을 낸다(뼈대 상태용).
//   결과 줄은 OVERLAY_CHECK_OK, OVERLAY_PENDING, OVERLAY_CHECK_FAIL 중 하나이고, 마지막 줄은 RESULT_JSON 한 줄이다.
// 검증 페이지는 127.0.0.1 로컬 HTTP 서버로 제공한다. wry가 file:// 페이지의 IPC를 버리기 때문이다.
// 합성 click()은 isTrusted=false라 가림막이 막는지 확인할 수 없어서, WebView2 자식 창에 마우스 메시지를 보낸다.

#[allow(dead_code)]
#[path = "../src/webview.rs"]
mod webview;

use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use webview::{BackgroundPopupEvent, BrowserView, OverlayRemoval, PopupPolicy, WebEvent};

/// 로드가 끝난 뒤 1초 뒤 가림막이 붙고 플레이어가 자리 잡을 때까지 기다리는 시간
const SETTLE: Duration = Duration::from_millis(3000);
/// 클릭 뒤 재생과 제거 결과가 나타나기를 기다리는 시간
const CLICK_WAIT: Duration = Duration::from_millis(3000);
/// 스크립트 응답을 기다리는 최대 시간
const REPLY_WAIT: Duration = Duration::from_secs(5);
/// 페이지 로드 완료를 기다리는 최대 시간
const LOAD_WAIT: Duration = Duration::from_secs(10);
/// 마우스 누름과 뗌 사이 간격
const PRESS_HOLD: Duration = Duration::from_millis(80);
/// 검증 전체 제한 시간
const TOTAL_LIMIT: Duration = Duration::from_secs(120);
/// 재생으로 볼 최소 재생 위치(초)
const PLAY_MIN_SECS: f64 = 0.5;
/// 검증용 무음 미디어 길이(초). 판정 중에 끝나지 않도록 길게 둔다.
const MEDIA_SECS: u32 = 30;
/// eframe 창 제목. FindWindowW로 창을 찾을 때 쓴다.
const WINDOW_TITLE: &str = "overlay check";

/// 최상위 페이지. 헤더(sticky), 플레이어 iframe, 정상 모달, 가림막 두 개(처음부터 있는 것과 1초 뒤 붙는 것), 레이어 광고 두 개(iframe형과 1초 뒤 video가 붙는 msg-im video형)를 둔다.
const TOP_HTML: &str = r##"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>overlay check</title>
<style>
html,body{margin:0;font-family:sans-serif}
#hdr{position:sticky;top:0;z-index:10;height:48px;line-height:48px;padding:0 16px;background:#222;color:#fff}
#player{position:absolute;left:16px;top:64px;width:640px;height:380px;border:0}
#modal{position:fixed;top:120px;right:24px;width:260px;height:120px;padding:12px;box-sizing:border-box;background:rgba(0,0,0,.5);color:#fff;z-index:50}
</style></head>
<body>
<header id="hdr">고정 헤더 (sticky, 유지돼야 함)</header>
<iframe id="player" src="/player" allow="autoplay"></iframe>
<div id="modal">정상 모달: 반투명 배경</div>
<a id="catcher" target="_blank" href="#" onclick="window.open('/ad')" style="position:fixed;top:0;left:0;width:100%;height:100%;display:block;z-index:9999999"></a>
<div id="layer-ad-wrap-q7" style="position:fixed;right:0;bottom:0;width:300px;height:250px;z-index:100;background:#fff">
<iframe sandbox="allow-scripts" srcdoc='<p>레이어 광고 (sandbox srcdoc)</p>' style="width:300px;height:250px;border:0"></iframe>
</div>
<div id="msg-im-container-wrapper-4821" style="position:fixed;left:0;bottom:0;width:300px;height:250px;z-index:100;background:#fff">
<div id="msg-im-container" style="position:absolute;left:0;top:0;width:300px;height:250px">
<div id="msg-im-close-button" style="position:absolute;right:4px;top:4px;width:20px;height:20px;z-index:2"></div>
<div id="msg-im-content" style="position:relative;width:300px;height:250px"></div>
</div>
</div>
<script>
// 로드 1초 뒤 가림막을 스크립트로 한 번 더 붙인다.
// 같은 시각에 video형 레이어 광고(msg-im 래퍼) 안에 video·source와 닫기 이미지를 붙인다. 관찰자가 나중에 추가되는 자식에 반응하는지 본다.
setTimeout(function () {
  document.body.insertAdjacentHTML('beforeend', '<a id="catcher-late" target="_blank" href="#" onclick="window.open(\'/ad\')" style="position:fixed;top:0;left:0;width:100%;height:100%;display:block;z-index:9999999"></a>');
  var content = document.getElementById('msg-im-content');
  if (content) content.innerHTML = '<video muted playsinline style="display:block;width:300px;height:250px;background:#000"><source src="/media.wav" type="audio/wav"></video>';
  var close = document.getElementById('msg-im-close-button');
  if (close) close.innerHTML = '<img alt="" width="20" height="20" style="display:block;width:20px;height:20px">';
}, 1000);
// 플레이어 iframe이 보낸 재생 결과를 최상위 제목으로 옮긴다.
window.addEventListener('message', function (e) {
  var d = e.data;
  if (d && d.ovc === 'play') document.title = d.ok ? 'PLAY_OK' : 'PLAY_ERR ' + d.name;
});
</script>
</body></html>"##;

/// 플레이어 iframe. video와 Play 버튼을 둔다. 버튼은 클릭 표시를 남기고 video.play()를 부른 뒤 결과를 부모에 보고한다.
const PLAYER_HTML: &str = r##"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>player</title>
<style>
html,body{margin:0;background:#111;color:#fff;font-family:sans-serif;overflow:hidden}
video{display:block;width:640px;height:300px;background:#000}
#play{display:block;margin:8px 0 0 60px;width:120px;height:40px;font-size:16px}
</style></head>
<body>
<video id="v" src="/media.wav" preload="auto"></video>
<button id="play" type="button">Play</button>
<script>
document.getElementById('play').addEventListener('click', function () {
  window.__clicked = true;
  document.getElementById('v').play().then(function () {
    window.parent.postMessage({ ovc: 'play', ok: true }, '*');
  }, function (e) {
    window.parent.postMessage({ ovc: 'play', ok: false, name: e.name }, '*');
  });
});
</script>
</body></html>"##;

/// 팝업 주소. window.open('/ad')가 여기로 연다.
const AD_HTML: &str = r##"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>ad</title></head>
<body>ad</body></html>"##;

/// 최상위 문서 좌표로 Play 버튼 중심(CSS 픽셀)과 devicePixelRatio를 돌려준다.
const GEO_JS: &str = r##"(function () {
  try {
    var f = document.getElementById('player');
    var b = f.contentDocument.getElementById('play');
    var fr = f.getBoundingClientRect();
    var r = b.getBoundingClientRect();
    return 'x=' + (fr.left + r.left + r.width / 2) + ';y=' + (fr.top + r.top + r.height / 2) + ';dpr=' + window.devicePixelRatio;
  } catch (e) {
    return 'error=' + e;
  }
})()"##;

/// 클릭 받음, 재생 상태, 헤더·모달 존재, 가림막·레이어 요소 수를 돌려준다.
const STATE_JS: &str = r##"(function () {
  var f = document.getElementById('player');
  var v = null, clicked = false;
  try { v = f.contentDocument.getElementById('v'); clicked = f.contentWindow.__clicked === true; } catch (e) {}
  var h = document.getElementById('hdr');
  var m = document.getElementById('modal');
  return 'clicked=' + (clicked ? 1 : 0)
    + ';paused=' + (v && v.paused ? 1 : 0)
    + ';t=' + (v ? v.currentTime : 0)
    + ';err=' + (v && v.error ? v.error.code : 0)
    + ';rs=' + (v ? v.readyState : -1)
    + ';hdr=' + (h && h.textContent.indexOf('고정 헤더') >= 0 ? 1 : 0)
    + ';modal=' + (m && m.textContent.indexOf('정상 모달') >= 0 ? 1 : 0)
    + ';catcher=' + document.querySelectorAll('[id^="catcher"]').length
    + ';layer=' + document.querySelectorAll('[id^="layer-ad-wrap"], [id^="msg-im-container-wrapper"]').length;
})()"##;

/// 검증 시나리오 한 건. remove는 set_remove_overlays에 넘길 값이다.
#[derive(Debug, Clone, Copy)]
struct Case {
    name: &'static str,
    remove: bool,
}

const CASES: [Case; 2] = [
    Case { name: "A(제거 켬)", remove: true },
    Case { name: "B(제거 끔)", remove: false },
];

/// 검증 단계
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// 첫 프레임에서 첫 시나리오를 시작한다.
    Start,
    /// 페이지 로드 완료를 기다린다.
    Loading,
    /// 로드 뒤 1초 가림막과 플레이어가 자리 잡기를 기다린 뒤 버튼 좌표를 읽는다.
    Settle,
    /// 좌표 응답을 기다린다. 응답이 오면 Play 버튼을 실제 마우스 메시지로 한 번 누른다.
    GeoWait,
    /// 클릭 뒤 재생과 제거 결과가 쌓이기를 기다린다.
    ClickWait,
    /// 상태 응답을 기다린 뒤 판정한다.
    SnapWait,
    /// 검증이 끝났다.
    Done,
}

/// 한 시나리오 끝의 상태 보고
#[derive(Debug, Clone, Copy, Default)]
struct Snapshot {
    /// 클릭이 플레이어 버튼까지 닿았는지
    clicked: bool,
    /// 일시정지 여부
    paused: bool,
    /// 재생 위치(초)
    current: f64,
    /// 고정 헤더가 남아 있는지
    header: bool,
    /// 정상 모달이 남아 있는지
    modal: bool,
    /// 남은 가림막 요소 수
    catchers: u32,
    /// 남은 레이어 광고 요소 수
    layers: u32,
}

impl Snapshot {
    /// 일시정지가 아니고 재생 위치가 기준 이상이면 재생 중이다.
    fn playing(&self) -> bool {
        !self.paused && self.current >= PLAY_MIN_SECS
    }

    /// 스크립트 응답 "clicked=1;paused=0;..."을 읽는다. 키가 없으면 None이다.
    fn parse(text: &str) -> Option<Snapshot> {
        let pairs = parse_pairs(text);
        let flag = |key: &str| pairs.get(key).map(|v| v == "1");
        let num = |key: &str| pairs.get(key)?.parse::<f64>().ok();
        Some(Snapshot {
            clicked: flag("clicked")?,
            paused: flag("paused")?,
            current: num("t")?,
            header: flag("hdr")?,
            modal: flag("modal")?,
            catchers: num("catcher")? as u32,
            layers: num("layer")? as u32,
        })
    }
}

/// 시나리오 한 건의 결과. JSON 보고와 최종 판정에 쓴다.
#[derive(Debug, Clone)]
struct Outcome {
    name: &'static str,
    remove: bool,
    snap: Option<Snapshot>,
    popups: usize,
    removed_catcher: usize,
    removed_layer: usize,
    mismatches: Vec<String>,
    error: Option<String>,
}

/// 검증 결과. 창이 닫힌 뒤 main이 종료 코드를 읽는다.
#[derive(Default)]
struct Report {
    code: Option<i32>,
}

/// 검증을 진행하는 eframe 앱
struct Check {
    view: BrowserView,
    top_url: String,
    allow_pending: bool,
    case: usize,
    stage: Stage,
    stage_started: Instant,
    started: Instant,
    /// 현재 시나리오 페이지의 로드 완료 시각
    loaded_at: Option<Instant>,
    /// 현재 시나리오 동안 열린 팝업 수(뒤에서 연 팝업과 차단 목록)
    popups: usize,
    /// 현재 시나리오 동안 받은 요소 제거 보고
    removals: Vec<OverlayRemoval>,
    /// 마지막 스크립트 결과. 스크립트 callback이 채운다.
    reply: Arc<Mutex<Option<String>>>,
    outcomes: Vec<Outcome>,
    failures: Vec<String>,
    failed_scenarios: Vec<String>,
    pending: Vec<String>,
    report: Arc<Mutex<Report>>,
}

impl Check {
    fn new(view: BrowserView, top_url: String, allow_pending: bool, report: Arc<Mutex<Report>>) -> Self {
        Self {
            view,
            top_url,
            allow_pending,
            case: 0,
            stage: Stage::Start,
            stage_started: Instant::now(),
            started: Instant::now(),
            loaded_at: None,
            popups: 0,
            removals: Vec::new(),
            reply: Arc::new(Mutex::new(None)),
            outcomes: Vec::new(),
            failures: Vec::new(),
            failed_scenarios: Vec::new(),
            pending: Vec::new(),
            report,
        }
    }

    fn go(&mut self, stage: Stage) {
        self.stage = stage;
        self.stage_started = Instant::now();
    }

    /// 실패를 시나리오 이름과 함께 남긴다. 시나리오 이름은 중복 없이 모은다.
    fn fail_in(&mut self, scenario: &'static str, msg: String) {
        println!("[실패] {msg}");
        if !self.failed_scenarios.iter().any(|s| s == scenario) {
            self.failed_scenarios.push(scenario.to_string());
        }
        self.failures.push(msg);
    }

    /// 시나리오를 실행할 수 없었던 경우. 판정 없이 실패로 남기고 결과에도 넣는다.
    fn case_error(&mut self, msg: String) {
        let case = CASES[self.case];
        self.fail_in(case.name, msg.clone());
        self.outcomes.push(Outcome {
            name: case.name,
            remove: case.remove,
            snap: None,
            popups: self.popups,
            removed_catcher: count_kind(&self.removals, "catcher"),
            removed_layer: count_kind(&self.removals, "layer"),
            mismatches: Vec::new(),
            error: Some(msg),
        });
    }

    /// 스크립트를 실행하고 결과를 `reply`에 채운다. 이전 결과는 지운다.
    fn ask(&mut self, js: &str) -> Result<(), String> {
        let slot = self.reply.clone();
        *slot.lock().unwrap() = None;
        self.view
            .eval_with_callback(js, move |text| *slot.lock().unwrap() = Some(text))
    }

    fn take_reply(&self) -> Option<String> {
        self.reply.lock().unwrap().take()
    }

    /// 현재 시나리오의 제거 설정을 맞추고 페이지를 연다.
    fn start_case(&mut self) {
        let case = CASES[self.case];
        self.view.set_remove_overlays(case.remove);
        self.removals.clear();
        self.popups = 0;
        self.loaded_at = None;
        *self.reply.lock().unwrap() = None;
        println!(
            "[{}] 제거 {} · 페이지 열기 {}",
            case.name,
            if case.remove { "켬" } else { "끔" },
            self.top_url
        );
        if let Err(e) = self.view.navigate(&self.top_url) {
            self.case_error(format!("페이지 열기 실패: {e}"));
            self.next_case();
            return;
        }
        self.go(Stage::Loading);
    }

    fn next_case(&mut self) {
        self.case += 1;
        if self.case < CASES.len() {
            self.start_case();
        } else {
            self.finish();
        }
    }

    /// 상태 응답을 판정한다. A의 기대 미달은 --allow-pending이면 보류로 남긴다. B의 미달은 항상 실패다.
    fn judge(&mut self, snap: Snapshot, raw: &str) {
        let case = CASES[self.case];
        let popups = self.popups;
        let removed_catcher = count_kind(&self.removals, "catcher");
        let removed_layer = count_kind(&self.removals, "layer");
        println!("[{}] 상태 {raw}", case.name);
        println!(
            "[{}] 재생 {} · 팝업 {popups}건 · 제거 보고 가림막 {removed_catcher}·레이어 {removed_layer}",
            case.name,
            if snap.playing() { "있음" } else { "없음" }
        );
        let mismatches = if case.remove {
            on_mismatches(&snap, popups, &self.removals)
        } else {
            off_mismatches(&snap, popups, &self.removals)
        };
        for reason in &mismatches {
            let msg = format!("{}: {reason}", case.name);
            if case.remove && self.allow_pending {
                println!("[보류] {msg}");
                self.pending.push(msg);
            } else {
                self.fail_in(case.name, msg);
            }
        }
        self.outcomes.push(Outcome {
            name: case.name,
            remove: case.remove,
            snap: Some(snap),
            popups,
            removed_catcher,
            removed_layer,
            mismatches,
            error: None,
        });
    }

    /// 결과를 판정 줄과 RESULT_JSON으로 출력하고 검증을 끝낸다.
    fn finish(&mut self) {
        let verdict = if !self.failures.is_empty() {
            "FAIL"
        } else if !self.pending.is_empty() {
            "PENDING"
        } else {
            "OK"
        };
        match verdict {
            "FAIL" => {
                println!("OVERLAY_CHECK_FAIL: {}", self.failures.join(" / "));
            }
            "PENDING" => println!("OVERLAY_PENDING: {}", self.pending.join(" / ")),
            _ => println!("OVERLAY_CHECK_OK"),
        }
        println!("RESULT_JSON {}", self.result_json(verdict));
        self.report.lock().unwrap().code = Some(if verdict == "FAIL" { 1 } else { 0 });
        self.go(Stage::Done);
    }

    fn result_json(&self, verdict: &str) -> String {
        let list = |items: &[String]| items.iter().map(|s| json_str(s)).collect::<Vec<_>>().join(",");
        let cases = self.outcomes.iter().map(outcome_json).collect::<Vec<_>>().join(",");
        format!(
            "{{\"verdict\":{},\"cases\":[{cases}],\"failed_scenarios\":[{}],\"pending\":[{}],\"failures\":[{}]}}",
            json_str(verdict),
            list(&self.failed_scenarios),
            list(&self.pending),
            list(&self.failures)
        )
    }

    /// 현재 단계의 조건이 갖춰졌는지 보고 다음 단계로 넘긴다.
    fn tick(&mut self) {
        match self.stage {
            Stage::Start => self.start_case(),
            Stage::Loading => {
                if self.loaded_at.is_some() {
                    self.go(Stage::Settle);
                } else if self.stage_started.elapsed() >= LOAD_WAIT {
                    self.case_error("페이지 로드 완료를 기다리다 시간이 지났다".to_string());
                    self.next_case();
                }
            }
            Stage::Settle => {
                if self.loaded_at.is_some_and(|t| t.elapsed() >= SETTLE) {
                    match self.ask(GEO_JS) {
                        Ok(()) => self.go(Stage::GeoWait),
                        Err(e) => {
                            self.case_error(format!("좌표 스크립트 실행 실패: {e}"));
                            self.next_case();
                        }
                    }
                }
            }
            Stage::GeoWait => {
                if let Some(text) = self.take_reply() {
                    let case = CASES[self.case];
                    let clicked = parse_geo(unquote(&text))
                        .ok_or_else(|| format!("플레이어 버튼 좌표를 읽지 못했다: {text}"))
                        .and_then(|(x, y, dpr)| send_click(x, y, dpr).map(|sent| (x, y, dpr, sent)));
                    match clicked {
                        Ok((x, y, dpr, (hwnd, dx, dy))) => {
                            println!(
                                "[{}] 버튼 중심 CSS ({x:.1}, {y:.1}) · dpr {dpr} → 장치 ({dx}, {dy}) · 렌더 창 {hwnd:#x}에 마우스 메시지 전송",
                                case.name
                            );
                            self.go(Stage::ClickWait);
                        }
                        Err(e) => {
                            self.case_error(e);
                            self.next_case();
                        }
                    }
                } else if self.stage_started.elapsed() >= REPLY_WAIT {
                    self.case_error("좌표 응답 시간 초과".to_string());
                    self.next_case();
                }
            }
            Stage::ClickWait => {
                if self.stage_started.elapsed() >= CLICK_WAIT {
                    match self.ask(STATE_JS) {
                        Ok(()) => self.go(Stage::SnapWait),
                        Err(e) => {
                            self.case_error(format!("상태 스크립트 실행 실패: {e}"));
                            self.next_case();
                        }
                    }
                }
            }
            Stage::SnapWait => {
                if let Some(text) = self.take_reply() {
                    match Snapshot::parse(unquote(&text)) {
                        Some(snap) => {
                            self.judge(snap, unquote(&text));
                            self.next_case();
                        }
                        None => {
                            self.case_error(format!("상태 응답을 읽지 못했다: {text}"));
                            self.next_case();
                        }
                    }
                } else if self.stage_started.elapsed() >= REPLY_WAIT {
                    self.case_error("상태 응답 시간 초과".to_string());
                    self.next_case();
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
            self.fail_in(
                "공통",
                format!("제한 시간 {}초 초과(단계 {:?})", TOTAL_LIMIT.as_secs(), self.stage),
            );
            self.finish();
            return;
        }
        // 이벤트가 없어도 단계 시간을 검사하도록 주기적으로 다시 그린다.
        ctx.request_repaint_after(Duration::from_millis(100));

        egui::TopBottomPanel::top("status")
            .exact_height(32.0)
            .show(ctx, |ui| {
                ui.label(format!("검증: {} · {:?}", CASES[self.case].name, self.stage));
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show(ctx, |ui| {
                if let Err(e) = self.view.set_rect(ui.max_rect(), ctx.pixels_per_point()) {
                    eprintln!("웹뷰 위치 설정 실패: {e}");
                }
            });

        // poll_events는 매 프레임 호출해야 한다. 페이지 로드와 제목 이벤트가 여기로 온다.
        for event in self.view.poll_events() {
            match event {
                WebEvent::LoadFinished => {
                    if self.loaded_at.is_none() {
                        self.loaded_at = Some(Instant::now());
                    }
                }
                WebEvent::TitleChanged(title) => println!("[제목] {title}"),
                _ => {}
            }
        }
        let fresh = self.view.poll_overlay_removals();
        for removal in &fresh {
            println!("[{}] 제거 보고: {} ({})", CASES[self.case].name, removal.kind, removal.frame_url);
        }
        self.removals.extend(fresh);
        for event in self.view.poll_background_popups() {
            if matches!(event, BackgroundPopupEvent::Opened { .. }) {
                self.popups += 1;
            }
        }
        self.popups += self.view.poll_blocked_popups().len();
        self.tick();
    }
}

/// 제거 켬(A)의 기대와 어긋난 항목. 기대대로면 빈 목록이다.
fn on_mismatches(s: &Snapshot, popups: usize, removals: &[OverlayRemoval]) -> Vec<String> {
    let mut out = Vec::new();
    if !s.clicked {
        out.push("첫 클릭이 플레이어 버튼에 닿지 않았다(가림막이 받았다)".to_string());
    }
    if !s.playing() {
        out.push(format!(
            "첫 클릭에 재생되지 않았다(일시정지 {}, 재생 위치 {:.2}초)",
            s.paused, s.current
        ));
    }
    if popups != 0 {
        out.push(format!("팝업 {popups}건이 열렸다"));
    }
    if s.catchers != 0 {
        out.push(format!("가림막 {}개가 남았다", s.catchers));
    }
    if s.layers != 0 {
        out.push(format!("레이어 광고 {}개가 남았다", s.layers));
    }
    if !(s.header && s.modal) {
        out.push("고정 헤더 또는 모달이 사라졌다".to_string());
    }
    if count_kind(removals, "catcher") == 0 {
        out.push("제거 보고에 catcher가 없다".to_string());
    }
    if count_kind(removals, "layer") == 0 {
        out.push("제거 보고에 layer가 없다".to_string());
    }
    out
}

/// 제거 끔(B)의 대조 기대와 어긋난 항목. 가림막이 클릭을 막고 팝업을 열어야 대조가 성립한다.
fn off_mismatches(s: &Snapshot, popups: usize, removals: &[OverlayRemoval]) -> Vec<String> {
    let mut out = Vec::new();
    if s.playing() {
        out.push("제거 끔인데 첫 클릭에 재생됐다".to_string());
    }
    if popups == 0 {
        out.push("가림막이 팝업을 열지 않았다(대조 실패)".to_string());
    }
    if s.catchers == 0 {
        out.push("제거 끔인데 가림막이 없다".to_string());
    }
    if s.layers != 2 {
        out.push(format!("제거 끔인데 레이어 광고가 {}개다(기대 2개: iframe형·video형)", s.layers));
    }
    if !removals.is_empty() {
        out.push(format!("제거 끔인데 제거 보고가 {}건 있다", removals.len()));
    }
    if !(s.header && s.modal) {
        out.push("고정 헤더 또는 모달이 사라졌다".to_string());
    }
    out
}

fn count_kind(removals: &[OverlayRemoval], kind: &str) -> usize {
    removals.iter().filter(|r| r.kind == kind).count()
}

/// "키=값;키=값" 형식의 보고를 나눈다.
fn parse_pairs(text: &str) -> HashMap<String, String> {
    text.split(';')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// 스크립트 결과의 바깥 따옴표를 뗀다.
fn unquote(text: &str) -> &str {
    text.trim().trim_matches('"')
}

/// 버튼 중심 좌표(CSS 픽셀)와 dpr을 읽는다.
fn parse_geo(text: &str) -> Option<(f64, f64, f64)> {
    let pairs = parse_pairs(text);
    let num = |key: &str| pairs.get(key)?.parse::<f64>().ok();
    Some((num("x")?, num("y")?, num("dpr")?))
}

// ---- Win32 실제 마우스 입력 ----

type Hwnd = *mut c_void;

#[repr(C)]
#[derive(Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const MK_LBUTTON: usize = 0x0001;
/// WebView2 페이지를 그리는 자식 창의 클래스 이름
const RENDER_CLASS: &str = "Chrome_RenderWidgetHostHWND";

#[allow(non_snake_case)]
#[link(name = "user32")]
extern "system" {
    fn FindWindowW(class: *const u16, title: *const u16) -> Hwnd;
    fn EnumChildWindows(
        parent: Hwnd,
        callback: unsafe extern "system" fn(Hwnd, isize) -> i32,
        param: isize,
    ) -> i32;
    fn GetClassNameW(hwnd: Hwnd, buf: *mut u16, max: i32) -> i32;
    fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32;
}

/// EnumChildWindows 콜백. 렌더 창의 핸들과 면적을 param이 가리키는 목록에 모은다.
unsafe extern "system" fn collect_render_widgets(hwnd: Hwnd, param: isize) -> i32 {
    let mut class = [0u16; 128];
    let len = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
    if len > 0 && String::from_utf16_lossy(&class[..len as usize]) == RENDER_CLASS {
        let mut rect = Rect::default();
        GetWindowRect(hwnd, &mut rect);
        let area = i64::from(rect.right - rect.left) * i64::from(rect.bottom - rect.top);
        let found = &mut *(param as *mut Vec<(usize, i64)>);
        found.push((hwnd as usize, area));
    }
    1
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 제목으로 eframe 창을 찾고, 그 안의 WebView2 렌더 창 가운데 가장 큰 것(주 웹뷰)에
/// 최상위 문서 좌표(CSS 픽셀)를 장치 픽셀로 바꿔 마우스 이동·누름·뗌을 보낸다.
/// 돌려주는 값은 렌더 창 핸들과 장치 픽셀 좌표다.
fn send_click(css_x: f64, css_y: f64, dpr: f64) -> Result<(usize, i32, i32), String> {
    let title = wide(WINDOW_TITLE);
    // SAFETY: 클래스 인자는 널이고, 제목은 널로 끝나는 UTF-16 버퍼로 호출 동안 살아 있다.
    let parent = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
    if parent.is_null() {
        return Err(format!("창 '{WINDOW_TITLE}'을 찾지 못했다"));
    }
    let mut found: Vec<(usize, i64)> = Vec::new();
    // SAFETY: 콜백은 EnumChildWindows 호출 동안에만 실행되고, found는 그 동안 살아 있다.
    unsafe {
        EnumChildWindows(parent, collect_render_widgets, &mut found as *mut Vec<(usize, i64)> as isize);
    }
    let (hwnd, _) = found
        .iter()
        .copied()
        .max_by_key(|(_, area)| *area)
        .ok_or_else(|| format!("{RENDER_CLASS} 창을 찾지 못했다"))?;
    let x = (css_x * dpr).round() as i32;
    let y = (css_y * dpr).round() as i32;
    // lParam: 하위 16비트가 x, 상위 16비트가 y(렌더 창의 클라이언트 좌표)
    let lparam = ((y as u16 as isize) << 16) | (x as u16 as isize);
    let target = hwnd as Hwnd;
    // SAFETY: 렌더 창 핸들은 EnumChildWindows가 방금 준 것이고, 메시지는 게시만 한다.
    unsafe {
        PostMessageW(target, WM_MOUSEMOVE, 0, lparam);
        PostMessageW(target, WM_LBUTTONDOWN, MK_LBUTTON, lparam);
    }
    std::thread::sleep(PRESS_HOLD);
    // SAFETY: 위와 같다.
    unsafe {
        PostMessageW(target, WM_LBUTTONUP, 0, lparam);
    }
    Ok((hwnd, x, y))
}

/// 무음 8비트 모노 WAV를 만든다. 플레이어 video가 재생할 미디어다.
fn wav_bytes(seconds: u32) -> Vec<u8> {
    const RATE: u32 = 8000;
    const BLOCK_ALIGN: u16 = 1;
    let data_len = RATE * seconds * u32::from(BLOCK_ALIGN);
    let mut out = Vec::with_capacity(44 + data_len as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // 모노
    out.extend_from_slice(&RATE.to_le_bytes());
    out.extend_from_slice(&(RATE * u32::from(BLOCK_ALIGN)).to_le_bytes());
    out.extend_from_slice(&BLOCK_ALIGN.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes()); // 비트 수
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.resize(44 + data_len as usize, 128); // 8비트 PCM의 무음은 128이다
    out
}

/// 검증 페이지와 미디어를 127.0.0.1의 빈 포트로 제공하고 기본 주소를 돌려준다. 연결마다 스레드를 쓴다.
fn serve(media: Arc<Vec<u8>>) -> std::io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let media = media.clone();
            std::thread::spawn(move || {
                let _ = handle(&mut stream, &media);
            });
        }
    });
    Ok(format!("http://127.0.0.1:{port}"))
}

/// 요청 한 건에 답한다. 목록에 없는 경로는 404다.
fn handle(stream: &mut TcpStream, media: &[u8]) -> std::io::Result<()> {
    let request = read_request(stream)?;
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    match path {
        "/" | "/index.html" => respond(stream, "200 OK", "text/html; charset=utf-8", TOP_HTML.as_bytes()),
        "/player" => respond(stream, "200 OK", "text/html; charset=utf-8", PLAYER_HTML.as_bytes()),
        "/media.wav" => respond(stream, "200 OK", "audio/wav", media),
        "/ad" => respond(stream, "200 OK", "text/html; charset=utf-8", AD_HTML.as_bytes()),
        _ => respond(stream, "404 Not Found", "text/plain; charset=utf-8", b"not found"),
    }
}

/// 요청 머리를 빈 줄까지 읽는다(최대 16KB).
fn read_request(stream: &mut TcpStream) -> std::io::Result<String> {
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

/// 상태, 형식, 본문을 보내고 연결을 닫는다.
fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

/// 시나리오 한 건을 한 줄 JSON 객체로 만든다.
fn outcome_json(o: &Outcome) -> String {
    let state = match o.snap {
        Some(s) => format!(
            "\"clicked\":{},\"playing\":{},\"current\":{:.2},\"header\":{},\"modal\":{},\"catchers\":{},\"layers\":{}",
            s.clicked,
            s.playing(),
            s.current,
            s.header,
            s.modal,
            s.catchers,
            s.layers
        ),
        None => "\"clicked\":null".to_string(),
    };
    let error = o
        .error
        .as_deref()
        .map(json_str)
        .unwrap_or_else(|| "null".to_string());
    let mismatches = o.mismatches.iter().map(|m| json_str(m)).collect::<Vec<_>>().join(",");
    format!(
        "{{\"name\":{},\"remove_overlays\":{},{state},\"popups\":{},\"removed\":{{\"catcher\":{},\"layer\":{}}},\"mismatches\":[{mismatches}],\"error\":{error}}}",
        json_str(o.name),
        o.remove,
        o.popups,
        o.removed_catcher,
        o.removed_layer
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
    let media = Arc::new(wav_bytes(MEDIA_SECS));
    let base = match serve(media) {
        Ok(base) => base,
        Err(e) => {
            println!("OVERLAY_CHECK_FAIL: 검증 서버 실패 {e}");
            std::process::exit(1);
        }
    };
    let top_url = format!("{base}/index.html");
    println!("[검증] 페이지 {top_url}");
    if allow_pending {
        println!("[검증] --allow-pending: 제거 켬(A)의 기대 미달은 OVERLAY_PENDING으로 남긴다");
    }

    let report = Arc::new(Mutex::new(Report::default()));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 700.0])
            .with_title(WINDOW_TITLE),
        ..Default::default()
    };

    let result = eframe::run_native(
        "overlay-check",
        options,
        Box::new({
            let report = report.clone();
            let top_url = top_url.clone();
            move |cc| {
                // 처음 위치는 임시값이다. 첫 프레임의 set_rect가 패널 영역에 맞춘다.
                let placeholder =
                    egui::Rect::from_min_size(egui::pos2(0.0, 40.0), egui::vec2(800.0, 600.0));
                // 앱 기본 정책과 같은 Background로 연다. 팝업은 숨긴 웹뷰로 열려 집계된다.
                let view = BrowserView::new_with_policy(
                    cc,
                    &top_url,
                    None,
                    placeholder,
                    cc.egui_ctx.pixels_per_point(),
                    PopupPolicy::Background,
                )?;
                view.set_repaint_context(cc.egui_ctx.clone());
                Ok(Box::new(Check::new(view, top_url, allow_pending, report)))
            }
        }),
    );

    let code = report.lock().unwrap().code;
    match (result, code) {
        (Err(e), _) => {
            println!("OVERLAY_CHECK_FAIL: 창 실행 실패 {e}");
            std::process::exit(1);
        }
        (Ok(()), None) => {
            println!("OVERLAY_CHECK_FAIL: 검증이 끝나기 전에 창이 닫혔다");
            std::process::exit(1);
        }
        (Ok(()), Some(code)) => std::process::exit(code),
    }
}
