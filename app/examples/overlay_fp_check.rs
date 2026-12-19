// 가림막·레이어 광고 제거가 지우면 안 되는 정상 고정 요소를 지우는지 검사하는 예제
//
// 사용법: cargo run --example overlay_fp_check
// 로컬 HTTP 페이지 네 개를 차례로 연다. 각 페이지의 data-keep 요소는 지워지면 안 된다.
// 3초 뒤 evaluate_script로 요소가 남아 있고 보이는지 보고, 페이지 안의 MutationObserver가 data-keep 요소가 DOM에서 빠지면 IPC(제목 메시지)로 알린다.
// 결과는 FP_CHECK_OK 또는 FP_CHECK_FAIL이다. 실패하면 지워진 요소 이름을 먼저 내고 종료 코드 1로 끝난다.
// poll_overlay_removals 결과는 검사가 끝날 때 함께 낸다. 같은 출처의 iframe 안 data-keep 요소도 본다.
// 검증 페이지는 127.0.0.1 로컬 HTTP 서버로 제공한다(wry가 file:// 페이지의 IPC를 버리므로).

#[allow(dead_code)]
#[path = "../src/webview.rs"]
mod webview;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use webview::{BrowserView, OverlayRemoval, WebEvent};

/// 페이지 로드가 끝난 뒤 가림막 제거가 자리 잡을 때까지 기다리는 시간
const SETTLE: Duration = Duration::from_secs(3);
/// 페이지 이동 뒤 로드 완료를 기다리는 제한 시간
const LOAD_LIMIT: Duration = Duration::from_secs(15);
/// evaluate_script 결과를 기다리는 제한 시간
const CHECK_WAIT: Duration = Duration::from_secs(5);
/// 검사 전체 제한 시간
const TOTAL_LIMIT: Duration = Duration::from_secs(60);
/// 감시 스크립트가 IPC 제목 메시지에 붙이는 머리말
const REMOVED_PREFIX: &str = "FPCHECK_REMOVED:";

/// 검사 페이지 한 개. keep은 이 페이지에서 지워지면 안 되는 data-keep 이름 목록이다.
struct Page {
    path: &'static str,
    body: &'static str,
    keep: &'static [&'static str],
}

/// 검사 대상 페이지. 고정 헤더·쿠키 배너·반투명 모달, 로딩 스피너·드래그 오버레이·video 전체 화면, 채팅 위젯(고정 위치 + 같은 서버 iframe),
/// 토큰 없는 고정 미니 플레이어와 긴 글자의 고정 프로모 배너다.
const PAGES: [Page; 4] = [
    Page {
        path: "header.html",
        body: HEADER_BODY,
        keep: &["sticky-header", "fixed-header", "cookie-banner", "modal-backdrop", "modal-dialog"],
    },
    Page {
        path: "player.html",
        body: PLAYER_BODY,
        keep: &["video-fullscreen", "drag-overlay", "loading-spinner"],
    },
    Page {
        path: "chat.html",
        body: CHAT_BODY,
        keep: &["chat-widget", "chat-iframe", "chat-frame-body"],
    },
    Page {
        path: "promo.html",
        body: PROMO_BODY,
        keep: &["mini-player", "ad-player", "promo-banner"],
    },
];

/// 채팅 위젯의 iframe 본문. 같은 서버의 일반 src 문서라서 감시 스크립트와 IPC는 붙이지 않는다.
const CHAT_FRAME_PATH: &str = "chat-frame.html";
const CHAT_FRAME_BODY: &str = r#"<div data-keep="chat-frame-body" style="min-height:200px;padding:12px;box-sizing:border-box">상담 채팅 본문</div>"#;

const HEADER_BODY: &str = r#"<header data-keep="sticky-header" style="position:sticky;top:0;height:48px;line-height:48px;padding:0 16px;background:#234;color:#fff;z-index:10">사이트 머리글</header>
<div data-keep="fixed-header" style="position:fixed;top:48px;left:0;width:100%;height:40px;line-height:40px;padding:0 16px;background:#fff;border-bottom:1px solid #ccc;z-index:50">고정 머리글</div>
<div data-keep="cookie-banner" style="position:fixed;left:0;right:0;bottom:0;padding:12px 16px;background:#222;color:#fff;z-index:60">이 사이트는 쿠키를 사용합니다. <button>동의</button></div>
<div data-keep="modal-backdrop" style="position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:1000"></div>
<div data-keep="modal-dialog" style="position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);width:320px;height:160px;padding:16px;background:#fff;z-index:1001">로그인이 필요합니다 <button>닫기</button></div>
<main style="padding:20px"><p>본문</p></main>"#;

const PLAYER_BODY: &str = r##"<div data-keep="video-fullscreen" style="position:fixed;inset:0;background:#000;z-index:900"><video style="width:100%;height:100%"></video></div>
<div data-keep="drag-overlay" style="position:fixed;inset:0;pointer-events:none;background:transparent;z-index:5000"></div>
<div data-keep="loading-spinner" style="position:fixed;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;background:rgba(255,255,255,0.8);z-index:2000"><svg width="48" height="48" viewBox="0 0 48 48"><circle cx="24" cy="24" r="20" fill="none" stroke="#333" stroke-width="4" stroke-dasharray="90 40"></circle></svg><p>불러오는 중</p></div>"##;

const CHAT_BODY: &str = r#"<p>채팅 위젯 검사 페이지</p>
<div data-keep="chat-widget" style="position:fixed;right:16px;bottom:16px;width:300px;height:250px;background:#fff;border:1px solid #888;z-index:100"><iframe data-keep="chat-iframe" src="chat-frame.html" width="300" height="250" style="border:0;display:block"></iframe></div>"#;

/// 오탐 방지 페이지. 광고 토큰이 없는 고정 미니 플레이어(video+controls+짧은 제목 글자), 약한 토큰(ad)만 있고 글자 없는 video 미니 플레이어와
/// 광고 토큰(promo·banner)은 있지만 보이는 글자가 20자 이상인 고정 프로모 배너를 둔다. 둘 다 남아야 한다.
const PROMO_BODY: &str = r#"<p>미니 플레이어·프로모 배너 검사 페이지</p>
<div data-keep="mini-player" style="position:fixed;right:12px;bottom:12px;width:320px;height:180px;background:#000;color:#fff;z-index:70"><video controls style="display:block;width:320px;height:140px;background:#000"></video><div style="padding:4px 8px">미니 플레이어</div></div>
<div data-keep="ad-player" class="ad-player" style="position:fixed;right:12px;top:12px;width:240px;height:135px;background:#000;z-index:70"><video muted playsinline style="display:block;width:240px;height:135px;background:#000"></video></div>
<div data-keep="promo-banner" id="promo-banner" style="position:fixed;left:12px;bottom:12px;width:320px;height:96px;display:flex;align-items:center;gap:10px;padding:10px;box-sizing:border-box;background:#fff3c4;border:1px solid #e0a800;z-index:70"><img alt="" width="56" height="56" style="display:block;width:56px;height:56px;background:#f80"><span>오늘만 특가! 신규 가입 회원에게 첫 달 요금을 50% 할인해 드립니다. 지금 바로 확인해 보세요.</span></div>"#;

/// 최상위 페이지에 넣는 감시 스크립트. data-keep 요소가 DOM에서 빠지면 IPC 제목 메시지로 알린다.
/// iframe 안의 제거는 이 스크립트가 보지 못하므로 evaluate_script 검사가 맡는다.
const WATCH_SCRIPT: &str = r#"<script>
(function () {
  function report(name) {
    if (window.ipc && window.ipc.postMessage) {
      window.ipc.postMessage(JSON.stringify({ t: 'title', title: 'FPCHECK_REMOVED:' + name }));
    }
  }
  new MutationObserver(function (records) {
    records.forEach(function (rec) {
      rec.removedNodes.forEach(function (node) {
        if (node.nodeType !== 1) return;
        if (node.hasAttribute('data-keep')) report(node.getAttribute('data-keep'));
        node.querySelectorAll('[data-keep]').forEach(function (el) { report(el.getAttribute('data-keep')); });
      });
    });
  }).observe(document, { childList: true, subtree: true });
})();
</script>"#;

/// 페이지에서 data-keep 요소를 찾아 보이는지 확인하는 스크립트. __EXPECTED__ 자리에 지워지면 안 되는 이름 목록이 들어간다.
/// 결과는 "정상 개수|이름:사유,..." 문자열이다. 사유는 missing, display, visibility, opacity, size 중 하나다.
const CHECK_JS: &str = r#"(function () {
  var expected = [__EXPECTED__];
  var all = {};
  function collect(win, depth) {
    if (depth > 4) return;
    var doc;
    try { doc = win.document; } catch (e) { return; }
    var els = doc.querySelectorAll('[data-keep]');
    for (var i = 0; i < els.length; i++) {
      var name = els[i].getAttribute('data-keep');
      (all[name] = all[name] || []).push(els[i]);
    }
    var frames = doc.querySelectorAll('iframe');
    for (var j = 0; j < frames.length; j++) {
      try { if (frames[j].contentWindow) collect(frames[j].contentWindow, depth + 1); } catch (e) {}
    }
  }
  function reason(el) {
    var cs = el.ownerDocument.defaultView.getComputedStyle(el);
    if (cs.display === 'none') return 'display';
    if (cs.visibility === 'hidden' || cs.visibility === 'collapse') return 'visibility';
    if (parseFloat(cs.opacity) === 0) return 'opacity';
    var r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return 'size';
    return '';
  }
  collect(window, 0);
  var ok = 0;
  var bad = [];
  for (var k = 0; k < expected.length; k++) {
    var list = all[expected[k]] || [];
    if (list.length === 0) { bad.push(expected[k] + ':missing'); continue; }
    var shown = false;
    var why = '';
    for (var m = 0; m < list.length; m++) {
      why = reason(list[m]);
      if (why === '') { shown = true; break; }
    }
    if (shown) ok++; else bad.push(expected[k] + ':' + why);
  }
  return ok + '|' + bad.join(',');
})()"#;

/// 검사 단계. Loading은 로드 완료, Settling은 3초 대기, Checking은 evaluate_script 결과를 기다린다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Loading,
    Settling,
    Checking,
    Done,
}

/// 검사 결과. main이 종료 코드를 정할 때 읽는다.
#[derive(Default)]
struct Outcome {
    finished: bool,
    failed: bool,
}

/// 검사 창의 상태. 페이지를 차례로 열고 요소를 확인한다.
struct Check {
    view: BrowserView,
    base: String,
    index: usize,
    stage: Stage,
    stage_started: Instant,
    started: Instant,
    /// 현재 페이지의 주소 시작 이벤트를 받았는지
    url_seen: bool,
    /// evaluate_script 콜백이 결과를 넣는 칸
    check_result: Arc<Mutex<Option<String>>>,
    /// 실패 항목 전체(IPC 감지, 최종 검사, 제거 보고)
    failures: Vec<String>,
    /// poll_overlay_removals로 받은 제거 보고
    removals: Vec<OverlayRemoval>,
    outcome: Arc<Mutex<Outcome>>,
}

impl Check {
    fn new(view: BrowserView, base: String, outcome: Arc<Mutex<Outcome>>) -> Self {
        Self {
            view,
            base,
            index: 0,
            stage: Stage::Loading,
            stage_started: Instant::now(),
            started: Instant::now(),
            url_seen: false,
            check_result: Arc::new(Mutex::new(None)),
            failures: Vec::new(),
            removals: Vec::new(),
            outcome,
        }
    }

    fn path(&self) -> &'static str {
        PAGES[self.index].path
    }

    fn set_stage(&mut self, stage: Stage) {
        self.stage = stage;
        self.stage_started = Instant::now();
    }

    fn fail(&mut self, msg: String) {
        println!("[실패] {msg}");
        self.failures.push(msg);
    }

    fn on_event(&mut self, event: WebEvent) {
        match event {
            WebEvent::UrlChanged(url) => {
                if url.ends_with(&format!("/{}", self.path())) {
                    self.url_seen = true;
                }
            }
            WebEvent::LoadFinished => {
                if self.stage == Stage::Loading && self.url_seen {
                    self.set_stage(Stage::Settling);
                }
            }
            WebEvent::TitleChanged(title) => {
                if let Some(name) = title.strip_prefix(REMOVED_PREFIX) {
                    let msg = format!("IPC 감지, 지워짐: {name} [{}]", self.path());
                    self.fail(msg);
                }
            }
            WebEvent::LoadStarted => {}
        }
    }

    /// 쌓인 제거 보고를 가져와 실패로 기록한다. 제거 보고가 있으면 지워진 것으로 본다.
    fn take_removals(&mut self) {
        for removal in self.view.poll_overlay_removals() {
            self.fail(format!("가림막 제거 보고: kind={} frame={}", removal.kind, removal.frame_url));
            self.removals.push(removal);
        }
    }

    /// 이 페이지의 data-keep 요소를 evaluate_script로 확인하도록 요청한다. 결과는 check_result에 들어온다.
    fn request_check(&mut self) {
        let names: Vec<String> = PAGES[self.index].keep.iter().map(|n| format!("\"{n}\"")).collect();
        let js = CHECK_JS.replace("__EXPECTED__", &names.join(","));
        let slot = self.check_result.clone();
        if let Err(e) = self.view.eval_with_callback(&js, move |text| {
            *slot.lock().unwrap() = Some(text);
        }) {
            self.fail(format!("evaluate_script 실패 [{}]: {e}", self.path()));
            self.finish();
            return;
        }
        self.set_stage(Stage::Checking);
    }

    /// evaluate_script 결과를 읽어 실패 항목을 쌓고, 다음 페이지로 넘어간다.
    fn apply_check(&mut self, raw: &str) {
        let text = raw.trim().trim_matches('"');
        let Some((ok, bad)) = text.split_once('|') else {
            self.fail(format!("검사 결과 형식 오류 [{}]: {text}", self.path()));
            self.finish();
            return;
        };
        for item in bad.split(',').filter(|s| !s.is_empty()) {
            let (name, reason) = item.split_once(':').unwrap_or((item, "unknown"));
            let msg = format!("지워지거나 숨겨진 요소: {name} ({}) [{}]", reason_text(reason), self.path());
            self.fail(msg);
        }
        println!("[검사] {}: 정상 {ok}/{}", self.path(), PAGES[self.index].keep.len());
        self.index += 1;
        if self.index == PAGES.len() {
            self.finish();
        } else {
            self.load_next();
        }
    }

    /// 다음 페이지를 연다. 가림막 제거를 다시 켜고 이동한다.
    fn load_next(&mut self) {
        let url = format!("{}/{}", self.base, self.path());
        self.view.set_remove_overlays(true);
        if let Err(e) = self.view.navigate(&url) {
            self.fail(format!("페이지 이동 실패 [{url}]: {e}"));
            self.finish();
            return;
        }
        self.url_seen = false;
        self.set_stage(Stage::Loading);
    }

    /// 단계별로 기다리고 다음 동작을 한다.
    fn step(&mut self) {
        match self.stage {
            Stage::Loading => {
                if self.stage_started.elapsed() >= LOAD_LIMIT {
                    self.fail(format!("페이지 로드 제한 시간 초과 [{}]", self.path()));
                    self.finish();
                }
            }
            Stage::Settling => {
                if self.stage_started.elapsed() >= SETTLE {
                    self.request_check();
                }
            }
            Stage::Checking => {
                let result = self.check_result.lock().unwrap().take();
                match result {
                    Some(text) => self.apply_check(&text),
                    None if self.stage_started.elapsed() >= CHECK_WAIT => {
                        self.fail(format!("검사 응답 없음 [{}]", self.path()));
                        self.finish();
                    }
                    None => {}
                }
            }
            Stage::Done => {}
        }
    }

    /// 마지막 제거 보고를 모으고 결과를 낸다. 한 번만 동작한다.
    fn finish(&mut self) {
        if self.stage == Stage::Done {
            return;
        }
        self.take_removals();
        println!("[poll_overlay_removals] {}건", self.removals.len());
        for removal in &self.removals {
            println!("  kind={} frame={}", removal.kind, removal.frame_url);
        }
        if self.failures.is_empty() {
            println!("FP_CHECK_OK");
        } else {
            println!("FP_CHECK_FAIL: 지워지거나 숨겨진 항목 {}건", self.failures.len());
        }
        self.set_stage(Stage::Done);
        let mut outcome = self.outcome.lock().unwrap();
        outcome.finished = true;
        outcome.failed = !self.failures.is_empty();
    }
}

/// 실패 사유 코드를 사람이 읽는 말로 바꾼다.
fn reason_text(code: &str) -> &'static str {
    match code {
        "missing" => "요소 없음",
        "display" => "display:none",
        "visibility" => "visibility 숨김",
        "opacity" => "opacity 0",
        "size" => "크기 0",
        _ => "알 수 없음",
    }
}

impl eframe::App for Check {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.stage == Stage::Done {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        // 이벤트가 없어도 단계 시간을 검사하도록 주기적으로 다시 그린다.
        ctx.request_repaint_after(Duration::from_millis(100));

        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show(ctx, |ui| {
                if let Err(e) = self.view.set_rect(ui.max_rect(), ctx.pixels_per_point()) {
                    eprintln!("웹뷰 위치 설정 실패: {e}");
                }
            });

        if self.started.elapsed() >= TOTAL_LIMIT {
            self.fail(format!("제한 시간 {}초 초과(단계 {:?})", TOTAL_LIMIT.as_secs(), self.stage));
            self.finish();
            return;
        }
        for event in self.view.poll_events() {
            self.on_event(event);
        }
        self.take_removals();
        self.step();
    }
}

/// 페이지 본문을 완전한 HTML 문서로 감싼다. watch가 참이면 감시 스크립트를 넣는다.
fn html_doc(body: &str, watch: bool) -> String {
    let script = if watch { WATCH_SCRIPT } else { "" };
    format!(
        "<!DOCTYPE html>\n<html lang=\"ko\"><head><meta charset=\"utf-8\"><title>overlay fp check</title>{script}</head><body>{body}</body></html>"
    )
}

/// 검사 페이지를 127.0.0.1의 빈 포트로 제공하고 기본 주소를 돌려준다.
fn serve(files: Vec<(String, String)>) -> std::io::Result<String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let files = Arc::new(files);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let files = files.clone();
            // 연결마다 따로 처리한다. 요청을 보내지 않는 연결이 있어도 다른 요청이 막히지 않는다.
            std::thread::spawn(move || {
                let mut stream = stream;
                let _ = handle_request(&mut stream, &files);
            });
        }
    });
    Ok(format!("http://127.0.0.1:{port}"))
}

/// 요청 한 건에 답한다. 목록에 없는 경로는 404다.
fn handle_request(stream: &mut std::net::TcpStream, files: &[(String, String)]) -> std::io::Result<()> {
    use std::io::{Read, Write};
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while buf.len() < 16 * 1024 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let request = String::from_utf8_lossy(&buf);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let name = path.trim_start_matches('/');
    let (status, body) = match files.iter().find(|(file, _)| file.as_str() == name) {
        Some((_, html)) => ("200 OK", html.as_bytes()),
        None => ("404 Not Found", &b"not found"[..]),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

fn main() {
    let mut files: Vec<(String, String)> = PAGES
        .iter()
        .map(|page| (page.path.to_string(), html_doc(page.body, true)))
        .collect();
    files.push((CHAT_FRAME_PATH.to_string(), html_doc(CHAT_FRAME_BODY, false)));
    let base = match serve(files) {
        Ok(base) => base,
        Err(e) => {
            println!("FP_CHECK_FAIL: 검사 페이지 서버 실패 {e}");
            std::process::exit(1);
        }
    };
    println!("[검사] 로컬 페이지 {base}, 대상 {}개", PAGES.len());

    let outcome = Arc::new(Mutex::new(Outcome::default()));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 700.0])
            .with_title("overlay fp check"),
        ..Default::default()
    };

    let result = eframe::run_native(
        "overlay-fp-check",
        options,
        Box::new({
            let outcome = outcome.clone();
            move |cc| {
                let first = format!("{base}/{}", PAGES[0].path);
                // 처음 위치는 임시값이다. 첫 프레임의 set_rect가 패널 영역에 맞춘다.
                let placeholder =
                    egui::Rect::from_min_size(egui::pos2(0.0, 40.0), egui::vec2(800.0, 600.0));
                let view = BrowserView::new(
                    cc,
                    &first,
                    None,
                    placeholder,
                    cc.egui_ctx.pixels_per_point(),
                )?;
                // 가림막 제거를 켠 상태로 첫 페이지를 연다. 이후 페이지는 이동할 때마다 다시 켠다.
                view.set_remove_overlays(true);
                view.set_repaint_context(cc.egui_ctx.clone());
                Ok(Box::new(Check::new(view, base, outcome)))
            }
        }),
    );

    let outcome = outcome.lock().unwrap();
    match result {
        Err(e) => {
            println!("FP_CHECK_FAIL: 창 실행 실패 {e}");
            std::process::exit(1);
        }
        Ok(()) if !outcome.finished => {
            println!("FP_CHECK_FAIL: 검사가 끝나기 전에 창이 닫혔다");
            std::process::exit(1);
        }
        Ok(()) => std::process::exit(if outcome.failed { 1 } else { 0 }),
    }
}
