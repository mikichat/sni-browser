// WebView2 자식 웹뷰를 eframe 창 안에 붙이고 탐색과 이벤트를 감싸는 래퍼
//
// crate의 다른 모듈에 의존하지 않는다. examples에서 #[path]로 직접 불러 쓴다.

use std::cell::RefCell;
use std::iter::Peekable;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::Chars;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, OnceLock};

use eframe::egui;
use wry::dpi::{PhysicalPosition, PhysicalSize};
use wry::raw_window_handle::HasWindowHandle;
use wry::Rect as WryRect;
use wry::{
    NewWindowResponse, PageLoadEvent, WebContext, WebView, WebViewBuilder,
    WebViewBuilderExtWindows, WebViewExtWindows,
};

/// 웹뷰에서 앱으로 보내는 이벤트. `BrowserView::poll_events`로 받는다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebEvent {
    /// 최상위 페이지 주소가 바뀌었다.
    UrlChanged(String),
    /// 문서 제목이 바뀌었다.
    TitleChanged(String),
    /// 페이지 로드가 시작됐다.
    LoadStarted,
    /// 페이지 로드가 끝났다.
    LoadFinished,
}

/// 웹뷰에서 앱으로 보내는 조작 이벤트(단축키, 포커스, 전체 화면). `BrowserView::poll_ui_events`로 받는다.
/// `WebEvent`와 따로 둔다. `examples`가 `WebEvent`를 전부 맞춰 쓰기 때문이다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiEvent {
    /// 단축키가 눌렸다. 웹뷰에 포커스가 있을 때도 앱이 처리한다.
    Shortcut(Shortcut),
    /// 페이지가 전체 화면으로 들어가거나 나왔다.
    Fullscreen(bool),
    /// 웹뷰가 키보드 포커스를 얻었다.
    PageFocused,
    /// 페이지를 눌렀다. 웹뷰가 키보드 포커스를 가져야 하므로 앱이 포커스를 준다.
    PagePressed,
}

/// 웹뷰에 포커스가 있어도 동작해야 하는 단축키
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortcut {
    /// Ctrl+L, F6: 주소창에 포커스를 두고 전체 선택한다.
    FocusAddress,
    /// Alt+Left: 뒤로 간다.
    Back,
    /// Alt+Right: 앞으로 간다.
    Forward,
    /// F5, Ctrl+R: 새로고침한다.
    Reload,
    /// Esc: 주소창 편집 중이면 편집을 버린다.
    Escape,
}

/// 새 창 요청(window.open, target=_blank)을 어떻게 처리할지. 기본값은 Block이다.
/// 원자 값으로 저장하려고 판별값을 0과 1로 고정한다.
#[allow(dead_code)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopupPolicy {
    /// 열지 않고 차단 목록에 남긴다.
    Block = 0,
    /// 지금 화면을 그 주소로 바꾼다(기존 동작).
    SameView = 1,
    /// 모든 프레임의 window.open이 실제 창 없이 '열린 것처럼 보이는 가짜 창'을 돌려준다. 주소는 차단 목록에 남긴다.
    /// 아직 구현 전이라 Block과 같게 동작한다.
    FakeOpen = 2,
    /// 페이지에는 열린 창을 주되, 그 주소를 화면에 보이지 않는 웹뷰에서 실제로 잠시 로드한 뒤 닫는다.
    /// 아직 구현 전이라 FakeOpen과 같게 동작한다.
    Background = 3,
}

/// 어떤 프레임의 video 요소 재생 상태 한 건
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq)]
pub struct VideoStatus {
    /// video가 있는 프레임의 주소
    pub frame_url: String,
    /// 재생 위치(초)
    pub current_time: f64,
    /// 일시정지 여부
    pub paused: bool,
}

/// eframe 창 안에 붙인 WebView2 자식 웹뷰 한 개
pub struct BrowserView {
    // 필드는 선언 순서대로 버려지므로 웹뷰가 먼저 닫히고 WebContext가 나중에 닫힌다.
    webview: WebView,
    _web_context: WebContext,
    events: Receiver<WebEvent>,
    // 단축키·포커스·전체 화면 이벤트. poll_ui_events로 받는다.
    ui_events: Receiver<UiEvent>,
    // target=_blank 요청으로 받은 주소. 같은 웹뷰에서 열도록 poll_events가 실행한다.
    pending_urls: Receiver<String>,
    // 차단한 새 창 요청의 주소. 주소가 없던 요청은 '(빈 주소)'로 들어온다. poll_blocked_popups로 받는다.
    blocked_urls: Receiver<String>,
    // 모든 프레임이 보고한 video 재생 상태. poll_video_status로 받는다.
    video_status: Receiver<VideoStatus>,
    // 새 창 요청 처리 방식. 핸들러가 요청마다 읽고, set_popup_policy가 바꾼다.
    popup_policy: Arc<AtomicU8>,
    // 이벤트가 오면 다시 그리도록 등록하는 egui Context. set_repaint_context로 넣는다.
    repaint: Arc<OnceLock<egui::Context>>,
}

impl BrowserView {
    /// `parent` 창 안에 웹뷰를 만들고 `url`을 연다. 팝업 정책은 Block으로 시작한다.
    /// `proxy_port`가 있으면 127.0.0.1의 그 HTTP 프록시로 연결한다.
    /// `rect`는 egui 논리 좌표이고, `pixels_per_point`로 물리 픽셀로 바꾼다.
    /// 예제에서 쓰는 기존 생성자라 앱 바이너리에서는 호출하지 않는다.
    #[allow(dead_code)]
    pub fn new(
        parent: &impl HasWindowHandle,
        url: &str,
        proxy_port: Option<u16>,
        rect: egui::Rect,
        pixels_per_point: f32,
    ) -> Result<Self, String> {
        Self::new_with_policy(parent, url, proxy_port, rect, pixels_per_point, PopupPolicy::Block)
    }

    /// `new`와 같지만 처음부터 `initial_policy`로 동작한다. 초기화 스크립트에 이 값이 박혀 첫 페이지와
    /// 모든 프레임에 앱 시작 정책이 바로 적용된다.
    pub fn new_with_policy(
        parent: &impl HasWindowHandle,
        url: &str,
        proxy_port: Option<u16>,
        rect: egui::Rect,
        pixels_per_point: f32,
        initial_policy: PopupPolicy,
    ) -> Result<Self, String> {
        let mut web_context = WebContext::new(Some(user_data_dir()?));
        let (event_tx, events) = channel::<WebEvent>();
        let (url_tx, pending_urls) = channel::<String>();
        let (blocked_tx, blocked_urls) = channel::<String>();
        let (ui_tx, ui_events) = channel::<UiEvent>();
        let (video_tx, video_status) = channel::<VideoStatus>();
        let popup_policy = Arc::new(AtomicU8::new(initial_policy as u8));
        let repaint: Arc<OnceLock<egui::Context>> = Arc::new(OnceLock::new());
        // 마지막으로 보낸 주소와 제목. 모든 경로의 이벤트가 여기서 중복을 거른다.
        let sent = Rc::new(RefCell::new(Sent::default()));

        let wake = {
            let repaint = repaint.clone();
            move || {
                if let Some(ctx) = repaint.get() {
                    ctx.request_repaint();
                }
            }
        };
        let notify = {
            let wake = wake.clone();
            let sent = sent.clone();
            move |event: WebEvent| {
                let Some(event) = dedupe(&mut sent.borrow_mut(), event) else {
                    return;
                };
                // 수신 측이 이미 사라졌다면 이벤트를 버린다.
                let _ = event_tx.send(event);
                wake();
            }
        };

        let webview = WebViewBuilder::new_with_web_context(&mut web_context)
            .with_url(url)
            .with_bounds(to_wry_rect(rect, pixels_per_point))
            .with_additional_browser_args(browser_args(proxy_port))
            .with_initialization_script(init_script(initial_policy))
            .with_on_page_load_handler({
                let notify = notify.clone();
                move |event, page_url| match event {
                    PageLoadEvent::Started => {
                        notify(WebEvent::LoadStarted);
                        notify(WebEvent::UrlChanged(page_url));
                    }
                    PageLoadEvent::Finished => notify(WebEvent::LoadFinished),
                }
            })
            .with_document_title_changed_handler({
                let notify = notify.clone();
                move |title| notify(WebEvent::TitleChanged(title))
            })
            .with_ipc_handler({
                let notify = notify.clone();
                let wake = wake.clone();
                let blocked_tx = blocked_tx.clone();
                move |request| {
                    let body = request.body();
                    // 주소·제목 메시지는 웹 이벤트로, 단축키·포커스·전체 화면은 조작 이벤트로 보낸다.
                    // 가짜 window.open 호출은 차단 목록으로, video 재생 상태는 영상 상태 목록으로 보낸다.
                    if let Some(event) = parse_ipc_message(body) {
                        notify(event);
                    } else if let Some(event) = parse_ui_message(body) {
                        // 수신 측이 이미 사라졌다면 이벤트를 버린다.
                        let _ = ui_tx.send(event);
                        wake();
                    } else if let Some(label) = parse_popup_message(body) {
                        let _ = blocked_tx.send(label);
                        wake();
                    } else if let Some(status) = parse_video_message(body) {
                        let _ = video_tx.send(status);
                        wake();
                    }
                }
            })
            .with_download_started_handler(|_url, path| {
                // 사용자 Downloads 폴더로 저장한다. 폴더를 못 찾으면 WebView2 기본 경로를 쓴다.
                let target = downloads_dir()
                    .and_then(|dir| download_target(&dir, path.as_path(), |p| p.exists()));
                if let Some(target) = target {
                    eprintln!("다운로드 저장 경로: {}", target.display());
                    *path = target;
                }
                true
            })
            .with_new_window_req_handler({
                let wake = wake.clone();
                let popup_policy = popup_policy.clone();
                move |new_url, _features| {
                    // 새 창은 만들지 않는다. SameView면 poll_events가 같은 웹뷰에서 열고, Block이면 차단 목록에 남긴다.
                    let policy = PopupPolicy::from_u8(popup_policy.load(Ordering::Relaxed));
                    match decide_popup(policy, &new_url) {
                        PopupAction::Block(label) => {
                            let _ = blocked_tx.send(label);
                        }
                        PopupAction::SameView(url) => {
                            let _ = url_tx.send(url);
                        }
                    }
                    wake();
                    NewWindowResponse::Deny
                }
            })
            .build_as_child(parent)
            .map_err(|e| format!("WebView2 자식 웹뷰 생성 실패: {e}"))?;

        Ok(Self {
            webview,
            _web_context: web_context,
            events,
            ui_events,
            pending_urls,
            blocked_urls,
            video_status,
            popup_policy,
            repaint,
        })
    }

    /// 이벤트가 올 때 다시 그리도록 egui Context를 등록한다. 한 번만 적용되고 이후 호출은 무시한다.
    pub fn set_repaint_context(&self, ctx: egui::Context) {
        let _ = self.repaint.set(ctx);
    }

    /// 주소로 이동한다.
    pub fn navigate(&self, url: &str) -> Result<(), String> {
        self.webview.load_url(url).map_err(|e| e.to_string())
    }

    /// 현재 페이지를 다시 불러온다.
    pub fn reload(&self) -> Result<(), String> {
        self.webview.reload().map_err(|e| e.to_string())
    }

    /// 브라우저 기록을 한 칸 뒤로 간다.
    pub fn go_back(&self) -> Result<(), String> {
        self.webview
            .evaluate_script("history.back()")
            .map_err(|e| e.to_string())
    }

    /// 브라우저 기록을 한 칸 앞으로 간다.
    pub fn go_forward(&self) -> Result<(), String> {
        self.webview
            .evaluate_script("history.forward()")
            .map_err(|e| e.to_string())
    }

    /// 진행 중인 페이지 로드를 멈춘다.
    /// 응답 수신 중인 탐색을 끊으려고 WebView2의 `Stop`을 쓴다. `window.stop()`은 문서 안의 로드를 멈추는 보조 호출이다.
    pub fn stop(&self) -> Result<(), String> {
        // 문서가 없는 경우 등 스크립트 실패는 무시하고 WebView2 중지를 시도한다.
        let _ = self.webview.evaluate_script("window.stop()");
        // SAFETY: UI 스레드에서 웹뷰가 살아 있는 동안 호출하며, 인자가 없다.
        unsafe { self.webview.webview().Stop() }.map_err(|e| e.to_string())
    }

    /// 웹뷰에 키보드 포커스를 준다.
    pub fn focus(&self) -> Result<(), String> {
        self.webview.focus().map_err(|e| e.to_string())
    }

    /// 키보드 포커스를 부모 창(egui)으로 돌린다. 웹뷰가 포커스를 가진 채 egui를 눌렀을 때 쓴다.
    pub fn focus_parent(&self) -> Result<(), String> {
        self.webview.focus_parent().map_err(|e| e.to_string())
    }

    /// 현재 웹뷰의 주소를 돌려준다. 읽지 못하면 None이다.
    pub fn url(&self) -> Option<String> {
        self.webview.url().ok()
    }

    /// 웹뷰를 egui 논리 좌표 `rect` 위치에 맞춘다. 매 프레임 호출한다.
    pub fn set_rect(&self, rect: egui::Rect, pixels_per_point: f32) -> Result<(), String> {
        self.webview
            .set_bounds(to_wry_rect(rect, pixels_per_point))
            .map_err(|e| e.to_string())
    }

    /// `js`를 페이지에서 실행하고 결과를 JSON 문자열로 `callback`에 넘긴다.
    // 앱 본체는 쓰지 않고 examples/(play_check, webview_demo)가 쓴다.
    #[allow(dead_code)]
    pub fn eval_with_callback(
        &self,
        js: &str,
        callback: impl Fn(String) + Send + 'static,
    ) -> Result<(), String> {
        self.webview
            .evaluate_script_with_callback(js, callback)
            .map_err(|e| e.to_string())
    }

    /// 쌓인 이벤트를 모두 가져온다. 새 창 요청은 여기서 같은 웹뷰의 탐색으로 처리한다.
    /// 페이지 로드 이벤트가 있으면 지금 정책을 최상위 문서와 모든 프레임에 다시 심는다.
    pub fn poll_events(&self) -> Vec<WebEvent> {
        while let Ok(url) = self.pending_urls.try_recv() {
            if let Err(e) = self.webview.load_url(&url) {
                eprintln!("새 창 요청을 같은 웹뷰에서 여는 데 실패했다: {e}");
            }
        }
        let events: Vec<WebEvent> = self.events.try_iter().collect();
        if events
            .iter()
            .any(|e| matches!(e, WebEvent::LoadStarted | WebEvent::LoadFinished))
        {
            self.apply_popup_policy_now();
        }
        events
    }

    /// 새 창 요청 처리 방식을 바꾼다. 새 창 핸들러에는 바로, 각 프레임의 window.open 스크립트에는
    /// 다음 최상위 페이지 로드부터 적용된다(로드 이벤트 때 `apply_popup_policy_now`가 심는다).
    #[allow(dead_code)]
    pub fn set_popup_policy(&self, policy: PopupPolicy) {
        self.popup_policy.store(policy as u8, Ordering::Relaxed);
    }

    /// 지금 정책을 최상위 문서에 심는다. 초기화 스크립트가 만든 함수가 하위 프레임 전체에 다시 알린다.
    fn apply_popup_policy_now(&self) {
        let policy = self.popup_policy.load(Ordering::Relaxed);
        let js = format!("window.__sniSetPopupPolicy && window.__sniSetPopupPolicy({policy})");
        let _ = self.webview.evaluate_script(&js);
    }

    /// 차단된 새 창 요청 주소를 모두 가져온다. 쌓인 것이 없으면 빈 목록이다.
    #[allow(dead_code)]
    pub fn poll_blocked_popups(&self) -> Vec<String> {
        self.blocked_urls.try_iter().collect()
    }

    /// 차단한 주소를 이 웹뷰에서 연다. 지금 페이지를 그 주소로 바꾼다.
    #[allow(dead_code)]
    pub fn open_in_view(&self, url: &str) -> Result<(), String> {
        self.navigate(url)
    }

    /// 지금 화면 뒤에서 로드 중인 팝업 웹뷰 수. 아직 구현 전이라 항상 0이다.
    #[allow(dead_code)]
    pub fn hidden_popup_count(&self) -> usize {
        0
    }

    /// 모든 프레임의 video 재생 상태 보고를 모두 가져온다. 보고가 없으면 빈 목록이다.
    #[allow(dead_code)]
    pub fn poll_video_status(&self) -> Vec<VideoStatus> {
        self.video_status.try_iter().collect()
    }

    /// 쌓인 단축키·포커스·전체 화면 이벤트를 모두 가져온다.
    pub fn poll_ui_events(&self) -> Vec<UiEvent> {
        self.ui_events.try_iter().collect()
    }
}

/// 마지막으로 앱에 보낸 주소와 제목
#[derive(Default)]
struct Sent {
    url: Option<String>,
    title: Option<String>,
}

impl PopupPolicy {
    /// 원자 값에서 정책을 읽는다. 모르는 값은 안전한 쪽인 Block으로 본다.
    fn from_u8(value: u8) -> Self {
        if value == PopupPolicy::SameView as u8 {
            PopupPolicy::SameView
        } else if value == PopupPolicy::FakeOpen as u8 {
            PopupPolicy::FakeOpen
        } else if value == PopupPolicy::Background as u8 {
            PopupPolicy::Background
        } else {
            PopupPolicy::Block
        }
    }
}

/// 새 창 요청 하나를 어떤 정책으로 처리할지 나타낸다.
#[derive(Debug, PartialEq, Eq)]
enum PopupAction {
    /// 열지 않고 차단 목록에 이 이름으로 남긴다.
    Block(String),
    /// 같은 웹뷰에서 이 주소를 연다.
    SameView(String),
}

/// 정책과 요청 주소로 처리 방식을 정한다. 웹뷰 없이 테스트할 수 있게 순수 함수로 둔다.
fn decide_popup(policy: PopupPolicy, url: &str) -> PopupAction {
    match policy {
        PopupPolicy::Block | PopupPolicy::FakeOpen | PopupPolicy::Background => {
            PopupAction::Block(blocked_label(url))
        }
        PopupPolicy::SameView => PopupAction::SameView(url.to_string()),
    }
}

/// 차단 목록에 남길 이름. 주소가 비었거나 about:blank이면 '(빈 주소)'다.
/// about:blank 팝업은 열리지 않으므로, 나중에 location을 바꿔도 그 주소는 볼 수 없다.
fn blocked_label(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank") {
        "(빈 주소)".to_string()
    } else {
        url.to_string()
    }
}

/// 주소·제목 이벤트가 직전 값과 같으면 None을 돌려준다. 다른 이벤트는 그대로 통과한다.
fn dedupe(sent: &mut Sent, event: WebEvent) -> Option<WebEvent> {
    let (slot, value) = match &event {
        WebEvent::UrlChanged(v) => (&mut sent.url, v.as_str()),
        WebEvent::TitleChanged(v) => (&mut sent.title, v.as_str()),
        _ => return Some(event),
    };
    if slot.as_deref() == Some(value) {
        return None;
    }
    *slot = Some(value.to_string());
    Some(event)
}

/// 페이지 문서에 주입하는 스크립트. Windows의 wry 초기화 스크립트는 최상위 프레임과 모든 하위 프레임에 들어간다.
/// SPA의 주소 변경과 제목 변경, 단축키, 포커스, 전체 화면 전환을 `window.ipc`로 보내고,
/// 모든 프레임에서 window.open을 감싸 FakeOpen 정책이면 가짜 창을 돌려주며,
/// video 요소의 재생 상태(play/pause/timeupdate 2초 간격)를 `t:'video'` 메시지로 보낸다.
/// `initial_policy`는 스크립트를 만들 때 박히는 기본 정책이다. 앱은 문서가 로드될 때 최상위 프레임의
/// `window.__sniSetPopupPolicy`를 불러 정책을 다시 심고, 그 함수가 모든 프레임에 알린다.
fn init_script(initial_policy: PopupPolicy) -> String {
    r##"
(function () {
  // 최상위 프레임만 주소와 제목을 앱에 보낸다. 하위 프레임(iframe)의 키·포커스·누름·전체 화면·팝업·영상 메시지는
  // 부모 프레임으로 올려 보내고, 최상위 프레임이 window.ipc로 앱에 전한다.
  var isTop = window.top === window;
  var BRIDGE = 'sni-frame';
  // 하위 프레임에서 올라올 수 있는 메시지 종류. 주소와 제목은 최상위 프레임만 보내므로 막는다.
  var RELAYED = ['key', 'focus', 'press', 'fullscreen', 'popup', 'video'];
  // 팝업 정책 값. 0=차단, 1=같은 화면, 2=가짜 열기.
  var POLICY_FAKE = 2;
  var popupPolicy = __SNI_INITIAL_POLICY__;

  function send(message) {
    // IPC 실패가 페이지 스크립트를 깨지 않게 한다.
    try {
      if (isTop) {
        window.ipc.postMessage(JSON.stringify(message));
      } else {
        window.parent.postMessage({ sni: BRIDGE, msg: message }, '*');
      }
    } catch (e) {}
  }

  // 팝업 정책을 하위 프레임 전체에 알린다. 받은 프레임은 자기 자식들에게 다시 전달한다.
  function forwardPolicy(p) {
    try {
      for (var i = 0; i < window.frames.length; i++) {
        window.frames[i].postMessage({ sni: BRIDGE, msg: { t: 'policy', p: p } }, '*');
      }
    } catch (e) {}
  }

  if (isTop) {
    // 앱이 문서 로드 때 evaluate_script로 부른다.
    window.__sniSetPopupPolicy = function (p) {
      if (typeof p !== 'number') return;
      popupPolicy = p;
      forwardPolicy(p);
    };
  } else {
    // 최상위 프레임에 지금 정책을 묻는다. 답은 아래 message 리스너가 받는다.
    try {
      window.top.postMessage({ sni: BRIDGE, msg: { t: 'policy-query' } }, '*');
    } catch (e) {}
  }

  // 하위 프레임이 보낸 메시지를 한 단계 위로 올린다. 최상위 프레임에서는 앱으로 보낸다.
  // 팝업 정책 메시지는 앱으로 올리지 않고 각 프레임이 자기 정책만 바꾼 뒤 자식에게 전달한다.
  window.addEventListener('message', function (e) {
    var d = e.data;
    if (!d || d.sni !== BRIDGE || !d.msg || e.source === window) return;
    var m = d.msg;
    if (m.t === 'policy') {
      if (typeof m.p === 'number') {
        popupPolicy = m.p;
        forwardPolicy(m.p);
      }
      return;
    }
    if (m.t === 'policy-query') {
      if (isTop) {
        try {
          e.source.postMessage({ sni: BRIDGE, msg: { t: 'policy', p: popupPolicy } }, '*');
        } catch (err) {}
      }
      return;
    }
    if (RELAYED.indexOf(m.t) < 0) return;
    send(m);
  });

  function fakeElement() {
    return {
      style: {},
      innerHTML: '',
      textContent: '',
      setAttribute: function () {},
      getAttribute: function () { return null; },
      appendChild: function (c) { return c; },
      removeChild: function (c) { return c; },
      insertBefore: function (c) { return c; },
      addEventListener: function () {},
      removeEventListener: function () {},
      click: function () {},
      focus: function () {},
      remove: function () {}
    };
  }

  // 가짜 창: 실제 창을 만들지 않고 광고 스크립트가 기대하는 속성과 메서드만 흉내 낸다.
  function makeFakeWindow(url, name) {
    var loc = {
      href: url,
      assign: function (u) { try { loc.href = String(u); } catch (e) {} },
      replace: function (u) { try { loc.href = String(u); } catch (e) {} },
      reload: function () {},
      toString: function () { return loc.href; }
    };
    var body = fakeElement();
    var doc = {
      write: function () {},
      writeln: function () {},
      open: function () { return doc; },
      close: function () {},
      body: body,
      documentElement: fakeElement(),
      head: fakeElement(),
      title: '',
      readyState: 'complete',
      location: loc,
      createElement: function () { return fakeElement(); },
      createTextNode: function (t) { return { nodeValue: String(t) }; },
      getElementById: function () { return null; },
      getElementsByTagName: function () { return []; },
      getElementsByClassName: function () { return []; },
      querySelector: function () { return null; },
      querySelectorAll: function () { return []; },
      addEventListener: function () {},
      removeEventListener: function () {}
    };
    var noop = function () {};
    var target = {
      closed: false,
      opener: null,
      name: (name === undefined || name === null) ? '' : String(name),
      location: loc,
      document: doc,
      innerWidth: 0,
      innerHeight: 0,
      outerWidth: 0,
      outerHeight: 0,
      screenX: 0,
      screenY: 0,
      pageXOffset: 0,
      pageYOffset: 0,
      scrollX: 0,
      scrollY: 0,
      status: '',
      length: 0,
      frames: [],
      focus: noop,
      blur: noop,
      close: function () { target.closed = true; },
      postMessage: noop,
      moveTo: noop,
      moveBy: noop,
      resizeTo: noop,
      resizeBy: noop,
      scrollTo: noop,
      scrollBy: noop,
      scroll: noop,
      print: noop,
      stop: noop,
      alert: noop,
      confirm: function () { return false; },
      prompt: function () { return null; },
      addEventListener: noop,
      removeEventListener: noop,
      dispatchEvent: function () { return false; },
      attachEvent: noop,
      detachEvent: noop,
      setTimeout: function () { return 0; },
      clearTimeout: noop,
      setInterval: function () { return 0; },
      clearInterval: noop,
      requestAnimationFrame: function () { return 0; },
      cancelAnimationFrame: noop,
      open: function () { return null; },
      history: { back: noop, forward: noop, go: noop, pushState: noop, replaceState: noop },
      navigator: { userAgent: 'Mozilla/5.0', platform: '', language: 'ko-KR' },
      screen: { width: 0, height: 0, availWidth: 0, availHeight: 0 }
    };
    target.self = target;
    target.window = target;
    target.top = target;
    target.parent = target;
    // 모르는 속성을 읽어도 예외가 나지 않게 Proxy로 감싼다. location에 문자열을 넣는 대입도 받아 준다.
    return new Proxy(target, {
      get: function (t, prop) {
        if (prop === 'location') return loc;
        return t[prop];
      },
      set: function (t, prop, value) {
        if (prop === 'location') {
          if (typeof value === 'string') loc.href = value;
          else if (value && value.href !== undefined) loc.href = String(value.href);
          return true;
        }
        t[prop] = value;
        return true;
      },
      has: function (t, prop) {
        return prop in t || prop === 'location';
      }
    });
  }

  // window.open을 모든 프레임에서 감싼다. FakeOpen일 때만 가짜 창을 돌려주고, 그 밖에는 원래 동작(새 창 핸들러)에 맡긴다.
  var nativeOpen = window.open;
  try {
    window.open = function (url, name) {
      if (popupPolicy === POLICY_FAKE) {
        var target = '';
        try {
          target = (url === undefined || url === null) ? '' : String(url);
        } catch (e) {
          target = '';
        }
        try { send({ t: 'popup', url: target }); } catch (e) {}
        try { return makeFakeWindow(target, name); } catch (e) { return null; }
      }
      return nativeOpen.apply(window, arguments);
    };
  } catch (e) {}

  // video 재생 상태를 앱에 보낸다. timeupdate는 video마다 2초에 한 번만 보낸다.
  var watched = typeof WeakSet === 'function' ? new WeakSet() : null;
  var VIDEO_INTERVAL_MS = 2000;
  function sendVideo(v) {
    try {
      var t = Number(v.currentTime);
      if (!isFinite(t)) t = 0;
      send({
        t: 'video',
        frame_url: String(location.href || ''),
        current_time: t.toFixed(3),
        paused: v.paused ? '1' : '0'
      });
    } catch (e) {}
  }
  function watchVideo(v) {
    if (!v) return;
    if (watched) {
      if (watched.has(v)) return;
      watched.add(v);
    } else {
      if (v.__sniVideoWatched) return;
      v.__sniVideoWatched = true;
    }
    var last = 0;
    function report() {
      last = Date.now();
      sendVideo(v);
    }
    v.addEventListener('play', report);
    v.addEventListener('pause', report);
    v.addEventListener('timeupdate', function () {
      var now = Date.now();
      if (now - last >= VIDEO_INTERVAL_MS) report();
    });
  }
  function scanVideos(root) {
    try {
      if (!root || !root.querySelectorAll) return;
      if (root.tagName === 'VIDEO') watchVideo(root);
      var list = root.querySelectorAll('video');
      for (var i = 0; i < list.length; i++) watchVideo(list[i]);
    } catch (e) {}
  }
  scanVideos(document);
  try {
    new MutationObserver(function (muts) {
      for (var i = 0; i < muts.length; i++) {
        var added = muts[i].addedNodes;
        for (var j = 0; j < added.length; j++) {
          var n = added[j];
          if (n && n.nodeType === 1) scanVideos(n);
        }
      }
    }).observe(document, { childList: true, subtree: true });
  } catch (e) {}
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { scanVideos(document); });
  }

  function sendUrl() {
    send({ t: 'url', href: location.href });
  }

  if (isTop) {
    // SPA는 pushState와 replaceState로 주소를 바꾸므로 두 함수를 감싼다.
    var originalPush = history.pushState;
    var originalReplace = history.replaceState;
    history.pushState = function () {
      var result = originalPush.apply(this, arguments);
      sendUrl();
      return result;
    };
    history.replaceState = function () {
      var result = originalReplace.apply(this, arguments);
      sendUrl();
      return result;
    };

    window.addEventListener('popstate', sendUrl);
    window.addEventListener('hashchange', sendUrl);
    // 유튜브가 yt-navigate-finish를 문서와 창 중 어디서 내는지 확실하지 않아 둘 다 듣는다. 중복은 Rust에서 거른다.
    document.addEventListener('yt-navigate-finish', sendUrl);
    window.addEventListener('yt-navigate-finish', sendUrl);

    // 제목은 DOM이 바뀔 때 확인하고, 실제로 바뀐 때만 보낸다.
    var lastTitle = null;
    function sendTitle() {
      if (document.title === lastTitle) return;
      lastTitle = document.title;
      send({ t: 'title', title: lastTitle });
    }
    new MutationObserver(sendTitle).observe(document, {
      childList: true,
      subtree: true,
      characterData: true,
    });
    sendTitle();
  }

  // 페이지에 포커스가 있을 때도 단축키를 앱이 처리하도록 keydown을 보낸다. 처리하는 키는 페이지 동작을 막는다.
  // Esc는 전체 화면 해제 같은 페이지 동작에 쓰이므로 막지 않는다. 주소창에서의 Esc는 앱이 판단한다.
  var SHORTCUTS = ['Ctrl+l', 'F6', 'Alt+ArrowLeft', 'Alt+ArrowRight', 'F5', 'Ctrl+r', 'Escape'];
  window.addEventListener('keydown', function (e) {
    var key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
    var combo = (e.ctrlKey ? 'Ctrl+' : '') + (e.altKey ? 'Alt+' : '') + (e.shiftKey ? 'Shift+' : '') + key;
    if (SHORTCUTS.indexOf(combo) < 0) return;
    if (combo !== 'Escape') e.preventDefault();
    send({ t: 'key', k: combo });
  }, true);

  // 페이지가 포커스를 얻으면 앱이 주소창 편집을 끝내도록 알린다.
  window.addEventListener('focus', function () {
    send({ t: 'focus' });
  });
  // 페이지를 누르면 웹뷰가 키보드 포커스를 가지도록 앱에 알린다. 클릭만으로는 키 입력이 웹뷰로 가지 않는 경우가 있다.
  window.addEventListener('mousedown', function () {
    send({ t: 'press' });
  }, true);

  // 유튜브 전체 화면 버튼 등으로 전체 화면이 바뀌면 앱이 창도 함께 바꾸도록 알린다.
  document.addEventListener('fullscreenchange', function () {
    send({ t: 'fullscreen', on: document.fullscreenElement ? '1' : '0' });
  });
})();
"##
    .replace("__SNI_INITIAL_POLICY__", &(initial_policy as u8).to_string())
}

/// 평평한 JSON 객체에서 키에 해당하는 문자열 값을 찾는다.
fn field(fields: &[(String, String)], key: &str) -> Option<String> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

/// 초기화 스크립트가 보낸 JSON 메시지(`{"t":"url","href":...}` 또는 `{"t":"title","title":...}`)를 이벤트로 바꾼다.
/// 형식이 맞지 않거나 모르는 메시지면 None이다.
fn parse_ipc_message(body: &str) -> Option<WebEvent> {
    let fields = parse_flat_object(body)?;
    match field(&fields, "t")?.as_str() {
        "url" => Some(WebEvent::UrlChanged(field(&fields, "href")?)),
        "title" => Some(WebEvent::TitleChanged(field(&fields, "title")?)),
        _ => None,
    }
}

/// 초기화 스크립트가 보낸 조작 메시지(`key`, `focus`, `fullscreen`)를 이벤트로 바꾼다.
/// 형식이 맞지 않거나 모르는 메시지, 등록되지 않은 키 조합이면 None이다.
fn parse_ui_message(body: &str) -> Option<UiEvent> {
    let fields = parse_flat_object(body)?;
    match field(&fields, "t")?.as_str() {
        "key" => parse_shortcut(&field(&fields, "k")?).map(UiEvent::Shortcut),
        "focus" => Some(UiEvent::PageFocused),
        "press" => Some(UiEvent::PagePressed),
        "fullscreen" => Some(UiEvent::Fullscreen(field(&fields, "on")? == "1")),
        _ => None,
    }
}

/// 초기화 스크립트가 보낸 가짜 팝업 열기 메시지(`{t:'popup', url:...}`)를 차단 목록 항목으로 바꾼다.
/// 실제 창을 열지 않았으므로 '가짜 열기: ' 접두사를 붙여 구분한다.
fn parse_popup_message(body: &str) -> Option<String> {
    let fields = parse_flat_object(body)?;
    if field(&fields, "t")? != "popup" {
        return None;
    }
    let url = field(&fields, "url").unwrap_or_default();
    Some(format!("가짜 열기: {}", blocked_label(&url)))
}

/// 초기화 스크립트가 보낸 video 재생 상태 메시지를 VideoStatus로 바꾼다.
/// 시간이 숫자가 아니거나 무한값이면 None이다.
fn parse_video_message(body: &str) -> Option<VideoStatus> {
    let fields = parse_flat_object(body)?;
    if field(&fields, "t")? != "video" {
        return None;
    }
    let frame_url = field(&fields, "frame_url")?;
    let time: f64 = field(&fields, "current_time")?.parse().ok()?;
    if !time.is_finite() {
        return None;
    }
    Some(VideoStatus {
        frame_url,
        current_time: time,
        paused: field(&fields, "paused")? == "1",
    })
}

/// 초기화 스크립트가 만든 키 조합(`Ctrl+l`, `Alt+ArrowLeft` 등)을 단축키로 바꾼다. 다른 조합이면 None이다.
fn parse_shortcut(combo: &str) -> Option<Shortcut> {
    match combo {
        "Ctrl+l" | "F6" => Some(Shortcut::FocusAddress),
        "Alt+ArrowLeft" => Some(Shortcut::Back),
        "Alt+ArrowRight" => Some(Shortcut::Forward),
        "F5" | "Ctrl+r" => Some(Shortcut::Reload),
        "Escape" => Some(Shortcut::Escape),
        _ => None,
    }
}

/// 값이 모두 문자열인 평평한 JSON 객체를 (키, 값) 목록으로 푼다. 다른 형식이면 None이다.
fn parse_flat_object(text: &str) -> Option<Vec<(String, String)>> {
    let mut chars = text.chars().peekable();
    skip_ws(&mut chars);
    if chars.next()? != '{' {
        return None;
    }
    let mut fields = Vec::new();
    skip_ws(&mut chars);
    if chars.peek() == Some(&'}') {
        chars.next();
    } else {
        loop {
            skip_ws(&mut chars);
            let key = parse_json_string(&mut chars)?;
            skip_ws(&mut chars);
            if chars.next()? != ':' {
                return None;
            }
            skip_ws(&mut chars);
            let value = parse_json_string(&mut chars)?;
            fields.push((key, value));
            skip_ws(&mut chars);
            match chars.next()? {
                ',' => {}
                '}' => break,
                _ => return None,
            }
        }
    }
    skip_ws(&mut chars);
    chars.next().is_none().then_some(fields)
}

/// 큰따옴표로 감싼 JSON 문자열 하나를 읽는다. 이스케이프와 서로게이트 쌍을 풀고, 잘못된 부분은 U+FFFD로 바꾼다.
fn parse_json_string(chars: &mut Peekable<Chars<'_>>) -> Option<String> {
    if chars.next()? != '"' {
        return None;
    }
    let mut units: Vec<u16> = Vec::new();
    loop {
        match chars.next()? {
            '"' => return Some(String::from_utf16_lossy(&units)),
            '\\' => match chars.next()? {
                '"' => units.push(u16::from(b'"')),
                '\\' => units.push(u16::from(b'\\')),
                '/' => units.push(u16::from(b'/')),
                'b' => units.push(0x08),
                'f' => units.push(0x0c),
                'n' => units.push(0x0a),
                'r' => units.push(0x0d),
                't' => units.push(0x09),
                'u' => {
                    let hex: String = (0..4).map(|_| chars.next()).collect::<Option<String>>()?;
                    units.push(u16::from_str_radix(&hex, 16).ok()?);
                }
                _ => return None,
            },
            c => {
                let mut buf = [0u16; 2];
                units.extend_from_slice(c.encode_utf16(&mut buf));
            }
        }
    }
}

/// 공백 문자를 건너뛴다.
fn skip_ws(chars: &mut Peekable<Chars<'_>>) {
    while chars.peek().is_some_and(|c| c.is_whitespace()) {
        chars.next();
    }
}

/// 사용자 Downloads 폴더(%USERPROFILE%\Downloads)를 돌려준다. 환경 변수가 없으면 None이다.
fn downloads_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(|home| PathBuf::from(home).join("Downloads"))
}

/// 제안된 파일 이름을 `dir`에 붙인다. 같은 이름이 있으면 `이름 (n).확장자`로 빈 이름을 고른다.
/// 기존 파일을 덮어쓰지 않으려고 `exists`로 확인한다.
fn download_target(
    dir: &Path,
    suggested: &Path,
    exists: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let name = suggested.file_name()?;
    let first = dir.join(name);
    if !exists(&first) {
        return Some(first);
    }
    let stem = suggested.file_stem()?.to_string_lossy().into_owned();
    let ext = suggested
        .extension()
        .map(|e| e.to_string_lossy().into_owned());
    (1u32..)
        .map(|n| match &ext {
            Some(ext) => dir.join(format!("{stem} ({n}).{ext}")),
            None => dir.join(format!("{stem} ({n})")),
        })
        .find(|candidate| !exists(candidate.as_path()))
}

/// egui 논리 좌표 Rect를 물리 픽셀 경계 (x, y, 폭, 높이)로 바꾼다.
/// 끝점을 각각 반올림한 뒤 폭을 구해서 인접한 영역 사이에 틈이나 겹침이 생기지 않게 한다.
fn physical_bounds(rect: egui::Rect, pixels_per_point: f32) -> (i32, i32, u32, u32) {
    let x0 = (rect.min.x * pixels_per_point).round() as i32;
    let y0 = (rect.min.y * pixels_per_point).round() as i32;
    let x1 = (rect.max.x * pixels_per_point).round() as i32;
    let y1 = (rect.max.y * pixels_per_point).round() as i32;
    (x0, y0, (x1 - x0).max(0) as u32, (y1 - y0).max(0) as u32)
}

/// egui 논리 좌표 Rect를 wry가 받는 물리 좌표 Rect로 바꾼다.
/// Windows 자식 웹뷰는 물리 값을 그대로 쓰므로 여기서 배율을 곱해야 한다.
fn to_wry_rect(rect: egui::Rect, pixels_per_point: f32) -> WryRect {
    let (x, y, w, h) = physical_bounds(rect, pixels_per_point);
    WryRect {
        position: PhysicalPosition::new(x, y).into(),
        size: PhysicalSize::new(w, h).into(),
    }
}

/// WebView2 추가 인자를 만든다.
/// wry는 추가 인자를 주면 자체 기본값을 넣지 않으므로 기본 인자를 여기서 같이 넣는다.
/// 자동재생 정책을 풀어 사용자 클릭 없이도 영상이 재생되게 한다.
fn browser_args(proxy_port: Option<u16>) -> String {
    let mut args = String::from(
        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --disable-quic --autoplay-policy=no-user-gesture-required",
    );
    if let Some(port) = proxy_port {
        args.push_str(&format!(" --proxy-server=http://127.0.0.1:{port}"));
    }
    args
}

/// %LOCALAPPDATA%\UnicornHttpsBrowser\WebView2 폴더를 만들고 경로를 돌려준다.
fn user_data_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .ok_or_else(|| "LOCALAPPDATA 환경 변수가 없다".to_string())?;
    let dir = PathBuf::from(base)
        .join("UnicornHttpsBrowser")
        .join("WebView2");
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("사용자 데이터 폴더 생성 실패 {}: {e}", dir.display()))?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{pos2, Rect};

    #[test]
    fn physical_bounds_scales_and_rounds_edges() {
        // 배율 1.5에서 논리 (10,40)-(110,240)은 물리 (15,60)-(165,360)이다.
        let rect = Rect::from_min_max(pos2(10.0, 40.0), pos2(110.0, 240.0));
        assert_eq!(physical_bounds(rect, 1.5), (15, 60, 150, 300));
    }

    #[test]
    fn physical_bounds_keeps_edges_adjacent() {
        // 끝점을 따로 반올림해서 폭을 정하므로 0.4와 10.6 사이 폭은 11이다.
        let rect = Rect::from_min_max(pos2(0.4, 0.0), pos2(10.6, 10.0));
        assert_eq!(physical_bounds(rect, 1.0), (0, 0, 11, 10));
    }

    #[test]
    fn browser_args_keep_wry_defaults_and_proxy() {
        let without = browser_args(None);
        assert!(without.contains("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection"));
        assert!(without.contains("--disable-quic"));
        assert!(without.contains("--autoplay-policy=no-user-gesture-required"));
        assert!(!without.contains("--proxy-server"));

        let with = browser_args(Some(9001));
        assert!(with.contains("--proxy-server=http://127.0.0.1:9001"));
        assert!(with.contains("--disable-quic"));
        assert!(with.contains("--autoplay-policy=no-user-gesture-required"));
    }

    #[test]
    fn init_script_hooks_spa_navigation_and_title() {
        let script = init_script(PopupPolicy::Block);
        for needle in [
            "history.pushState",
            "history.replaceState",
            "'popstate'",
            "'hashchange'",
            "'yt-navigate-finish'",
            "MutationObserver",
            "window.ipc.postMessage(JSON.stringify(message))",
            "t: 'url'",
            "t: 'title'",
            "window.top === window",
        ] {
            assert!(script.contains(needle), "스크립트에 {needle}가 없다");
        }
    }

    #[test]
    fn parse_url_and_title_messages() {
        assert_eq!(
            parse_ipc_message(r#"{"t":"url","href":"https://www.youtube.com/watch?v=abc"}"#),
            Some(WebEvent::UrlChanged(
                "https://www.youtube.com/watch?v=abc".to_string()
            ))
        );
        assert_eq!(
            parse_ipc_message(r#"{"t":"title","title":"유튜브"}"#),
            Some(WebEvent::TitleChanged("유튜브".to_string()))
        );
    }

    #[test]
    fn parse_unescapes_json_strings() {
        // JSON.stringify가 만드는 이스케이프: 따옴표, 역슬래시, \uXXXX, 서로게이트 쌍(이모지)
        let body = r#"{"t":"title","title":"한글 \"제목\" \\ \u0041 \ud83d\ude00\n끝"}"#;
        assert_eq!(
            parse_ipc_message(body),
            Some(WebEvent::TitleChanged(
                "한글 \"제목\" \\ A 😀\n끝".to_string()
            ))
        );
    }

    #[test]
    fn parse_accepts_whitespace_and_extra_keys() {
        assert_eq!(
            parse_ipc_message(r#"  { "t" : "url" , "x" : "1", "href" : "https://a/" }  "#),
            Some(WebEvent::UrlChanged("https://a/".to_string()))
        );
    }

    #[test]
    fn parse_rejects_unknown_or_broken_messages() {
        assert_eq!(parse_ipc_message(r#"{"t":"other","href":"x"}"#), None);
        assert_eq!(parse_ipc_message(r#"{"t":"url"}"#), None);
        assert_eq!(parse_ipc_message(r#"{"t":"url","href":"x""#), None);
        assert_eq!(
            parse_ipc_message(r#"{"t":"url","href":"x"} trailing"#),
            None
        );
        assert_eq!(parse_ipc_message(r#"{"t":"url","href":1}"#), None);
        assert_eq!(parse_ipc_message(r#"{"t":"title","title":"\q"}"#), None);
        assert_eq!(parse_ipc_message("not json"), None);
        assert_eq!(parse_ipc_message(""), None);
        assert_eq!(parse_ipc_message("{}"), None);
    }

    #[test]
    fn init_script_sends_shortcuts_focus_and_fullscreen() {
        let script = init_script(PopupPolicy::Block);
        for needle in [
            "'keydown'",
            "t: 'key'",
            "'Alt+ArrowLeft'",
            "t: 'focus'",
            "t: 'press'",
            "'fullscreenchange'",
            "t: 'fullscreen'",
        ] {
            assert!(script.contains(needle), "스크립트에 {needle}가 없다");
        }
    }

    #[test]
    fn init_script_relays_subframe_messages_to_top() {
        // 하위 프레임은 부모로 올리고, 최상위 프레임이 앱에 보낸다. 주소와 제목은 올리지 않는다.
        let script = init_script(PopupPolicy::Block);
        for needle in [
            "window.parent.postMessage({ sni: BRIDGE, msg: message }, '*')",
            "addEventListener('message'",
            "RELAYED = ['key', 'focus', 'press', 'fullscreen', 'popup', 'video']",
        ] {
            assert!(script.contains(needle), "스크립트에 {needle}가 없다");
        }
    }

    #[test]
    fn parse_shortcut_messages() {
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Ctrl+l"}"#),
            Some(UiEvent::Shortcut(Shortcut::FocusAddress))
        );
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Alt+ArrowRight"}"#),
            Some(UiEvent::Shortcut(Shortcut::Forward))
        );
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Ctrl+r"}"#),
            Some(UiEvent::Shortcut(Shortcut::Reload))
        );
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Escape"}"#),
            Some(UiEvent::Shortcut(Shortcut::Escape))
        );
        // Shift나 Ctrl+Alt처럼 등록되지 않은 조합은 무시한다.
        assert_eq!(parse_ui_message(r#"{"t":"key","k":"Ctrl+Shift+l"}"#), None);
        assert_eq!(parse_ui_message(r#"{"t":"key","k":"a"}"#), None);
    }

    #[test]
    fn parse_focus_and_fullscreen_messages() {
        assert_eq!(parse_ui_message(r#"{"t":"focus"}"#), Some(UiEvent::PageFocused));
        assert_eq!(parse_ui_message(r#"{"t":"press"}"#), Some(UiEvent::PagePressed));
        assert_eq!(
            parse_ui_message(r#"{"t":"fullscreen","on":"1"}"#),
            Some(UiEvent::Fullscreen(true))
        );
        assert_eq!(
            parse_ui_message(r#"{"t":"fullscreen","on":"0"}"#),
            Some(UiEvent::Fullscreen(false))
        );
        assert_eq!(parse_ui_message(r#"{"t":"fullscreen"}"#), None);
        // 주소·제목 메시지는 웹 이벤트 파서가 맡는다.
        assert_eq!(parse_ui_message(r#"{"t":"url","href":"https://a/"}"#), None);
    }

    #[test]
    fn dedupe_skips_repeated_url_and_title() {
        let mut sent = Sent::default();
        let url = || WebEvent::UrlChanged("https://a/".to_string());
        let title = || WebEvent::TitleChanged("A".to_string());

        assert_eq!(dedupe(&mut sent, url()), Some(url()));
        assert_eq!(dedupe(&mut sent, url()), None);
        assert_eq!(dedupe(&mut sent, title()), Some(title()));
        assert_eq!(dedupe(&mut sent, title()), None);

        // 값이 바뀌면 다시 나오고, 되돌아가도 나온다.
        let other = WebEvent::UrlChanged("https://b/".to_string());
        assert_eq!(dedupe(&mut sent, other.clone()), Some(other));
        assert_eq!(dedupe(&mut sent, url()), Some(url()));
    }

    #[test]
    fn dedupe_passes_load_events_through() {
        let mut sent = Sent::default();
        for event in [WebEvent::LoadStarted, WebEvent::LoadStarted, WebEvent::LoadFinished] {
            assert_eq!(dedupe(&mut sent, event.clone()), Some(event));
        }
    }

    #[test]
    fn download_target_uses_name_and_avoids_overwrite() {
        let dir = Path::new("dl");
        let suggested = Path::new("C:/tmp/a.zip");

        // 같은 이름이 없으면 Downloads 폴더에 그대로 넣는다.
        assert_eq!(
            download_target(dir, suggested, |_| false),
            Some(dir.join("a.zip"))
        );

        // a.zip과 a (1).zip이 있으면 a (2).zip을 고른다.
        let taken = [dir.join("a.zip"), dir.join("a (1).zip")];
        assert_eq!(
            download_target(dir, suggested, |p| taken.iter().any(|t| t == p)),
            Some(dir.join("a (2).zip"))
        );
    }

    #[test]
    fn download_target_handles_names_without_extension() {
        let dir = Path::new("dl");
        let taken = [dir.join("readme")];
        let exists = |p: &Path| taken.iter().any(|t| t == p);
        assert_eq!(
            download_target(dir, Path::new("C:/x/readme"), exists),
            Some(dir.join("readme (1)"))
        );
    }

    #[test]
    fn popup_policy_round_trips_and_defaults_to_block() {
        assert_eq!(PopupPolicy::from_u8(PopupPolicy::Block as u8), PopupPolicy::Block);
        assert_eq!(
            PopupPolicy::from_u8(PopupPolicy::SameView as u8),
            PopupPolicy::SameView
        );
        assert_eq!(
            PopupPolicy::from_u8(PopupPolicy::FakeOpen as u8),
            PopupPolicy::FakeOpen
        );
        // 모르는 값은 안전한 쪽인 Block이다.
        assert_eq!(PopupPolicy::from_u8(7), PopupPolicy::Block);
    }

    #[test]
    fn block_policy_lists_the_address_without_opening_it() {
        assert_eq!(
            decide_popup(PopupPolicy::Block, "https://example.com/ad"),
            PopupAction::Block("https://example.com/ad".to_string())
        );
    }

    #[test]
    fn same_view_policy_opens_the_address_in_the_view() {
        assert_eq!(
            decide_popup(PopupPolicy::SameView, "https://example.com/ad"),
            PopupAction::SameView("https://example.com/ad".to_string())
        );
    }

    #[test]
    fn empty_or_about_blank_popups_are_listed_as_blank() {
        for url in ["", "   ", "about:blank", "ABOUT:BLANK"] {
            assert_eq!(
                decide_popup(PopupPolicy::Block, url),
                PopupAction::Block("(빈 주소)".to_string()),
                "주소 {url:?}"
            );
        }
    }

    #[test]
    fn init_script_embeds_initial_policy_and_fake_window_open() {
        assert!(init_script(PopupPolicy::Block).contains("var popupPolicy = 0;"));
        assert!(init_script(PopupPolicy::SameView).contains("var popupPolicy = 1;"));
        let script = init_script(PopupPolicy::FakeOpen);
        assert!(script.contains("var popupPolicy = 2;"));
        assert!(!script.contains("__SNI_INITIAL_POLICY__"));
        for needle in [
            "function makeFakeWindow(",
            "new Proxy(target",
            "window.open = function",
            "t: 'popup'",
            "window.__sniSetPopupPolicy",
            "t: 'policy-query'",
            "POLICY_FAKE",
            "target.closed = true",
            "loc.href",
            "document: doc",
            "opener: null",
            "postMessage: noop",
            "moveTo: noop",
            "resizeTo: noop",
            "t: 'video'",
            "frame_url: String(location.href",
            "current_time: t.toFixed(3)",
            "addEventListener('play', report)",
            "addEventListener('pause', report)",
            "addEventListener('timeupdate'",
            "VIDEO_INTERVAL_MS = 2000",
        ] {
            assert!(script.contains(needle), "스크립트에 {needle}가 없다");
        }
    }

    #[test]
    fn parse_fake_popup_message_labels_call() {
        assert_eq!(
            parse_popup_message(r#"{"t":"popup","url":"https://example.com/ad"}"#),
            Some("가짜 열기: https://example.com/ad".to_string())
        );
        assert_eq!(
            parse_popup_message(r#"{"t":"popup","url":""}"#),
            Some("가짜 열기: (빈 주소)".to_string())
        );
        assert_eq!(
            parse_popup_message(r#"{"t":"popup","url":"about:blank"}"#),
            Some("가짜 열기: (빈 주소)".to_string())
        );
        // 다른 메시지 종류는 가짜 팝업이 아니다.
        assert_eq!(parse_popup_message(r#"{"t":"url","href":"https://a/"}"#), None);
    }

    #[test]
    fn parse_video_status_messages() {
        assert_eq!(
            parse_video_message(
                r#"{"t":"video","frame_url":"https://player.example/embed","current_time":"12.345","paused":"0"}"#
            ),
            Some(VideoStatus {
                frame_url: "https://player.example/embed".to_string(),
                current_time: 12.345,
                paused: false,
            })
        );
        assert_eq!(
            parse_video_message(
                r#"{"t":"video","frame_url":"https://a/","current_time":"0.000","paused":"1"}"#
            ),
            Some(VideoStatus {
                frame_url: "https://a/".to_string(),
                current_time: 0.0,
                paused: true,
            })
        );
        // 시간이 숫자가 아니거나 무한값이거나 항목이 빠지면 버린다.
        assert_eq!(
            parse_video_message(r#"{"t":"video","frame_url":"https://a/","current_time":"abc","paused":"0"}"#),
            None
        );
        assert_eq!(
            parse_video_message(r#"{"t":"video","frame_url":"https://a/","current_time":"NaN","paused":"0"}"#),
            None
        );
        assert_eq!(
            parse_video_message(r#"{"t":"video","frame_url":"https://a/","paused":"0"}"#),
            None
        );
        assert_eq!(parse_video_message(r#"{"t":"url","href":"https://a/"}"#), None);
    }

    #[test]
    fn fake_open_new_window_handler_blocks_and_records_target_blank() {
        // target=_blank 링크·폼은 JS 래퍼를 거치지 않고 새 창 핸들러로 오므로 FakeOpen도 Deny로 막는다.
        assert_eq!(
            decide_popup(PopupPolicy::FakeOpen, "https://example.com/blank"),
            PopupAction::Block("https://example.com/blank".to_string())
        );
    }

    #[test]
    fn download_target_rejects_path_without_file_name() {
        assert_eq!(
            download_target(Path::new("dl"), Path::new("C:/"), |_| false),
            None
        );
    }
}
