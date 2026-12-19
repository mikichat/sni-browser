// WebView2 자식 웹뷰를 eframe 창 안에 붙이고 탐색과 이벤트를 감싸는 래퍼
//
// crate의 다른 모듈에 의존하지 않는다. examples에서 #[path]로 직접 불러 쓴다.

use std::cell::RefCell;
use std::iter::Peekable;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::Chars;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use eframe::egui;
use wry::dpi::{PhysicalPosition, PhysicalSize};
use wry::raw_window_handle::{
    HandleError, HasWindowHandle, RawWindowHandle, WindowHandle,
};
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
    /// Ctrl+=: 페이지를 한 단계 확대한다.
    ZoomIn,
    /// Ctrl+-: 페이지를 한 단계 축소한다.
    ZoomOut,
    /// Ctrl+0: 페이지 배율을 원래대로 되돌린다.
    ZoomReset,
    /// Ctrl+D: 현재 페이지를 북마크에 넣는다.
    ToggleBookmark,
    /// Ctrl+F: 페이지 내 찾기 막대를 연다.
    Find,
    /// Ctrl+T: 새 탭을 연다.
    NewTab,
    /// Ctrl+W: 활성 탭을 닫는다.
    CloseTab,
    /// Ctrl+Tab: 다음 탭으로 간다.
    NextTab,
    /// Ctrl+Shift+Tab: 이전 탭으로 간다.
    PrevTab,
    /// Ctrl+Shift+T: 닫은 탭을 다시 연다.
    ReopenTab,
    /// Ctrl+1~8: n번째 탭, Ctrl+9: 마지막 탭.
    SelectTab(u8),
}

/// 웹뷰가 앱으로 보내는 모든 사건을 발생 순서대로 담는 이벤트. `BrowserView::poll_engine_events`로 받는다.
/// 웹 이벤트와 차단·배경 팝업·영상·가림막·다운로드·찾기 보고가 한 채널에 같은 순서로 들어와,
/// 같은 주소를 다시 불러올 때 이전 페이지의 보고가 새 페이지 상태를 더럽히지 않는다.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineEvent {
    Web(WebEvent),
    Ui(UiEvent),
    Blocked(String),
    Background(BackgroundPopupEvent),
    Video(VideoStatus),
    Overlay(OverlayRemoval),
    /// 페이지 내 찾기 보고. query, 찾았는지, 일치 수.
    Find { query: String, found: bool, count: u32 },
    /// 파비콘 스크립트가 보낸 원문 JSON(`{"type":"favicon","href":...}`). 해석은 앱의 favicon 모듈이 한다.
    FaviconReport(String),
    /// 다운로드 시작. path는 저장하기로 정한 경로다.
    DownloadStarted { url: String, path: PathBuf },
    /// 다운로드 끝. success가 false면 실패 또는 취소다.
    DownloadFinished { url: String, path: Option<PathBuf>, success: bool },
    /// 새 탭 팝업 정책으로 연 새 창 요청 주소. 앱이 백그라운드 새 탭으로 연다.
    NewTab(String),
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
    /// 페이지에는 열린 창을 주되, 그 주소를 화면에 보이지 않는 별도 웹뷰에서 실제로 로드한 뒤
    /// 일정 시간(15초) 뒤 닫는다. 모든 프레임의 window.open을 덮어쓰지 않고 네이티브 새 창 경로를 쓴다.
    Background = 3,
    /// 새 창 요청(target=_blank, window.open)을 백그라운드 새 탭으로 연다.
    Tab = 4,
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

/// 페이지에서 지운 가림막·레이어 광고 한 건. 라운드 9에서 구현한다.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayRemoval {
    /// 요소를 지운 프레임의 주소
    pub frame_url: String,
    /// "catcher"(투명 전체 화면 클릭 가림막) 또는 "layer"(고정 위치 레이어 광고)
    pub kind: String,
}

/// 화면 뒤에서 연 팝업 웹뷰의 열기·닫힘 사건. main이 로그와 차단 목록 메뉴에 쓴다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackgroundPopupEvent {
    /// 숨긴 웹뷰에서 팝업 주소를 열었다. url은 요청 주소이며 빈 주소는 "(빈 주소)"다.
    Opened { url: String },
    /// 숨긴 웹뷰를 닫았다. host는 그 팝업 주소의 호스트다.
    Closed { host: String },
}

/// 숨긴 팝업 웹뷰를 동시에 유지하는 최대 개수.
const HIDDEN_POPUP_MAX: usize = 2;
/// 숨긴 팝업 웹뷰를 자동으로 닫는 시간(초). 로그 문구에도 쓴다.
pub const HIDDEN_POPUP_TTL_SECS: u64 = 15;
/// 숨긴 팝업 웹뷰를 자동으로 닫는 시간.
const HIDDEN_POPUP_TTL: Duration = Duration::from_secs(HIDDEN_POPUP_TTL_SECS);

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
    // 모든 프레임이 보고한 가림막·레이어 광고 제거 결과. poll_overlay_removals로 받는다.
    overlay_removals: Receiver<OverlayRemoval>,
    // 가림막·레이어 광고 제거 켬·끔. set_remove_overlays가 바꾼다.
    remove_overlays: Arc<AtomicBool>,
    // 새 창 요청 처리 방식. 핸들러가 요청마다 읽고, set_popup_policy가 바꾼다.
    popup_policy: Arc<AtomicU8>,
    // 뒤에서 연 팝업 웹뷰. 새 창 요청 핸들러와 공유한다.
    hidden_popups: Rc<RefCell<HiddenPopups>>,
    // 숨긴 팝업의 열기·닫힘 사건. poll_background_popups로 받는다.
    background_tx: Sender<BackgroundPopupEvent>,
    background_events: Receiver<BackgroundPopupEvent>,
    // 이벤트가 오면 다시 그리도록 등록하는 egui Context. set_repaint_context로 넣는다.
    repaint: Arc<OnceLock<egui::Context>>,
    // 모든 사건을 발생 순서대로 받는 채널. poll_engine_events가 쓴다.
    ordered: Receiver<EngineEvent>,
    // 순서 채널의 송신단. 만료된 숨긴 팝업의 닫힘 사건을 넣을 때 쓴다.
    ordered_tx: Sender<EngineEvent>,
    // 사이트별 자동재생 설정. 0=전역(허용), 1=허용, 2=차단.
    site_autoplay: Arc<AtomicU8>,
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
    /// 모든 프레임에 앱 시작 정책이 바로 적용된다. 가림막·레이어 광고 제거는 켜진 상태로 시작한다.
    pub fn new_with_policy(
        parent: &impl HasWindowHandle,
        url: &str,
        proxy_port: Option<u16>,
        rect: egui::Rect,
        pixels_per_point: f32,
        initial_policy: PopupPolicy,
    ) -> Result<Self, String> {
        Self::new_with_options(
            parent,
            url,
            proxy_port,
            rect,
            pixels_per_point,
            initial_policy,
            true,
        )
    }

    /// `new_with_policy`와 같지만 가림막·레이어 광고 제거의 초기 켬·끔 값도 정한다.
    /// 초기화 스크립트에 박혀 첫 페이지와 모든 프레임에 바로 적용되며, 앱은 설정 값이 꺼짐일 때 false를 넘긴다.
    pub fn new_with_options(
        parent: &impl HasWindowHandle,
        url: &str,
        proxy_port: Option<u16>,
        rect: egui::Rect,
        pixels_per_point: f32,
        initial_policy: PopupPolicy,
        remove_overlays: bool,
    ) -> Result<Self, String> {
        Self::build(
            parent,
            url,
            proxy_port,
            rect,
            pixels_per_point,
            initial_policy,
            remove_overlays,
            None,
        )
    }

    /// `new_with_options`와 같지만 `source` 웹뷰가 쓰는 WebView2 환경을 그대로 공유한다.
    /// 탭마다 웹뷰를 따로 두면서도 쿠키·저장소·프록시 설정이 같은 환경을 쓰게 할 때 쓴다.
    /// `source`가 사라진 뒤에는 새 웹뷰를 만들 수 없으므로, 앱은 살아 있는 웹뷰를 넘긴다.
    pub fn new_with_shared_environment(
        parent: &impl HasWindowHandle,
        url: &str,
        proxy_port: Option<u16>,
        rect: egui::Rect,
        pixels_per_point: f32,
        initial_policy: PopupPolicy,
        remove_overlays: bool,
        source: &BrowserView,
    ) -> Result<Self, String> {
        Self::build(
            parent,
            url,
            proxy_port,
            rect,
            pixels_per_point,
            initial_policy,
            remove_overlays,
            Some(source),
        )
    }

    /// 웹뷰 하나를 만든다. `env_source`가 있으면 그 웹뷰의 WebView2 환경을 공유한다.
    #[allow(clippy::too_many_arguments)]
    fn build(
        parent: &impl HasWindowHandle,
        url: &str,
        proxy_port: Option<u16>,
        rect: egui::Rect,
        pixels_per_point: f32,
        initial_policy: PopupPolicy,
        remove_overlays: bool,
        env_source: Option<&BrowserView>,
    ) -> Result<Self, String> {
        let mut web_context = WebContext::new(Some(user_data_dir()?));
        let (event_tx, events) = channel::<WebEvent>();
        let (url_tx, pending_urls) = channel::<String>();
        let (blocked_tx, blocked_urls) = channel::<String>();
        let (ui_tx, ui_events) = channel::<UiEvent>();
        let (video_tx, video_status) = channel::<VideoStatus>();
        let (overlay_tx, overlay_removals) = channel::<OverlayRemoval>();
        let (background_tx, background_events) = channel::<BackgroundPopupEvent>();
        let (ordered_tx, ordered) = channel::<EngineEvent>();
        let hidden_popups = Rc::new(RefCell::new(HiddenPopups::default()));
        let popup_policy = Arc::new(AtomicU8::new(initial_policy as u8));
        let remove_overlays_flag = Arc::new(AtomicBool::new(remove_overlays));
        let site_autoplay = Arc::new(AtomicU8::new(0));
        let repaint: Arc<OnceLock<egui::Context>> = Arc::new(OnceLock::new());
        // 새 창 요청 핸들러 안에서도 자식 웹뷰를 만들 수 있게 부모 창 핸들을 복사해 둔다.
        let hidden_parent = ParentHandle(
            parent
                .window_handle()
                .map_err(|e| format!("부모 창 핸들을 읽지 못했습니다: {e}"))?
                .as_raw(),
        );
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
            let ordered_tx = ordered_tx.clone();
            move |event: WebEvent| {
                let Some(event) = dedupe(&mut sent.borrow_mut(), event) else {
                    return;
                };
                // 수신 측이 이미 사라졌다면 이벤트를 버린다. 순서 채널에도 같은 사건을 넣는다.
                let _ = event_tx.send(event.clone());
                let _ = ordered_tx.send(EngineEvent::Web(event));
                wake();
            }
        };

        let mut builder = WebViewBuilder::new_with_web_context(&mut web_context);
        // 다른 탭의 웹뷰가 있으면 같은 WebView2 환경을 명시적으로 공유한다.
        // 첫 웹뷰는 WebContext의 데이터 폴더와 브라우저 인자로 환경을 새로 만든다.
        if let Some(source) = env_source {
            builder = builder.with_environment(source.webview.environment());
        }
        let webview = builder
            .with_url(url)
            .with_bounds(to_wry_rect(rect, pixels_per_point))
            .with_additional_browser_args(browser_args(proxy_port))
            .with_initialization_script(init_script_with(initial_policy, remove_overlays))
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
                let overlay_tx = overlay_tx.clone();
                let ordered_tx = ordered_tx.clone();
                move |request| {
                    let body = request.body();
                    // 주소·제목 메시지는 웹 이벤트로, 단축키·포커스·전체 화면은 조작 이벤트로 보낸다.
                    // 가짜 window.open 호출은 차단 목록으로, video 재생 상태는 영상 상태 목록으로 보낸다.
                    if let Some(event) = parse_ipc_message(body) {
                        notify(event);
                    } else if let Some(event) = parse_ui_message(body) {
                        // 수신 측이 이미 사라졌다면 이벤트를 버린다. 순서 채널에도 같은 사건을 넣는다.
                        let _ = ui_tx.send(event);
                        let _ = ordered_tx.send(EngineEvent::Ui(event));
                        wake();
                    } else if let Some(label) = parse_popup_message(body) {
                        let _ = blocked_tx.send(label.clone());
                        let _ = ordered_tx.send(EngineEvent::Blocked(label));
                        wake();
                    } else if let Some(status) = parse_video_message(body) {
                        let _ = video_tx.send(status.clone());
                        let _ = ordered_tx.send(EngineEvent::Video(status));
                        wake();
                    } else if let Some(removal) = parse_overlay_message(body) {
                        let _ = overlay_tx.send(removal.clone());
                        let _ = ordered_tx.send(EngineEvent::Overlay(removal));
                        wake();
                    } else if let Some((query, found, count)) = parse_find_message(body) {
                        let _ = ordered_tx.send(EngineEvent::Find { query, found, count });
                        wake();
                    } else if is_favicon_report(body) {
                        let _ = ordered_tx.send(EngineEvent::FaviconReport(body.to_string()));
                        wake();
                    }
                }
            })
            .with_download_started_handler({
                let ordered_tx = ordered_tx.clone();
                let wake = wake.clone();
                move |url, path| {
                    // 사용자 Downloads 폴더로 저장한다. 폴더를 못 찾으면 WebView2 기본 경로를 쓴다.
                    let target = downloads_dir()
                        .and_then(|dir| download_target(&dir, path.as_path(), |p| p.exists()));
                    if let Some(target) = target {
                        eprintln!("다운로드 저장 경로: {}", target.display());
                        *path = target;
                    }
                    let _ = ordered_tx.send(EngineEvent::DownloadStarted { url, path: path.clone() });
                    wake();
                    true
                }
            })
            .with_download_completed_handler({
                let ordered_tx = ordered_tx.clone();
                let wake = wake.clone();
                move |url, path, success| {
                    let _ = ordered_tx.send(EngineEvent::DownloadFinished { url, path, success });
                    wake();
                }
            })
            .with_new_window_req_handler({
                let wake = wake.clone();
                let popup_policy = popup_policy.clone();
                let hidden_popups = hidden_popups.clone();
                let background_tx = background_tx.clone();
                let ordered_tx = ordered_tx.clone();
                let repaint = repaint.clone();
                move |new_url, features| {
                    // 새 창은 만들지 않는다. SameView면 poll_events가 같은 웹뷰에서 열고, Block이면 차단 목록에 남긴다.
                    let policy = PopupPolicy::from_u8(popup_policy.load(Ordering::Relaxed));
                    match decide_popup(policy, &new_url) {
                        PopupAction::Block(label) => {
                            let _ = blocked_tx.send(label.clone());
                            let _ = ordered_tx.send(EngineEvent::Blocked(label));
                            wake();
                            NewWindowResponse::Deny
                        }
                        PopupAction::SameView(url) => {
                            let _ = url_tx.send(url);
                            wake();
                            NewWindowResponse::Deny
                        }
                        PopupAction::NewTab(url) => {
                            // 새 창을 직접 만들지 않고 앱이 백그라운드 새 탭으로 연다.
                            let target = if url.trim().is_empty() {
                                "about:blank".to_string()
                            } else {
                                url
                            };
                            let _ = ordered_tx.send(EngineEvent::NewTab(target));
                            wake();
                            NewWindowResponse::Deny
                        }
                        PopupAction::Background(url) => {
                            // 부모와 같은 WebView2 환경(쿠키·프록시 인자)을 쓰는 보이지 않는 자식 웹뷰를 만든다.
                            let target = if url.trim().is_empty() {
                                "about:blank".to_string()
                            } else {
                                url.clone()
                            };
                            let tiny = to_wry_rect(
                                egui::Rect::from_min_size(
                                    egui::pos2(0.0, 0.0),
                                    egui::vec2(1.0, 1.0),
                                ),
                                1.0,
                            );
                            let built = WebViewBuilder::new()
                                .with_environment(features.opener.environment.clone())
                                .with_url(target)
                                .with_visible(false)
                                .with_bounds(tiny)
                                .with_initialization_script(HIDDEN_POPUP_SCRIPT)
                                .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
                                .build_as_child(&hidden_parent);
                            match built {
                                Ok(view) => {
                                    let created = view.webview();
                                    let events = hidden_popups
                                        .borrow_mut()
                                        .add(url, view, Instant::now());
                                    for event in events {
                                        let _ = background_tx.send(event.clone());
                                        let _ = ordered_tx.send(EngineEvent::Background(event));
                                    }
                                    if let Some(ctx) = repaint.get() {
                                        ctx.request_repaint_after(HIDDEN_POPUP_TTL);
                                    }
                                    wake();
                                    NewWindowResponse::Create { webview: created }
                                }
                                Err(e) => {
                                    eprintln!("뒤에서 열 팝업 웹뷰 생성 실패: {e}");
                                    let label = blocked_label(&url);
                                    let _ = blocked_tx.send(label.clone());
                                    let _ = ordered_tx.send(EngineEvent::Blocked(label));
                                    wake();
                                    NewWindowResponse::Deny
                                }
                            }
                        }
                    }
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
            overlay_removals,
            remove_overlays: remove_overlays_flag,
            popup_policy,
            hidden_popups,
            background_tx,
            background_events,
            repaint,
            ordered,
            ordered_tx,
            site_autoplay,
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

    /// 웹뷰를 보이거나 숨긴다. egui 메뉴·팝업·자동완성이 웹뷰에 가려지지 않게 할 때 숨긴다.
    pub fn set_visible(&self, visible: bool) -> Result<(), String> {
        self.webview.set_visible(visible).map_err(|e| e.to_string())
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
    /// 앱 본체는 순서를 보장하는 `poll_engine_events`만 쓰고, 예제 호환을 위해 남긴다.
    #[allow(dead_code)]
    pub fn poll_events(&self) -> Vec<WebEvent> {
        self.expire_hidden_popups();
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
            self.apply_remove_overlays_now();
        }
        events
    }

    /// 발생 순서대로 쌓인 모든 사건을 가져온다. 앱 본체가 이 하나만 부르면 된다.
    /// 이전 채널들(`events`, `ui_events`, `blocked_urls`, `video_status`, `overlay_removals`, `background_events`)에
    /// 남은 사본은 여기서 비워 메모리에 쌓이지 않게 한다. 같은 동작(같은 화면 열기, 숨긴 팝업 만료, 로드 때 정책 재적용)도 함께 한다.
    pub fn poll_engine_events(&self) -> Vec<EngineEvent> {
        self.expire_hidden_popups();
        while let Ok(url) = self.pending_urls.try_recv() {
            if let Err(e) = self.webview.load_url(&url) {
                eprintln!("새 창 요청을 같은 웹뷰에서 여는 데 실패했다: {e}");
            }
        }
        let events: Vec<EngineEvent> = self.ordered.try_iter().collect();
        if events.iter().any(|e| {
            matches!(
                e,
                EngineEvent::Web(WebEvent::LoadStarted | WebEvent::LoadFinished)
            )
        }) {
            self.apply_popup_policy_now();
            self.apply_remove_overlays_now();
            self.apply_site_autoplay_now();
        }
        // 이전 채널에 쌓인 사본은 버린다. 같은 사건이 순서 채널에 이미 들어 있다.
        let _ = self.events.try_iter().count();
        let _ = self.ui_events.try_iter().count();
        let _ = self.blocked_urls.try_iter().count();
        let _ = self.video_status.try_iter().count();
        let _ = self.overlay_removals.try_iter().count();
        let _ = self.background_events.try_iter().count();
        events
    }

    /// 페이지 배율을 바꾼다(1.0이 100%).
    pub fn set_zoom(&self, factor: f64) -> Result<(), String> {
        self.webview.zoom(factor).map_err(|e| e.to_string())
    }

    /// 페이지에서 JS를 실행한다. 찾기 스크립트처럼 결과를 IPC로 따로 받는 스크립트에 쓴다.
    pub fn eval(&self, js: &str) -> Result<(), String> {
        self.webview.evaluate_script(js).map_err(|e| e.to_string())
    }

    /// 사이트별 자동재생 설정을 바꾼다. 0=전역(허용), 1=허용, 2=차단.
    /// 지금 문서와 모든 하위 프레임에 바로 알리고, 다음 페이지 로드 때도 다시 심는다.
    pub fn set_site_autoplay(&self, mode: u8) {
        let mode = if mode <= 2 { mode } else { 0 };
        self.site_autoplay.store(mode, Ordering::Relaxed);
        self.apply_site_autoplay_now();
    }

    /// 지금 사이트 자동재생 설정을 최상위 문서에 알린다. 초기화 스크립트가 하위 프레임 전체에 다시 알린다.
    fn apply_site_autoplay_now(&self) {
        let mode = self.site_autoplay.load(Ordering::Relaxed);
        let js = format!("window.__sniSetSiteAutoplay && window.__sniSetSiteAutoplay({mode})");
        let _ = self.webview.evaluate_script(&js);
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

    /// 지금 가림막·레이어 광고 제거 설정을 최상위 문서에 알린다. 초기화 스크립트가 만든 함수가 하위 프레임 전체에 다시 알린다.
    fn apply_remove_overlays_now(&self) {
        let on = if self.remove_overlays.load(Ordering::Relaxed) {
            1
        } else {
            0
        };
        let js = format!("window.__sniSetRemoveOverlays && window.__sniSetRemoveOverlays({on})");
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

    /// 지금 화면 뒤에서 로드 중인 팝업 웹뷰 수.
    #[allow(dead_code)]
    pub fn hidden_popup_count(&self) -> usize {
        self.hidden_popups.borrow().count()
    }

    /// 수명이 다한 숨긴 팝업 웹뷰를 닫고 닫힘 사건을 보낸다. 남은 팝업이 있으면 다음 만료 시각에 다시 그리게 한다.
    fn expire_hidden_popups(&self) {
        let now = Instant::now();
        let events = self.hidden_popups.borrow_mut().expire(now);
        for event in events {
            let _ = self.background_tx.send(event.clone());
            let _ = self.ordered_tx.send(EngineEvent::Background(event));
        }
        if let Some(ctx) = self.repaint.get() {
            if let Some(wait) = self.hidden_popups.borrow().next_expiry_after(now) {
                ctx.request_repaint_after(wait);
            }
        }
    }

    /// 숨긴 팝업 웹뷰의 열기·닫힘 사건을 모두 가져온다. 사건이 없으면 빈 목록이다.
    /// 수명이 다한 팝업이 있으면 여기서 먼저 닫아 닫힘 사건도 같은 목록에 담는다.
    #[allow(dead_code)]
    pub fn poll_background_popups(&self) -> Vec<BackgroundPopupEvent> {
        self.expire_hidden_popups();
        self.background_events.try_iter().collect()
    }

    /// 모든 프레임의 video 재생 상태 보고를 모두 가져온다. 보고가 없으면 빈 목록이다.
    #[allow(dead_code)]
    pub fn poll_video_status(&self) -> Vec<VideoStatus> {
        self.video_status.try_iter().collect()
    }

    /// 가림막·레이어 광고 제거를 켜거나 끈다. 지금 문서와 모든 하위 프레임의 제거기에 바로 알리고,
    /// 다음 페이지 로드 때도 `apply_remove_overlays_now`가 같은 값을 다시 심는다.
    pub fn set_remove_overlays(&self, on: bool) {
        self.remove_overlays.store(on, Ordering::Relaxed);
        self.apply_remove_overlays_now();
    }

    /// 지운 가림막·레이어 광고 보고를 모두 가져온다. 보고가 없으면 빈 목록이다.
    #[allow(dead_code)]
    pub fn poll_overlay_removals(&self) -> Vec<OverlayRemoval> {
        self.overlay_removals.try_iter().collect()
    }

    /// 쌓인 단축키·포커스·전체 화면 이벤트를 모두 가져온다. 예제 호환을 위해 남긴다.
    #[allow(dead_code)]
    pub fn poll_ui_events(&self) -> Vec<UiEvent> {
        self.ui_events.try_iter().collect()
    }
}

/// 부모 창의 원시 핸들을 복사해 둔 것. 새 창 요청 핸들러 안에서 자식 웹뷰를 만들 때 쓴다.
#[derive(Clone, Copy)]
struct ParentHandle(RawWindowHandle);

impl HasWindowHandle for ParentHandle {
    fn window_handle(&self) -> Result<WindowHandle<'_>, HandleError> {
        // SAFETY: 이 핸들은 BrowserView가 살아 있는 동안 유효한 부모 창에서 복사했고, 자식 웹뷰도 그보다 먼저 닫힌다.
        Ok(unsafe { WindowHandle::borrow_raw(self.0) })
    }
}

/// 숨긴 팝업 한 자리의 기록. 웹뷰 없이 시간 기반 수명만 시험할 수 있게 주소와 시각만 둔다.
#[derive(Debug, Clone, PartialEq)]
struct HiddenPopupSlot {
    id: u64,
    url: String,
    opened_at: Instant,
}

/// 숨긴 팝업의 자리와 수명을 관리하는 순수 구조체. 실제 웹뷰는 HiddenPopups가 따로 들고 있다.
#[derive(Default)]
struct HiddenPopupPlan {
    slots: Vec<HiddenPopupSlot>,
    next_id: u64,
}

impl HiddenPopupPlan {
    /// `now` 기준으로 수명(HIDDEN_POPUP_TTL)이 다한 슬롯을 빼고 돌려준다.
    fn take_expired(&mut self, now: Instant) -> Vec<HiddenPopupSlot> {
        let mut expired = Vec::new();
        let mut keep = Vec::new();
        for slot in self.slots.drain(..) {
            if now.saturating_duration_since(slot.opened_at) >= HIDDEN_POPUP_TTL {
                expired.push(slot);
            } else {
                keep.push(slot);
            }
        }
        self.slots = keep;
        expired
    }

    /// 새 팝업 자리를 잡는다. 만료된 것과 최대 수(HIDDEN_POPUP_MAX)를 넘는 가장 오래된 것을
    /// 먼저 닫을 목록으로 돌려준다. 반환값은 (새 id, 먼저 닫을 슬롯 목록)이고 새 슬롯은 이미 들어 있다.
    fn register(&mut self, url: String, now: Instant) -> (u64, Vec<HiddenPopupSlot>) {
        let mut removed = self.take_expired(now);
        while self.slots.len() >= HIDDEN_POPUP_MAX {
            let Some(oldest) = self
                .slots
                .iter()
                .enumerate()
                .min_by_key(|(_, slot)| (slot.opened_at, slot.id))
                .map(|(i, _)| i)
            else {
                break;
            };
            removed.push(self.slots.remove(oldest));
        }
        self.next_id += 1;
        let id = self.next_id;
        self.slots.push(HiddenPopupSlot {
            id,
            url: url.clone(),
            opened_at: now,
        });
        (id, removed)
    }

    /// 지금 살아 있는 슬롯 수.
    fn len(&self) -> usize {
        self.slots.len()
    }

    /// 가장 먼저 만료되는 슬롯까지 남은 시간. 살아 있는 슬롯이 없으면 None이다.
    fn next_expiry_after(&self, now: Instant) -> Option<Duration> {
        self.slots
            .iter()
            .map(|slot| {
                HIDDEN_POPUP_TTL.saturating_sub(now.saturating_duration_since(slot.opened_at))
            })
            .min()
    }
}

/// 화면에 보이지 않는 팝업 웹뷰와 그 수명 기록.
#[derive(Default)]
struct HiddenPopups {
    plan: HiddenPopupPlan,
    views: Vec<(u64, WebView)>,
}

impl HiddenPopups {
    /// 새 숨긴 웹뷰를 넣는다. 만료되거나 자리를 비워야 하는 오래된 웹뷰는 버리며(WebView가 버려지면 닫힌다),
    /// 일어난 일을 닫힘 먼저, 새 열림 마지막 순서로 돌려준다.
    fn add(&mut self, url: String, view: WebView, now: Instant) -> Vec<BackgroundPopupEvent> {
        let (id, removed) = self.plan.register(url.clone(), now);
        let mut events = Vec::with_capacity(removed.len() + 1);
        for slot in removed {
            self.drop_view(slot.id);
            events.push(BackgroundPopupEvent::Closed {
                host: popup_host(&slot.url),
            });
        }
        self.views.push((id, view));
        events.push(BackgroundPopupEvent::Opened {
            url: blocked_label(&url),
        });
        events
    }

    /// 수명이 다한 숨긴 웹뷰를 닫고 닫힘 사건을 돌려준다.
    fn expire(&mut self, now: Instant) -> Vec<BackgroundPopupEvent> {
        let mut events = Vec::new();
        for slot in self.plan.take_expired(now) {
            self.drop_view(slot.id);
            events.push(BackgroundPopupEvent::Closed {
                host: popup_host(&slot.url),
            });
        }
        events
    }

    /// id에 해당하는 웹뷰를 버린다. 버리면 WebView2 컨트롤러가 닫힌다.
    fn drop_view(&mut self, id: u64) {
        if let Some(pos) = self.views.iter().position(|(view_id, _)| *view_id == id) {
            let (_, view) = self.views.remove(pos);
            drop(view);
        }
    }

    fn count(&self) -> usize {
        self.plan.len()
    }

    fn next_expiry_after(&self, now: Instant) -> Option<Duration> {
        self.plan.next_expiry_after(now)
    }
}

/// 팝업 주소에서 로그에 쓸 호스트만 뽑는다. 빈 주소와 about:blank는 "(빈 주소)", 읽지 못하면 "알 수 없음"이다.
fn popup_host(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank") {
        return "(빈 주소)".to_string();
    }
    let Some((_, rest)) = trimmed.split_once("://") else {
        return "알 수 없음".to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        "알 수 없음".to_string()
    } else {
        host.to_string()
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
        } else if value == PopupPolicy::Tab as u8 {
            PopupPolicy::Tab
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
    /// 화면에 보이지 않는 실제 웹뷰에서 이 주소를 연다.
    Background(String),
    /// 같은 웹뷰에서 이 주소를 연다.
    SameView(String),
    /// 백그라운드 새 탭으로 이 주소를 연다.
    NewTab(String),
}

/// 정책과 요청 주소로 처리 방식을 정한다. 웹뷰 없이 테스트할 수 있게 순수 함수로 둔다.
fn decide_popup(policy: PopupPolicy, url: &str) -> PopupAction {
    match policy {
        PopupPolicy::Block | PopupPolicy::FakeOpen => PopupAction::Block(blocked_label(url)),
        PopupPolicy::Background => PopupAction::Background(url.to_string()),
        PopupPolicy::SameView => PopupAction::SameView(url.to_string()),
        PopupPolicy::Tab => PopupAction::NewTab(url.to_string()),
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

/// 숨긴 팝업 웹뷰에서 모든 미디어 소리를 끄는 초기화 스크립트.
/// 문서 시작부터 play·volumechange를 캡처하고, 새로 추가되는 video/audio에도 muted와 volume=0을 적용한다.
const HIDDEN_POPUP_SCRIPT: &str = r#"
(function () {
  function mute(el) {
    try {
      if (!el) return;
      if (el.muted !== true) el.muted = true;
      if (el.volume !== 0) el.volume = 0;
    } catch (e) {}
  }
  document.addEventListener('play', function (e) { mute(e.target); }, true);
  document.addEventListener('volumechange', function (e) { mute(e.target); }, true);
  function scan(root) {
    try {
      if (!root || !root.querySelectorAll) return;
      if (root.tagName === 'VIDEO' || root.tagName === 'AUDIO') mute(root);
      var list = root.querySelectorAll('video, audio');
      for (var i = 0; i < list.length; i++) mute(list[i]);
    } catch (e) {}
  }
  scan(document);
  try {
    new MutationObserver(function (muts) {
      for (var i = 0; i < muts.length; i++) {
        var added = muts[i].addedNodes;
        for (var j = 0; j < added.length; j++) {
          var n = added[j];
          if (n && n.nodeType === 1) scan(n);
        }
      }
    }).observe(document, { childList: true, subtree: true });
  } catch (e) {}
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { scan(document); });
  }
})();
"#;

/// 페이지 문서에 주입하는 스크립트. Windows의 wry 초기화 스크립트는 최상위 프레임과 모든 하위 프레임에 들어간다.
/// SPA의 주소 변경과 제목 변경, 단축키, 포커스, 전체 화면 전환을 `window.ipc`로 보내고,
/// 모든 프레임에서 window.open을 감싸 FakeOpen 정책이면 가짜 창을 돌려주며(Background 정책은 감싸지 않고
/// 네이티브 새 창 핸들러가 숨긴 웹뷰를 만들어 넘긴다),
/// video 요소의 재생 상태(play/pause/timeupdate 2초 간격)를 `t:'video'` 메시지로 보낸다.
/// `initial_policy`는 스크립트를 만들 때 박히는 기본 정책이다. 앱은 문서가 로드될 때 최상위 프레임의
/// `window.__sniSetPopupPolicy`를 불러 정책을 다시 심고, 그 함수가 모든 프레임에 알린다.
#[cfg(test)]
fn init_script(initial_policy: PopupPolicy) -> String {
    init_script_with(initial_policy, true)
}

/// `init_script`와 같지만 가림막·레이어 광고 제거의 초기 켬·끔 값도 정한다. 기본값은 켜짐이다.
fn init_script_with(initial_policy: PopupPolicy, remove_overlays: bool) -> String {
    r##"
(function () {
  // 최상위 프레임만 주소와 제목을 앱에 보낸다. 하위 프레임(iframe)의 키·포커스·누름·전체 화면·팝업·영상 메시지는
  // 부모 프레임으로 올려 보내고, 최상위 프레임이 window.ipc로 앱에 전한다.
  var isTop = window.top === window;
  var BRIDGE = 'sni-frame';
  // 하위 프레임에서 올라올 수 있는 메시지 종류. 주소와 제목은 최상위 프레임만 보내므로 막는다.
  var RELAYED = ['key', 'focus', 'press', 'fullscreen', 'popup', 'video', 'overlay'];
  // 팝업 정책 값. 0=차단, 1=같은 화면, 2=가짜 열기.
  var POLICY_FAKE = 2;
  var popupPolicy = __SNI_INITIAL_POLICY__;
  // 가림막·레이어 광고 제거 켬·끔. 앱 시작 설정이 박히고, window.__sniSetRemoveOverlays로 바뀐다.
  var removeOverlays = __SNI_INITIAL_REMOVE_OVERLAYS__;
  // 사이트별 자동재생 설정. 0=전역(브라우저 허용), 1=이 사이트에서 허용, 2=이 사이트에서 차단.
  var siteAutoplay = 0;
  // 앱이 켜고 끈 값을 같은 출처 페이지 이동에도 이어 간다. 저장소를 못 쓰면 초기값을 쓴다.
  try {
    var storedOverlays = window.sessionStorage ? window.sessionStorage.getItem('__sniRemoveOverlays') : null;
    if (storedOverlays === '0') removeOverlays = false;
    else if (storedOverlays === '1') removeOverlays = true;
  } catch (e) {}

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

  // 가림막·레이어 광고 제거 설정을 하위 프레임 전체에 알린다. 받은 프레임은 자기 자식들에게 다시 전달한다.
  function forwardOverlays(on) {
    try {
      for (var i = 0; i < window.frames.length; i++) {
        window.frames[i].postMessage({ sni: BRIDGE, msg: { t: 'overlays', on: on } }, '*');
      }
    } catch (e) {}
  }
  function rememberOverlays(on) {
    try {
      if (window.sessionStorage) window.sessionStorage.setItem('__sniRemoveOverlays', on ? '1' : '0');
    } catch (e) {}
  }
  function forwardAutoplay(mode) {
    try {
      for (var i = 0; i < window.frames.length; i++) {
        window.frames[i].postMessage({ sni: BRIDGE, msg: { t: 'autoplay', m: mode } }, '*');
      }
    } catch (e) {}
  }
  function userActivated() {
    try { return !!(navigator.userActivation && navigator.userActivation.hasBeenActive); } catch (e) { return true; }
  }
  // 사이트별 자동재생: 1이면 video/audio 재생을 시도하고, 2이면 사용자 입력이 없을 때 재생을 멈춘다.
  function applyAutoplayPolicy() {
    if (siteAutoplay === 0) return;
    try {
      var media = document.querySelectorAll('video, audio');
      for (var i = 0; i < media.length; i++) {
        var m = media[i];
        if (siteAutoplay === 1) {
          try { var p = m.play(); if (p && p.catch) p.catch(function () {}); } catch (e) {}
        } else if (siteAutoplay === 2 && !userActivated()) {
          try { m.pause(); } catch (e) {}
        }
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
    window.__sniSetRemoveOverlays = function (on) {
      removeOverlays = !!on;
      rememberOverlays(removeOverlays);
      forwardOverlays(removeOverlays);
      if (removeOverlays) scanAllOverlays();
    };
    window.__sniSetSiteAutoplay = function (mode) {
      if (typeof mode !== 'number') return;
      siteAutoplay = (mode === 1 || mode === 2) ? mode : 0;
      forwardAutoplay(siteAutoplay);
      applyAutoplayPolicy();
    };
  } else {
    // 최상위 프레임에 지금 정책과 가림막 제거 설정을 묻는다. 답은 아래 message 리스너가 받는다.
    try {
      window.top.postMessage({ sni: BRIDGE, msg: { t: 'policy-query' } }, '*');
    } catch (e) {}
    try {
      window.top.postMessage({ sni: BRIDGE, msg: { t: 'overlays-query' } }, '*');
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
    if (m.t === 'overlays') {
      removeOverlays = !!m.on;
      rememberOverlays(removeOverlays);
      forwardOverlays(removeOverlays);
      if (removeOverlays) scanAllOverlays();
      return;
    }
    if (m.t === 'overlays-query') {
      if (isTop) {
        try {
          e.source.postMessage({ sni: BRIDGE, msg: { t: 'overlays', on: removeOverlays } }, '*');
        } catch (err) {}
      }
      return;
    }
    if (m.t === 'autoplay') {
      siteAutoplay = (m.m === 1 || m.m === 2) ? m.m : 0;
      forwardAutoplay(siteAutoplay);
      applyAutoplayPolicy();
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

  // video 재생 상태를 앱에 보낸다. timeupdate와 주기 확인은 video마다 2초에 한 번만 보낸다.
  // iframe에서는 초기화 스크립트가 첫 about:blank 문서 시점에 실행되고 실제 문서가 뒤에 오는 경우가 있다.
  // 그래서 문서 객체를 고정하지 않고, 지금 document를 주기적으로 다시 보며 새 문서에 관찰자를 다시 붙인다.
  var watched = typeof WeakSet === 'function' ? new WeakSet() : null;
  var VIDEO_INTERVAL_MS = 2000;
  var VIDEO_SCAN_MS = 500;
  var observedDoc = null;
  var mutationObserver = null;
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
    function report() {
      v.__sniLastReport = Date.now();
      sendVideo(v);
    }
    v.addEventListener('play', report);
    v.addEventListener('playing', report);
    v.addEventListener('pause', report);
    v.addEventListener('ended', report);
    v.addEventListener('timeupdate', function () {
      var now = Date.now();
      if (now - (v.__sniLastReport || 0) >= VIDEO_INTERVAL_MS) report();
    });
    // 사이트별 자동재생 차단(2)이면 사용자 입력 전에 시작된 재생을 바로 멈춘다.
    v.addEventListener('play', function () {
      if (siteAutoplay === 2 && !userActivated()) { try { v.pause(); } catch (e) {} }
    });
    // 이미 재생 중이거나 위치가 0이 아닌 video는 붙이자마자 한 번 보고한다.
    try {
      if (!v.paused || Number(v.currentTime) > 0) report();
    } catch (e) {}
  }
  function scanVideos(root) {
    try {
      if (!root || !root.querySelectorAll) return;
      if (root.tagName === 'VIDEO') watchVideo(root);
      var list = root.querySelectorAll('video');
      for (var i = 0; i < list.length; i++) watchVideo(list[i]);
    } catch (e) {}
  }
  // 지금 document에 관찰자와 이벤트 리스너를 다시 붙이고 video를 훑는다.
  function watchDocument() {
    var doc = document;
    if (doc !== observedDoc) {
      observedDoc = doc;
      if (mutationObserver) {
        try {
          mutationObserver.observe(doc, { childList: true, subtree: true });
        } catch (e) {}
      }
      try {
        doc.addEventListener('DOMContentLoaded', function () { watchDocument(); });
      } catch (e) {}
    }
    scanVideos(doc);
  }
  try {
    mutationObserver = new MutationObserver(function (muts) {
      for (var i = 0; i < muts.length; i++) {
        var added = muts[i].addedNodes;
        for (var j = 0; j < added.length; j++) {
          var n = added[j];
          if (n && n.nodeType === 1) scanVideos(n);
        }
      }
    });
  } catch (e) {}
  watchDocument();
  window.addEventListener('load', function () { watchDocument(); watchOverlaysTick(); });
  window.addEventListener('pageshow', function () { watchDocument(); watchOverlaysTick(); });
  try {
    setInterval(function () {
      watchDocument();
      watchOverlaysTick();
      try {
        var list = document.querySelectorAll ? document.querySelectorAll('video') : [];
        for (var i = 0; i < list.length; i++) {
          watchVideo(list[i]);
          var el = list[i];
          if (!el.paused) {
            var now = Date.now();
            if (now - (el.__sniLastReport || 0) >= VIDEO_INTERVAL_MS) {
              el.__sniLastReport = now;
              sendVideo(el);
            }
          }
        }
      } catch (e) {}
    }, VIDEO_SCAN_MS);
  } catch (e) {}


  // 라운드 9: 투명 전체 화면 클릭 가림막(catcher)과 고정 위치 레이어 광고(layer)를 지운다.
  // DOMContentLoaded, MutationObserver(속성·자식 변화), 캡처 단계 pointerdown 세 곳에서 검사한다.
  var overlayObservedDoc = null;
  var overlayObserver = null;
  // 광고형 id·class 토큰. 단어 경계 단위로만 맞춰 header, download, admin 같은 말이 걸리지 않게 한다.
  var AD_TOKEN = /(^|[^a-z0-9])(ad|ads|advert|banner|popup|promo|msg-im)([^a-z0-9]|$)/i;
  // 강한 광고 토큰: 광고 네트워크 래퍼나 광고 슬롯 이름. video형 레이어 판정은 이 토큰일 때만 쓴다.
  var STRONG_AD_TOKEN = /(^|[^a-z0-9])(msg-im|ad-?slot|ad-?unit|adsbygoogle)([^a-z0-9]|$)/i;
  var CONTENT_TAGS = 'img, video, iframe, svg, canvas';
  var TEXT_INPUTS = 'input:not([type]), input[type="text"], input[type="search"], input[type="email"], input[type="password"], input[type="tel"], input[type="url"], input[type="number"], textarea, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]';

  function frameUrl() {
    try { return String(location.href || ''); } catch (e) { return ''; }
  }
  function reportOverlay(kind) {
    try { send({ t: 'overlay', kind: kind, frame_url: frameUrl() }); } catch (e) {}
  }
  function styleOf(el) {
    try { return window.getComputedStyle(el); } catch (e) { return null; }
  }
  function viewportSize() {
    var doc = document;
    var de = doc && doc.documentElement;
    var vw = window.innerWidth || (de ? de.clientWidth : 0) || 0;
    var vh = window.innerHeight || (de ? de.clientHeight : 0) || 0;
    return { w: vw, h: vh };
  }
  function visibleArea(r, vw, vh) {
    var left = Math.max(0, r.left);
    var top = Math.max(0, r.top);
    var right = Math.min(vw, r.right);
    var bottom = Math.min(vh, r.bottom);
    if (right <= left || bottom <= top) return 0;
    return (right - left) * (bottom - top);
  }
  function isTransparentColor(color) {
    if (!color) return true;
    var c = String(color).replace(/\s+/g, '').toLowerCase();
    if (c === 'transparent') return true;
    if (c.indexOf('/') >= 0) {
      var slash = c.split('/');
      return slash.length > 1 && parseFloat(slash[1]) === 0;
    }
    var m = c.match(/^(rgba|hsla)\(([^)]*)\)$/);
    if (m) {
      var parts = m[2].split(',');
      return parts.length >= 4 && parseFloat(parts[3]) === 0;
    }
    return false;
  }
  function isContentTag(tag) {
    return tag === 'IMG' || tag === 'VIDEO' || tag === 'IFRAME' || tag === 'SVG' || tag === 'CANVAS';
  }
  function hasNoVisibleContent(el) {
    if (isContentTag(el.tagName)) return false;
    if (String(el.textContent || '').replace(/\s+/g, '') !== '') return false;
    try {
      if (el.querySelector(CONTENT_TAGS)) return false;
    } catch (e) { return false; }
    return true;
  }
  // opacity나 visibility 전환이 걸린 요소는 1초 뒤에 다시 판정한다. 타이머는 한 번에 하나만 둔다.
  var overlayRecheckTimer = null;
  function scheduleOverlayRecheck() {
    if (overlayRecheckTimer) return;
    try {
      overlayRecheckTimer = setTimeout(function () { overlayRecheckTimer = null; scanAllOverlays(); }, 1000);
    } catch (e) {}
  }
  function transitionMs(s) {
    var t = String(s || '').trim().toLowerCase();
    if (!t) return 0;
    if (t.slice(-2) === 'ms') return parseFloat(t) || 0;
    if (t.slice(-1) === 's') return (parseFloat(t) || 0) * 1000;
    return 0;
  }
  // opacity 또는 visibility 전환 시간이 걸려 있고 요소를 처음 본 지 1초가 안 됐으면 true다.
  function opacityTransitionPending(el, st) {
    var props = String(st.transitionProperty || '').split(',');
    var durs = String(st.transitionDuration || '').split(',');
    var pending = false;
    for (var i = 0; i < props.length; i++) {
      var p = props[i].replace(/^\s+|\s+$/g, '').toLowerCase();
      var d = durs.length ? transitionMs(durs[Math.min(i, durs.length - 1)]) : 0;
      if (d > 0 && (p === 'opacity' || p === 'visibility' || p === 'all')) { pending = true; break; }
    }
    if (!pending) return false;
    var since = el.__sniOverlaySince || 0;
    var now = Date.now();
    if (!since) {
      try { el.__sniOverlaySince = now; } catch (e) {}
      return true;
    }
    return now - since < 1000;
  }
  function hasBackdropFilter(st) {
    var b = st.backdropFilter || st.webkitBackdropFilter || '';
    b = String(b).replace(/^\s+|\s+$/g, '').toLowerCase();
    return b !== '' && b !== 'none';
  }
  // 가림막 범위: a[href] 요소 자체, 또는 자식 요소가 a[href] 하나뿐인 요소.
  function isAnchorOrSingleAnchorWrapper(el) {
    try {
      if (el.tagName === 'A' && (el.hasAttribute('href') || el.href)) return true;
      var kids = el.children;
      if (!kids || kids.length !== 1) return false;
      var only = kids[0];
      if (!only || only.tagName !== 'A' || !(only.hasAttribute('href') || only.href)) return false;
      return String(el.textContent || '') === String(only.textContent || '');
    } catch (e) { return false; }
  }
  // 가림막: 고정·절대 위치, 뷰포트 90% 이상, z-index 1000 이상, 보이는 내용 없음,
  // 배경 투명(알파 0)이고 backdrop-filter 없음, pointer-events가 none이 아님, a[href] 하나만으로 이루어짐.
  // opacity는 투명 판정에 쓰지 않는다. opacity/visibility 전환이 걸려 있으면 판정을 1초 미룬다.
  function isCatcher(el) {
    try {
      if (!el || el.nodeType !== 1) return false;
      var tag = el.tagName;
      if (!tag || tag === 'HTML' || tag === 'BODY' || tag === 'HEAD') return false;
      var st = styleOf(el);
      if (!st) return false;
      if (st.position !== 'fixed' && st.position !== 'absolute') return false;
      if (st.display === 'none' || st.visibility === 'hidden' || st.visibility === 'collapse') return false;
      if (st.pointerEvents === 'none') return false;
      if (opacityTransitionPending(el, st)) { scheduleOverlayRecheck(); return false; }
      var z = parseInt(st.zIndex, 10);
      if (!(z >= 1000)) return false;
      if (!isTransparentColor(st.backgroundColor) || hasBackdropFilter(st)) return false;
      if (!isAnchorOrSingleAnchorWrapper(el)) return false;
      var size = viewportSize();
      if (size.w <= 0 || size.h <= 0) return false;
      var r = el.getBoundingClientRect();
      if (!(r.width > 0) || !(r.height > 0)) return false;
      if (visibleArea(r, size.w, size.h) < size.w * size.h * 0.9) return false;
      return hasNoVisibleContent(el);
    } catch (e) { return false; }
  }
  function hasAdToken(el) {
    var parts = [];
    try {
      if (el.id) parts.push(String(el.id));
      var cls = el.getAttribute ? el.getAttribute('class') : null;
      if (cls) parts.push(String(cls));
      else if (typeof el.className === 'string' && el.className) parts.push(el.className);
    } catch (e) {}
    if (!parts.length) return false;
    return AD_TOKEN.test(parts.join(' '));
  }
  // 강한 광고 토큰이 요소 자신의 id·class에 있는지 본다.
  function hasStrongAdToken(el) {
    try {
      var cls = el.getAttribute ? el.getAttribute('class') : null;
      return STRONG_AD_TOKEN.test(String(el.id || '') + ' ' + String(cls || ''));
    } catch (e) { return false; }
  }
  function containsBlankFrame(el) {
    try {
      var frames = el.querySelectorAll('iframe');
      for (var i = 0; i < frames.length; i++) {
        var f = frames[i];
        if (f.hasAttribute('srcdoc')) return true;
        var src = f.getAttribute('src');
        if (src === null) return true;
        var s = String(src).replace(/^\s+|\s+$/g, '').toLowerCase();
        if (s === '' || s === 'about:blank') return true;
      }
    } catch (e) {}
    return false;
  }
  function isDialog(el) {
    try {
      var tag = el.tagName ? String(el.tagName).toUpperCase() : '';
      if (tag === 'DIALOG') return true;
      var role = el.getAttribute ? el.getAttribute('role') : null;
      return !!role && String(role).toLowerCase() === 'dialog';
    } catch (e) { return false; }
  }
  // 정상 요소 보호: 플레이어 video, 텍스트 입력, 대화상자(role=dialog)를 품은 고정 요소는 건드리지 않는다.
  function hasProtectedContent(el) {
    try {
      var tag = el.tagName ? String(el.tagName).toUpperCase() : '';
      if (tag === 'VIDEO' || tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || tag === 'DIALOG') return true;
      if (isDialog(el)) return true;
      if (el.matches && el.matches('[contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]')) return true;
      if (el.querySelector('video')) return true;
      if (el.querySelector('dialog, [role]')) {
        var roles = el.querySelectorAll('[role]');
        for (var i = 0; i < roles.length; i++) {
          if (isDialog(roles[i])) return true;
        }
      }
      if (el.querySelector('dialog')) return true;
      if (el.querySelector(TEXT_INPUTS)) return true;
    } catch (e) {}
    return false;
  }
  // iframe 밖의 보이는 글자를 모은다(공백 제외, 20자에서 멈춤).
  function visibleTextOutsideFrames(el) {
    var total = '';
    try {
      var walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, null);
      var node = walker.nextNode();
      while (node) {
        var skip = false;
        var p = node.parentNode;
        while (p && p !== el) {
          var t = p.nodeName;
          if (t === 'IFRAME' || t === 'SCRIPT' || t === 'STYLE' || t === 'NOSCRIPT') { skip = true; break; }
          p = p.parentNode;
        }
        if (!skip) {
          total += String(node.nodeValue || '').replace(/\s+/g, '');
          if (total.length >= 20) return total;
        }
        node = walker.nextNode();
      }
    } catch (e) {}
    return total;
  }
  // 레이어 광고의 미디어 광고물: 자기 자신이나 자식에 video, img, canvas, iframe이 있는지 본다.
  function hasMediaAdChild(el) {
    try {
      var t = String(el.tagName || '').toUpperCase();
      if (t === 'VIDEO' || t === 'IMG' || t === 'CANVAS' || t === 'IFRAME') return true;
      return !!el.querySelector('video, img, canvas, iframe');
    } catch (e) { return false; }
  }
  // (B) 제외 대상: input·textarea·대화상자(dialog, role=dialog)·텍스트 편집 영역을 품은 요소.
  function hasInputOrDialog(el) {
    try {
      var t = String(el.tagName || '').toUpperCase();
      if (t === 'INPUT' || t === 'TEXTAREA' || t === 'DIALOG') return true;
      if (isDialog(el)) return true;
      if (el.matches && el.matches('[contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]')) return true;
      if (el.querySelector('input, textarea, dialog')) return true;
      if (el.querySelector('[contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]')) return true;
      var roles = el.querySelectorAll('[role]');
      for (var i = 0; i < roles.length; i++) {
        if (isDialog(roles[i])) return true;
      }
    } catch (e) {}
    return false;
  }
  // (A) 기존 레이어: srcdoc 또는 about:blank(또는 src 없음) iframe을 품고,
  // 광고형 id·class 토큰이 맞거나 iframe 밖 보이는 텍스트가 20자 미만일 때 지운다. 플레이어 video·입력·대화상자가 있으면 남긴다.
  function isBlankFrameLayer(el) {
    if (!containsBlankFrame(el)) return false;
    if (!(hasAdToken(el) || visibleTextOutsideFrames(el).length < 20)) return false;
    return !hasProtectedContent(el);
  }
  // (B) video형 레이어: 강한 광고 토큰(msg-im, ad-slot, ad-unit, adsbygoogle)이 맞고, 미디어 광고물(video·img·canvas·iframe)을 품고,
  // 보이는 텍스트가 20자 미만이며, input·textarea·대화상자(role=dialog)가 없을 때 지운다.
  // 강한 토큰이 없는 고정 미니 플레이어(ad·banner·promo 같은 약한 토큰 포함)는 여기서 걸리지 않는다.
  function isMediaTokenLayer(el) {
    if (!hasStrongAdToken(el)) return false;
    if (!hasMediaAdChild(el)) return false;
    if (!(visibleTextOutsideFrames(el).length < 20)) return false;
    return !hasInputOrDialog(el);
  }
  // 레이어 광고: 고정 위치, 뷰포트 면적의 60% 미만, 그리고 (A) 기존 조건 또는 (B) video형 조건에 맞을 때 지운다.
  // 글자와 버튼이 있는 고정 띠(쿠키 배너, 팝업 메뉴, 안내 띠), 토큰 없는 고정 미니 플레이어, 글자가 긴 프로모 배너는 남긴다.
  function isLayer(el) {
    try {
      if (!el || el.nodeType !== 1) return false;
      var tag = el.tagName;
      if (!tag || tag === 'HTML' || tag === 'BODY' || tag === 'HEAD') return false;
      var st = styleOf(el);
      if (!st) return false;
      if (st.position !== 'fixed') return false;
      if (st.display === 'none' || st.visibility === 'hidden' || st.visibility === 'collapse') return false;
      var r = el.getBoundingClientRect();
      if (!(r.width > 0) || !(r.height > 0)) return false;
      var size = viewportSize();
      if (size.w <= 0 || size.h <= 0) return false;
      if (!(visibleArea(r, size.w, size.h) < size.w * size.h * 0.6)) return false;
      return isBlankFrameLayer(el) || isMediaTokenLayer(el);
    } catch (e) { return false; }
  }
  function removeCatcher(el) {
    try {
      el.style.setProperty('pointer-events', 'none', 'important');
      el.style.setProperty('display', 'none', 'important');
      if (el.parentNode) el.parentNode.removeChild(el);
      reportOverlay('catcher');
      return true;
    } catch (e) { return false; }
  }
  // 레이어 광고는 display:none!important로 숨긴 뒤 DOM에서도 지운다.
  function hideLayer(el) {
    try {
      el.style.setProperty('display', 'none', 'important');
      if (el.parentNode) el.parentNode.removeChild(el);
      reportOverlay('layer');
      return true;
    } catch (e) { return false; }
  }
  function handleOverlayElement(el) {
    if (!removeOverlays || !el || el.nodeType !== 1) return null;
    if (isCatcher(el)) {
      removeCatcher(el);
      return 'catcher';
    }
    if (isLayer(el)) {
      hideLayer(el);
      return 'layer';
    }
    return null;
  }
  function scanOverlaySubtree(root) {
    if (!removeOverlays || !root || root.nodeType !== 1) return;
    handleOverlayElement(root);
    try {
      var list = root.querySelectorAll('*');
      for (var i = 0; i < list.length; i++) handleOverlayElement(list[i]);
    } catch (e) {}
  }
  function checkOverlayAncestors(node) {
    var el = node && node.nodeType === 1 ? node : (node ? node.parentNode : null);
    var depth = 0;
    while (el && el.nodeType === 1 && depth < 12) {
      var parent = el.parentNode;
      var tag = el.tagName;
      if (!tag || tag === 'HTML' || tag === 'BODY' || tag === 'HEAD') break;
      handleOverlayElement(el);
      el = parent;
      depth++;
    }
  }
  function scanAllOverlays() {
    if (!removeOverlays) return;
    try {
      var root = document.body || document.documentElement;
      if (!root || root.nodeType !== 1) return;
      handleOverlayElement(root);
      var list = root.querySelectorAll('*');
      for (var i = 0; i < list.length; i++) handleOverlayElement(list[i]);
    } catch (e) {}
  }
  function onOverlayMutations(muts) {
    if (!removeOverlays) return;
    for (var i = 0; i < muts.length; i++) {
      var m = muts[i];
      if (!m) continue;
      if (m.type === 'attributes') {
        checkOverlayAncestors(m.target);
      } else if (m.type === 'childList') {
        var added = m.addedNodes;
        for (var j = 0; j < added.length; j++) {
          var n = added[j];
          if (n && n.nodeType === 1) {
            scanOverlaySubtree(n);
            checkOverlayAncestors(n.parentNode);
          }
        }
        if (added && added.length) checkOverlayAncestors(m.target);
      }
    }
  }
  function watchOverlayDocument() {
    var doc = document;
    if (doc !== overlayObservedDoc) {
      overlayObservedDoc = doc;
      if (overlayObserver) {
        try {
          overlayObserver.observe(doc, { childList: true, subtree: true, attributes: true });
        } catch (e) {}
      }
      try {
        doc.addEventListener('DOMContentLoaded', function () {
          if (doc === document) {
            watchOverlayDocument();
            scanAllOverlays();
          }
        });
      } catch (e) {}
    }
  }
  // iframe 첫 문서가 about:blank일 때 실행돼도 새 문서에 관찰자를 다시 붙이고 검사한다.
  function watchOverlaysTick() {
    if (!removeOverlays) return;
    var before = overlayObservedDoc;
    watchOverlayDocument();
    if (overlayObservedDoc !== before) scanAllOverlays();
  }
  // 가림막 제거는 관찰자(MutationObserver)와 DOM 준비 시점의 선제 검사만으로 한다.
  // pointerdown에서 이벤트를 가로채거나 합성 click을 다시 보내지 않는다.
  try {
    overlayObserver = new MutationObserver(onOverlayMutations);
  } catch (e) {}
  watchOverlayDocument();
  if (document.readyState !== 'loading') scanAllOverlays();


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
  var SHORTCUTS = ['Ctrl+l', 'F6', 'Alt+ArrowLeft', 'Alt+ArrowRight', 'F5', 'Ctrl+r', 'Escape', 'Ctrl+d', 'Ctrl+f', 'Ctrl+=', 'Ctrl+-', 'Ctrl+0', 'Ctrl+t', 'Ctrl+w', 'Ctrl+Tab', 'Ctrl+Shift+Tab', 'Ctrl+Shift+t', 'Ctrl+1', 'Ctrl+2', 'Ctrl+3', 'Ctrl+4', 'Ctrl+5', 'Ctrl+6', 'Ctrl+7', 'Ctrl+8', 'Ctrl+9'];
  window.addEventListener('keydown', function (e) {
    var key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
    var combo = (e.ctrlKey ? 'Ctrl+' : '') + (e.altKey ? 'Alt+' : '') + (e.shiftKey ? 'Shift+' : '') + key;
    // 확대·축소는 Shift가 섞인 '+'나 숫자패드 키도 같은 단축키로 본다.
    if (e.ctrlKey && !e.altKey) {
      if (e.code === 'NumpadAdd' || key === '=' || key === '+') combo = 'Ctrl+=';
      else if (e.code === 'NumpadSubtract' || key === '-') combo = 'Ctrl+-';
      else if (e.code === 'Numpad0' || key === '0') combo = 'Ctrl+0';
    }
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
    .replace(
        "__SNI_INITIAL_REMOVE_OVERLAYS__",
        if remove_overlays { "true" } else { "false" },
    )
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

/// 초기화 스크립트가 보낸 가림막·레이어 광고 제거 보고(`{t:'overlay', kind:..., frame_url:...}`)를 OverlayRemoval로 바꾼다.
/// kind가 "catcher" 또는 "layer"가 아니거나 항목이 빠지면 None이다.
fn parse_overlay_message(body: &str) -> Option<OverlayRemoval> {
    let fields = parse_flat_object(body)?;
    if field(&fields, "t")? != "overlay" {
        return None;
    }
    let kind = field(&fields, "kind")?;
    if kind != "catcher" && kind != "layer" {
        return None;
    }
    Some(OverlayRemoval {
        frame_url: field(&fields, "frame_url")?,
        kind,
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
        "Ctrl+=" | "Ctrl++" => Some(Shortcut::ZoomIn),
        "Ctrl+-" => Some(Shortcut::ZoomOut),
        "Ctrl+0" => Some(Shortcut::ZoomReset),
        "Ctrl+d" => Some(Shortcut::ToggleBookmark),
        "Ctrl+f" => Some(Shortcut::Find),
        "Ctrl+t" => Some(Shortcut::NewTab),
        "Ctrl+w" => Some(Shortcut::CloseTab),
        "Ctrl+Tab" => Some(Shortcut::NextTab),
        "Ctrl+Shift+Tab" => Some(Shortcut::PrevTab),
        "Ctrl+Shift+t" => Some(Shortcut::ReopenTab),
        "Ctrl+1" => Some(Shortcut::SelectTab(1)),
        "Ctrl+2" => Some(Shortcut::SelectTab(2)),
        "Ctrl+3" => Some(Shortcut::SelectTab(3)),
        "Ctrl+4" => Some(Shortcut::SelectTab(4)),
        "Ctrl+5" => Some(Shortcut::SelectTab(5)),
        "Ctrl+6" => Some(Shortcut::SelectTab(6)),
        "Ctrl+7" => Some(Shortcut::SelectTab(7)),
        "Ctrl+8" => Some(Shortcut::SelectTab(8)),
        "Ctrl+9" => Some(Shortcut::SelectTab(9)),
        _ => None,
    }
}

/// 찾기 스크립트가 보낸 JSON(`{"type":"find","query":..,"found":bool,"count":n}`)을 (질의, 찾았는지, 일치 수)로 푼다.
/// 형식이 맞지 않거나 count가 999를 넘으면 None이다.
fn parse_find_message(body: &str) -> Option<(String, bool, u32)> {
    if !body.contains("\"type\":\"find\"") && !body.contains("\"type\": \"find\"") {
        // 키 순서가 달라도 type이 find인지 확인한다.
        let t = parse_flat_object(body);
        let is_find = t.as_ref().is_some_and(|f| field(f, "type").as_deref() == Some("find"));
        if !is_find {
            return None;
        }
    }
    let query = json_value_after(body, "\"query\"")?;
    let query = {
        let mut chars = query.chars().peekable();
        parse_json_string(&mut chars)?
    };
    let found_raw = json_raw_after(body, "\"found\"")?;
    let found = if found_raw.starts_with("true") {
        true
    } else if found_raw.starts_with("false") {
        false
    } else {
        return None;
    };
    let count_raw = json_raw_after(body, "\"count\"")?;
    let digits: String = count_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let count: u32 = digits.parse().ok()?;
    if count > 999 {
        return None;
    }
    // 뒤에 소수부가 붙은 숫자(예: 3.5)는 거부한다.
    let rest = &count_raw[digits.len()..];
    if rest.starts_with('.') || rest.starts_with('e') || rest.starts_with('E') {
        return None;
    }
    Some((query, found, count))
}

/// 파비콘 스크립트가 보낸 JSON(`{"type":"favicon","href":...}`)인지 본다.
/// 주소 검증과 해석은 앱의 favicon 모듈이 한다.
fn is_favicon_report(body: &str) -> bool {
    parse_flat_object(body)
        .and_then(|f| field(&f, "type"))
        .is_some_and(|t| t == "favicon")
}

/// JSON 텍스트에서 `"key"` 뒤의 값을 찾아 그 위치부터의 나머지를 돌려준다.
fn json_value_after<'a>(text: &'a str, quoted_key: &str) -> Option<&'a str> {
    let (_, after) = text.split_once(quoted_key)?;
    let after = after.trim_start();
    let after = after.strip_prefix(':')?.trim_start();
    Some(after)
}

/// 공백을 건너뛴 값의 나머지.
fn json_raw_after<'a>(text: &'a str, quoted_key: &str) -> Option<&'a str> {
    json_value_after(text, quoted_key).map(|s| s.trim_start())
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
    // 진단용: SNI_REMOTE_DEBUG_PORT 가 있으면 개발자 도구 원격 디버깅 포트를 연다.
    if let Some(port) = std::env::var("SNI_REMOTE_DEBUG_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
    {
        args.push_str(&format!(" --remote-debugging-port={port}"));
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
            "RELAYED = ['key', 'focus', 'press', 'fullscreen', 'popup', 'video', 'overlay']",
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
        assert_eq!(
            PopupPolicy::from_u8(PopupPolicy::Background as u8),
            PopupPolicy::Background
        );
        // 모르는 값은 안전한 쪽인 Block이다.
        assert_eq!(PopupPolicy::from_u8(7), PopupPolicy::Block);
    }

    #[test]
    fn background_policy_opens_the_address_in_a_hidden_webview() {
        assert_eq!(
            decide_popup(PopupPolicy::Background, "https://example.com/ad"),
            PopupAction::Background("https://example.com/ad".to_string())
        );
    }

    #[test]
    fn hidden_popup_plan_expires_after_the_ttl() {
        let t0 = Instant::now();
        let mut plan = HiddenPopupPlan::default();
        let (id, removed) = plan.register("https://a/".to_string(), t0);
        assert_eq!(id, 1);
        assert!(removed.is_empty());
        assert_eq!(plan.len(), 1);
        // 아직 수명이 남았으면 그대로 둔다.
        assert!(plan
            .take_expired(t0 + Duration::from_secs(HIDDEN_POPUP_TTL_SECS - 1))
            .is_empty());
        assert_eq!(plan.len(), 1);
        // 정확히 수명이 다하면 닫을 목록으로 나온다.
        let expired = plan.take_expired(t0 + HIDDEN_POPUP_TTL);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, 1);
        assert_eq!(expired[0].url, "https://a/");
        assert_eq!(plan.len(), 0);
        assert!(plan.next_expiry_after(t0 + HIDDEN_POPUP_TTL).is_none());
    }

    #[test]
    fn hidden_popup_plan_keeps_at_most_two_and_evicts_the_oldest() {
        let t0 = Instant::now();
        let mut plan = HiddenPopupPlan::default();
        let (_, removed) = plan.register("https://one/".to_string(), t0);
        assert!(removed.is_empty());
        let (_, removed) = plan.register("https://two/".to_string(), t0 + Duration::from_secs(1));
        assert!(removed.is_empty());
        let (id3, removed) = plan.register("https://three/".to_string(), t0 + Duration::from_secs(2));
        assert_eq!(id3, 3);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].url, "https://one/");
        assert_eq!(plan.len(), 2);
        // 남은 것은 two와 three다.
        let expired = plan.take_expired(t0 + Duration::from_secs(17));
        let urls: Vec<&str> = expired.iter().map(|slot| slot.url.as_str()).collect();
        assert_eq!(urls, vec!["https://two/", "https://three/"]);
        assert_eq!(plan.len(), 0);
    }

    #[test]
    fn hidden_popup_plan_register_drops_expired_slots_first() {
        let t0 = Instant::now();
        let mut plan = HiddenPopupPlan::default();
        plan.register("https://one/".to_string(), t0);
        plan.register("https://two/".to_string(), t0 + Duration::from_secs(1));
        // 둘 다 수명이 다한 시각에 새 팝업을 넣으면 둘 다 먼저 닫을 목록으로 나온다.
        let (id3, removed) = plan.register("https://three/".to_string(), t0 + Duration::from_secs(16));
        assert_eq!(id3, 3);
        let urls: Vec<&str> = removed.iter().map(|slot| slot.url.as_str()).collect();
        assert_eq!(urls, vec!["https://one/", "https://two/"]);
        assert_eq!(plan.len(), 1);
    }

    #[test]
    fn hidden_popup_plan_reports_time_until_next_expiry() {
        let t0 = Instant::now();
        let mut plan = HiddenPopupPlan::default();
        assert!(plan.next_expiry_after(t0).is_none());
        plan.register("https://a/".to_string(), t0);
        assert_eq!(
            plan.next_expiry_after(t0 + Duration::from_secs(5)),
            Some(HIDDEN_POPUP_TTL - Duration::from_secs(5))
        );
        // 수명이 지난 시각에는 남은 시간이 0이다.
        assert_eq!(
            plan.next_expiry_after(t0 + Duration::from_secs(20)),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn popup_host_extracts_host_only() {
        assert_eq!(popup_host("https://example.com/ad"), "example.com");
        assert_eq!(
            popup_host("http://user:pw@example.com:8080/x?y=1#z"),
            "example.com"
        );
        assert_eq!(popup_host("http://[::1]:8000/"), "::1");
        assert_eq!(popup_host(""), "(빈 주소)");
        assert_eq!(popup_host("about:blank"), "(빈 주소)");
        assert_eq!(popup_host("javascript:void(0)"), "알 수 없음");
        assert_eq!(popup_host("https:///path"), "알 수 없음");
    }

    #[test]
    fn hidden_popup_script_mutes_media() {
        for needle in [
            "el.muted = true",
            "el.volume = 0",
            "addEventListener('play'",
            "addEventListener('volumechange'",
            "MutationObserver",
            "DOMContentLoaded",
            "querySelectorAll('video, audio')",
        ] {
            assert!(
                HIDDEN_POPUP_SCRIPT.contains(needle),
                "숨긴 팝업 스크립트에 {needle}가 없다"
            );
        }
    }

    #[test]
    fn init_script_watches_videos_across_document_replacement() {
        let script = init_script(PopupPolicy::Background);
        for needle in [
            // iframe 첫 문서가 about:blank일 때 실행돼도 실제 문서로 바뀌면 다시 붙도록 문서를 주기적으로 확인한다.
            "var observedDoc = null;",
            "function watchDocument()",
            "doc !== observedDoc",
            "mutationObserver.observe(doc, { childList: true, subtree: true })",
            "setInterval(function ()",
            "VIDEO_SCAN_MS = 500",
            "window.addEventListener('load'",
            "window.addEventListener('pageshow'",
            // 늦게 추가된 요소와 이미 재생 중인 요소, 재생·종료 사건도 보고한다.
            "addEventListener('playing', report)",
            "addEventListener('ended', report)",
            "if (!v.paused || Number(v.currentTime) > 0) report()",
            "now - (v.__sniLastReport || 0) >= VIDEO_INTERVAL_MS",
        ] {
            assert!(script.contains(needle), "스크립트에 {needle}가 없다");
        }
        assert!(!script.contains("__sniDbg"));
    }

    #[test]
    fn init_script_embeds_background_policy_without_blocking_native_open() {
        let script = init_script(PopupPolicy::Background);
        assert!(script.contains("var popupPolicy = 3;"));
        assert!(!script.contains("__SNI_INITIAL_POLICY__"));
        // 정책과 무관하게 래퍼는 남아 있고, 가짜 창은 POLICY_FAKE(2)일 때만 돌려준다.
        assert!(script.contains("window.open = function"));
        assert!(script.contains("var POLICY_FAKE = 2;"));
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
    fn init_script_removes_catchers_and_layer_ads() {
        let script = init_script(PopupPolicy::Block);
        for needle in [
            // 검사 지점: DOMContentLoaded, MutationObserver(자식·속성), 문서 재확인
            "DOMContentLoaded",
            "observe(doc, { childList: true, subtree: true, attributes: true })",
            "watchOverlaysTick()",
            "scanAllOverlays()",
            // catcher 판정 조건: 알파 0 배경, backdrop-filter 없음, a[href] 하나만 덮는 전체 화면 가림막
            "function isCatcher(el)",
            "st.position !== 'fixed' && st.position !== 'absolute'",
            "parseInt(st.zIndex, 10)",
            "z >= 1000",
            "st.pointerEvents === 'none'",
            "isTransparentColor(st.backgroundColor)",
            "hasBackdropFilter(st)",
            "isAnchorOrSingleAnchorWrapper(el)",
            "opacityTransitionPending(el, st)",
            "scheduleOverlayRecheck()",
            "size.w * size.h * 0.9",
            "hasNoVisibleContent(el)",
            "var CONTENT_TAGS = 'img, video, iframe, svg, canvas'",
            // layer 판정 조건과 오탐 방지: blank frame + (광고 토큰 또는 iframe 밖 글자 20자 미만)
            "function isLayer(el)",
            "st.position !== 'fixed'",
            "size.w * size.h * 0.6",
            "if (!containsBlankFrame(el)) return false;",
            "hasAdToken(el) || visibleTextOutsideFrames(el).length < 20",
            "function visibleTextOutsideFrames(el)",
            "f.hasAttribute('srcdoc')",
            "s === 'about:blank'",
            "ad|ads|advert|banner|popup|promo|msg-im",
            "hasProtectedContent(el)",
            "el.querySelector('video')",
            "TEXT_INPUTS",
            "isDialog(el)",
            "role=dialog",
            // 처리와 보고, 켜고 끄기
            "setProperty('display', 'none', 'important')",
            "setProperty('pointer-events', 'none', 'important')",
            "t: 'overlay'",
            "kind: kind",
            "frame_url: frameUrl()",
            "window.__sniSetRemoveOverlays",
            "t: 'overlays-query'",
            "sessionStorage.getItem('__sniRemoveOverlays')",
            "rememberOverlays(removeOverlays)",
            "var removeOverlays = true;",
        ] {
            assert!(script.contains(needle), "스크립트에 {needle}가 없다");
        }
        // 가림막은 관찰자와 선제 검사로만 지운다. pointerdown 가로채기와 합성 click 재전송은 없다.
        assert!(!script.contains("onOverlayPointerDown"));
        assert!(!script.contains("dispatchEvent(new MouseEvent('click'"));
        assert!(!script.contains("stopImmediatePropagation()"));
        assert!(!script.contains("__SNI_INITIAL_REMOVE_OVERLAYS__"));
        // 오타 방지: role=dialog는 주석에만 있고 실제 코드는 속성 선택자로 본다.
        assert!(script.contains("getAttribute('role')"));
    }

    #[test]
    fn init_script_embeds_initial_remove_overlays_flag() {
        assert!(init_script_with(PopupPolicy::Background, true).contains("var removeOverlays = true;"));
        let off = init_script_with(PopupPolicy::Background, false);
        assert!(off.contains("var removeOverlays = false;"));
        assert!(!off.contains("__SNI_INITIAL_REMOVE_OVERLAYS__"));
        // 기본 생성 경로는 켜짐이다.
        assert!(init_script(PopupPolicy::Block).contains("var removeOverlays = true;"));
    }

    #[test]
    fn parse_overlay_removal_messages() {
        assert_eq!(
            parse_overlay_message(
                r#"{"t":"overlay","kind":"catcher","frame_url":"https://a.example/watch"}"#
            ),
            Some(OverlayRemoval {
                frame_url: "https://a.example/watch".to_string(),
                kind: "catcher".to_string(),
            })
        );
        assert_eq!(
            parse_overlay_message(
                r#"{"t":"overlay","kind":"layer","frame_url":"http://127.0.0.1:8000/"}"#
            ),
            Some(OverlayRemoval {
                frame_url: "http://127.0.0.1:8000/".to_string(),
                kind: "layer".to_string(),
            })
        );
        // 모르는 kind, 빠진 항목, 다른 메시지는 버린다.
        assert_eq!(
            parse_overlay_message(r#"{"t":"overlay","kind":"other","frame_url":"https://a/"}"#),
            None
        );
        assert_eq!(
            parse_overlay_message(r#"{"t":"overlay","kind":"layer"}"#),
            None
        );
        assert_eq!(
            parse_overlay_message(r#"{"t":"overlay","frame_url":"https://a/"}"#),
            None
        );
        assert_eq!(
            parse_overlay_message(r#"{"t":"video","frame_url":"https://a/","current_time":"1","paused":"0"}"#),
            None
        );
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
    fn tab_policy_round_trips_and_opens_a_new_tab() {
        assert_eq!(PopupPolicy::from_u8(PopupPolicy::Tab as u8), PopupPolicy::Tab);
        assert_eq!(
            decide_popup(PopupPolicy::Tab, "https://example.com/ad"),
            PopupAction::NewTab("https://example.com/ad".to_string())
        );
        // 빈 주소 팝업도 새 탭 요청으로 남겨 앱이 about:blank 탭을 연다.
        assert_eq!(
            decide_popup(PopupPolicy::Tab, ""),
            PopupAction::NewTab(String::new())
        );
    }

    #[test]
    fn parse_tab_shortcut_messages() {
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Ctrl+t"}"#),
            Some(UiEvent::Shortcut(Shortcut::NewTab))
        );
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Ctrl+w"}"#),
            Some(UiEvent::Shortcut(Shortcut::CloseTab))
        );
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Ctrl+Tab"}"#),
            Some(UiEvent::Shortcut(Shortcut::NextTab))
        );
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Ctrl+Shift+Tab"}"#),
            Some(UiEvent::Shortcut(Shortcut::PrevTab))
        );
        assert_eq!(
            parse_ui_message(r#"{"t":"key","k":"Ctrl+Shift+t"}"#),
            Some(UiEvent::Shortcut(Shortcut::ReopenTab))
        );
        for n in 1..=9u8 {
            let body = format!(r#"{{"t":"key","k":"Ctrl+{n}"}}"#);
            assert_eq!(
                parse_ui_message(&body),
                Some(UiEvent::Shortcut(Shortcut::SelectTab(n)))
            );
        }
        assert_eq!(parse_ui_message(r#"{"t":"key","k":"Ctrl+0"}"#), Some(UiEvent::Shortcut(Shortcut::ZoomReset)));
    }

    #[test]
    fn init_script_lists_tab_shortcuts() {
        let script = init_script(PopupPolicy::Background);
        for needle in [
            "'Ctrl+t'",
            "'Ctrl+w'",
            "'Ctrl+Tab'",
            "'Ctrl+Shift+Tab'",
            "'Ctrl+Shift+t'",
            "'Ctrl+9'",
        ] {
            assert!(script.contains(needle), "스크립트에 {needle}가 없다");
        }
        assert!(init_script(PopupPolicy::Tab).contains("var popupPolicy = 4;"));
    }

    #[test]
    fn download_target_rejects_path_without_file_name() {
        assert_eq!(
            download_target(Path::new("dl"), Path::new("C:/"), |_| false),
            None
        );
    }
}
