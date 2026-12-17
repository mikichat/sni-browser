// WebView2 자식 웹뷰를 eframe 창 안에 붙이고 탐색과 이벤트를 감싸는 래퍼
//
// crate의 다른 모듈에 의존하지 않는다. examples에서 #[path]로 직접 불러 쓴다.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, OnceLock};

use eframe::egui;
use wry::dpi::{PhysicalPosition, PhysicalSize};
use wry::raw_window_handle::HasWindowHandle;
use wry::Rect as WryRect;
use wry::{
    NewWindowResponse, PageLoadEvent, WebContext, WebView, WebViewBuilder,
    WebViewBuilderExtWindows,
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

/// eframe 창 안에 붙인 WebView2 자식 웹뷰 한 개
pub struct BrowserView {
    // 필드는 선언 순서대로 버려지므로 웹뷰가 먼저 닫히고 WebContext가 나중에 닫힌다.
    webview: WebView,
    _web_context: WebContext,
    events: Receiver<WebEvent>,
    // target=_blank 요청으로 받은 주소. 같은 웹뷰에서 열도록 poll_events가 실행한다.
    pending_urls: Receiver<String>,
    // 이벤트가 오면 다시 그리도록 등록하는 egui Context. set_repaint_context로 넣는다.
    repaint: Arc<OnceLock<egui::Context>>,
}

impl BrowserView {
    /// `parent` 창 안에 웹뷰를 만들고 `url`을 연다.
    /// `proxy_port`가 있으면 127.0.0.1의 그 HTTP 프록시로 연결한다.
    /// `rect`는 egui 논리 좌표이고, `pixels_per_point`로 물리 픽셀로 바꾼다.
    pub fn new(
        parent: &impl HasWindowHandle,
        url: &str,
        proxy_port: Option<u16>,
        rect: egui::Rect,
        pixels_per_point: f32,
    ) -> Result<Self, String> {
        let mut web_context = WebContext::new(Some(user_data_dir()?));
        let (event_tx, events) = channel::<WebEvent>();
        let (url_tx, pending_urls) = channel::<String>();
        let repaint: Arc<OnceLock<egui::Context>> = Arc::new(OnceLock::new());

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
            move |event: WebEvent| {
                // 수신 측이 이미 사라졌다면 이벤트를 버린다.
                let _ = event_tx.send(event);
                wake();
            }
        };

        let webview = WebViewBuilder::new_with_web_context(&mut web_context)
            .with_url(url)
            .with_bounds(to_wry_rect(rect, pixels_per_point))
            .with_additional_browser_args(browser_args(proxy_port))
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
            .with_new_window_req_handler({
                let wake = wake.clone();
                move |new_url, _features| {
                    // 새 창은 만들지 않고 같은 웹뷰에서 연다. 실제 탐색은 poll_events가 한다.
                    let _ = url_tx.send(new_url);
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
            pending_urls,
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

    /// 웹뷰를 egui 논리 좌표 `rect` 위치에 맞춘다. 매 프레임 호출한다.
    pub fn set_rect(&self, rect: egui::Rect, pixels_per_point: f32) -> Result<(), String> {
        self.webview
            .set_bounds(to_wry_rect(rect, pixels_per_point))
            .map_err(|e| e.to_string())
    }

    /// 웹뷰를 보이거나 숨긴다.
    pub fn set_visible(&self, visible: bool) -> Result<(), String> {
        self.webview.set_visible(visible).map_err(|e| e.to_string())
    }

    /// `js`를 페이지에서 실행하고 결과를 JSON 문자열로 `callback`에 넘긴다.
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
    pub fn poll_events(&self) -> Vec<WebEvent> {
        while let Ok(url) = self.pending_urls.try_recv() {
            if let Err(e) = self.webview.load_url(&url) {
                eprintln!("새 창 요청을 같은 웹뷰에서 여는 데 실패했다: {e}");
            }
        }
        self.events.try_iter().collect()
    }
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
fn browser_args(proxy_port: Option<u16>) -> String {
    let mut args = String::from(
        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --disable-quic",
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
        assert!(!without.contains("--proxy-server"));

        let with = browser_args(Some(9001));
        assert!(with.contains("--proxy-server=http://127.0.0.1:9001"));
        assert!(with.contains("--disable-quic"));
    }
}
