#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Simple browser with built-in SNI splitting and encrypted DNS.
//!
//! Modelled on the behaviour of the original engine (see MECHANICS.md).
//! Instead of diverting packets with the WinDivert driver, this browser splits
//! its own TLS handshake and resolves names over HTTPS.
//!
//! 본문은 WebView2 자식 웹뷰가 맡고, 웹뷰는 앱 안의 로컬 프록시(`proxy.rs`)만 쓴다.
//! 진단용 텍스트 경로(`fetch`)와 `--selftest`는 그대로 남아 있다.

mod bookmarks;
mod dns;
mod doh;
mod downloads;
mod favicon;
mod hello;
mod history;
mod html;
mod logfile;
#[allow(dead_code)] // 예제·진단·테스트에서만 쓰는 API가 있다
mod netstack;
mod omnibox;
#[allow(dead_code)] // 예제·진단·테스트에서만 쓰는 API가 있다
mod ovpn;
mod page_tools;
mod proxy;
mod session;
mod site_settings;
mod site_route;
mod strategy;
mod tabs;
mod tabstrip;
mod theme;
mod tls;
mod update;
mod vpn;
#[allow(dead_code)] // 예제·진단·테스트에서만 쓰는 API가 있다
mod vpngate;
#[allow(dead_code)] // 예제·진단·테스트에서만 쓰는 API가 있다
mod vpn_api;
mod webview;
mod widgets;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use rustls::ClientConfig;

use omnibox::{Interpretation, SearchEngine};
use proxy::ProxyConfig;
use vpn_api::{ExitId, ExitStatus, VpnDialer, VpnStatus};
use site_route::{Decision, RouteTable, SiteRoute, VpnScope};
use tabstrip::{TabAction, TabView};
use tabs::{TabId, Tabs};
use theme::color;
use theme::Icon;
use webview::{
    BackgroundPopupEvent, BrowserView, EngineEvent, OverlayRemoval, PopupPolicy, Shortcut, UiEvent,
    VideoStatus, WebEvent, HIDDEN_POPUP_TTL_SECS,
};

const FONT_PATH: &str = r"C:\Windows\Fonts\malgun.ttf";

/// 창 제목과 툴바에 쓰는 앱 표시 이름.
const APP_NAME: &str = "SNI Browser";

/// 3xx 리다이렉트를 따라갈 최대 횟수.
const MAX_REDIRECTS: usize = 5;

/// 패킷 처리 기록 패널에 남기는 최대 줄 수.
const LOG_LIMIT: usize = 400;

/// VPN 출구 수의 최소·최대와 기본값. 설정 파일의 `vpn_exits`도 이 범위로 자른다.
const VPN_EXITS_MIN: usize = 1;
const VPN_EXITS_MAX: usize = 6;
const VPN_EXITS_DEFAULT: usize = 3;
/// ⋯ 메뉴의 사이트 고정 목록에 보여 주는 최대 줄 수. 나머지는 "외 N개"로 센다.
const VPN_PIN_LIST_MAX: usize = 10;
/// VPN 출구 상태를 다시 읽는 간격. 패널이나 출구 목록이 열려 있을 때만 읽는다.
const VPN_STATUS_INTERVAL: Duration = Duration::from_secs(1);
/// VPN 첫 켬 때 기록에 한 번 남기고, VPN 모드가 켜져 있는 동안 패널에 보여 주는 안내.
const VPN_NOTICE: &str = "무료 공개 VPN(VPN Gate) 운영자는 평문 트래픽을 볼 수 있습니다. HTTPS 인증서 검증은 그대로 유지됩니다. 로그인·결제는 주의하세요.";
/// VPN 첫 켬 안내 뒤에 남기는 범위 설명 한 줄. 자동과 전체의 차이를 적는다.
const VPN_SCOPE_NOTICE: &str = "범위: 자동은 막힌 사이트만 VPN으로 보내고, 전체는 모든 연결을 VPN으로 보냅니다. 사이트별 경로는 우회 패널에서 정합니다.";

/// 명령줄에 주소가 없을 때 여는 주소.
const HOME_URL: &str = "https://www.youtube.com/";

/// 툴바 팝업 메뉴에 보여 주는 최근 차단 주소 수.
const BLOCKED_LIMIT: usize = 10;

/// 가짜 열기로 기록된 차단 목록 항목의 접두사. webview.rs의 표기와 맞춰야 한다.
const FAKE_OPEN_PREFIX: &str = "가짜 열기: ";

/// 뒤에서 열기로 기록된 차단 목록 항목의 접두사. 메뉴에서 실제 주소를 꺼낼 때 쓴다.
const BACKGROUND_OPEN_PREFIX: &str = "뒤에서 열기: ";

/// 재생 중 영상 위치를 다시 기록하는 간격(초).
const VIDEO_LOG_STEP: f64 = 10.0;

/// 설정 파일이 없거나 창 크기 값이 잘못되었을 때 쓰는 창 크기(논리 픽셀).
const DEFAULT_WINDOW: [f32; 2] = [1120.0, 760.0];

/// 시작 직후 창이 최소화·숨김 상태인지 지켜보며 복원을 시도하는 최대 프레임 수(약 60fps에서 1.5초).
const STARTUP_RESTORE_FRAMES: u32 = 90;

/// 동시에 열어 두는 탭 웹뷰의 최대 개수. 넘으면 가장 오래 안 쓴 백그라운드 탭의 웹뷰를 해제한다.
const MAX_TAB_VIEWS: usize = 15;

/// 세션을 주기적으로 저장하는 간격(초).
const SESSION_SAVE_SECS: u64 = 30;

/// 앱을 시작하고 업데이트 확인을 처음 시도하기까지 기다리는 시간(초).
const UPDATE_CHECK_DELAY_SECS: u64 = 30;

/// 설정 파일 저장을 미루는 시간(밀리초). 연달아 누르는 스위치 때문에 프레임이 멈추지 않게 한다.
const SETTINGS_SAVE_DELAY_MS: u64 = 300;

/// 백그라운드 업데이트 확인 스레드가 보내는 결과.
type UpdateMsg = Result<update::Release, String>;

/// 업데이트 설치 파일 내려받기 스레드가 보내는 메시지.
enum DownloadMsg {
    /// 받은 바이트와 전체 바이트(Content-Length가 없으면 None).
    Progress { received: u64, total: Option<u64> },
    /// 검증된 설치 파일 경로 또는 실패 사유.
    Done(Result<PathBuf, String>),
}

/// 업데이트 진행 상태.
#[derive(Debug, Clone, PartialEq)]
enum UpdateState {
    /// 새 버전이 없거나 업데이트 확인이 꺼진 상태.
    None,
    /// 새 버전을 찾아 설치 파일을 내려받는 중.
    Downloading {
        release: update::Release,
        received: u64,
        total: Option<u64>,
    },
    /// 설치 파일 내려받기와 SHA256 확인이 끝난 상태.
    Ready { release: update::Release, path: PathBuf },
    /// 설치 파일을 받지 못했거나 해시가 없어 자동 설치를 하지 않는 상태.
    Failed { release: update::Release, reason: String },
}

impl UpdateState {
    /// 상태가 가리키는 릴리스. None 상태면 None이다.
    fn release(&self) -> Option<&update::Release> {
        match self {
            UpdateState::None => None,
            UpdateState::Downloading { release, .. }
            | UpdateState::Ready { release, .. }
            | UpdateState::Failed { release, .. } => Some(release),
        }
    }

    /// 메뉴 항목과 ⋯ 버튼의 점을 보여 줘야 하면 true다.
    fn shows_update(&self) -> bool {
        !matches!(self, UpdateState::None)
    }
}

/// 백그라운드 파비콘 받기 스레드가 보내는 결과. 16×16 RGBA 픽셀이거나 실패 사유다.
struct FaviconMsg {
    tab: TabId,
    host: String,
    result: Result<(u32, u32, Vec<u8>), String>,
}

/// 탭 줄 높이. 설계 명세의 두 줄(36 + 44 = 80px)을 이룬다.
const TAB_ROW_H: f32 = 36.0;
/// 탐색 줄 높이.
const NAV_ROW_H: f32 = 44.0;
/// 찾기 입력줄 높이.
const FIND_ROW_H: f32 = 36.0;
/// 우회 칩 패널 바깥 폭.
const PANEL_W: f32 = 300.0;
/// 더보기 메뉴 바깥 폭.
const MENU_W: f32 = 240.0;
/// 북마크 목록 패널 바깥 폭.
const BOOKMARKS_W: f32 = 280.0;
/// 오버레이가 탐색 줄 아래로 겹쳐 붙는 거리.
const OVERLAY_TOP_OVERLAP: f32 = 4.0;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut screenshot: Option<String> = None;
    let mut selftest: Option<String> = None;
    let mut proxy_only: Option<u16> = None;
    let mut start_url: Option<String> = None;
    let mut seen_positional = false;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--screenshot" && i + 1 < args.len() {
            screenshot = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--selftest" && i + 1 < args.len() {
            selftest = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--proxy-only" && i + 1 < args.len() {
            proxy_only = Some(args[i + 1].parse().unwrap_or_else(|_| {
                eprintln!("--proxy-only 포트가 잘못되었습니다: {}", args[i + 1]);
                std::process::exit(2)
            }));
            i += 2;
        } else {
            // 첫 위치 인자만 본다. http(s) 주소이면 시작 페이지가 된다.
            if !seen_positional && !args[i].starts_with("--") {
                seen_positional = true;
                if args[i].starts_with("http://") || args[i].starts_with("https://") {
                    start_url = Some(args[i].clone());
                }
            }
            i += 1;
        }
    }

    // 릴리스 빌드는 콘솔 없는 GUI 프로그램이므로, CLI 모드는 부모 콘솔에 붙어야 출력이 보인다.
    if selftest.is_some() || proxy_only.is_some() || screenshot.is_some() {
        attach_parent_console();
    }
    if let Some(url) = selftest {
        run_selftest(&url);
        return Ok(());
    }
    if let Some(port) = proxy_only {
        run_proxy_only(port);
        return Ok(());
    }

    // 시작할 때 패닉 훅을 심어 패닉 내용을 %APPDATA%\SNI Browser\logs\crash-<unix>.txt에 남긴다.
    if let Some(dir) = logs_dir() {
        logfile::install_panic_hook(&dir);
    }

    // 설정 파일을 읽는다. 실패하면 기본값을 쓰고, 그 사실을 기록 패널 첫 줄에 남긴다.
    let (mut saved, load_note) = match load_settings() {
        Ok(s) => {
            let note = format!(
                "설정 불러옴: SNI 쪼개기 {}, 암호화 DNS {}, TLS 레코드 분할 {}, 팝업 {}, 광고 도메인 차단 {}, 가림막·레이어 광고 제거 {}, 창 {}×{}",
                onoff(s.split_sni),
                onoff(s.use_doh),
                onoff(s.tls_record_split),
                popup_policy_label(s.popup_policy),
                onoff(s.block_ads),
                onoff(s.remove_overlays),
                s.window[0],
                s.window[1]
            );
            (s, note)
        }
        Err(e) => (Settings::default(), format!("설정을 읽지 못해 기본값을 씁니다: {e}")),
    };

    // 스크린샷 모드에서는 테스트용 창 크기 환경변수(예: 720x480)로 첫 창 크기를 바꿀 수 있다.
    if screenshot.is_some() {
        if let Some([w, h]) = std::env::var("SNI_TEST_SIZE").ok().as_deref().and_then(parse_shot_size) {
            saved.window = [w, h];
        }
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(saved.window)
        .with_min_inner_size([720.0, 480.0])
        .with_title(APP_NAME);
    // 창 제목 표시줄·작업 표시줄 아이콘. 지정하지 않으면 eframe 기본 "e" 아이콘이 나온다.
    match eframe::icon_data::from_png_bytes(include_bytes!("../assets/app_icon.png")) {
        Ok(icon) => viewport = viewport.with_icon(std::sync::Arc::new(icon)),
        Err(e) => eprintln!("창 아이콘을 읽지 못했다: {e}"),
    }

    // 스크린샷 모드에서만 포커스를 뺏지 않고 창을 맨 아래에 둔다. 일반 실행은 보통 창이다.
    if screenshot.is_some() {
        viewport = viewport.with_active(false);
        #[cfg(windows)]
        {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "unicorn-https-browser",
        options,
        Box::new(move |cc| {
            configure_egui(&cc.egui_ctx);
            Ok(Box::new(App::new(
                screenshot,
                start_url,
                saved,
                load_note,
            )))
        }),
    )
}

/// 부모 프로세스의 콘솔에 붙어 표준 출력이 보이게 한다. 부모 콘솔이 없으면 실패하며, 그때는 무시한다.
fn attach_parent_console() {
    use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    // SAFETY: 인자는 상수이고, 실패 값은 버린다.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

/// 앱의 egui 컨텍스트를 설정한다. 글꼴을 등록하고 egui 기본 키보드 확대를 끈다.
/// 키보드 확대를 켜 두면 Ctrl+=/-/0이 페이지 배율과 함께 툴바 UI 배율까지 바꿔 오른쪽 콤보가 잘린다.
/// 앱의 Ctrl+=/-/0 단축키는 페이지 배율만 바꾸고 툴바 UI 크기는 그대로 둔다.
fn configure_egui(ctx: &egui::Context) {
    install_fonts(ctx);
    theme::apply(ctx);
    ctx.options_mut(|o| o.zoom_with_keyboard = false);
}

fn install_fonts(ctx: &egui::Context) {
    let Ok(bytes) = std::fs::read(FONT_PATH) else {
        return;
    };
    let mut fonts = egui::FontDefinitions::default();
    fonts
        .font_data
        .insert("malgun".to_owned(), egui::FontData::from_owned(bytes));
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, "malgun".to_owned());
    }
    ctx.set_fonts(fonts);
}

/// 설정 파일(`%APPDATA%\SNI Browser\settings.json`)에 저장하는 값이다.
#[derive(Clone, Debug, PartialEq)]
struct Settings {
    split_sni: bool,
    use_doh: bool,
    tls_record_split: bool,
    /// 팝업 정책. 설정 파일에 키가 없으면 Background(뒤에서 열기)이다.
    popup_policy: PopupPolicy,
    /// 광고 도메인 차단. 기본은 끔이다.
    block_ads: bool,
    /// 가림막·레이어 광고 제거. 기본은 켬이다.
    remove_overlays: bool,
    /// 주소창에 주소로 보이지 않는 글을 넣었을 때 쓰는 검색 엔진. 기본은 Google이다.
    search_engine: SearchEngine,
    /// 마지막으로 연 창의 안쪽 크기. 전체 화면일 때는 갱신하지 않는다.
    window: [f32; 2],
    /// 종료할 때와 30초마다 session.json에 저장하고, 시작할 때 탭을 복원한다. 기본은 켬이다.
    restore_session: bool,
    /// 하단 패킷 처리 기록 패널을 펼쳤는지. 기본은 접힘이다.
    log_panel_open: bool,
    /// 업데이트 확인. 시작 30초 뒤와 하루 1회 GitHub 최신 릴리스를 조회한다. 기본은 켬이다.
    check_updates: bool,
    /// 마지막 업데이트 확인 시각(유닉스 초). 0이면 한 번도 확인하지 않았다.
    last_update_check: u64,
    /// VPN 모드(무료 공개 VPN 병렬). 기본은 끔이다.
    vpn_mode: bool,
    /// VPN 출구 수(1~6). 기본은 3이다.
    vpn_exits: usize,
    /// VPN 국가 약자 목록(쉼표 구분, 대문자). 빈 값이면 전체 국가다. 저장 전에 정규화한다.
    vpn_countries: String,
    /// VPN 첫 켬 안내를 이미 기록했는지. 기본은 아직 아님이다.
    vpn_notice_seen: bool,
    /// VPN 범위(`auto`는 막힌 사이트만, `all`은 모든 연결). 키가 없으면 `vpn_mode`가 켜져 있던 설정만 `all`이다.
    vpn_scope: VpnScope,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            split_sni: true,
            use_doh: true,
            tls_record_split: true,
            popup_policy: PopupPolicy::Background,
            block_ads: false,
            remove_overlays: true,
            search_engine: SearchEngine::Google,
            window: DEFAULT_WINDOW,
            restore_session: true,
            log_panel_open: false,
            check_updates: true,
            last_update_check: 0,
            vpn_mode: false,
            vpn_exits: VPN_EXITS_DEFAULT,
            vpn_countries: String::new(),
            vpn_notice_seen: false,
            vpn_scope: VpnScope::Auto,
        }
    }
}

/// 켬·끔 표시 문구.
fn onoff(on: bool) -> &'static str {
    if on {
        "켬"
    } else {
        "끔"
    }
}

/// 설정 파일에 쓰는 팝업 정책 문자열.
fn popup_policy_key(policy: PopupPolicy) -> &'static str {
    match policy {
        PopupPolicy::Background => "background",
        PopupPolicy::FakeOpen => "fake",
        PopupPolicy::Block => "block",
        PopupPolicy::SameView => "same",
        PopupPolicy::Tab => "tab",
    }
}

/// 화면에 보여 주는 팝업 정책 이름.
fn popup_policy_label(policy: PopupPolicy) -> &'static str {
    match policy {
        PopupPolicy::Background => "뒤에서 열기(권장)",
        PopupPolicy::FakeOpen => "가짜 열기",
        PopupPolicy::Block => "차단",
        PopupPolicy::SameView => "같은 화면",
        PopupPolicy::Tab => "새 탭",
    }
}

/// 설정 파일의 popup_policy 값("background"/"fake"/"block"/"same"/"tab", 따옴표 포함 가능)을 정책으로 바꾼다. 모르는 값이면 None이다.
fn parse_popup_policy(value: &str) -> Option<PopupPolicy> {
    match value.trim().trim_matches('"') {
        "background" => Some(PopupPolicy::Background),
        "fake" => Some(PopupPolicy::FakeOpen),
        "block" => Some(PopupPolicy::Block),
        "same" => Some(PopupPolicy::SameView),
        "tab" => Some(PopupPolicy::Tab),
        _ => None,
    }
}

/// 팝업 정책 선택 목록. 툴바 콤보와 '이 사이트' 메뉴가 같은 순서로 보여 준다.
const POPUP_POLICIES: [PopupPolicy; 5] = [
    PopupPolicy::Background,
    PopupPolicy::Tab,
    PopupPolicy::FakeOpen,
    PopupPolicy::Block,
    PopupPolicy::SameView,
];

/// 차단된 주소 목록에 `url`을 넣고, 가장 오래된 것부터 버려 `BLOCKED_LIMIT`개만 남긴다.
fn keep_recent(list: &mut Vec<String>, url: String) {
    list.push(url);
    if list.len() > BLOCKED_LIMIT {
        let extra = list.len() - BLOCKED_LIMIT;
        list.drain(0..extra);
    }
}

/// 차단 목록 항목에서 '다시 열기'로 열 수 있는 실제 주소를 꺼낸다. '가짜 열기: ' 또는 '뒤에서 열기: ' 접두사가 있으면 떼어 낸다.
/// 웹뷰가 주소 대신 넣은 표시용 라벨("(빈 주소)")과 빈 값은 실제 주소가 아니므로 None이다.
fn blocked_open_target(entry: &str) -> Option<&str> {
    let trimmed = entry.trim();
    let target = trimmed
        .strip_prefix(FAKE_OPEN_PREFIX)
        .or_else(|| trimmed.strip_prefix(BACKGROUND_OPEN_PREFIX))
        .unwrap_or(trimmed)
        .trim();
    if target.is_empty() || (target.starts_with('(') && target.ends_with(')')) {
        return None;
    }
    Some(target)
}

/// 차단 목록 항목의 실제 주소에서 http(s) 호스트만 뽑는다. '이 도메인 차단' 버튼에 쓴다.
/// 주소가 없거나 http(s)가 아니거나 호스트가 비면 None이다.
fn blocked_entry_host(entry: &str) -> Option<String> {
    url_host(blocked_open_target(entry)?)
}

/// http(s) 주소에서 소문자 호스트만 뽑는다. 사용자 정보·포트·경로는 뺀다.
/// http(s)가 아니거나 호스트가 비어 있으면 None이다.
fn url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// 숨긴 팝업을 열었을 때 기록 패널에 남기는 줄.
fn background_open_log(url: &str) -> String {
    format!("뒤에서 연 팝업: {url} ({}초 후 닫음)", HIDDEN_POPUP_TTL_SECS)
}

/// 숨긴 팝업을 닫았을 때 기록 패널에 남기는 줄.
fn background_closed_log(host: &str) -> String {
    format!("뒤에서 연 팝업 닫음: {host}")
}

/// "차단 도메인" 입력칸의 값을 차단 규칙으로 바꾼다. 주소를 붙여 넣으면 그 호스트의 등록 도메인(예: `www.example.co.kr` → `example.co.kr`)을,
/// 도메인만 쓰면 쓴 그대로를 돌려준다. 비어 있으면 None이다. 형식 검사는 proxy가 한다.
fn block_input_domain(input: &str) -> Option<String> {
    let text = input.trim();
    if text.is_empty() {
        return None;
    }
    if text.contains("://") {
        return url_host(text).map(|host| dns::registrable_domain(&host));
    }
    Some(text.to_string())
}

/// 차단 도메인 목록이 이 수보다 많으면 목록 맨 위에 "모두 삭제"를 보인다.
const BLOCK_CLEAR_ALL_MIN: usize = 10;

/// 입력칸에 쉼표·세미콜론·공백·줄바꿈으로 구분해 붙여 넣은 여러 항목을 나눈다.
/// 각 항목은 (원래 글자, 차단 규칙)이고, 주소에서 호스트를 찾지 못하면 규칙이 None이다. 같은 규칙은 한 번만 낸다.
fn block_input_items(input: &str) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for token in input.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let rule = block_input_domain(token);
        if rule.is_some() && out.iter().any(|(_, r)| r == &rule) {
            continue;
        }
        out.push((token.to_string(), rule));
    }
    out
}

/// 여러 도메인을 추가한 결과 요약 줄.
fn block_add_summary(added: &[String], failed: usize) -> String {
    let names = added.join(", ");
    match (added.len(), failed) {
        (0, f) => format!("도메인 차단 추가 실패: {f}개"),
        (1, 0) => format!("도메인 차단 추가: {names}"),
        (n, 0) => format!("도메인 차단 추가: {n}개 ({names})"),
        (n, f) => format!("도메인 차단 추가: {n}개 ({names}), 실패 {f}개"),
    }
}

/// '이 도메인 차단' 결과를 기록 패널에 남기는 줄.
fn block_domain_log(host: &str, result: &Result<(), String>) -> String {
    match result {
        Ok(()) => format!("도메인 차단 추가: {host}"),
        Err(e) => format!("도메인 차단 추가 실패: {host}: {e}"),
    }
}

/// 스크린샷 모드에서 찍기 전에 더 기다릴 시간(ms). 기본 0이고 환경변수 SNI_TEST_SHOT_DELAY_MS로 늘린다.
/// 파비콘처럼 페이지 로드 뒤에 비동기로 나타나는 요소를 화면에 담을 때 쓴다.
fn screenshot_shot_delay_ms() -> u64 {
    std::env::var("SNI_TEST_SHOT_DELAY_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// 태그에서 앞의 v/V와 앞뒤 공백을 떼고 버전 글자만 남긴다.
fn update_version_text(tag: &str) -> &str {
    tag.trim().trim_start_matches(['v', 'V'])
}

/// ⋯ 메뉴 맨 위 업데이트 항목의 이름. 태그 앞의 v/V를 떼고 "업데이트 0.x.y 받기"로 쓴다.
fn update_menu_label(tag: &str) -> String {
    format!("업데이트 {} 받기", update_version_text(tag))
}

/// 더보기 메뉴 맨 위 업데이트 항목을 눌렀을 때 할 일.
#[derive(Debug, Clone, PartialEq)]
enum UpdateAction {
    /// 받는 중이라 누를 수 없다.
    None,
    /// 준비된 설치 파일을 실행하고 앱을 다시 시작한다.
    Install(PathBuf),
    /// 릴리스 페이지를 새 탭으로 연다.
    OpenPage(String),
}

/// 더보기 메뉴 맨 위에 둘 업데이트 항목.
#[derive(Debug, Clone, PartialEq)]
struct UpdateMenuItem {
    label: String,
    hover: String,
    action: UpdateAction,
}

/// 업데이트 상태에 맞는 메뉴 항목을 만든다. 표시할 릴리스가 없으면 None이다.
/// 받는 중이면 진행률을 붙인 비활성 항목, 준비됨이면 설치하고 다시 시작, 실패나 해시 없음이면 받기 항목이다.
fn update_menu_item(state: &UpdateState) -> Option<UpdateMenuItem> {
    match state {
        UpdateState::None => None,
        UpdateState::Downloading { release, received, total } => {
            let version = update_version_text(&release.tag);
            let label = match update_percent(*received, *total) {
                Some(pct) => format!("업데이트 {version} 받는 중 {pct}%"),
                None => format!("업데이트 {version} 받는 중"),
            };
            Some(UpdateMenuItem {
                label,
                hover: "설치 파일을 내려받는 중입니다".to_string(),
                action: UpdateAction::None,
            })
        }
        UpdateState::Ready { release, path } => Some(UpdateMenuItem {
            label: format!(
                "업데이트 {} 설치하고 다시 시작",
                update_version_text(&release.tag)
            ),
            hover: "세션을 저장하고 설치 프로그램을 실행한 뒤 앱을 다시 시작합니다".to_string(),
            action: UpdateAction::Install(path.clone()),
        }),
        UpdateState::Failed { release, reason } => {
            let hover = if reason.is_empty() {
                "릴리스 페이지를 새 탭으로 엽니다".to_string()
            } else {
                format!("내려받지 못했습니다({reason}). 릴리스 페이지를 새 탭으로 엽니다")
            };
            Some(UpdateMenuItem {
                label: update_menu_label(&release.tag),
                hover,
                action: UpdateAction::OpenPage(release.html_url.clone()),
            })
        }
    }
}

/// 받은 바이트와 전체 바이트로 진행률(0~100)을 계산한다. 전체를 모르거나 0이면 None이다.
/// 받은 양이 전체를 넘으면 100으로 멈춘다.
fn update_percent(received: u64, total: Option<u64>) -> Option<u8> {
    let total = total?;
    if total == 0 {
        return None;
    }
    let clamped = received.min(total);
    Some(((clamped as u128 * 100) / total as u128) as u8)
}

/// 진행 메시지를 1% 또는 0.5초 단위로 줄이는 필터.
struct ProgressThrottle {
    last_sent: Option<Instant>,
    last_percent: Option<u8>,
}

impl ProgressThrottle {
    /// 아직 아무것도 보내지 않은 필터를 만든다.
    fn new() -> Self {
        Self { last_sent: None, last_percent: None }
    }

    /// 첫 값이거나, 마지막 전송에서 1% 이상 늘었거나, 0.5초가 지났으면 보낸다.
    /// 보내기로 하면 기준 시각과 퍼센트를 이번 값으로 갱신한다.
    fn should_send(&mut self, received: u64, total: Option<u64>, now: Instant) -> bool {
        let percent = update_percent(received, total);
        let time_due = self
            .last_sent
            .map_or(true, |t| now.saturating_duration_since(t) >= Duration::from_millis(500));
        let percent_changed = match (percent, self.last_percent) {
            (Some(now_pct), Some(last)) => now_pct.saturating_sub(last) >= 1,
            (Some(_), None) => true,
            _ => false,
        };
        if time_due || percent_changed {
            self.last_sent = Some(now);
            self.last_percent = percent;
            true
        } else {
            false
        }
    }
}

/// 새 버전을 확인한 직후의 상태. 설치 주소와 SHA256 해시가 둘 다 있으면 받는 중으로,
/// 없으면 자동 설치하지 않고 릴리스 페이지 열기 상태로 둔다.
fn initial_update_state(release: update::Release) -> UpdateState {
    if release.setup_url.is_some() && release.setup_sha256.is_some() {
        UpdateState::Downloading { release, received: 0, total: None }
    } else {
        UpdateState::Failed { release, reason: "SHA256 정보 없음".to_string() }
    }
}

/// 내려받기 결과를 다음 상태로 바꾼다. 성공이면 준비됨, 실패면 실패 상태다.
fn update_state_after_download(release: update::Release, result: Result<PathBuf, String>) -> UpdateState {
    match result {
        Ok(path) => UpdateState::Ready { release, path },
        Err(reason) => UpdateState::Failed { release, reason },
    }
}

/// 받는 중 상태에 진행 값을 반영한다. 다른 상태면 그대로 둔다.
fn apply_update_progress(state: &mut UpdateState, received: u64, total: Option<u64>) {
    if let UpdateState::Downloading { received: r, total: t, .. } = state {
        *r = received;
        *t = total;
    }
}

/// 확인 결과로 "업데이트 확인" 줄 오른쪽 글자를 정한다. 새 버전이면 맨 위 업데이트 항목이 대신 알리므로 None이다.
fn manual_check_note(result: &Result<update::Release, String>, current: &str) -> Option<String> {
    match result {
        Ok(release) if update::is_newer(current, release.version) => None,
        Ok(_) => Some("최신 버전".to_string()),
        Err(_) => Some("확인 실패".to_string()),
    }
}

/// "업데이트 확인" 줄 오른쪽 글자. 최근 결과가 없으면 현재 버전을 보인다.
fn update_check_row_right(note: Option<&str>, current: &str) -> String {
    match note {
        Some(n) => format!("{n} · {current}"),
        None => format!("현재 {current}"),
    }
}

/// 업데이트 확인 간격을 검사해야 하면 true다. 테스트용 기준 버전이 설정돼 있으면 간격을 무시한다.
fn update_check_is_due(last_unix: u64, now: u64, test_override: bool) -> bool {
    test_override || update::should_check(last_unix, now)
}

/// 16×16 RGBA 픽셀로 egui 파비콘 텍스처를 만든다. 크기가 맞지 않으면 None이다.
fn make_favicon_texture(
    ctx: &egui::Context,
    tab_id: TabId,
    host: &str,
    w: u32,
    h: u32,
    rgba: &[u8],
) -> Option<egui::TextureHandle> {
    if w == 0 || h == 0 || rgba.len() != (w as usize) * (h as usize) * 4 {
        return None;
    }
    let image = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba);
    Some(ctx.load_texture(
        format!("favicon-{tab_id}-{host}"),
        image,
        egui::TextureOptions::LINEAR,
    ))
}

/// 차단 목록 항목을 메뉴에서 다시 열 수 있는지 본다.
#[allow(dead_code)]
fn can_open_blocked(entry: &str) -> bool {
    blocked_open_target(entry).is_some()
}

/// 앱 데이터 폴더(`%APPDATA%\SNI Browser`). `APPDATA` 환경 변수가 없으면 None이다.
fn appdata_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("SNI Browser"))
}

/// 기록 파일 폴더(`%APPDATA%\SNI Browser\logs`).
fn logs_dir() -> Option<PathBuf> {
    appdata_dir().map(|d| d.join("logs"))
}

/// 설정 파일 경로. `APPDATA` 환경 변수가 없으면 실패한다.
fn settings_path() -> Result<PathBuf, String> {
    let dir = appdata_dir().ok_or("APPDATA 환경 변수가 없습니다")?;
    Ok(dir.join("settings.json"))
}

/// 설정 파일을 읽는다. 파일을 읽지 못하면 실패하며, 항목 값이 잘못되면 그 항목만 기본값을 쓴다.
fn load_settings() -> Result<Settings, String> {
    let path = settings_path()?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(parse_settings(&text))
}

/// 설정 파일을 임시 파일에 쓴 뒤 이름을 바꿔 교체한다. 상위 폴더가 없으면 만든다.
/// 쓰는 도중 끊겨도 기존 설정 파일이 깨지지 않는다.
fn save_settings(s: &Settings) -> Result<(), String> {
    let path = settings_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, format_settings(s)).map_err(|e| format!("{}: {e}", tmp.display()))?;
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}

/// 설정 값을 JSON 텍스트로 만든다. 값이 bool, 숫자, 문자열뿐이라 직접 쓴다.
fn format_settings(s: &Settings) -> String {
    format!(
        "{{\n  \"split_sni\": {},\n  \"use_doh\": {},\n  \"tls_record_split\": {},\n  \"popup_policy\": \"{}\",\n  \"block_ads\": {},\n  \"remove_overlays\": {},\n  \"restore_session\": {},\n  \"log_panel_open\": {},\n  \"check_updates\": {},\n  \"last_update_check\": {},\n  \"vpn_mode\": {},\n  \"vpn_exits\": {},\n  \"vpn_countries\": \"{}\",\n  \"vpn_notice_seen\": {},\n  \"vpn_scope\": \"{}\",\n  \"search_engine\": \"{}\",\n  \"window_width\": {},\n  \"window_height\": {}\n}}\n",
        s.split_sni,
        s.use_doh,
        s.tls_record_split,
        popup_policy_key(s.popup_policy),
        s.block_ads,
        s.remove_overlays,
        s.restore_session,
        s.log_panel_open,
        s.check_updates,
        s.last_update_check,
        s.vpn_mode,
        s.vpn_exits,
        // 정규화한 값은 영문자와 쉼표뿐이라 따옴표 안에 그대로 써도 JSON이 깨지지 않는다.
        normalize_vpn_countries(&s.vpn_countries),
        s.vpn_notice_seen,
        s.vpn_scope.as_str(),
        s.search_engine.key(),
        s.window[0],
        s.window[1]
    )
}

/// JSON 텍스트에서 `"key": 값`의 값 원문을 찾는다. 쉼표, 닫는 중괄호, 줄바꿈 전까지를 준다.
fn json_raw<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let (_, after) = text.split_once(format!("\"{key}\"").as_str())?;
    let after = after.trim_start().strip_prefix(':')?.trim_start();
    let end = after.find([',', '}', '\n']).unwrap_or(after.len());
    Some(after[..end].trim())
}

/// JSON 텍스트에서 `"key": "문자열"`의 문자열 값을 찾는다. 값에 쉼표가 있어도 따옴표 사이 전부를 준다.
/// 값이 문자열이 아니면 None이다.
fn json_str(text: &str, key: &str) -> Option<String> {
    let (_, after) = text.split_once(format!("\"{key}\"").as_str())?;
    let after = after.trim_start().strip_prefix(':')?.trim_start();
    let body = after.strip_prefix('"')?;
    let end = body.find('"')?;
    Some(body[..end].to_owned())
}

/// 설정 파일 본문을 읽는다. 없거나 잘못된 항목은 그 항목만 기본값을 쓴다.
fn parse_settings(text: &str) -> Settings {
    let d = Settings::default();
    let flag = |key: &str, default: bool| json_raw(text, key).and_then(|v| v.parse().ok()).unwrap_or(default);
    // 창 크기는 eframe이 다루기 어색한 값(0이나 아주 큰 값)을 거른다.
    let size = |key: &str, default: f32| {
        json_raw(text, key)
            .and_then(|v| v.parse::<f32>().ok())
            .filter(|v| (200.0..=10000.0).contains(v))
            .unwrap_or(default)
    };
    // 팝업 정책은 popup_policy 문자열을 읽고, 키가 없거나 모르는 값이면 기본값(뒤에서 열기)을 쓴다.
    // 예전 popup_block(bool) 키는 더 이상 읽지 않는다.
    let policy = json_raw(text, "popup_policy")
        .and_then(parse_popup_policy)
        .unwrap_or(d.popup_policy);
    // 검색 엔진은 search_engine 문자열을 읽는다. 키가 없거나 모르는 값이면 Google이다.
    let engine = json_raw(text, "search_engine")
        .map(|v| SearchEngine::from_key(v.trim().trim_matches('"')))
        .unwrap_or(d.search_engine);
    let vpn_mode = flag("vpn_mode", d.vpn_mode);
    // 범위는 vpn_scope 문자열을 읽는다. 키가 없거나 모르는 값이면 예전 설정을 옮긴다: vpn_mode가 켜져 있었으면 all(전체), 아니면 auto다.
    let vpn_scope = json_str(text, "vpn_scope")
        .as_deref()
        .and_then(VpnScope::parse)
        .unwrap_or(if vpn_mode { VpnScope::All } else { VpnScope::Auto });
    Settings {
        split_sni: flag("split_sni", d.split_sni),
        use_doh: flag("use_doh", d.use_doh),
        tls_record_split: flag("tls_record_split", d.tls_record_split),
        popup_policy: policy,
        block_ads: flag("block_ads", d.block_ads),
        remove_overlays: flag("remove_overlays", d.remove_overlays),
        search_engine: engine,
        window: [size("window_width", d.window[0]), size("window_height", d.window[1])],
        restore_session: flag("restore_session", d.restore_session),
        log_panel_open: flag("log_panel_open", d.log_panel_open),
        check_updates: flag("check_updates", d.check_updates),
        last_update_check: json_raw(text, "last_update_check")
            .and_then(|v| v.trim().trim_matches('"').parse::<u64>().ok())
            .unwrap_or(d.last_update_check),
        vpn_mode,
        vpn_scope,
        // 출구 수는 숫자로 읽고 1~6으로 자른다. 숫자가 아니면 기본값이다.
        vpn_exits: json_raw(text, "vpn_exits")
            .and_then(|v| v.parse::<i64>().ok())
            .map(clamp_vpn_exits)
            .unwrap_or(d.vpn_exits),
        vpn_countries: json_str(text, "vpn_countries")
            .map(|v| normalize_vpn_countries(&v))
            .unwrap_or(d.vpn_countries),
        vpn_notice_seen: flag("vpn_notice_seen", d.vpn_notice_seen),
    }
}

/// 출구 수를 1~6 범위로 자른다.
fn clamp_vpn_exits(n: i64) -> usize {
    n.clamp(VPN_EXITS_MIN as i64, VPN_EXITS_MAX as i64) as usize
}

/// 국가 입력을 정규화한다. 영문자가 아닌 글자는 구분자로 보고, 대문자로 바꾸며, 중복을 뺀 뒤 쉼표로 잇는다.
/// 입력이 비었으면 빈 문자열이고, 빈 값은 전체 국가를 뜻한다.
fn normalize_vpn_countries(input: &str) -> String {
    let mut codes: Vec<String> = Vec::new();
    for token in input.split(|c: char| !c.is_ascii_alphabetic()) {
        if token.is_empty() {
            continue;
        }
        let code = token.to_ascii_uppercase();
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    codes.join(",")
}

/// 우회 패널의 VPN 상태 한 줄. 모드가 꺼져 있으면 "꺼짐", 풀이 아직 상태 글을 주지 않으면 "출구 풀 미연결"이다.
fn vpn_status_line(mode_on: bool, status: &VpnStatus) -> String {
    if !mode_on {
        return "꺼짐".to_owned();
    }
    let summary = status.summary.trim();
    if summary.is_empty() {
        "출구 풀 미연결".to_owned()
    } else {
        summary.to_owned()
    }
}

/// 사이트 경로의 화면 글: 자동·직접·VPN.
fn site_route_label(route: SiteRoute) -> &'static str {
    match route {
        SiteRoute::Auto => "자동",
        SiteRoute::Direct => "직접",
        SiteRoute::Vpn => "VPN",
    }
}

/// 사이트 경로와 출구 나라의 화면 글. VPN이고 나라가 정해져 있으면 "VPN (JP)"이다. 직접·자동이면 나라를 보이지 않는다.
fn site_route_text(route: SiteRoute, country: Option<&str>) -> String {
    match (route, country) {
        (SiteRoute::Vpn, Some(code)) => format!("VPN ({code})"),
        _ => site_route_label(route).to_owned(),
    }
}

/// 주소창 칩 글(VPN 모드 켬). VPN만 쓰면 "VPN", 나라가 정해져 있으면 "VPN JP"처럼 약자를 붙인다.
/// 직접 먼저 뒤 VPN이면 "자동", 직접만 쓰면 "직접"이다. 자동·직접 경로에는 나라를 보이지 않는다.
fn vpn_chip_label(decision: Decision, country: Option<&str>) -> String {
    match (decision, country) {
        (Decision::Vpn, Some(code)) => format!("VPN {code}"),
        (Decision::Vpn, None) => "VPN".to_owned(),
        (Decision::DirectThenVpn, _) => "자동".to_owned(),
        (Decision::Direct, _) => "직접".to_owned(),
    }
}

/// 사이트 출구 나라 드롭다운의 고정 목록(약자, 이름). 지금 출구에 없어도 고를 수 있다.
const SITE_COUNTRY_CHOICES: [(&str, &str); 10] = [
    ("KR", "한국"),
    ("JP", "일본"),
    ("US", "미국"),
    ("TH", "태국"),
    ("VN", "베트남"),
    ("TW", "대만"),
    ("IN", "인도"),
    ("RU", "러시아"),
    ("RO", "루마니아"),
    ("MX", "멕시코"),
];

/// 나라 약자의 화면 글: "JP 일본". 고정 목록에 없는 약자는 약자만 보인다.
fn country_label(code: &str) -> String {
    match SITE_COUNTRY_CHOICES.iter().find(|(c, _)| *c == code) {
        Some((c, name)) => format!("{c} {name}"),
        None => code.to_owned(),
    }
}

/// 나라 드롭다운 목록: 고정 목록에 지금 출구들의 나라를 더해 약자 순으로 만든다.
fn country_choices(exits: &[ExitStatus]) -> Vec<String> {
    let mut codes: Vec<String> = SITE_COUNTRY_CHOICES.iter().map(|(c, _)| (*c).to_owned()).collect();
    for exit in exits {
        if let Some(code) = site_settings::normalize_country(&exit.country) {
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
    }
    codes.sort();
    codes
}

/// 출구 한 줄의 글: 국가 · 서버 · 상태 · 지연 · 열린 연결.
fn vpn_exit_line(exit: &ExitStatus) -> String {
    let latency = match exit.latency_ms {
        Some(ms) => format!("{ms:.0} ms"),
        None => "지연 측정 전".to_owned(),
    };
    format!(
        "{} · {} · {} · {} · 연결 {}",
        exit.country, exit.server_host, exit.state, latency, exit.open_streams
    )
}

/// 사이트 고정 한 줄: "사이트 → 출구 N (국가)". 출구 정보가 없으면 국가 자리를 "?"로 둔다.
fn vpn_pin_line(site: &str, id: ExitId, exits: &[ExitStatus]) -> String {
    let country = exits
        .iter()
        .find(|e| e.id == id)
        .map_or("?", |e| e.country.as_str());
    format!("{site} → 출구 {id} ({country})")
}

/// 스크린샷 시험용 가짜 출구 상태(`SNI_TEST_VPN_FAKE=1`, 스크린샷 모드). 실제 풀이 없을 때만 쓴다.
/// 서버 주소는 문서용 대역(203.0.113.0/24)이고 사이트는 example.com, www.google.com만 쓴다.
fn fake_vpn_status() -> VpnStatus {
    let exit = |id: ExitId, country: &str, state: &str, latency: Option<f64>, streams: u32| ExitStatus {
        id,
        server_host: format!("203.0.113.{}", 10 + id),
        country: country.to_owned(),
        state: state.to_owned(),
        tunnel_ip: None,
        latency_ms: latency,
        open_streams: streams,
        bytes_in: 0,
        bytes_out: 0,
    };
    VpnStatus {
        running: true,
        summary: "출구 2/3 연결됨 (가짜 상태)".to_owned(),
        exits: vec![
            exit(1, "JP", "정상", Some(182.0), 4),
            exit(2, "KR", "정상", Some(9.0), 2),
            exit(3, "JP", "실패: 시간 초과", None, 0),
        ],
        pins: vec![
            ("example.com".to_owned(), 1),
            ("www.google.com".to_owned(), 2),
        ],
    }
}

/// 프레임별 영상 재생 상태. 같은 프레임의 재생 시작·10초 간격·일시정지를 한 번씩만 기록해 로그가 쏟아지지 않게 한다.
#[derive(Default)]
struct VideoLog {
    /// frame_url별 (재생 중인지, 마지막으로 기록한 재생 위치(초)).
    frames: std::collections::HashMap<String, (bool, f64)>,
}

impl VideoLog {
    /// 상태 한 건을 반영하고 기록할 줄이 있으면 돌려준다. 같은 상태의 반복 보고는 무시한다.
    fn update(&mut self, status: &VideoStatus) -> Option<String> {
        let host = frame_host(&status.frame_url);
        let entry = self
            .frames
            .entry(status.frame_url.clone())
            .or_insert((false, 0.0));
        if status.paused {
            // 재생 중이던 프레임이 멈췄을 때만 한 번 기록한다.
            if entry.0 {
                entry.0 = false;
                return Some("영상 일시정지".to_string());
            }
            return None;
        }
        let t = status.current_time;
        if !entry.0 {
            entry.0 = true;
            entry.1 = t;
            return Some(format!("영상 재생 시작: {host}"));
        }
        // 반복 재생·탐색으로 위치가 뒤로 가면 그 위치부터 다시 10초를 센다.
        if t < entry.1 {
            entry.1 = t;
            return None;
        }
        if t - entry.1 >= VIDEO_LOG_STEP {
            entry.1 = t;
            return Some(format!("영상 재생 중: {host} t={t:.1}초"));
        }
        None
    }

    /// 최상위 페이지가 바뀌면 이전 페이지 프레임의 상태를 잊는다.
    fn clear(&mut self) {
        self.frames.clear();
    }
}

/// 지운 가림막·레이어 광고를 기록 패널 줄로 만든다. 같은 페이지에서 같은 종류·호스트가
/// 여러 번 보고되면 첫 줄 하나로 묶어 로그가 넘치지 않게 한다.
#[derive(Default)]
struct OverlayLog {
    /// 현재 페이지에서 이미 기록한 (종류, 호스트) 목록.
    seen: std::collections::HashSet<(String, String)>,
}

impl OverlayLog {
    /// 보고 한 건을 반영하고 새로 기록할 줄이 있으면 돌려준다. 같은 페이지의 반복 보고는 묶어서 None이다.
    fn update(&mut self, removal: &OverlayRemoval) -> Option<String> {
        let label = overlay_log_label(&removal.kind)?;
        let host = frame_host(&removal.frame_url);
        if !self.seen.insert((removal.kind.clone(), host.clone())) {
            return None;
        }
        Some(format!("{label}: {host}"))
    }

    /// 최상위 페이지가 바뀌면 이전 페이지의 묶음 상태를 잊는다.
    fn clear(&mut self) {
        self.seen.clear();
    }
}

/// 지운 요소 종류에 맞는 기록 문구. 모르는 종류면 None이다.
fn overlay_log_label(kind: &str) -> Option<&'static str> {
    match kind {
        "catcher" => Some("가림막 제거"),
        "layer" => Some("레이어 광고 제거"),
        _ => None,
    }
}

/// 영상 상태를 보낸 프레임 주소에서 호스트만 뽑는다. 포트와 경로는 뺀다.
/// file 주소는 '로컬 파일', 주소를 읽지 못하면 '알 수 없음'이다.
fn frame_host(frame_url: &str) -> String {
    let s = frame_url.trim();
    if s.to_ascii_lowercase().starts_with("file:") {
        return "로컬 파일".to_string();
    }
    let Some((_, rest)) = s.split_once("://") else {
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

/// 주소창의 포커스와 전체 선택에 쓰는 egui 식별자.
fn addr_id() -> egui::Id {
    egui::Id::new("address_bar")
}

/// 페이지 내 찾기 입력칸의 egui 식별자.
fn find_id() -> egui::Id {
    egui::Id::new("find_bar")
}

/// egui에 포커스가 있을 때 누른 단축키를 찾는다. 수정키는 키 이벤트에 붙은 값으로 본다.
/// 프레임의 수정키 상태는 빠르게 눌렀다 뗀 키를 놓치므로 쓰지 않는다. Shift가 섞이면 단축키가 아니다.
fn egui_shortcut(i: &egui::InputState) -> Option<Shortcut> {
    use egui::Key;
    // (Ctrl 필요, Alt 필요, Shift 필요, 키, 단축키). 웹뷰 쪽 조합과 같아야 한다.
    // Ctrl+Plus는 Shift가 눌린 채(+=) 들어와도 확대 하나로 본다.
    #[allow(clippy::type_complexity)]
    const TABLE: [(bool, bool, bool, Key, Shortcut); 27] = [
        (true, false, false, Key::L, Shortcut::FocusAddress),
        (false, false, false, Key::F6, Shortcut::FocusAddress),
        (false, true, false, Key::ArrowLeft, Shortcut::Back),
        (false, true, false, Key::ArrowRight, Shortcut::Forward),
        (false, false, false, Key::F5, Shortcut::Reload),
        (true, false, false, Key::R, Shortcut::Reload),
        (false, false, false, Key::Escape, Shortcut::Escape),
        (true, false, false, Key::D, Shortcut::ToggleBookmark),
        (true, false, false, Key::F, Shortcut::Find),
        (true, false, false, Key::Equals, Shortcut::ZoomIn),
        (true, false, false, Key::Plus, Shortcut::ZoomIn),
        (true, false, false, Key::Minus, Shortcut::ZoomOut),
        (true, false, false, Key::Num0, Shortcut::ZoomReset),
        (true, false, false, Key::T, Shortcut::NewTab),
        (true, false, false, Key::W, Shortcut::CloseTab),
        (true, false, false, Key::Tab, Shortcut::NextTab),
        (true, false, true, Key::Tab, Shortcut::PrevTab),
        (true, false, true, Key::T, Shortcut::ReopenTab),
        (true, false, false, Key::Num1, Shortcut::SelectTab(1)),
        (true, false, false, Key::Num2, Shortcut::SelectTab(2)),
        (true, false, false, Key::Num3, Shortcut::SelectTab(3)),
        (true, false, false, Key::Num4, Shortcut::SelectTab(4)),
        (true, false, false, Key::Num5, Shortcut::SelectTab(5)),
        (true, false, false, Key::Num6, Shortcut::SelectTab(6)),
        (true, false, false, Key::Num7, Shortcut::SelectTab(7)),
        (true, false, false, Key::Num8, Shortcut::SelectTab(8)),
        (true, false, false, Key::Num9, Shortcut::SelectTab(9)),
    ];
    i.events.iter().find_map(|event| match event {
        egui::Event::Key { key, pressed: true, repeat: false, modifiers, .. } => TABLE
            .iter()
            .find(|(ctrl, alt, shift, k, _)| {
                k == key
                    && *ctrl == modifiers.ctrl
                    && *alt == modifiers.alt
                    && (*shift == modifiers.shift || (*ctrl && *key == Key::Plus))
            })
            .map(|(_, _, _, _, sc)| *sc),
        _ => None,
    })
}

/// egui 오버레이(탭 우클릭 메뉴, ⋯ 메뉴, 우회 칩 패널, 북마크 목록, 팝업 드롭다운, 주소창 자동완성)가
/// 열려 웹뷰를 가릴 수 있는지 판정한다. 열림 여부는 `widgets::any_overlay_open` 하나로만 본다.
/// 반환값은 기록에 남길 이유이고, None이면 웹뷰를 그대로 보여 준다.
/// 전체 화면에서는 툴바를 그리지 않으므로 웹뷰를 숨기지 않는다.
fn webview_cover_reason(fullscreen: bool, overlay_open: bool) -> Option<&'static str> {
    if fullscreen {
        None
    } else if overlay_open {
        Some("오버레이")
    } else {
        None
    }
}

/// egui 0.29 컨텍스트 메뉴는 memory 팝업이 아니라 `egui::menu::BarState`에 열림 상태를 둔다.
/// `Context::is_context_menu_open`과 같은 자리에 기본값(닫힘)을 넣어 메뉴를 닫는다.
fn close_egui_context_menu(ctx: &egui::Context) {
    egui::menu::BarState::default().store(ctx, egui::Id::new("__egui::context_menu"));
}

/// 열려 있는 egui 컨텍스트 메뉴의 화면 사각형. 메뉴 안을 누른 클릭은 바깥 클릭으로 닫지 않기 위해 쓴다.
fn context_menu_rect(ctx: &egui::Context) -> Option<egui::Rect> {
    let state = egui::menu::BarState::load(ctx, egui::Id::new("__egui::context_menu"));
    state.as_ref().map(|root| root.menu_state.read().rect)
}

/// 오버레이 안쪽 세로 스크롤 영역. 스크롤바를 항상 숨겨, 호버 때 오른쪽으로 넓어지는 스크롤바 띠가
/// 오른쪽 끝의 스위치·버튼·행 클릭을 가로채지 않게 한다. 스크롤바가 안 보여도 휠 스크롤은 그대로 된다.
fn overlay_scroll_area(max_height: f32) -> egui::ScrollArea {
    egui::ScrollArea::vertical()
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
        .max_height(max_height)
        .auto_shrink([false, true])
}

/// 스크린샷용 창 크기 문자열(`720x480` 또는 `720X480`)을 읽는다. 값은 200~10000 범위여야 한다.
fn parse_shot_size(text: &str) -> Option<[f32; 2]> {
    let lower = text.trim().to_ascii_lowercase();
    let (w, h) = lower.split_once('x')?;
    let w: f32 = w.trim().parse().ok()?;
    let h: f32 = h.trim().parse().ok()?;
    ((200.0..=10000.0).contains(&w) && (200.0..=10000.0).contains(&h)).then_some([w, h])
}

/// 오버레이 왼쪽 x를 화면 안에 맞춘다. 오른쪽 정렬이면 호출하는 쪽이 `오른쪽 끝 - 폭`을 넘긴다.
/// 창 폭이 좁아도(최소 720px) 패널이나 메뉴가 화면 밖으로 나가지 않게 한다.
fn overlay_x(anchor_x: f32, width: f32, screen: egui::Rect) -> f32 {
    let min = screen.left() + 8.0;
    let max = (screen.right() - 8.0 - width).max(min);
    anchor_x.clamp(min, max)
}

/// 다운로드 버튼 오른쪽 위에 개수 배지를 그린다. 바탕은 SIGNAL, 글자는 어두운 색이다.
fn paint_download_badge(painter: &egui::Painter, button: egui::Rect, count: usize) {
    let galley = painter.layout_no_wrap(
        count.to_string(),
        egui::FontId::proportional(10.0),
        color::KNOB_ON,
    );
    let w = (galley.size().x + 6.0).max(14.0);
    let badge = egui::Rect::from_min_size(
        egui::pos2(button.right() - 2.0 - w, button.top() + 2.0),
        egui::vec2(w, 14.0),
    );
    painter.rect_filled(badge, 7.0, color::SIGNAL);
    painter.galley(badge.center() - galley.size() / 2.0, galley, color::KNOB_ON);
}

/// ⋯ 메뉴와 패널의 한 줄(높이 32). 누르면 hover 배경을 칠하고 응답을 돌려준다.
fn menu_row(ui: &mut egui::Ui, label: &str, right: Option<&str>) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 32.0), egui::Sense::click());
    let painter = ui.painter();
    if response.hovered() {
        painter.rect_filled(rect, 6.0, color::LINE);
    }
    if response.has_focus() {
        painter.rect_stroke(
            rect.shrink(0.5),
            6.0,
            egui::Stroke::new(1.0_f32, color::SIGNAL),
        );
    }
    let font = egui::FontId::proportional(13.0);
    painter.text(
        egui::pos2(rect.left() + 10.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        font.clone(),
        color::TEXT,
    );
    if let Some(text) = right {
        painter.text(
            egui::pos2(rect.right() - 10.0, rect.center().y),
            egui::Align2::RIGHT_CENTER,
            text,
            font,
            color::DIM,
        );
    }
    response
}

/// 누를 수 없는 메뉴 한 줄(높이 32). 글자를 흐리게 그려 비활성 모양으로 보여 준다.
fn menu_row_disabled(ui: &mut egui::Ui, label: &str) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 32.0), egui::Sense::hover());
    ui.painter().text(
        egui::pos2(rect.left() + 10.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(13.0),
        color::DIM,
    );
}

/// 메뉴 안의 하위 목록 한 줄(높이 26). 들여 쓰고 글자를 조금 작게 그린다.
/// `active`면 글자를 SIGNAL로 칠한다. 긴 글자는 오른쪽 표기 자리를 남기고 잘린다.
fn menu_sub_row(
    ui: &mut egui::Ui,
    label: &str,
    right: Option<&str>,
    active: bool,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 26.0), egui::Sense::click());
    let painter = ui.painter();
    if response.hovered() {
        painter.rect_filled(rect, 5.0, color::LINE);
    }
    if response.has_focus() {
        painter.rect_stroke(
            rect.shrink(0.5),
            5.0,
            egui::Stroke::new(1.0_f32, color::SIGNAL),
        );
    }
    let font = egui::FontId::proportional(12.0);
    let reserve = right
        .map(|r| {
            let w = painter
                .layout_no_wrap(r.to_string(), font.clone(), color::DIM)
                .size()
                .x;
            w + 18.0
        })
        .unwrap_or(8.0);
    let left_clip = egui::Rect::from_min_max(
        rect.min,
        egui::pos2((rect.right() - reserve).max(rect.left() + 18.0), rect.max.y),
    );
    painter.with_clip_rect(left_clip).text(
        egui::pos2(rect.left() + 18.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        font.clone(),
        if active { color::SIGNAL } else { color::TEXT },
    );
    if let Some(text) = right {
        painter.text(
            egui::pos2(rect.right() - 8.0, rect.center().y),
            egui::Align2::RIGHT_CENTER,
            text,
            font,
            color::DIM,
        );
    }
    response
}

/// 하위 목록이 비었을 때 보여 주는 흐린 안내 줄.
fn menu_empty_row(ui: &mut egui::Ui, text: &str) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 26.0), egui::Sense::hover());
    ui.painter().text(
        egui::pos2(rect.left() + 18.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        text,
        egui::FontId::proportional(12.0),
        color::DIM,
    );
}

/// ⋯ 메뉴 안의 VPN 정보 한 줄(높이 26, 들여 씀). 메뉴 폭을 넘으면 글자를 줄이고, 전체 글은 마우스를 올리면 보인다.
fn vpn_info_row(ui: &mut egui::Ui, text: &str) {
    ui.horizontal(|ui| {
        ui.add_space(18.0);
        ui.add(egui::Label::new(egui::RichText::new(text).size(12.0).color(color::DIM)).truncate())
            .on_hover_text(text);
    });
}

/// 자동완성 후보의 표시 글자를 만든다. 북마크 후보는 제목이 없어도 ★를 붙인다.
fn suggestion_label(title: &str, url: &str, bookmark: bool) -> String {
    let title = title.trim();
    if bookmark {
        if title.is_empty() {
            format!("★ {url}")
        } else {
            format!("★ {title} — {url}")
        }
    } else if title.is_empty() {
        url.to_string()
    } else {
        format!("{title} — {url}")
    }
}

/// 방문 기록 후보와 북마크 후보를 정규화 주소 키로 합친다.
/// 기록 후보의 순서를 지키고, 같은 페이지가 북마크에 있으면 그 자리에서 북마크(★) 후보로 바꾼다.
/// 기록에 없는 북마크는 뒤에 붙이고, 겹치는 후보는 버린 뒤 `limit`개로 줄인다.
fn merge_suggestions(
    history_hits: &[(String, String)],
    bookmark_hits: &[(String, String)],
    limit: usize,
) -> Vec<(String, String)> {
    use std::collections::HashMap;
    // 정규화 키로 북마크를 먼저 찾을 수 있게 표로 둔다. 같은 키가 둘이면 먼저 것만 쓴다.
    let mut marks: HashMap<String, &(String, String)> = HashMap::new();
    for mark in bookmark_hits {
        let key = bookmarks::normalize_url(&mark.0);
        if !key.is_empty() {
            marks.entry(key).or_insert(mark);
        }
    }
    let mut list: Vec<(String, String)> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    for visit in history_hits {
        let key = bookmarks::normalize_url(&visit.0);
        if key.is_empty() || keys.contains(&key) {
            continue;
        }
        keys.push(key.clone());
        match marks.get(&key) {
            Some(mark) => list.push((mark.0.clone(), suggestion_label(&mark.1, &mark.0, true))),
            None => list.push((visit.0.clone(), suggestion_label(&visit.1, &visit.0, false))),
        }
    }
    for mark in bookmark_hits {
        let key = bookmarks::normalize_url(&mark.0);
        if key.is_empty() || keys.contains(&key) {
            continue;
        }
        keys.push(key);
        list.push((mark.0.clone(), suggestion_label(&mark.1, &mark.0, true)));
    }
    list.truncate(limit);
    list
}

/// 북마크할 수 있는 페이지 주소면 다듬은 주소를 준다.
/// 빈 주소(첫 UrlChanged 전)와 about: 주소는 북마크 대상이 아니므로 None이다.
fn bookmarkable_url(url: &str) -> Option<&str> {
    let url = url.trim();
    if url.is_empty() || url.to_ascii_lowercase().starts_with("about:") {
        None
    } else {
        Some(url)
    }
}

/// 툴바 별(★)을 켤지 정한다. 주소창 편집값이 아니라 현재 페이지 주소를 북마크 목록과
/// 같은 페이지 비교(`history::same_page`)로 판정한다. 페이지 주소가 비었거나 about: 주소면 ☆다.
fn star_is_on<'a>(page_url: &str, bookmark_urls: impl IntoIterator<Item = &'a str>) -> bool {
    let Some(page) = bookmarkable_url(page_url) else {
        return false;
    };
    bookmark_urls.into_iter().any(|url| history::same_page(page, url))
}

/// 웹 사건 하나가 현재 페이지 주소를 바꾸는지 판정한다. UrlChanged만 새 주소를 주고,
/// LoadStarted·LoadFinished·TitleChanged는 주소를 바꾸지 않는다(None).
fn url_from_web_event(event: &WebEvent) -> Option<&str> {
    match event {
        WebEvent::UrlChanged(url) => Some(url.as_str()),
        _ => None,
    }
}

/// 저장된 세션의 탭들을 탭 목록으로 되살린다. 활성 탭 번호는 남아 있는 탭 범위 안으로 맞춘다.
fn tabs_from_session(s: &session::Session) -> Tabs {
    let first = s.tabs.first().map(|t| t.url.as_str()).unwrap_or("");
    let mut tabs = Tabs::new(first);
    if let Some(first_tab) = s.tabs.first() {
        let id = tabs.active_id();
        tabs.set_title(id, &first_tab.title);
        if let Some(tab) = tabs.get_mut(id) {
            tab.pinned = first_tab.pinned;
        }
    }
    for saved in s.tabs.iter().skip(1) {
        let id = tabs.open(&saved.url, true, false);
        tabs.set_title(id, &saved.title);
        if let Some(tab) = tabs.get_mut(id) {
            tab.pinned = saved.pinned;
        }
    }
    let active = s.active.min(s.tabs.len().saturating_sub(1));
    if let Some(id) = tabs.iter().nth(active).map(|t| t.id) {
        tabs.activate(id);
    }
    tabs
}

/// 지금 탭 목록을 세션으로 만든다. 활성 탭 번호는 목록에서의 자리(0부터)다.
fn session_from_tabs(tabs: &Tabs) -> session::Session {
    session::Session {
        tabs: tabs
            .iter()
            .map(|t| session::SessionTab {
                url: t.url.clone(),
                title: t.title.clone(),
                pinned: t.pinned,
            })
            .collect(),
        active: tabs.index_of(tabs.active_id()).unwrap_or(0),
    }
}

/// 시작할 탭 목록을 만든다. 복원할 세션이 있으면 그 탭들을 되살리고, 명령줄 시작 주소가 있으면
/// 복원한 뒤 그 주소를 새 활성 탭으로 연다. 세션이 없으면 시작 주소(없으면 HOME_URL)로 첫 탭을 연다.
fn initial_tabs(restored: Option<&session::Session>, start_url: Option<&str>) -> Tabs {
    let Some(sess) = restored.filter(|s| !s.tabs.is_empty()) else {
        return Tabs::new(start_url.unwrap_or(HOME_URL));
    };
    let mut tabs = tabs_from_session(sess);
    if let Some(url) = start_url {
        if tabs.len() < tabs::MAX_TABS {
            let id = tabs.open(url, false, true);
            tabs.activate(id);
        }
    }
    tabs
}

/// 열린 웹뷰가 `max_views`개를 넘을 때 해제할 백그라운드 탭 번호를 고른다.
/// 활성 탭은 고르지 않고, 사용 시각(`used`의 값)이 가장 작은 탭을 고른다. 한도 이하이면 None이다.
fn lru_eviction_victim(active: TabId, used: &[(TabId, u64)], max_views: usize) -> Option<TabId> {
    if used.len() <= max_views {
        return None;
    }
    used.iter()
        .filter(|(id, _)| *id != active)
        .min_by_key(|(_, seq)| *seq)
        .map(|(id, _)| *id)
}

/// 백그라운드 탭의 기록 줄 앞에 붙이는 탭 표시.
fn background_tab_log_line(label: &str, line: &str) -> String {
    format!("[탭 {label}] {line}")
}

/// Ctrl+1~9가 가리키는 탭 번호. 1~8은 n번째 탭(없으면 None), 9는 마지막 탭이다.
fn select_tab_id(tabs: &Tabs, number: u8) -> Option<TabId> {
    let ids: Vec<TabId> = tabs.iter().map(|t| t.id).collect();
    if ids.is_empty() {
        return None;
    }
    if number == 9 {
        return ids.last().copied();
    }
    if (1..=8).contains(&number) {
        return ids.get(number as usize - 1).copied();
    }
    None
}

/// 탭 목록에서 활성 탭 기준으로 다음(forward) 또는 이전 탭 번호를 고른다. 탭이 하나면 None이다.
fn neighbor_tab_id(tabs: &Tabs, forward: bool) -> Option<TabId> {
    let ids: Vec<TabId> = tabs.iter().map(|t| t.id).collect();
    if ids.len() < 2 {
        return None;
    }
    let i = tabs.index_of(tabs.active_id())?;
    let n = ids.len();
    Some(if forward { ids[(i + 1) % n] } else { ids[(i + n - 1) % n] })
}

/// 진단용으로 지켜보는 창 상태.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowState {
    minimized: bool,
    focused: bool,
    visible: bool,
    fullscreen: bool,
    /// 창 안쪽 크기(논리 픽셀). 최소화 중에는 크기를 잴 수 없어 None이다.
    size: Option<(i32, i32)>,
}

/// 시작 직후 창이 최소화되었거나 보이지 않으면 복원할 이유를 돌려준다.
/// `frame`은 앱이 만들어진 뒤 지난 프레임 번호(0부터), `restored`는 시작 창 복원을 이미 보냈는지다.
/// 첫 프레임(0)은 eframe이 첫 그림을 그리기 전까지 창을 숨겨 두는 시점이라 판정하지 않는다.
/// 관찰 기간(`STARTUP_RESTORE_FRAMES`)이 지났거나 이미 한 번 복원했으면 None이므로
/// 사용자가 나중에 직접 최소화한 창은 건드리지 않는다.
fn startup_restore_reason(
    frame: u32,
    minimized: Option<bool>,
    visible: Option<bool>,
    restored: bool,
) -> Option<&'static str> {
    if restored || frame == 0 || frame >= STARTUP_RESTORE_FRAMES {
        return None;
    }
    if minimized == Some(true) {
        return Some("최소화됨");
    }
    if visible == Some(false) {
        return Some("보이지 않음");
    }
    None
}

/// 직전 창 상태와 지금 창 상태를 견주어 기록 파일에 남길 줄을 만든다.
/// 최소화되면 "창 상태: 최소화", 최소화가 풀리면 "창 상태: 복원"이고 포커스·보임·전체 화면·크기도 바뀐 대로 남긴다.
/// 처음 본 상태(`prev`가 None)에서는 드러난 문제(최소화·숨김)만 남긴다.
fn window_state_changes(prev: Option<WindowState>, now: WindowState) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let Some(prev) = prev else {
        if now.minimized {
            lines.push("창 상태: 최소화".to_string());
        }
        if !now.visible {
            lines.push("창 상태: 숨겨짐".to_string());
        }
        return lines;
    };
    if !prev.minimized && now.minimized {
        lines.push("창 상태: 최소화".to_string());
    }
    if prev.minimized && !now.minimized {
        lines.push("창 상태: 복원".to_string());
    }
    if !prev.focused && now.focused {
        lines.push("창 상태: 포커스 얻음".to_string());
    }
    if prev.focused && !now.focused {
        lines.push("창 상태: 포커스 잃음".to_string());
    }
    if !prev.visible && now.visible {
        lines.push("창 상태: 보임".to_string());
    }
    if prev.visible && !now.visible {
        lines.push("창 상태: 숨겨짐".to_string());
    }
    if !prev.fullscreen && now.fullscreen {
        lines.push("창 상태: 전체 화면".to_string());
    }
    if prev.fullscreen && !now.fullscreen {
        lines.push("창 상태: 전체 화면 해제".to_string());
    }
    if prev.size != now.size {
        let size = match now.size {
            Some((w, h)) => format!("{w}x{h}"),
            None => "없음".to_string(),
        };
        lines.push(format!("창 상태: 크기 {size}"));
    }
    lines
}

/// 창 상태 줄 뒤에 붙이는 진단 꼬리표. 시작 뒤 지난 시간과 지금 상태 전부를 적어
/// 웹뷰 숨김 같은 다른 기록과의 시간 관계를 기록 파일에서 맞춰 볼 수 있게 한다.
fn window_state_detail(state: WindowState, elapsed_secs: f32) -> String {
    let size = match state.size {
        Some((w, h)) => format!("{w}x{h}"),
        None => "없음".to_string(),
    };
    format!(
        " (시작 후 {elapsed_secs:.2}초, 최소화 {}, 포커스 {}, 보임 {}, 전체 화면 {}, 크기 {size})",
        onoff(state.minimized),
        onoff(state.focused),
        onoff(state.visible),
        onoff(state.fullscreen)
    )
}

/// Win32로 이 프로세스의 최상위 창 상태(최소화·보임)를 읽고 직접 복원한다.
/// egui 0.29의 `ViewportInfo`에는 visible 항목이 없어 창 보임 여부는 여기서 확인한다.
/// SNI_INPUT_TRACE=1일 때 raw_input_hook이 본 포인터 입력을 기록 파일에 "입력: <종류> x,y" 줄로 남긴다.
/// 종류는 left-down, left-up, right-down, right-up, middle-down, middle-up, wheel, move다.
fn input_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("SNI_INPUT_TRACE").is_ok_and(|v| v.trim() == "1"))
}

/// egui 포인터 버튼 이벤트의 진단용 종류 이름. X 버튼 등 나머지는 None이다.
fn pointer_button_kind(button: egui::PointerButton, pressed: bool) -> Option<&'static str> {
    match (button, pressed) {
        (egui::PointerButton::Primary, true) => Some("left-down"),
        (egui::PointerButton::Primary, false) => Some("left-up"),
        (egui::PointerButton::Secondary, true) => Some("right-down"),
        (egui::PointerButton::Secondary, false) => Some("right-up"),
        (egui::PointerButton::Middle, true) => Some("middle-down"),
        (egui::PointerButton::Middle, false) => Some("middle-up"),
        _ => None,
    }
}

/// 이번 프레임에 egui가 받은 포인터 이벤트를 "입력: <종류> x,y" 줄로 만든다.
/// 좌표는 논리 픽셀을 반올림한 정수다. 휠 이벤트에는 좌표가 없으므로 `last`에 남은 마지막 포인터 위치를 쓴다.
fn input_trace_lines(events: &[egui::Event], last: &mut Option<egui::Pos2>) -> Vec<String> {
    let mut lines = Vec::new();
    let push = |lines: &mut Vec<String>, kind: &str, pos: egui::Pos2| {
        lines.push(format!("입력: {kind} {},{}", pos.x.round() as i32, pos.y.round() as i32));
    };
    for event in events {
        match event {
            egui::Event::PointerMoved(pos) => {
                *last = Some(*pos);
                push(&mut lines, "move", *pos);
            }
            egui::Event::PointerButton { pos, button, pressed, .. } => {
                *last = Some(*pos);
                if let Some(kind) = pointer_button_kind(*button, *pressed) {
                    push(&mut lines, kind, *pos);
                }
            }
            egui::Event::MouseWheel { .. } => {
                push(&mut lines, "wheel", last.unwrap_or(egui::Pos2::ZERO));
            }
            _ => {}
        }
    }
    lines
}
#[cfg(windows)]
mod win32_window {
    use std::ffi::c_void;

    type Hwnd = *mut c_void;

    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn EnumWindows(callback: unsafe extern "system" fn(Hwnd, isize) -> i32, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
        fn GetWindowTextW(hwnd: Hwnd, buf: *mut u16, max: i32) -> i32;
        fn IsWindow(hwnd: Hwnd) -> i32;
        fn IsWindowVisible(hwnd: Hwnd) -> i32;
        fn IsIconic(hwnd: Hwnd) -> i32;
        fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
        fn SetForegroundWindow(hwnd: Hwnd) -> i32;
    }

    struct Finder<'a> {
        pid: u32,
        title: &'a str,
        hwnd: Hwnd,
    }

    /// 창 제목이 `expected`와 같은지 본다. GetWindowTextW는 글자 수를 돌려준다.
    fn title_matches(hwnd: Hwnd, expected: &str) -> bool {
        let mut buf = [0u16; 256];
        // SAFETY: buf는 256칸 배열이고 hwnd는 EnumWindows가 준 창 핸들이다.
        let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len <= 0 {
            return false;
        }
        String::from_utf16_lossy(&buf[..len as usize]) == expected
    }

    unsafe extern "system" fn find_first(hwnd: Hwnd, lparam: isize) -> i32 {
        // SAFETY: lparam은 find_main_window가 넘긴 Finder 포인터이고 호출 동안 살아 있다.
        let finder = unsafe { &mut *(lparam as *mut Finder<'_>) };
        let mut pid = 0u32;
        // SAFETY: hwnd는 EnumWindows가 준 유효한 창 핸들이고 pid는 지역 변수다.
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid == finder.pid && title_matches(hwnd, finder.title) {
            finder.hwnd = hwnd;
            return 0;
        }
        1
    }

    /// 이 프로세스의 최상위 창 중 제목이 `title`인 창 핸들을 찾는다. EnumWindows는 숨긴 창도 찾는다.
    /// 같은 프로세스의 OpenGL 더미 창(NVOpenGLPbuffer)이나 winit 메시지 창, IME 창을 거르려고 제목을 본다.
    pub fn find_main_window(title: &str) -> Option<Hwnd> {
        let mut finder = Finder { pid: std::process::id(), title, hwnd: std::ptr::null_mut() };
        // SAFETY: finder는 호출이 끝날 때까지 살아 있고 콜백은 lparam을 Finder로만 읽고 쓴다.
        unsafe { EnumWindows(find_first, &mut finder as *mut Finder<'_> as isize) };
        if finder.hwnd.is_null() {
            None
        } else {
            Some(finder.hwnd)
        }
    }

    /// 핸들이 아직 유효한 창인지 본다. 아니면 None이다.
    pub fn is_valid(hwnd: usize) -> Option<Hwnd> {
        let hwnd = hwnd as Hwnd;
        // SAFETY: IsWindow는 잘못된 핸들에도 0을 돌려주고 창을 바꾸지 않는다.
        if unsafe { IsWindow(hwnd) } == 0 {
            None
        } else {
            Some(hwnd)
        }
    }

    /// 창이 최소화(iconic) 상태인지 본다.
    pub fn is_iconic(hwnd: Hwnd) -> bool {
        // SAFETY: hwnd는 이 프로세스의 유효한 창 핸들이다.
        unsafe { IsIconic(hwnd) != 0 }
    }

    /// 창이 화면에 보이는 상태(WS_VISIBLE)인지 본다. 최소화된 창도 보임으로 본다.
    pub fn is_visible(hwnd: Hwnd) -> bool {
        // SAFETY: hwnd는 이 프로세스의 유효한 창 핸들이다.
        unsafe { IsWindowVisible(hwnd) != 0 }
    }

    /// ViewportCommand가 닿지 않는 경우를 대비해 Win32로 직접 창을 복원하고 앞으로 가져온다.
    pub fn restore(hwnd: Hwnd) {
        // SAFETY: 이 프로세스의 유효한 창 핸들에만 보내고 반환값은 버린다.
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else if IsWindowVisible(hwnd) == 0 {
                ShowWindow(hwnd, SW_SHOW);
            }
            SetForegroundWindow(hwnd);
        }
    }
}

/// 비활성 탭이 잃지 않아야 하는 화면 상태. 활성 탭을 바꿀 때 App의 활성 필드와 주고받는다.
struct TabExtra {
    zoom: f64,
    find_open: bool,
    find_query: String,
    find_focus: bool,
    find_count: Option<u32>,
    find_found: bool,
    blocked_count: usize,
    blocked_recent: Vec<String>,
    video_log: VideoLog,
    overlay_log: OverlayLog,
    applied_site_host: Option<String>,
}

impl Default for TabExtra {
    fn default() -> Self {
        Self {
            zoom: page_tools::zoom_reset(),
            find_open: false,
            find_query: String::new(),
            find_focus: false,
            find_count: None,
            find_found: false,
            blocked_count: 0,
            blocked_recent: Vec::new(),
            video_log: VideoLog::default(),
            overlay_log: OverlayLog::default(),
            applied_site_host: None,
        }
    }
}

struct App {
    // 탭 목록(활성 탭·주소·제목·로드 상태·닫은 탭 복구 스택).
    tabs: Tabs,
    // 탭 번호 -> 그 탭의 웹뷰. 활성 탭과 한 번이라도 활성화된 탭만 만든다(지연 생성).
    views: HashMap<TabId, BrowserView>,
    // 탭 번호 -> 마지막으로 사용한 순번. 웹뷰가 15개를 넘을 때 가장 오래 안 쓴 탭을 해제한다.
    view_used: HashMap<TabId, u64>,
    view_use_counter: u64,
    // 비활성 탭의 화면 상태(배율, 찾기, 차단 목록, 영상·가림막 기록, 사이트 규칙 적용 호스트).
    tab_state: HashMap<TabId, TabExtra>,
    // 직전 프레임에 보이기 상태를 맞춘 탭 번호.
    visibility_for: Option<TabId>,
    // 마지막으로 창 제목에 보낸 문구. 탭 전환 때도 창 제목을 맞추려고 기억한다.
    window_title: String,
    // 상단 메뉴 오버레이(우회 칩 패널, 더보기 메뉴, 북마크 목록)와 하위 목록의 열림 상태.
    bypass_panel_open: bool,
    more_open: bool,
    bookmarks_open: bool,
    blocked_list_open: bool,
    more_history_open: bool,
    more_downloads_open: bool,
    // ⋯ 메뉴의 "차단 도메인" 하위 목록이 펼쳐졌는지.
    more_blocklist_open: bool,
    // "차단 도메인" 추가 입력칸 내용.
    block_input: String,
    // 사용자 차단 목록(blocklist.txt) 도메인. 하위 목록을 펼치거나 추가·삭제할 때 다시 읽는다.
    user_block_domains: Vec<String>,
    // "모두 삭제"를 한 번 눌러 확인을 기다리는 중이면 true. 한 번 더 눌러야 실제로 지운다.
    block_clear_armed: bool,
    more_search_open: bool,
    // 마지막 프레임에 그린 버튼·주소창 위치. 오버레이를 이 아래에 붙이고 바깥 클릭을 판정한다.
    chip_rect: egui::Rect,
    omnibox_rect: egui::Rect,
    nav_bottom: f32,
    more_rect: egui::Rect,
    bookmarks_rect: egui::Rect,
    download_rect: egui::Rect,
    // 우회 칩 실패 깜박임: 마지막으로 본 실패 수와 깜박임이 끝나는 egui 시각.
    last_failures: u64,
    failure_flash_until: f64,
    // 마지막으로 세션을 저장한 시각.
    last_session_save: Instant,
    // 주소창 글자. 웹뷰가 주소를 바꾸면 여기에 반영한다.
    addr: String,
    // 지난 프레임에 주소창에 포커스가 있었는지. 입력 중에는 웹뷰 주소로 덮어쓰지 않는다.
    addr_focused: bool,
    // 다음 프레임에 주소창에 포커스를 주고 / 전체를 선택할지.
    focus_addr: bool,
    select_addr: bool,
    title: String,
    loading: bool,
    // 웹뷰가 차지하는 중앙 영역(egui 논리 좌표). 이 밖에서 누르면 키보드 포커스를 부모 창으로 돌린다.
    web_rect: egui::Rect,
    // egui 메뉴·팝업·자동완성 때문에 웹뷰를 숨긴 이유. None이면 웹뷰가 보인다.
    webview_hidden_reason: Option<&'static str>,
    // 전체 화면이면 툴바와 기록 패널을 숨긴다. 웹뷰가 창 전체를 쓴다.
    fullscreen: bool,
    // 기록 패널을 펼쳤는지. 기본은 접힘이며 설정 파일에 저장한다.
    log_open: bool,
    // 설정 check_updates. 켜면 시작 30초 뒤와 하루 1회 백그라운드에서 새 버전을 확인한다.
    check_updates: bool,
    // 마지막 업데이트 확인 시각(유닉스 초). 설정 파일에 저장한다.
    last_update_check: u64,
    // 설정 파일 저장 예약 시각. 300ms 뒤 update에서 한 번 저장하고 종료 때는 바로 저장한다.
    settings_save_due: Option<Instant>,
    // 백그라운드 업데이트 확인 스레드의 결과 수신기. 확인 중이 아니면 None이다.
    update_rx: Option<Receiver<UpdateMsg>>,
    // 업데이트 설치 파일 내려받기 스레드의 메시지 수신기. 내려받는 중이 아니면 None이다.
    download_rx: Option<Receiver<DownloadMsg>>,
    // 업데이트 진행 상태. ⋯ 버튼의 점과 메뉴 맨 위 항목에 쓴다.
    update_state: UpdateState,
    // 테스트 기준 버전(SNI_UPDATE_TEST_CURRENT)이 있을 때 이번 실행에서 이미 확인을 시작했는지.
    update_test_checked: bool,
    // ⋯ 메뉴 "업데이트 확인"을 눌러 시작한 확인이면 true. 결과를 메뉴 오른쪽 글자와 기록 패널에 보인다.
    update_check_manual: bool,
    // "업데이트 확인" 줄 오른쪽에 보일 최근 결과(확인 중, 최신 버전, 확인 실패). None이면 현재 버전을 보인다.
    update_check_note: Option<String>,
    // 탭별 파비콘 텍스처와 그 텍스처가 속한 호스트. 탭 줄에 넘긴다.
    favicon_textures: HashMap<TabId, egui::TextureHandle>,
    favicon_hosts: HashMap<TabId, String>,
    // 파비콘을 받는 중인 탭과 그 호스트.
    favicon_pending: HashMap<TabId, String>,
    // 파비콘 디스크 캐시. APPDATA가 없으면 None이다.
    favicon_cache: Option<favicon::FaviconCache>,
    // 파비콘 받기 스레드에 넘기는 송신기와 결과를 모으는 수신기.
    favicon_tx: std::sync::mpsc::Sender<FaviconMsg>,
    favicon_rx: Receiver<FaviconMsg>,
    // 복원한 탭의 파비콘을 디스크 캐시에서 처음 한 번 불러왔는지.
    favicons_loaded: bool,
    // 프록시와 공유하는 설정. 체크박스가 바로 바꾼다.
    settings: Arc<ProxyConfig>,
    // 마지막으로 연 창의 안쪽 크기. 전체 화면이 아닐 때 갱신하고 종료할 때 저장한다.
    window: [f32; 2],
    // 팝업 콤보 값. 설정 파일에 저장하고 웹뷰 정책에 반영한다.
    popup_policy: PopupPolicy,
    // 가림막·레이어 광고 제거 켬·끔. 설정 파일에 저장하고 모든 프레임의 제거기에 반영한다.
    remove_overlays: bool,
    // 현재 페이지에서 지운 가림막·레이어 광고 수를 종류·호스트별로 묶어 기록한다.
    overlay_log: OverlayLog,
    // 현재 페이지에서 차단된 새 창 요청 수. 페이지 주소가 바뀌면 0이 된다.
    blocked_count: usize,
    // 차단된 주소 최근 BLOCKED_LIMIT개(가짜 열기·뒤에서 열기 항목 포함). 툴바 메뉴에 보여 준다.
    blocked_recent: Vec<String>,
    // 모든 프레임의 영상 재생 상태를 모아 로그로 남긴다.
    video_log: VideoLog,
    proxy_port: Option<u16>,
    // 프록시나 웹뷰 생성 실패 문구. 있으면 본문 자리에 보여 준다.
    view_error: Option<String>,
    // 지금 페이지 주소와 마지막으로 사이트 규칙을 적용한 호스트.
    current_url: String,
    applied_site_host: Option<String>,
    // 주소창 자동완성 드롭다운 후보 (url, 표시 문구)와 지금 목록을 만든 입력.
    suggestions: Vec<(String, String)>,
    suggest_for: String,
    // 자동완성에서 고른 항목. None이면 Enter는 입력한 글자로 이동한다.
    suggest_index: Option<usize>,
    // 북마크·방문 기록·사이트별 설정 저장소.
    bookmarks: bookmarks::Bookmarks,
    history: history::History,
    sites: site_settings::SiteSettings,
    // VPN 사이트 경로 표(범위와 사이트별 자동·직접·VPN). 프록시와 같은 표를 보는 것은 통합 때 묶는다.
    routes: Arc<RouteTable>,
    // 기록 파일. 열지 못하면 None이다.
    logfile: Option<logfile::LogFile>,
    // 주소창 검색 엔진.
    search_engine: SearchEngine,
    // 설정 restore_session. 켜면 시작할 때 session.json을 복원한다.
    restore_session: bool,
    // 페이지 배율(1.0 = 100%).
    zoom: f64,
    // 페이지 내 찾기 막대 상태.
    find_open: bool,
    find_query: String,
    find_focus: bool,
    find_count: Option<u32>,
    find_found: bool,
    // 다운로드 목록.
    downloads: downloads::DownloadList,
    logs: Vec<String>,
    log_rx: Receiver<String>,
    // screenshot mode
    screenshot_path: Option<String>,
    frames: u32,
    shot_requested: bool,
    shot_saved: bool,
    // 시작 직후 창 상태를 지켜본 프레임 수와, 시작 창 복원을 이미 보냈는지.
    startup_frames: u32,
    startup_restored: bool,
    // 직전 프레임에 관찰한 창 상태. 바뀔 때만 기록 파일에 남긴다.
    last_window_state: Option<WindowState>,
    // 이 프로세스의 최상위 창 핸들. 창 보임 여부를 Win32로 확인할 때 쓴다.
    main_hwnd: Option<usize>,
    // SNI_INPUT_TRACE 진단에서 마지막으로 본 포인터 위치(논리 픽셀). 휠 입력 줄의 좌표에 쓴다.
    last_pointer_pos: Option<egui::Pos2>,
    // SNI_INPUT_TRACE 진단용: 직전 프레임에 열려 있던 오버레이 이름과 이번 프레임에 오버레이를 닫은 이유.
    trace_overlays: Vec<&'static str>,
    overlay_close_reason: Option<&'static str>,
    // 앱이 만들어진 시각. 창 상태 기록에 시작 뒤 경과 시간을 붙인다.
    started_at: Instant,
    // VPN 모드 설정. 스위치와 출구 수, 국가 입력(정규화한 값)과 첫 켬 안내 여부를 설정 파일과 맞춘다.
    vpn_mode: bool,
    vpn_exits: usize,
    vpn_countries: String,
    vpn_countries_input: String,
    vpn_notice_seen: bool,
    // 출구 풀(VPN 모드가 꺼져 있으면 None)과 마지막으로 읽은 상태. 패널이나 출구 목록이 열려 있을 때만 1초마다 다시 읽는다.
    vpn_dialer: Option<Arc<dyn VpnDialer>>,
    vpn_status: VpnStatus,
    vpn_status_at: Option<Instant>,
    vpn_menu_open: bool,
    // 스크린샷 시험용 가짜 출구 상태를 쓸지. SNI_TEST_VPN_FAKE=1이고 스크린샷 모드일 때만 참이다.
    vpn_fake: bool,
    // 출구 풀 기록을 프록시 기록과 같은 채널로 보낸다.
    vpn_log_tx: Sender<String>,
}

impl App {
    fn new(screenshot_path: Option<String>, start_url: Option<String>, saved: Settings, load_note: String) -> Self {
        let (log_tx, log_rx) = channel::<String>();
        let (favicon_tx, favicon_rx) = channel::<FaviconMsg>();
        let favicon_cache = favicon::default_cache_dir().map(favicon::FaviconCache::new);
        let data_dir = appdata_dir();
        // 기록 파일을 연다. 실패해도 앱은 그대로 시작한다.
        let logfile = logs_dir().and_then(|dir| match logfile::LogFile::open(&dir, logfile::MAX_BYTES, logfile::KEEP) {
            Ok(file) => Some(file),
            Err(e) => {
                eprintln!("기록 파일을 열지 못했습니다: {e}");
                None
            }
        });
        let bookmarks = match &data_dir {
            Some(dir) => bookmarks::load(&dir.join("bookmarks.json")),
            None => bookmarks::load(std::path::Path::new("bookmarks.json")),
        };
        let history = match &data_dir {
            Some(dir) => history::History::load(dir.join("history.json")),
            None => history::History::load("history.json"),
        };
        let sites = match site_settings::default_path() {
            Some(path) => site_settings::SiteSettings::load(&path),
            None => site_settings::SiteSettings::load(std::path::Path::new("sites.json")),
        };
        // 저장된 범위와 사이트 경로를 표에 넣는다. 이후 범위·경로 변경은 이 표를 바꾼다.
        // 프록시와 UI가 같은 표를 본다. 자동 전환으로 배운 사이트는 vpn_routes.json에서 읽는다.
        let routes = Arc::new(RouteTable::new(saved.vpn_scope));
        site_settings::apply_site_routes(&sites, &routes);
        if let Some(dir) = &data_dir {
            routes.attach_file(&dir.join("vpn_routes.json"));
        }
        let settings = Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(saved.split_sni),
            use_doh: AtomicBool::new(saved.use_doh),
            tls_record_split: AtomicBool::new(saved.tls_record_split),
            block_ads: AtomicBool::new(saved.block_ads),
            vpn_mode: std::sync::atomic::AtomicBool::new(false),
            vpn: std::sync::Mutex::new(None),
            routes: routes.clone(),
        });
        // 포트 0은 빈 포트를 고른다. 실제 포트는 프록시 시작 로그에 남는다.
        let (proxy_port, view_error) =
            match proxy::start(0, tls::build_config(), settings.clone(), log_tx.clone()) {
                Ok((port, _handle)) => (Some(port), None),
                Err(e) => (None, Some(format!("프록시를 시작하지 못했습니다: {e}"))),
            };

        // 설정 restore_session이 켜져 있으면 지난 실행의 session.json을 읽어 탭을 되살린다.
        let restored = if saved.restore_session {
            data_dir
                .as_ref()
                .and_then(|dir| session::load(&dir.join(session::FILE_NAME)))
        } else {
            None
        };
        let restored_count = restored.as_ref().map(|s| s.tabs.len()).unwrap_or(0);
        let tabs = initial_tabs(restored.as_ref(), start_url.as_deref());
        let active_tab = tabs.active().clone();
        let startup_line = if restored_count > 0 && saved.restore_session {
            format!(
                "세션 복원: 탭 {}개 (설정 restore_session {}, 지금 탭 {})",
                restored_count,
                onoff(saved.restore_session),
                if start_url.is_some() { "명령줄 주소" } else { "활성 탭" }
            )
        } else if start_url.is_some() {
            format!("세션 복원 없음: 명령줄 시작 주소를 첫 탭으로 엽니다")
        } else {
            format!("세션 복원 없음: 시작 주소로 첫 탭을 엽니다")
        };

        // 스크린샷 모드에서는 테스트용 환경변수(SNI_TEST_PANEL=bypass|more|bookmarks)로 패널을 열어 둔다.
        let test_panel = if screenshot_path.is_some() {
            std::env::var("SNI_TEST_PANEL").unwrap_or_default()
        } else {
            String::new()
        };
        // 스크린샷 시험용 가짜 VPN 출구 상태. 스크린샷 모드에서만 읽는다.
        let vpn_fake = screenshot_path.is_some()
            && std::env::var("SNI_TEST_VPN_FAKE").is_ok_and(|v| v == "1");
        let mut app = Self {
            tabs,
            views: HashMap::new(),
            view_used: HashMap::new(),
            view_use_counter: 0,
            tab_state: HashMap::new(),
            visibility_for: None,
            window_title: APP_NAME.to_owned(),
            bypass_panel_open: test_panel == "bypass",
            more_open: test_panel == "more",
            bookmarks_open: test_panel == "bookmarks",
            blocked_list_open: false,
            more_history_open: false,
            more_downloads_open: false,
            more_blocklist_open: false,
            block_input: String::new(),
            user_block_domains: proxy::list_user_block_domains(),
            block_clear_armed: false,
            more_search_open: false,
            chip_rect: egui::Rect::NOTHING,
            omnibox_rect: egui::Rect::NOTHING,
            nav_bottom: 0.0,
            more_rect: egui::Rect::NOTHING,
            bookmarks_rect: egui::Rect::NOTHING,
            download_rect: egui::Rect::NOTHING,
            last_failures: proxy::stats().failures,
            failure_flash_until: 0.0,
            last_session_save: Instant::now(),
            addr: active_tab.url.clone(),
            addr_focused: false,
            focus_addr: false,
            select_addr: false,
            title: active_tab.title.clone(),
            loading: active_tab.loading,
            web_rect: egui::Rect::NOTHING,
            webview_hidden_reason: None,
            fullscreen: false,
            log_open: saved.log_panel_open,
            check_updates: saved.check_updates,
            last_update_check: saved.last_update_check,
            settings_save_due: None,
            update_rx: None,
            download_rx: None,
            update_state: UpdateState::None,
            update_test_checked: false,
            update_check_manual: false,
            update_check_note: None,
            favicon_textures: HashMap::new(),
            favicon_hosts: HashMap::new(),
            favicon_pending: HashMap::new(),
            favicon_cache,
            favicon_tx,
            favicon_rx,
            favicons_loaded: false,
            settings,
            window: saved.window,
            popup_policy: saved.popup_policy,
            remove_overlays: saved.remove_overlays,
            overlay_log: OverlayLog::default(),
            blocked_count: 0,
            blocked_recent: Vec::new(),
            video_log: VideoLog::default(),
            proxy_port,
            view_error,
            // 복원한 탭이면 저장된 주소를, 새 탭이면 첫 UrlChanged 전까지 빈 주소를 둔다.
            current_url: active_tab.url.clone(),
            applied_site_host: None,
            suggestions: Vec::new(),
            suggest_for: String::new(),
            suggest_index: None,
            bookmarks,
            history,
            sites,
            routes,
            logfile,
            search_engine: saved.search_engine,
            restore_session: saved.restore_session,
            zoom: page_tools::zoom_reset(),
            find_open: false,
            find_query: String::new(),
            find_focus: false,
            find_count: None,
            find_found: false,
            downloads: downloads::DownloadList::new(),
            logs: vec![load_note.clone(), startup_line],
            log_rx,
            screenshot_path,
            frames: 0,
            shot_requested: false,
            shot_saved: false,
            startup_frames: 0,
            startup_restored: false,
            last_window_state: None,
            main_hwnd: None,
            last_pointer_pos: None,
            trace_overlays: Vec::new(),
            overlay_close_reason: None,
            started_at: Instant::now(),
            vpn_mode: saved.vpn_mode,
            vpn_exits: saved.vpn_exits,
            vpn_countries: saved.vpn_countries.clone(),
            vpn_countries_input: saved.vpn_countries.clone(),
            vpn_notice_seen: saved.vpn_notice_seen,
            vpn_dialer: None,
            vpn_log_tx: log_tx,
            vpn_status: VpnStatus::default(),
            vpn_status_at: None,
            // 스크린샷에서 가짜 출구 상태를 쓰면 ⋯ 메뉴의 VPN 출구 목록도 펼쳐 둔다.
            vpn_menu_open: test_panel == "more" && vpn_fake,
            vpn_fake,
        };
        if let Some(file) = &app.logfile {
            file.write_line(&load_note);
            if let Some(line) = app.logs.last() {
                file.write_line(line);
            }
        }
        // 지난번에 VPN 모드를 켠 채로 끝났으면 다시 켠다.
        if app.vpn_mode {
            app.start_vpn();
        }
        app
    }

    /// 기록 패널에 한 줄을 남기고 기록 파일에도 같은 줄을 쓴다.
    fn push_log(&mut self, line: impl Into<String>) {
        let line = line.into();
        if let Some(file) = &self.logfile {
            file.write_line(&line);
        }
        self.logs.push(line);
        if self.logs.len() > LOG_LIMIT {
            let extra = self.logs.len() - LOG_LIMIT;
            self.logs.drain(0..extra);
        }
    }

    /// 프록시 로그를 가져와 기록 패널과 기록 파일에 남긴다.
    fn drain_logs(&mut self) {
        // 수신기를 빌린 채 self를 바꾸지 않도록 먼저 모은다.
        let lines: Vec<String> = self.log_rx.try_iter().collect();
        for line in lines {
            self.push_log(line);
        }
    }

    /// 활성 탭의 표시 이름(제목이 없으면 호스트, 그것도 없으면 "새 탭").
    fn tab_label(&self, id: TabId) -> String {
        self.tabs
            .get(id)
            .map(|t| tabs::display_title(t, 20))
            .unwrap_or_else(|| "새 탭".to_string())
    }

    /// 비활성 탭의 상태 칸을 가져온다. 없으면 기본값으로 만든다.
    fn tab_extra_mut(&mut self, id: TabId) -> &mut TabExtra {
        self.tab_state.entry(id).or_default()
    }

    /// 활성 탭의 화면 상태를 tab_state에 넣어 둔다. 다른 탭으로 옮기기 전에 부른다.
    fn park_active_tab(&mut self) {
        let id = self.tabs.active_id();
        let extra = TabExtra {
            zoom: self.zoom,
            find_open: self.find_open,
            find_query: std::mem::take(&mut self.find_query),
            find_focus: self.find_focus,
            find_count: self.find_count,
            find_found: self.find_found,
            blocked_count: self.blocked_count,
            blocked_recent: std::mem::take(&mut self.blocked_recent),
            video_log: std::mem::take(&mut self.video_log),
            overlay_log: std::mem::take(&mut self.overlay_log),
            applied_site_host: self.applied_site_host.clone(),
        };
        self.tab_state.insert(id, extra);
    }

    /// 탭의 화면 상태를 활성 필드로 불러온다. 저장된 상태가 없으면 기본값이다.
    fn load_active_tab(&mut self, id: TabId) {
        let extra = self.tab_state.remove(&id).unwrap_or_default();
        let Some(tab) = self.tabs.get(id).cloned() else {
            return;
        };
        self.zoom = extra.zoom;
        self.find_open = extra.find_open;
        self.find_query = extra.find_query;
        self.find_focus = extra.find_focus && extra.find_open;
        self.find_count = extra.find_count;
        self.find_found = extra.find_found;
        self.blocked_count = extra.blocked_count;
        self.blocked_recent = extra.blocked_recent;
        self.video_log = extra.video_log;
        self.overlay_log = extra.overlay_log;
        self.applied_site_host = extra.applied_site_host;
        self.current_url = tab.url.clone();
        self.title = tab.title.clone();
        self.loading = tab.loading;
        self.addr = tab.url.clone();
        self.addr_focused = false;
        self.focus_addr = false;
        self.select_addr = false;
        self.suggestions.clear();
        self.suggest_index = None;
        self.suggest_for.clear();
        self.view_error = None;
        // 이미 만들어 둔 웹뷰가 있으면 그 탭의 배율을 다시 맞춘다.
        if let Some(view) = self.views.get(&id) {
            let _ = view.set_zoom(self.zoom);
        }
    }

    /// 탭을 최근 사용한 것으로 표시한다. 웹뷰 해제 때 가장 오래된 탭을 고르는 데 쓴다.
    fn touch_tab(&mut self, id: TabId) {
        self.view_use_counter = self.view_use_counter.saturating_add(1);
        self.view_used.insert(id, self.view_use_counter);
    }

    /// 다른 탭을 활성으로 바꾸고, 활성 화면 상태와 웹뷰 보이기를 바꾼다.
    fn activate_tab(&mut self, id: TabId) {
        let old = self.tabs.active_id();
        if old == id || self.tabs.get(id).is_none() {
            return;
        }
        self.park_active_tab();
        if !self.tabs.activate(id) {
            return;
        }
        if let Some(view) = self.views.get(&old) {
            let _ = view.set_visible(false);
        }
        self.load_active_tab(id);
        self.touch_tab(id);
        let label = self.tab_label(id);
        self.push_log(format!("탭 전환: {label}"));
    }

    /// 새 탭을 연다. background면 활성 탭을 바꾸지 않고, after_active면 활성 탭 바로 뒤에 둔다.
    /// 새 탭의 웹뷰는 그 탭이 처음 활성화될 때 만든다.
    fn open_tab(&mut self, url: &str, background: bool, after_active: bool) -> Option<TabId> {
        if self.tabs.len() >= tabs::MAX_TABS {
            self.push_log(format!("탭이 가득 찼습니다 (최대 {}개)", tabs::MAX_TABS));
            return None;
        }
        let old = self.tabs.active_id();
        if !background {
            self.park_active_tab();
        }
        let id = self.tabs.open(url, background, after_active);
        if background {
            self.push_log(format!("백그라운드 새 탭: {}", tabs::display_title(self.tabs.get(id).unwrap(), 40)));
            return Some(id);
        }
        if let Some(view) = self.views.get(&old) {
            let _ = view.set_visible(false);
        }
        self.load_active_tab(id);
        self.touch_tab(id);
        let label = tabs::display_title(self.tabs.active(), 24);
        self.push_log(format!("새 탭: {label}"));
        self.evict_tab_views();
        Some(id)
    }

    /// 탭을 닫는다. 활성 탭을 닫으면 오른쪽(없으면 왼쪽) 탭이 활성이 되고, 마지막 탭이면 빈 새 탭이 생긴다.
    fn close_tab(&mut self, id: TabId) {
        if self.tabs.get(id).is_none() {
            return;
        }
        let was_active = self.tabs.active_id() == id;
        let label = self.tab_label(id);
        let next = self.tabs.close(id);
        self.views.remove(&id);
        self.view_used.remove(&id);
        self.tab_state.remove(&id);
        self.favicon_textures.remove(&id);
        self.favicon_hosts.remove(&id);
        self.favicon_pending.remove(&id);
        if was_active {
            if let Some(next_id) = next {
                self.load_active_tab(next_id);
                self.touch_tab(next_id);
            }
        }
        self.push_log(format!("탭 닫음: {label}"));
    }

    /// 탭의 웹뷰를 새로고침한다. 아직 웹뷰가 없는 백그라운드 탭은 활성화될 때 새로 불러온다.
    fn reload_tab(&mut self, id: TabId) {
        let Some(tab) = self.tabs.get(id) else {
            return;
        };
        let label = tabs::display_title(tab, 24);
        if let Some(view) = self.views.get(&id) {
            if let Err(e) = view.reload() {
                self.push_log(format!("탭 새로고침 실패: {label}: {e}"));
                return;
            }
        }
        self.push_log(format!("탭 새로고침: {label}"));
    }

    /// 탭을 복제해 원본 바로 뒤에 새 탭으로 열고 활성화한다. 복제본은 고정하지 않은 일반 탭이다.
    fn duplicate_tab(&mut self, id: TabId) {
        if self.tabs.get(id).is_none() {
            return;
        }
        if self.tabs.len() >= tabs::MAX_TABS {
            self.push_log(format!("탭이 가득 찼습니다 (최대 {}개)", tabs::MAX_TABS));
            return;
        }
        let old = self.tabs.active_id();
        self.park_active_tab();
        let new_id = self.tabs.duplicate(id);
        if let Some(view) = self.views.get(&old) {
            let _ = view.set_visible(false);
        }
        self.load_active_tab(new_id);
        self.touch_tab(new_id);
        let label = self.tab_label(new_id);
        self.push_log(format!("탭 복제: {label}"));
        self.evict_tab_views();
    }

    /// 탭을 고정하거나 고정을 푼다. 고정 상태는 세션 파일에 바로 저장한다.
    fn set_tab_pinned(&mut self, id: TabId, pin: bool) {
        let Some(tab) = self.tabs.get(id) else {
            return;
        };
        if tab.pinned == pin {
            return;
        }
        let label = tabs::display_title(tab, 24);
        let changed = if pin {
            self.tabs.pin(id)
        } else {
            self.tabs.unpin(id)
        };
        if changed {
            self.push_log(format!(
                "탭 {}: {label}",
                if pin { "고정" } else { "고정 해제" }
            ));
            self.save_session_now(true);
        }
    }

    /// 기준 탭을 빼고 고정 탭이 아닌 다른 탭을 모두 닫는다.
    fn close_other_tabs(&mut self, id: TabId) {
        if self.tabs.get(id).is_none() {
            return;
        }
        let targets: Vec<TabId> = self
            .tabs
            .iter()
            .filter(|t| t.id != id && !t.pinned)
            .map(|t| t.id)
            .collect();
        self.close_tab_targets(&targets);
    }

    /// 기준 탭 오른쪽의 고정이 아닌 탭을 모두 닫는다.
    fn close_tabs_to_right(&mut self, id: TabId) {
        let Some(i) = self.tabs.index_of(id) else {
            return;
        };
        let targets: Vec<TabId> = self
            .tabs
            .iter()
            .skip(i + 1)
            .filter(|t| !t.pinned)
            .map(|t| t.id)
            .collect();
        self.close_tab_targets(&targets);
    }

    /// 여러 탭을 순서대로 닫고 닫은 탭의 웹뷰와 상태를 정리한다. 활성 탭이 닫혔으면 새 활성 탭을 불러온다.
    fn close_tab_targets(&mut self, targets: &[TabId]) {
        if targets.is_empty() {
            return;
        }
        let active_before = self.tabs.active_id();
        let labels: Vec<String> = targets.iter().map(|id| self.tab_label(*id)).collect();
        let Some(next) = self.tabs.close_by_ids(targets) else {
            return;
        };
        for id in targets {
            self.views.remove(id);
            self.view_used.remove(id);
            self.tab_state.remove(id);
            self.favicon_textures.remove(id);
            self.favicon_hosts.remove(id);
            self.favicon_pending.remove(id);
            if self.visibility_for == Some(*id) {
                self.visibility_for = None;
            }
        }
        for label in &labels {
            self.push_log(format!("탭 닫음: {label}"));
        }
        if self.tabs.active_id() != active_before {
            let next_id = self.tabs.active_id();
            let _ = next;
            self.load_active_tab(next_id);
            self.touch_tab(next_id);
        }
    }

    /// 가장 최근에 닫은 탭을 다시 연다. 그 탭의 웹뷰는 활성화되면 그 주소로 새로 만든다.
    fn reopen_closed_tab(&mut self) {
        if self.tabs.len() >= tabs::MAX_TABS {
            self.push_log(format!("탭이 가득 찼습니다 (최대 {}개)", tabs::MAX_TABS));
            return;
        }
        let old = self.tabs.active_id();
        self.park_active_tab();
        let Some(id) = self.tabs.reopen_closed() else {
            // 복구할 탭이 없으면 활성 탭은 그대로다.
            if let Some(extra) = self.tab_state.remove(&old) {
                self.zoom = extra.zoom;
                self.find_open = extra.find_open;
                self.find_query = extra.find_query;
                self.find_focus = extra.find_focus;
                self.find_count = extra.find_count;
                self.find_found = extra.find_found;
                self.blocked_count = extra.blocked_count;
                self.blocked_recent = extra.blocked_recent;
                self.video_log = extra.video_log;
                self.overlay_log = extra.overlay_log;
                self.applied_site_host = extra.applied_site_host;
            }
            self.push_log("다시 열 탭이 없습니다");
            return;
        };
        if let Some(view) = self.views.get(&old) {
            let _ = view.set_visible(false);
        }
        self.load_active_tab(id);
        self.touch_tab(id);
        let label = self.tab_label(id);
        self.push_log(format!("닫은 탭 다시 열기: {label}"));
    }

    /// 열린 웹뷰가 MAX_TAB_VIEWS개를 넘으면 가장 오래 안 쓴 백그라운드 탭의 웹뷰를 해제한다.
    /// 탭 줄의 주소·제목은 남고, 그 탭을 다시 활성화하면 그 주소로 웹뷰를 새로 만든다.
    fn evict_tab_views(&mut self) {
        while self.views.len() > MAX_TAB_VIEWS {
            let used: Vec<(TabId, u64)> = self
                .views
                .keys()
                .map(|id| (*id, self.view_used.get(id).copied().unwrap_or(0)))
                .collect();
            let active = self.tabs.active_id();
            let Some(victim) = lru_eviction_victim(active, &used, MAX_TAB_VIEWS) else {
                break;
            };
            self.views.remove(&victim);
            self.view_used.remove(&victim);
            self.tab_state.remove(&victim);
            if self.visibility_for == Some(victim) {
                self.visibility_for = None;
            }
            let label = self.tab_label(victim);
            self.push_log(format!("탭 웹뷰 해제(메모리): {label}"));
        }
    }

    /// 지금 탭 목록으로 세션 파일을 저장한다. quiet면 실패도 기록하지 않는다(30초 주기 저장).
    fn save_session_now(&mut self, quiet: bool) {
        let Some(dir) = appdata_dir() else {
            return;
        };
        let path = dir.join(session::FILE_NAME);
        let sess = session_from_tabs(&self.tabs);
        match session::save(&path, &sess) {
            Ok(()) => {
                if !quiet {
                    self.push_log(format!("세션 저장: 탭 {}개", sess.tabs.len()));
                }
            }
            Err(e) => {
                if !quiet {
                    self.push_log(format!("세션 저장 실패: {e}"));
                }
            }
        }
    }

    /// 백그라운드 탭의 페이지별 상태(차단 목록·영상·가림막·찾기 결과)를 비운다.
    fn reset_tab_extra_state(&mut self, id: TabId) {
        if let Some(extra) = self.tab_state.get_mut(&id) {
            extra.blocked_count = 0;
            extra.blocked_recent.clear();
            extra.video_log.clear();
            extra.overlay_log.clear();
            extra.find_count = None;
            extra.find_found = false;
        }
    }

    /// 시작 직후 창이 최소화·숨김 상태로 떴는지 지켜보고, 그렇다면 한 번만 복원 명령을 보낸다.
    /// 창 상태(최소화·포커스·보임)가 바뀌면 기록 파일에 남긴다. 스크린샷 모드에서는 건너뛴다.
    fn watch_window_state(&mut self, ctx: &egui::Context) {
        if self.screenshot_path.is_some() {
            return;
        }
        let (vp_minimized, focused, fullscreen, size) = ctx.input(|i| {
            let vp = i.viewport();
            let size = vp
                .inner_rect
                .map(|r| (r.width().round() as i32, r.height().round() as i32));
            (vp.minimized, vp.focused.unwrap_or(false), vp.fullscreen.unwrap_or(false), size)
        });
        let (iconic, visible) = self.window_flags();
        let minimized = vp_minimized.unwrap_or(iconic);
        let state = WindowState { minimized, focused, visible, fullscreen, size };
        let elapsed = self.started_at.elapsed().as_secs_f32();
        let frame_index = self.startup_frames;
        self.startup_frames = self.startup_frames.saturating_add(1);
        // 첫 프레임은 eframe이 첫 그림을 그리기 전까지 창을 숨겨 둔 때라 기준 상태로 삼지 않는다.
        if frame_index > 0 {
            let detail = window_state_detail(state, elapsed);
            for line in window_state_changes(self.last_window_state, state) {
                self.push_log(format!("{line}{detail}"));
            }
            self.last_window_state = Some(state);
        }
        if frame_index < STARTUP_RESTORE_FRAMES {
            ctx.request_repaint();
        }
        if let Some(reason) = startup_restore_reason(
            frame_index,
            Some(minimized),
            Some(visible),
            self.startup_restored,
        ) {
            self.startup_restored = true;
            self.push_log(format!("시작 창 복원: {reason} (시작 후 {elapsed:.2}초)"));
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            // egui 명령이 닿지 않는 경우(Win32 수준에서 숨김·최소화가 고정된 경우)를 대비한 직접 복원.
            #[cfg(windows)]
            if let Some(hwnd) = self.main_hwnd.and_then(win32_window::is_valid) {
                win32_window::restore(hwnd);
            }
        }
    }

    /// 이 프로세스의 최상위 창을 찾아 (최소화, 보임) 상태를 Win32에서 읽는다.
    /// egui 0.29의 `ViewportInfo`에는 visible이 없어 창 보임 여부는 직접 확인한다.
    /// 창 핸들을 찾지 못하면 (false, true)로 본다.
    fn window_flags(&mut self) -> (bool, bool) {
        #[cfg(windows)]
        {
            let hwnd = self.main_hwnd.and_then(win32_window::is_valid).or_else(|| {
                let found = win32_window::find_main_window(APP_NAME);
                self.main_hwnd = found.map(|h| h as usize);
                found
            });
            match hwnd {
                Some(h) => (win32_window::is_iconic(h), win32_window::is_visible(h)),
                None => (false, true),
            }
        }
        #[cfg(not(windows))]
        {
            (false, true)
        }
    }

    /// '이 도메인 차단' 버튼 처리. 호스트에서 등록 도메인을 만들어 도메인 차단 목록에 넣고 결과를 기록 패널에 남긴다.
    fn block_domain(&mut self, host: &str) {
        let domain = dns::registrable_domain(host);
        let result = proxy::add_user_block_domain(&domain);
        let line = block_domain_log(&domain, &result);
        self.push_log(line);
    }

    /// 지금 페이지 주소의 호스트. http(s)가 아니거나 호스트가 없으면 None이다.
    fn current_host(&self) -> Option<String> {
        url_host(&self.current_url)
    }

    /// 이 사이트에 적용할 가림막·레이어 광고 제거 값. 사이트 규칙이 있으면 전역 값보다 우선한다.
    fn effective_remove_overlays(&self, host: &str) -> bool {
        self.sites
            .rule_for_host(host)
            .and_then(|rule| rule.remove_overlays)
            .unwrap_or(self.remove_overlays)
    }

    /// 이 사이트에 적용할 팝업 정책. 사이트 규칙이 있으면 전역 값보다 우선한다.
    fn effective_popup_policy(&self, host: &str) -> PopupPolicy {
        self.sites
            .rule_for_host(host)
            .and_then(|rule| rule.popup_policy.as_deref())
            .and_then(parse_popup_policy)
            .unwrap_or(self.popup_policy)
    }

    /// 이 사이트에 적용할 자동재생 모드. 0=전역(허용), 1=허용, 2=차단.
    fn effective_autoplay_mode(&self, host: &str) -> u8 {
        match self.sites.rule_for_host(host).and_then(|rule| rule.autoplay) {
            Some(true) => 1,
            Some(false) => 2,
            None => 0,
        }
    }

    /// 활성 탭 페이지의 호스트가 바뀌었을 때 사이트별 설정을 그 웹뷰에 반영한다.
    fn apply_site_for_url(&mut self, url: &str) {
        let active = self.tabs.active_id();
        self.apply_site_for_tab(active, url);
    }

    /// 지정한 탭의 페이지 주소에 맞는 사이트별 설정을 그 탭의 웹뷰에 반영한다.
    /// 활성 탭이면 적용한 호스트를 기억해 같은 호스트에서 반복 적용하지 않는다.
    fn apply_site_for_tab(&mut self, tab_id: TabId, url: &str) {
        let is_active = tab_id == self.tabs.active_id();
        let host = url_host(url);
        if is_active && host == self.applied_site_host {
            return;
        }
        let remove_overlays = match host.as_deref() {
            Some(h) => self.effective_remove_overlays(h),
            None => self.remove_overlays,
        };
        let popup_policy = match host.as_deref() {
            Some(h) => self.effective_popup_policy(h),
            None => self.popup_policy,
        };
        let autoplay = host.as_deref().map(|h| self.effective_autoplay_mode(h)).unwrap_or(0);
        if let Some(view) = self.views.get(&tab_id) {
            view.set_remove_overlays(remove_overlays);
            view.set_popup_policy(popup_policy);
            view.set_site_autoplay(autoplay);
        }
        if let Some(h) = host.as_deref() {
            if self.sites.rule_for_host(h).is_some_and(|rule| rule.has_site_settings()) {
                let autoplay_label = match autoplay {
                    1 => "허용",
                    2 => "차단",
                    _ => "전역",
                };
                let line = format!(
                    "사이트별 설정 적용: {h} (가림막 {}, 팝업 {}, 자동재생 {})",
                    onoff(remove_overlays),
                    popup_policy_label(popup_policy),
                    autoplay_label
                );
                let line = if is_active {
                    line
                } else {
                    background_tab_log_line(&self.tab_label(tab_id), &line)
                };
                self.push_log(line);
            }
        }
        if is_active {
            self.applied_site_host = host;
        } else if let Some(extra) = self.tab_state.get_mut(&tab_id) {
            extra.applied_site_host = host;
        }
    }

    /// 사이트 목록을 바꾼 뒤 저장하고 지금 페이지에 다시 적용한다.
    fn commit_site_settings(&mut self, note: String) {
        if let Err(e) = self.sites.save() {
            self.push_log(format!("사이트별 설정 저장 실패: {e}"));
        } else {
            self.push_log(note);
        }
        self.applied_site_host = None;
        let url = self.current_url.clone();
        self.apply_site_for_url(&url);
    }

    /// 페이지마다 초기화하는 상태(차단 팝업 수·영상·가림막 묶음·찾기 결과)를 비운다.
    fn reset_page_state(&mut self) {
        self.blocked_count = 0;
        self.blocked_recent.clear();
        self.video_log.clear();
        self.overlay_log.clear();
        self.find_count = None;
        self.find_found = false;
    }

    /// 웹뷰가 보낸 모든 사건을 발생 순서대로 처리한다. 사건마다 어느 탭의 웹뷰가 보냈는지 탭 번호로 구분해
    /// 그 탭의 상태에 반영한다. 활성 탭이면 화면 상태와 기록 파일도 여기서 갱신한다.
    fn drain_engine_events(&mut self, ctx: &egui::Context) {
        let ids: Vec<TabId> = self
            .tabs
            .iter()
            .map(|t| t.id)
            .filter(|id| self.views.contains_key(id))
            .collect();
        for tab_id in ids {
            let events = match self.views.get(&tab_id) {
                Some(view) => view.poll_engine_events(),
                None => continue,
            };
            for event in events {
                let is_active = self.tabs.active_id() == tab_id;
                match event {
                    EngineEvent::Web(web) => self.handle_web_event(ctx, tab_id, is_active, web),
                    EngineEvent::Ui(ui_event) => {
                        // 조작 이벤트는 활성 탭 웹뷰가 보낸 것만 반영한다.
                        if is_active {
                            self.handle_ui_event(ctx, ui_event);
                        }
                    }
                    EngineEvent::Blocked(url) => {
                        if is_active {
                            self.push_log(format!("팝업 차단: {url}"));
                            self.blocked_count += 1;
                            keep_recent(&mut self.blocked_recent, url);
                        } else {
                            let label = self.tab_label(tab_id);
                            self.push_log(format!("[탭 {label}] 팝업 차단: {url}"));
                            let extra = self.tab_extra_mut(tab_id);
                            extra.blocked_count += 1;
                            keep_recent(&mut extra.blocked_recent, url);
                        }
                    }
                    EngineEvent::Background(event) => match event {
                        BackgroundPopupEvent::Opened { url } => {
                            let line = background_open_log(&url);
                            if is_active {
                                self.push_log(line);
                                self.blocked_count += 1;
                                keep_recent(
                                    &mut self.blocked_recent,
                                    format!("{BACKGROUND_OPEN_PREFIX}{url}"),
                                );
                            } else {
                                let label = self.tab_label(tab_id);
                                self.push_log(background_tab_log_line(&label, &line));
                                let extra = self.tab_extra_mut(tab_id);
                                extra.blocked_count += 1;
                                keep_recent(
                                    &mut extra.blocked_recent,
                                    format!("{BACKGROUND_OPEN_PREFIX}{url}"),
                                );
                            }
                        }
                        BackgroundPopupEvent::Closed { host } => {
                            let line = background_closed_log(&host);
                            if is_active {
                                self.push_log(line);
                            } else {
                                let label = self.tab_label(tab_id);
                                self.push_log(background_tab_log_line(&label, &line));
                            }
                        }
                    },
                    EngineEvent::Video(status) => {
                        if is_active {
                            if let Some(line) = self.video_log.update(&status) {
                                self.push_log(line);
                            }
                        } else {
                            let line = self.tab_extra_mut(tab_id).video_log.update(&status);
                            if let Some(line) = line {
                                // 백그라운드 탭의 영상 재생 기록에는 탭 표시를 붙인다.
                                let label = self.tab_label(tab_id);
                                self.push_log(background_tab_log_line(&label, &line));
                            }
                        }
                    }
                    EngineEvent::Overlay(removal) => {
                        if is_active {
                            if let Some(line) = self.overlay_log.update(&removal) {
                                self.push_log(line);
                            }
                        } else {
                            let line = self.tab_extra_mut(tab_id).overlay_log.update(&removal);
                            if let Some(line) = line {
                                let label = self.tab_label(tab_id);
                                self.push_log(background_tab_log_line(&label, &line));
                            }
                        }
                    }
                    EngineEvent::Find { query, found, count } => {
                        if is_active && query == self.find_query {
                            self.find_found = found;
                            self.find_count = Some(count);
                        }
                    }
                    EngineEvent::DownloadStarted { url, path } => {
                        let id = self.downloads.start(&url, &path, history::now_unix());
                        let line = self
                            .downloads
                            .items()
                            .iter()
                            .rev()
                            .find(|item| item.id == id)
                            .map(downloads::log_line);
                        if let Some(line) = line {
                            self.push_log(line);
                        }
                    }
                    EngineEvent::DownloadFinished { url, path, success } => {
                        let finished = self.downloads.finish(
                            &url,
                            path.as_deref(),
                            success,
                            history::now_unix(),
                        );
                        let line = finished
                            .and_then(|id| self.downloads.items().iter().find(|item| item.id == id))
                            .map(downloads::log_line)
                            .unwrap_or_else(|| {
                                format!("다운로드 {}: {url}", if success { "완료" } else { "실패" })
                            });
                        self.push_log(line);
                    }
                    EngineEvent::NewTab(url) => {
                        // 새 탭 팝업 정책: target=_blank·window.open을 백그라운드 새 탭으로 연다.
                        self.open_tab(&url, true, false);
                    }
                    EngineEvent::FaviconReport(raw) => {
                        if let Some(href) = favicon::parse_report(&raw) {
                            self.request_favicon(ctx, tab_id, &href);
                        }
                    }
                }
            }
        }
    }

    /// 웹 이벤트 하나를 그 탭의 상태에 반영한다.
    fn handle_web_event(&mut self, ctx: &egui::Context, tab_id: TabId, is_active: bool, web: WebEvent) {
        // 현재 페이지 주소는 UrlChanged 사건에서만 갱신한다. LoadStarted에서 웹뷰 주소를 다시 읽어
        // 덮어쓰면 dedupe가 뒤따르는 같은 UrlChanged를 버릴 때 최종 주소가 아닌 값이 남을 수 있다.
        if let Some(url) = url_from_web_event(&web) {
            let url = url.to_string();
            self.tabs.set_url(tab_id, &url);
            self.refresh_tab_favicon(ctx, tab_id, &url);
            if is_active {
                self.current_url = url.clone();
                self.reset_page_state();
                if !self.addr_focused {
                    self.addr = url.clone();
                    self.suggestions.clear();
                    self.suggest_index = None;
                    self.suggest_for.clear();
                }
                // 사이트별 설정도 주소가 바뀌는 UrlChanged에서 적용한다.
                self.apply_site_for_url(&url);
            } else {
                // 백그라운드 탭도 그 탭의 웹뷰에 사이트별 설정을 반영한다.
                self.apply_site_for_tab(tab_id, &url);
            }
        }
        match web {
            WebEvent::UrlChanged(_) => {
                // SPA가 주소만 바꾼 경우에도 파비콘을 다시 찾아 보고하게 한다.
                let script = favicon::favicon_script();
                if let Some(view) = self.views.get(&tab_id) {
                    let _ = view.eval(script);
                }
            }
            WebEvent::TitleChanged(title) => {
                self.tabs.set_title(tab_id, &title);
                if is_active {
                    self.title = title.clone();
                    if !self.current_url.is_empty() {
                        self.history.set_title(&self.current_url, &title);
                        if let Err(e) = self.history.save() {
                            self.push_log(format!("방문 기록 저장 실패: {e}"));
                        }
                    }
                } else {
                    let url = self.tabs.get(tab_id).map(|t| t.url.clone()).unwrap_or_default();
                    if !url.is_empty() && !url.to_ascii_lowercase().starts_with("about:") {
                        self.history.set_title(&url, &title);
                        if let Err(e) = self.history.save() {
                            self.push_log(format!("방문 기록 저장 실패: {e}"));
                        }
                    }
                }
            }
            WebEvent::LoadStarted => {
                self.tabs.set_loading(tab_id, true);
                if is_active {
                    self.loading = true;
                    // 같은 주소를 다시 불러올 때도 이전 페이지의 보고가 새 상태를 더럽히지 않게 한다.
                    self.reset_page_state();
                    // current_url과 사이트별 설정은 UrlChanged에서만 다룬다(여기서 view.url()로 덮어쓰지 않는다).
                    self.push_log("페이지 불러오기 시작");
                } else {
                    self.reset_tab_extra_state(tab_id);
                }
            }
            WebEvent::LoadFinished => {
                self.tabs.set_loading(tab_id, false);
                // 로드가 끝나면 페이지에 파비콘 찾기 스크립트를 실행해 보고를 받는다.
                let script = favicon::favicon_script();
                if let Some(view) = self.views.get(&tab_id) {
                    let _ = view.eval(script);
                }
                if is_active {
                    self.loading = false;
                    self.push_log("페이지 불러오기 완료");
                    let url = self
                        .views
                        .get(&tab_id)
                        .and_then(|v| v.url())
                        .filter(|u| !u.is_empty())
                        .unwrap_or_else(|| self.current_url.clone());
                    if !url.is_empty() && !url.to_ascii_lowercase().starts_with("about:") {
                        self.history.record(&url, &self.title, history::now_unix());
                        self.history.prune(history::DEFAULT_MAX_ENTRIES);
                        if let Err(e) = self.history.save() {
                            self.push_log(format!("방문 기록 저장 실패: {e}"));
                        }
                    }
                    if self.find_open && !self.find_query.is_empty() {
                        self.run_find(true);
                    }
                } else {
                    let url = self
                        .views
                        .get(&tab_id)
                        .and_then(|v| v.url())
                        .filter(|u| !u.is_empty())
                        .unwrap_or_else(|| {
                            self.tabs.get(tab_id).map(|t| t.url.clone()).unwrap_or_default()
                        });
                    let title = self.tabs.get(tab_id).map(|t| t.title.clone()).unwrap_or_default();
                    if !url.is_empty() && !url.to_ascii_lowercase().starts_with("about:") {
                        self.history.record(&url, &title, history::now_unix());
                        self.history.prune(history::DEFAULT_MAX_ENTRIES);
                        if let Err(e) = self.history.save() {
                            self.push_log(format!("방문 기록 저장 실패: {e}"));
                        }
                    }
                }
            }
        }
    }

    /// 웹뷰의 조작 이벤트(단축키·포커스·전체 화면) 하나를 활성 탭 기준으로 처리한다.
    fn handle_ui_event(&mut self, ctx: &egui::Context, ui_event: UiEvent) {
        match ui_event {
            UiEvent::Shortcut(sc) => self.apply_shortcut(ctx, sc),
            // 웹뷰가 포커스를 얻으면 열린 egui 오버레이·팝업·컨텍스트 메뉴를 모두 닫는다.
            UiEvent::PageFocused => {
                self.release_address_focus(ctx);
                self.overlay_close_reason = Some("웹뷰 포커스");
                self.close_all_overlays(ctx);
            }
            UiEvent::PagePressed => {
                self.release_address_focus(ctx);
                self.overlay_close_reason = Some("웹뷰 누름");
                self.close_all_overlays(ctx);
                self.web_cmd(|v| v.focus());
            }
            UiEvent::Fullscreen(on) => {
                self.fullscreen = on;
                ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(on));
            }
        }
    }

    /// 북마크를 넣거나 뺀다. 툴바 ☆ 버튼과 Ctrl+D가 부른다.
    fn toggle_bookmark(&mut self) {
        let Some(url) = bookmarkable_url(&self.current_url).map(str::to_string) else {
            self.push_log("이 페이지는 북마크에 넣을 수 없습니다");
            return;
        };
        if self.bookmarks.contains(&url) {
            self.bookmarks.remove(&url);
            if let Err(e) = self.bookmarks.save() {
                self.push_log(format!("북마크 저장 실패: {e}"));
            } else {
                self.push_log(format!("북마크 삭제: {url}"));
            }
        } else if self.bookmarks.is_full() {
            self.push_log(format!(
                "북마크가 가득 찼습니다 (최대 {}개)",
                bookmarks::MAX_BOOKMARKS
            ));
        } else {
            let title = if self.title.trim().is_empty() || self.title == APP_NAME {
                url.clone()
            } else {
                self.title.clone()
            };
            self.bookmarks.add(&title, &url);
            if let Err(e) = self.bookmarks.save() {
                self.push_log(format!("북마크 저장 실패: {e}"));
            } else {
                self.push_log(format!("북마크 추가: {title} ({url})"));
            }
        }
    }

    /// 방문 기록을 지우고 파일에도 반영한다.
    fn clear_history(&mut self) {
        self.history.clear();
        if let Err(e) = self.history.save() {
            self.push_log(format!("방문 기록 저장 실패: {e}"));
        } else {
            self.push_log("방문 기록 지움");
        }
        self.suggestions.clear();
        self.suggest_index = None;
        self.suggest_for.clear();
    }

    /// 주소창 입력에 맞는 자동완성 후보(방문 기록, 북마크)를 다시 만든다.
    fn update_suggestions(&mut self) {
        let query = self.addr.trim().to_string();
        if !self.addr_focused || query.is_empty() {
            self.suggestions.clear();
            self.suggest_index = None;
            self.suggest_for.clear();
            return;
        }
        if query != self.suggest_for {
            self.suggest_for = query.clone();
            self.suggest_index = None;
        }
        // 후보는 (주소, 제목)으로 모아 정규화 키로 합친다. 북마크와 겹치면 ★ 표시를 남긴다.
        let history_hits: Vec<(String, String)> = self
            .history
            .suggest(&query, 6)
            .into_iter()
            .map(|v| (v.url.clone(), v.title.clone()))
            .collect();
        let bookmark_hits: Vec<(String, String)> = self
            .bookmarks
            .search(&query)
            .into_iter()
            .map(|b| (b.url.clone(), b.title.clone()))
            .collect();
        self.suggestions = merge_suggestions(&history_hits, &bookmark_hits, 8);
        if self.suggest_index.is_some_and(|i| i >= self.suggestions.len()) {
            self.suggest_index = None;
        }
    }

    /// 자동완성 목록에서 고른 항목이나 입력한 글자로 이동한다.
    fn go(&mut self) {
        if let Some(index) = self.suggest_index {
            if let Some((url, _)) = self.suggestions.get(index).cloned() {
                self.navigate_to(&url);
                return;
            }
        }
        let input = self.addr.trim().to_string();
        if input.is_empty() {
            return;
        }
        let url = match omnibox::interpret(&input, self.search_engine) {
            Interpretation::Url(url) => url,
            Interpretation::Search(url) => url,
        };
        self.navigate_to(&url);
    }

    /// 주소로 이동하고 주소창·자동완성 목록을 정리한다.
    fn navigate_to(&mut self, url: &str) {
        let url = url.trim().to_string();
        if url.is_empty() {
            return;
        }
        self.addr = url.clone();
        self.suggestions.clear();
        self.suggest_index = None;
        self.suggest_for.clear();
        self.web_cmd(|v| v.navigate(&url));
    }

    /// 웹뷰 위에 egui 메뉴·팝업·콤보·자동완성이 떠 있는 동안 웹뷰를 숨기고, 닫히면 다시 보인다.
    /// 상태가 바뀔 때만 호출하고 기록 패널과 기록 파일에도 한 줄 남긴다.
    fn apply_webview_visibility(&mut self, cover: Option<&'static str>) {
        let active = self.tabs.active_id();
        let want_hidden = cover.is_some();
        let same_view = self.visibility_for == Some(active);
        if same_view && self.webview_hidden_reason == cover {
            return;
        }
        let prev_hidden = self.webview_hidden_reason.is_some();
        let Some(view) = self.views.get(&active) else {
            self.webview_hidden_reason = cover;
            self.visibility_for = Some(active);
            return;
        };
        let result = view.set_visible(!want_hidden);
        self.webview_hidden_reason = cover;
        self.visibility_for = Some(active);
        match result {
            Ok(()) => {
                if let Some(reason) = cover {
                    if prev_hidden == want_hidden && same_view {
                        self.push_log(format!("웹뷰 숨김 이유 변경: {reason}"));
                    } else {
                        self.push_log(format!("웹뷰 숨김: {reason}"));
                    }
                } else {
                    self.push_log("웹뷰 표시");
                }
            }
            Err(e) => {
                self.push_log(format!(
                    "웹뷰 {} 오류: {e}",
                    if want_hidden { "숨김" } else { "표시" }
                ));
            }
        }
    }

    /// 페이지 배율을 바꾸고 기록 패널에 남긴다.
    fn set_zoom(&mut self, factor: f64) {
        self.zoom = factor;
        self.web_cmd(|v| v.set_zoom(factor));
        self.push_log(format!("페이지 배율: {}", page_tools::zoom_label(factor)));
    }

    /// 찾기 입력줄을 열고 입력칸에 포커스를 준다.
    fn open_find(&mut self) {
        self.find_open = true;
        self.find_focus = true;
        // 웹뷰가 키보드 포커스를 가졌으면 부모 창으로 돌려야 찾기 입력을 받는다.
        self.web_cmd(|v| v.focus_parent());
    }

    /// 찾기 입력줄을 닫고 페이지의 선택을 푼다.
    fn close_find(&mut self, ctx: &egui::Context) {
        self.find_open = false;
        self.find_focus = false;
        self.find_count = None;
        self.find_found = false;
        ctx.memory_mut(|m| m.surrender_focus(find_id()));
        let js = page_tools::clear_find_script();
        self.web_cmd(|v| v.eval(&js));
        self.web_cmd(|v| v.focus());
    }

    /// 지금 찾기 글자로 페이지를 찾는다. forward=false면 이전 항목으로 간다.
    fn run_find(&mut self, forward: bool) {
        if self.find_query.is_empty() {
            let js = page_tools::clear_find_script();
            self.web_cmd(|v| v.eval(&js));
            self.find_count = None;
            self.find_found = false;
            return;
        }
        let js = page_tools::find_script(&self.find_query, forward, false);
        self.web_cmd(|v| v.eval(&js));
    }

    /// 상단 오버레이(우회 패널·더보기 메뉴·북마크 목록) 중 하나라도 열려 있는지.
    fn overlay_open(&self) -> bool {
        self.bypass_panel_open || self.more_open || self.bookmarks_open
    }

    /// 열린 상단 오버레이와 하위 목록을 모두 닫는다.
    fn close_overlays(&mut self) {
        if self.overlay_close_reason.is_none() {
            self.overlay_close_reason = Some("닫기");
        }
        self.bypass_panel_open = false;
        self.more_open = false;
        self.bookmarks_open = false;
        self.blocked_list_open = false;
        self.more_history_open = false;
        self.more_downloads_open = false;
        self.more_blocklist_open = false;
        self.block_clear_armed = false;
        self.more_search_open = false;
    }

    /// 자체 오버레이뿐 아니라 egui가 관리하는 팝업 드롭다운과 컨텍스트 메뉴까지 모두 닫는다.
    /// 웹뷰가 포커스를 얻거나 바깥 클릭으로 오버레이를 닫을 때 부른다.
    fn close_all_overlays(&mut self, ctx: &egui::Context) {
        if self.overlay_close_reason.is_none() {
            self.overlay_close_reason = Some("닫기");
        }
        self.close_overlays();
        ctx.memory_mut(|m| m.close_popup());
        close_egui_context_menu(ctx);
    }

    /// 지금 열려 있는 오버레이 이름 목록. SNI_INPUT_TRACE 진단의 열림·닫힘 기록에 쓴다.
    fn open_overlay_names(&self, ctx: &egui::Context) -> Vec<&'static str> {
        let mut names = Vec::new();
        if ctx.is_context_menu_open() {
            names.push("탭 메뉴");
        }
        if self.more_open {
            names.push("더보기 메뉴");
        }
        if self.bypass_panel_open {
            names.push("우회 패널");
        }
        if self.bookmarks_open {
            names.push("북마크 목록");
        }
        if self.addr_focused && !self.suggestions.is_empty() {
            names.push("주소창 자동완성");
        }
        if ctx.memory(|m| m.any_popup_open()) {
            names.push("팝업");
        }
        names
    }

    /// SNI_INPUT_TRACE 진단: 프레임 끝에 오버레이의 열림·닫힘 변화를 기록 파일에만 남긴다.
    /// 닫힘 이유는 이번 프레임에 close_overlays·close_all_overlays를 부른 쪽이 남긴 값을 쓰고,
    /// egui가 스스로 닫은 메뉴·팝업은 입력 상태(Escape·누름·그 밖의 선택)로 이유를 정한다.
    fn trace_overlay_changes(&mut self, ctx: &egui::Context) {
        let current = self.open_overlay_names(ctx);
        let prev = std::mem::take(&mut self.trace_overlays);
        for name in &current {
            if !prev.contains(name) {
                self.logfile_only(&format!("오버레이: 열림 {name}"));
            }
        }
        for name in &prev {
            if !current.contains(name) {
                let reason = self.overlay_close_reason.unwrap_or(if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                    "Escape"
                } else if ctx.input(|i| i.pointer.any_pressed()) {
                    "바깥 클릭"
                } else {
                    "선택"
                });
                self.logfile_only(&format!("오버레이: 닫힘 {name} {reason}"));
            }
        }
        self.overlay_close_reason = None;
        self.trace_overlays = current;
    }

    /// 하단 패킷 처리 기록 패널을 접거나 펴고 설정 파일에 저장한다.
    fn toggle_log_panel(&mut self) {
        self.log_open = !self.log_open;
        self.push_log(format!(
            "패킷 처리 기록 패널: {}",
            if self.log_open { "펼침" } else { "접힘" }
        ));
        self.save_current_settings();
    }

    /// 기록 파일에만 조용히 한 줄 남긴다. 업데이트 확인 실패처럼 패널에 띄우지 않을 기록에 쓴다.
    fn logfile_only(&self, line: &str) {
        if let Some(file) = &self.logfile {
            file.write_line(line);
        }
    }

    /// 업데이트 확인 때가 되면 백그라운드 스레드에서 최신 릴리스를 조회한다.
    /// 시작 30초가 지났고, 설정 check_updates가 켜져 있고, 마지막 확인에서 하루가 지났을 때만 한 번 시작한다.
    /// SNI_UPDATE_TEST_CURRENT로 기준 버전을 바꾼 테스트 중에는 하루 간격을 무시하되 마지막 확인 시각은 저장하지 않는다.
    fn maybe_start_update_check(&mut self, ctx: &egui::Context) {
        if !self.check_updates
            || self.update_rx.is_some()
            || self.download_rx.is_some()
            || self.update_state.shows_update()
        {
            return;
        }
        if self.started_at.elapsed() < std::time::Duration::from_secs(UPDATE_CHECK_DELAY_SECS) {
            return;
        }
        let Some(port) = self.proxy_port else {
            return;
        };
        let test_override = update::test_override_active();
        let now = history::now_unix();
        if !update_check_is_due(self.last_update_check, now, test_override) {
            return;
        }
        if test_override {
            // 간격은 무시하되 같은 실행에서 확인을 반복하지는 않는다. 마지막 확인 시각도 저장하지 않는다.
            if self.update_test_checked {
                return;
            }
            self.update_test_checked = true;
        } else {
            self.last_update_check = now;
            self.save_current_settings();
        }
        self.spawn_update_check(ctx, port);
    }

    /// ⋯ 메뉴의 "업데이트 확인"을 누르면 하루 간격과 관계없이 바로 최신 릴리스를 조회한다.
    /// 이미 확인·내려받기 중이거나 새 버전을 찾아 둔 상태면 아무것도 하지 않는다.
    fn start_manual_update_check(&mut self, ctx: &egui::Context) {
        if self.update_rx.is_some() || self.download_rx.is_some() || self.update_state.shows_update() {
            return;
        }
        let Some(port) = self.proxy_port else {
            self.update_check_note = Some("확인 실패".to_string());
            self.push_log("업데이트 확인 실패: 로컬 프록시 없음".to_string());
            return;
        };
        if !update::test_override_active() {
            self.last_update_check = history::now_unix();
            self.save_current_settings();
        }
        self.update_check_manual = true;
        self.update_check_note = Some("확인 중…".to_string());
        self.spawn_update_check(ctx, port);
    }

    /// 백그라운드 스레드에서 GitHub 최신 릴리스를 조회하고 결과를 update_rx로 보낸다.
    fn spawn_update_check(&mut self, ctx: &egui::Context, port: u16) {
        let (tx, rx) = channel::<UpdateMsg>();
        self.update_rx = Some(rx);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = update::fetch_latest(port).and_then(|json| {
                update::parse_latest(&json)
                    .ok_or_else(|| "릴리스 응답을 해석하지 못했습니다".to_string())
            });
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }

    /// 백그라운드 업데이트 확인 결과를 반영한다. 새 버전이면 ⋯ 버튼의 점과 메뉴 항목이 생기고,
    /// 설치 주소와 SHA256 해시가 둘 다 있으면 바로 설치 파일 내려받기를 시작한다.
    /// 최신이거나 실패하면 아무것도 보이지 않는다. 실패는 기록 파일에만 남긴다.
    fn poll_update_check(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.update_rx else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(_) => return,
        };
        self.update_rx = None;
        let current = update::current_version();
        // 직접 누른 확인은 결과를 기록 패널에도 보인다. 자동 확인은 기록 파일에만 남긴다.
        let manual = std::mem::take(&mut self.update_check_manual);
        self.update_check_note = manual_check_note(&result, &current);
        if manual {
            let line = match &result {
                Ok(release) if update::is_newer(&current, release.version) => {
                    format!("업데이트 확인: 새 버전 {} (현재 {})", release.tag, current)
                }
                Ok(release) => format!("업데이트 확인: 최신 버전입니다 ({}, 현재 {})", release.tag, current),
                Err(e) => format!("업데이트 확인 실패: {e}"),
            };
            self.push_log(line);
        }
        match result {
            Ok(release) => {
                if update::is_newer(&current, release.version) {
                    if !manual {
                        self.logfile_only(&format!(
                        "업데이트 확인: 새 버전 {} (현재 {})",
                        release.tag, current
                    ));
                    }
                    self.apply_release_for_update(ctx, release);
                } else {
                    self.update_state = UpdateState::None;
                    if !manual {
                        self.logfile_only(&format!(
                        "업데이트 확인: 최신 {} (현재 {})",
                        release.tag, current
                    ));
                    }
                }
            }
            Err(e) => {
                if !manual {
                    self.logfile_only(&format!("업데이트 확인 실패: {e}"));
                }
            }
        }
    }

    /// 새 버전을 확인한 뒤의 상태 전이. 설치 주소와 SHA256 해시가 둘 다 있으면
    /// 백그라운드 스레드에서 설치 파일을 내려받고, 없으면 자동 설치하지 않고 릴리스 페이지 열기로 둔다.
    fn apply_release_for_update(&mut self, ctx: &egui::Context, release: update::Release) {
        let Some(port) = self.proxy_port else {
            self.update_state = UpdateState::Failed {
                release,
                reason: "로컬 프록시 없음".to_string(),
            };
            return;
        };
        let can_download = release.setup_url.is_some() && release.setup_sha256.is_some();
        self.update_state = initial_update_state(release.clone());
        if !can_download {
            return;
        }
        self.push_log(format!(
            "업데이트 {} 내려받기 시작",
            update_version_text(&release.tag)
        ));
        let (tx, rx) = channel::<DownloadMsg>();
        self.download_rx = Some(rx);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let progress_tx = tx.clone();
            let progress_ctx = ctx.clone();
            let mut throttle = ProgressThrottle::new();
            let result = update::download_setup(port, &release, &mut |received, total| {
                if throttle.should_send(received, total, Instant::now()) {
                    let _ = progress_tx.send(DownloadMsg::Progress { received, total });
                    progress_ctx.request_repaint();
                }
            });
            let _ = tx.send(DownloadMsg::Done(result));
            ctx.request_repaint();
        });
    }

    /// 내려받기 스레드가 보낸 진행과 결과를 반영한다. 결과가 오면 메뉴 항목과 기록을 바꾼다.
    fn poll_update_download(&mut self) {
        if self.download_rx.is_none() {
            return;
        }
        let mut progress: Option<(u64, Option<u64>)> = None;
        let mut done: Option<Result<PathBuf, String>> = None;
        if let Some(rx) = &self.download_rx {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    DownloadMsg::Progress { received, total } => progress = Some((received, total)),
                    DownloadMsg::Done(result) => {
                        done = Some(result);
                        break;
                    }
                }
            }
        }
        if let Some((received, total)) = progress {
            apply_update_progress(&mut self.update_state, received, total);
        }
        let Some(result) = done else {
            return;
        };
        self.download_rx = None;
        let release = match std::mem::replace(&mut self.update_state, UpdateState::None) {
            UpdateState::Downloading { release, .. } => release,
            other => {
                self.update_state = other;
                return;
            }
        };
        let version = update_version_text(&release.tag).to_string();
        let message = match &result {
            Ok(_) => format!("업데이트 {version} 준비됨 (SHA256 확인)"),
            Err(e) => format!("업데이트 내려받기 실패: {e}"),
        };
        self.update_state = update_state_after_download(release, result);
        self.push_log(message);
    }

    /// 준비된 설치 파일을 실행한다. 세션과 대기 중인 설정 저장을 바로 쓰고, 설치 프로그램을
    /// 분리 실행한 뒤 창을 닫는다. 실행에 실패하면 기록을 남기고 릴리스 페이지를 새 탭으로 연다.
    fn install_update(&mut self, ctx: &egui::Context, path: &std::path::Path) {
        let Some(release) = self.update_state.release().cloned() else {
            return;
        };
        // 누르는 사이에 기준 버전이 바뀌었을 수 있으므로 더 새로운 버전인지 한 번 더 확인한다.
        if !update::is_newer(&update::current_version(), release.version) {
            self.push_log("업데이트 설치 건너뜀: 이미 최신 버전입니다");
            self.update_state = UpdateState::None;
            return;
        }
        self.save_session_now(false);
        if self.settings_save_due.is_some() {
            self.flush_settings();
        }
        match update::launch_installer(path) {
            Ok(()) => {
                self.push_log("업데이트 설치 프로그램 실행");
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(e) => {
                self.push_log(format!("업데이트 설치 프로그램 실행 실패: {e}"));
                self.open_tab(&release.html_url, false, true);
                self.push_log(format!("업데이트 페이지 열기: {}", release.html_url));
                self.close_overlays();
            }
        }
    }

    /// 탭 주소의 호스트가 바뀌었으면 그 탭의 파비콘을 디스크 캐시에서 찾아 텍스처로 올린다.
    /// 같은 호스트로 이미 텍스처가 있거나 받는 중이면 아무것도 하지 않는다. 캐시에 없으면 이니셜 원으로 둔다.
    fn refresh_tab_favicon(&mut self, ctx: &egui::Context, tab_id: TabId, url: &str) {
        let host = url_host(url);
        if let (Some(h), Some(cur)) = (&host, self.favicon_hosts.get(&tab_id)) {
            if h == cur {
                return;
            }
        }
        if let (Some(h), Some(p)) = (&host, self.favicon_pending.get(&tab_id)) {
            if h == p {
                return;
            }
        }
        // 호스트가 바뀌었으므로 이전 텍스처와 받던 표시를 지운다. 늦게 온 결과는 poll에서 버린다.
        self.favicon_textures.remove(&tab_id);
        self.favicon_hosts.remove(&tab_id);
        self.favicon_pending.remove(&tab_id);
        let Some(host) = host else {
            return;
        };
        let Some(cache) = &self.favicon_cache else {
            return;
        };
        let Some((w, h, rgba)) = cache.get(&host) else {
            return;
        };
        if let Some(tex) = make_favicon_texture(ctx, tab_id, &host, w, h, &rgba) {
            self.favicon_textures.insert(tab_id, tex);
            self.favicon_hosts.insert(tab_id, host);
        }
    }

    /// 페이지가 보고한 파비콘 주소를 백그라운드 스레드에서 받아 디코드·캐시하고 텍스처로 올리게 한다.
    /// 아이콘은 다른 호스트(CDN)에서 올 수 있으므로 보고 주소의 형식만 확인하고, 캐시 키는 탭의 페이지 호스트로 쓴다.
    fn request_favicon(&mut self, ctx: &egui::Context, tab_id: TabId, href: &str) {
        if url_host(href).is_none() {
            return;
        }
        let Some(host) = self.tabs.get(tab_id).and_then(|t| url_host(&t.url)) else {
            return;
        };
        if self.favicon_hosts.get(&tab_id) == Some(&host)
            || self.favicon_pending.get(&tab_id) == Some(&host)
        {
            return;
        }
        let Some(port) = self.proxy_port else {
            return;
        };
        let Some(dir) = favicon::default_cache_dir() else {
            return;
        };
        self.favicon_pending.insert(tab_id, host.clone());
        let tx = self.favicon_tx.clone();
        let ctx = ctx.clone();
        let href = href.to_string();
        std::thread::spawn(move || {
            let cache = favicon::FaviconCache::new(dir);
            let result = match cache.get(&host) {
                Some(icon) => Ok(icon),
                None => favicon::fetch(&href, port)
                    .and_then(|bytes| {
                        favicon::decode_to_rgba(&bytes)
                            .ok_or_else(|| "파비콘을 해석하지 못했습니다".to_string())
                    })
                    .map(|(w, h, rgba)| {
                        let _ = cache.put(&host, &rgba);
                        (w, h, rgba)
                    }),
            };
            let _ = tx.send(FaviconMsg { tab: tab_id, host, result });
            ctx.request_repaint();
        });
    }

    /// 백그라운드 파비콘 받기 스레드의 결과를 탭 텍스처로 올린다. 실패는 기록 파일에만 남긴다.
    fn poll_favicon_results(&mut self, ctx: &egui::Context) {
        let messages: Vec<FaviconMsg> = self.favicon_rx.try_iter().collect();
        for msg in messages {
            if self.favicon_pending.get(&msg.tab) == Some(&msg.host) {
                self.favicon_pending.remove(&msg.tab);
            }
            let Some(tab) = self.tabs.get(msg.tab) else {
                continue;
            };
            // 탭이 그 사이 다른 호스트로 옮겨 갔으면 늦게 온 결과이므로 버린다.
            if url_host(&tab.url).as_deref() != Some(msg.host.as_str()) {
                continue;
            }
            match msg.result {
                Ok((w, h, rgba)) => {
                    if let Some(tex) = make_favicon_texture(ctx, msg.tab, &msg.host, w, h, &rgba) {
                        self.favicon_textures.insert(msg.tab, tex);
                        self.favicon_hosts.insert(msg.tab, msg.host);
                    }
                }
                Err(e) => {
                    self.logfile_only(&format!("파비콘 받기 실패: {}: {e}", msg.host));
                }
            }
        }
    }

    /// 상단 두 줄(탭 줄 36px + 탐색 줄 44px)과 필요하면 찾기 줄을 그린다.
    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let active_id = self.tabs.active_id();
        let titled: Vec<(TabId, String, bool, bool)> = self
            .tabs
            .iter()
            .map(|tab| (tab.id, tabs::display_title(tab, 200), tab.loading, tab.pinned))
            .collect();
        let views: Vec<TabView> = titled
            .iter()
            .map(|(id, title, loading, pinned)| TabView {
                id: *id,
                title: title.as_str(),
                loading: *loading,
                active: *id == active_id,
                pinned: *pinned,
                favicon: self.favicon_textures.get(id).map(|t| t.id()),
            })
            .collect();
        let actions = tabstrip::tab_strip(ui, &views, TAB_ROW_H);
        for action in actions {
            match action {
                TabAction::Activate(id) => {
                    if id != self.tabs.active_id() {
                        self.activate_tab(id);
                    }
                }
                TabAction::Close(id) => self.close_tab(id),
                TabAction::New => {
                    self.open_tab(HOME_URL, false, true);
                }
                TabAction::Move { id, to } => {
                    if let Some(from) = self.tabs.index_of(id) {
                        if from != to {
                            let label = self.tab_label(id);
                            if self.tabs.move_tab(id, to) {
                                self.push_log(format!(
                                    "탭 순서 이동: {label} → {}번째",
                                    self.tabs.index_of(id).map_or(to + 1, |i| i + 1)
                                ));
                            }
                        }
                    }
                }
                TabAction::Reload(id) => self.reload_tab(id),
                TabAction::Duplicate(id) => self.duplicate_tab(id),
                TabAction::Pin(id) => self.set_tab_pinned(id, true),
                TabAction::Unpin(id) => self.set_tab_pinned(id, false),
                TabAction::CloseOthers(id) => self.close_other_tabs(id),
                TabAction::CloseToRight(id) => self.close_tabs_to_right(id),
            }
        }
        self.nav_row(ui);
        if self.find_open {
            self.find_row(ui);
        }
    }

    /// 탐색 줄: 뒤로·앞으로·새로고침/정지, 알약 주소창, 다운로드·북마크·더보기 버튼.
    fn nav_row(&mut self, ui: &mut egui::Ui) {
        let width = ui.available_width();
        let row = ui.allocate_ui_with_layout(
            egui::vec2(width, NAV_ROW_H),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.add_space(4.0);
                let back = theme::icon_button(ui, Icon::Back, "뒤로 (Alt+←)", true);
                if back.clicked() {
                    self.web_cmd(|v| v.go_back());
                }
                let forward = theme::icon_button(ui, Icon::Forward, "앞으로 (Alt+→)", true);
                if forward.clicked() {
                    self.web_cmd(|v| v.go_forward());
                }
                let loading = self.loading;
                let (reload_icon, reload_tip) = if loading {
                    (Icon::Stop, "불러오기 중지")
                } else {
                    (Icon::Reload, "새로고침 (F5)")
                };
                let reload = theme::icon_button(ui, reload_icon, reload_tip, true);
                if reload.clicked() {
                    if loading {
                        self.stop_loading();
                    } else {
                        self.web_cmd(|v| v.reload());
                    }
                }
                let download_count = self.downloads.items().len();
                let show_download = download_count > 0;
                let right_count = if show_download { 3.0 } else { 2.0 };
                let right_w = right_count * 32.0 + (right_count - 1.0) * 4.0;
                let omni_w = (ui.available_width() - right_w - 8.0 - 6.0).max(120.0);
                let focused = self.addr_focused || self.focus_addr;
                let pill = ui.allocate_ui_with_layout(
                    egui::vec2(omni_w, NAV_ROW_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| widgets::omnibox_frame(ui, focused, |ui| self.omnibox_ui(ui)),
                );
                self.omnibox_rect = pill.inner.response.rect;
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let more = theme::icon_button(ui, Icon::More, "더보기 메뉴", true);
                    self.more_rect = more.rect;
                    // 새 버전이 있으면 ⋯ 버튼 오른쪽 위에 SIGNAL 점을 찍는다.
                    if self.check_updates && self.update_state.shows_update() {
                        ui.painter().circle_filled(
                            egui::pos2(more.rect.right() - 8.0, more.rect.top() + 8.0),
                            3.0,
                            color::SIGNAL,
                        );
                    }
                    if more.clicked() {
                        let was = self.more_open;
                        self.close_overlays();
                        if !was {
                            self.more_open = true;
                        }
                    }
                    let marks = theme::icon_button(ui, Icon::Bookmarks, "북마크 목록", true);
                    self.bookmarks_rect = marks.rect;
                    if marks.clicked() {
                        let was = self.bookmarks_open;
                        self.close_overlays();
                        if !was {
                            self.bookmarks_open = true;
                        }
                    }
                    if show_download {
                        let tooltip = format!("다운로드 ({download_count})");
                        let dl = theme::icon_button(ui, Icon::Download, &tooltip, true);
                        self.download_rect = dl.rect;
                        paint_download_badge(ui.painter(), dl.rect, download_count);
                        if dl.clicked() {
                            let was = self.more_open && self.more_downloads_open;
                            self.close_overlays();
                            if !was {
                                self.more_open = true;
                                self.more_downloads_open = true;
                            }
                        }
                    } else {
                        self.download_rect = egui::Rect::NOTHING;
                    }
                });
            },
        );
        self.nav_bottom = row.response.rect.bottom();
    }

    /// 알약 주소창 안: 우회 칩, 차단 수 배지, 주소 표시/편집칸, 배율 배지, 별.
    fn omnibox_ui(&mut self, ui: &mut egui::Ui) {
        let sni = self.settings.split_sni.load(Ordering::Relaxed);
        let doh = self.settings.use_doh.load(Ordering::Relaxed);
        let record = self.settings.tls_record_split.load(Ordering::Relaxed);
        let recent_failure = ui.input(|i| i.time) < self.failure_flash_until;
        // VPN 모드가 켜져 있으면 이 페이지 호스트의 경로(VPN·자동·직접)를 칩 글자로 보인다.
        let vpn_label = self.vpn_mode.then(|| {
            let host = self.current_host().unwrap_or_default();
            vpn_chip_label(self.routes.decide(&host), self.routes.country_for(&host).as_deref())
        });
        let chip = widgets::bypass_chip(ui, sni, doh, record, recent_failure, vpn_label.as_deref())
            .on_hover_text("우회 설정 열기");
        self.chip_rect = chip.rect;
        if chip.clicked() {
            let was = self.bypass_panel_open;
            self.close_overlays();
            if !was {
                self.bypass_panel_open = true;
            }
        }
        if self.blocked_count >= 1 {
            let galley = ui.painter().layout_no_wrap(
                self.blocked_count.to_string(),
                egui::FontId::proportional(11.0),
                color::DIM,
            );
            let (rect, _) = ui.allocate_exact_size(galley.size(), egui::Sense::hover());
            ui.painter().galley(rect.min, galley, color::DIM);
        }
        let editing = self.addr_focused || self.focus_addr;
        let marked = star_is_on(
            &self.current_url,
            self.bookmarks.list().iter().map(|b| b.url.as_str()),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (star_rect, star) =
                ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::click());
            let star = star.on_hover_text(if marked {
                "현재 페이지를 북마크에서 뺍니다 (Ctrl+D)"
            } else {
                "현재 페이지를 북마크에 넣습니다 (Ctrl+D)"
            });
            let painter = ui.painter();
            if star.hovered() {
                painter.rect_filled(star_rect, 6.0, color::LINE);
            }
            if star.has_focus() {
                painter.rect_stroke(
                    star_rect.shrink(0.5),
                    6.0,
                    egui::Stroke::new(1.0_f32, color::SIGNAL),
                );
            }
            theme::paint_icon(
                painter,
                egui::Rect::from_center_size(star_rect.center(), egui::vec2(16.0, 16.0)),
                if marked { Icon::StarFilled } else { Icon::Star },
                if marked { color::SIGNAL } else { color::DIM },
            );
            if star.clicked() {
                self.toggle_bookmark();
            }
            let percent = (self.zoom * 100.0).round() as u32;
            if widgets::zoom_badge(ui, percent).clicked() {
                self.set_zoom(page_tools::zoom_reset());
            }
            if editing {
                if self.focus_addr {
                    ui.ctx().memory_mut(|m| m.request_focus(addr_id()));
                    self.focus_addr = false;
                }
                if self.select_addr {
                    self.select_addr = false;
                    let len = self.addr.chars().count();
                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), addr_id()) {
                        state.cursor.set_char_range(Some(egui::text::CCursorRange::two(
                            egui::text::CCursor::new(0),
                            egui::text::CCursor::new(len),
                        )));
                        egui::TextEdit::store_state(ui.ctx(), addr_id(), state);
                    }
                }
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.addr)
                        .id(addr_id())
                        .frame(false)
                        .hint_text("주소 또는 검색어를 입력하세요")
                        .desired_width(ui.available_width())
                        .margin(egui::Margin::symmetric(4.0, 5.0))
                        .vertical_align(egui::Align::Center),
                );
                self.addr_focused = edit.has_focus();
                if edit.has_focus() && !self.suggestions.is_empty() {
                    let (down, up) = ui.input(|i| {
                        (
                            i.key_pressed(egui::Key::ArrowDown),
                            i.key_pressed(egui::Key::ArrowUp),
                        )
                    });
                    let len = self.suggestions.len();
                    if down {
                        self.suggest_index = Some(match self.suggest_index {
                            Some(i) => (i + 1) % len,
                            None => 0,
                        });
                    }
                    if up {
                        self.suggest_index = Some(match self.suggest_index {
                            Some(0) | None => len - 1,
                            Some(i) => i - 1,
                        });
                    }
                }
                if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.go();
                }
            } else {
                let (rect, resp) = ui
                    .allocate_exact_size(egui::vec2(ui.available_width(), 26.0), egui::Sense::click());
                let resp = resp.on_hover_cursor(egui::CursorIcon::Text);
                let painter = ui.painter().with_clip_rect(rect);
                let font = egui::FontId::proportional(13.0);
                if self.addr.trim().is_empty() {
                    painter.text(
                        egui::pos2(rect.left() + 4.0, rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        "주소 또는 검색어를 입력하세요",
                        font,
                        color::DIM,
                    );
                } else {
                    let (host, path) = widgets::host_path_text(&self.addr);
                    let host_rect = painter.text(
                        egui::pos2(rect.left() + 4.0, rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        host,
                        font.clone(),
                        color::TEXT,
                    );
                    painter.text(
                        egui::pos2(host_rect.right(), rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        path,
                        font,
                        color::DIM,
                    );
                }
                if resp.clicked() {
                    self.focus_addr = true;
                    self.select_addr = true;
                    self.web_cmd(|v| v.focus_parent());
                }
            }
        });
    }

    /// 페이지 내 찾기 입력줄. 탐색 줄 아래에 붙고 찾기를 닫으면 사라진다.
    fn find_row(&mut self, ui: &mut egui::Ui) {
        let width = ui.available_width();
        let mut close = false;
        ui.allocate_ui_with_layout(
            egui::vec2(width, FIND_ROW_H),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.add_space(4.0);
                ui.label(egui::RichText::new("페이지에서 찾기").size(13.0).color(color::TEXT));
                if self.find_focus {
                    ui.ctx().memory_mut(|m| m.request_focus(find_id()));
                    self.find_focus = false;
                }
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.find_query)
                        .id(find_id())
                        .hint_text("페이지에서 찾을 글자")
                        .desired_width(220.0)
                        .margin(egui::Margin::symmetric(4.0, 4.0)),
                );
                if edit.changed() {
                    self.run_find(true);
                }
                let (enter, shift) =
                    ui.input(|i| (i.key_pressed(egui::Key::Enter), i.modifiers.shift));
                if enter && (edit.has_focus() || edit.lost_focus()) && self.find_open {
                    self.run_find(!shift);
                    ui.ctx().memory_mut(|m| m.request_focus(find_id()));
                }
                if ui
                    .button("이전")
                    .on_hover_text("이전 항목 (Shift+Enter)")
                    .clicked()
                {
                    self.run_find(false);
                }
                if ui
                    .button("다음")
                    .on_hover_text("다음 항목 (Enter)")
                    .clicked()
                {
                    self.run_find(true);
                }
                let status = match self.find_count {
                    Some(0) => "일치 없음".to_string(),
                    Some(n) if self.find_found => format!("일치 {n}건"),
                    Some(n) => format!("일치 {n}건 (아래쪽 없음)"),
                    None => String::new(),
                };
                if !status.is_empty() {
                    ui.label(egui::RichText::new(status).size(12.0).color(color::DIM));
                }
                if ui.button("닫기").on_hover_text("찾기 닫기 (Esc)").clicked() {
                    close = true;
                }
            },
        );
        if close {
            self.close_find(ui.ctx());
        }
    }

    /// 하단 패킷 처리 기록 패널 내용.
    fn log_panel_ui(&mut self, ui: &mut egui::Ui) {
        let mut toggle = false;
        let stats = proxy::stats();
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("패킷 처리 기록").strong());
            if ui.button("지우기").clicked() {
                self.logs.clear();
            }
            let label = if self.log_open { "접기" } else { "펼치기" };
            if ui.button(label).clicked() {
                toggle = true;
            }
            ui.separator();
            ui.label(format!(
                "연결 {} · 활성 {} · ↑{} ↓{} · 차단 {} · 실패 {}",
                stats.connections,
                stats.active,
                downloads::human_size(stats.bytes_up),
                downloads::human_size(stats.bytes_down),
                stats.blocked,
                stats.failures
            ))
            .on_hover_text("프록시 연결 통계입니다. 활성은 지금 처리 중인 연결 수이고 나머지는 시작 뒤 누적값입니다.");
        });
        if toggle {
            self.toggle_log_panel();
        }
        if self.log_open {
            egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                for line in &self.logs {
                    ui.label(egui::RichText::new(line).monospace().size(12.0));
                }
            });
        }
    }

    /// 열린 오버레이(우회 패널, 더보기 메뉴, 북마크 목록, 자동완성)를 그리고 이번 프레임 패널 사각형을 돌려준다.
    /// 안쪽 ScrollArea는 스크롤바를 항상 숨긴다. 호버하면 오른쪽으로 넓어지는 스크롤바 띠가 오른쪽 끝의 스위치·버튼·행 클릭을
    /// 가로채기 때문이다. 스크롤바가 안 보여도 휠 스크롤은 그대로 된다.
    fn draw_overlays(&mut self, ctx: &egui::Context, screen: egui::Rect) -> Vec<egui::Rect> {
        let mut rects = Vec::new();
        if self.fullscreen {
            return rects;
        }
        self.poll_vpn_status(ctx);
        let top = (self.nav_bottom - OVERLAY_TOP_OVERLAP).max(0.0);
        let max_h = (screen.bottom() - top - 12.0).max(120.0);
        if self.bypass_panel_open {
            widgets::mark_overlay(ctx, egui::Id::new("bypass_panel"));
            let x = overlay_x(self.omnibox_rect.left(), PANEL_W, screen);
            let area = egui::Area::new(egui::Id::new("bypass_panel"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(x, top))
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .inner_margin(egui::Margin::same(11.0))
                        .show(ui, |ui| {
                            ui.set_width(PANEL_W - 22.0);
                            // Area가 이전 프레임 크기를 최대 높이로 넘겨 스크롤 영역이 커지지 못하므로 최대 높이를 다시 연다.
                            ui.set_max_height(max_h);
                            overlay_scroll_area(max_h).show(ui, |ui| self.bypass_panel_ui(ui));
                        });
                });
            rects.push(area.response.rect);
        }
        if self.more_open {
            widgets::mark_overlay(ctx, egui::Id::new("more_menu"));
            let x = overlay_x(self.more_rect.right() - MENU_W, MENU_W, screen);
            let area = egui::Area::new(egui::Id::new("more_menu"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(x, top))
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .inner_margin(egui::Margin::same(6.0))
                        .show(ui, |ui| {
                            ui.set_width(MENU_W - 14.0);
                            // Area가 이전 프레임 크기를 최대 높이로 넘겨 스크롤 영역이 커지지 못하므로 최대 높이를 다시 연다.
                            ui.set_max_height(max_h);
                            overlay_scroll_area(max_h).show(ui, |ui| self.more_menu_ui(ui));
                        });
                });
            rects.push(area.response.rect);
        }
        if self.bookmarks_open {
            widgets::mark_overlay(ctx, egui::Id::new("bookmarks_panel"));
            let x = overlay_x(self.bookmarks_rect.right() - BOOKMARKS_W, BOOKMARKS_W, screen);
            let area = egui::Area::new(egui::Id::new("bookmarks_panel"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(x, top))
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .inner_margin(egui::Margin::same(11.0))
                        .show(ui, |ui| {
                            ui.set_width(BOOKMARKS_W - 22.0);
                            // Area가 이전 프레임 크기를 최대 높이로 넘겨 스크롤 영역이 커지지 못하므로 최대 높이를 다시 연다.
                            ui.set_max_height(max_h);
                            overlay_scroll_area(max_h).show(ui, |ui| self.bookmarks_panel_ui(ui));
                        });
                });
            rects.push(area.response.rect);
        }
        if self.addr_focused && !self.suggestions.is_empty() {
            widgets::mark_overlay(ctx, egui::Id::new("address_suggestions"));
            let w = self
                .omnibox_rect
                .width()
                .clamp(200.0, (screen.width() - 16.0).max(200.0));
            let x = overlay_x(self.omnibox_rect.left(), w, screen);
            let y = (self.omnibox_rect.bottom() + 4.0).max(0.0);
            let sug_h = (screen.bottom() - y - 12.0).max(80.0);
            let area = egui::Area::new(egui::Id::new("address_suggestions"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(x, y))
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .inner_margin(egui::Margin::same(6.0))
                        .show(ui, |ui| {
                            ui.set_width(w - 14.0);
                            overlay_scroll_area(sug_h).show(ui, |ui| self.suggestions_ui(ui));
                        });
                });
            rects.push(area.response.rect);
        }
        rects
    }

    /// ⋯ 메뉴의 확대·축소 줄. 왼쪽에 이름, 오른쪽에 − 배율 + 인라인 버튼을 그린다.
    /// (확대, 배율 초기화, 축소) 클릭 여부를 돌려준다.
    fn zoom_menu_row(ui: &mut egui::Ui, percent: u32) -> (bool, bool, bool) {
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), 32.0),
            egui::Sense::hover(),
        );
        let painter = ui.painter().clone();
        painter.text(
            egui::pos2(rect.left() + 10.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            "확대·축소",
            egui::FontId::proportional(13.0),
            color::TEXT,
        );
        let plus_rect = egui::Rect::from_center_size(
            egui::pos2(rect.right() - 16.0, rect.center().y),
            egui::vec2(22.0, 22.0),
        );
        let galley = painter.layout_no_wrap(
            format!("{percent}%"),
            egui::FontId::proportional(12.0),
            color::TEXT,
        );
        let text_rect = egui::Rect::from_center_size(
            egui::pos2(
                plus_rect.left() - 6.0 - galley.size().x / 2.0,
                rect.center().y,
            ),
            egui::vec2(galley.size().x + 8.0, 20.0),
        );
        let minus_rect = egui::Rect::from_center_size(
            egui::pos2(text_rect.left() - 6.0 - 11.0, rect.center().y),
            egui::vec2(22.0, 22.0),
        );
        let plus = ui.interact(plus_rect, ui.id().with("zoom_in_row"), egui::Sense::click());
        let minus = ui.interact(minus_rect, ui.id().with("zoom_out_row"), egui::Sense::click());
        let reset = ui.interact(text_rect, ui.id().with("zoom_reset_row"), egui::Sense::click());
        for (r, resp) in [(plus_rect, &plus), (minus_rect, &minus), (text_rect, &reset)] {
            if resp.hovered() {
                painter.rect_filled(r, 5.0, color::LINE);
            }
            if resp.has_focus() {
                painter.rect_stroke(
                    r.shrink(0.5),
                    5.0,
                    egui::Stroke::new(1.0_f32, color::SIGNAL),
                );
            }
        }
        let icon_box = |center: egui::Pos2| {
            egui::Rect::from_center_size(center, egui::vec2(16.0, 16.0))
        };
        theme::paint_icon(
            &painter,
            icon_box(plus_rect.center()),
            Icon::Plus,
            color::DIM,
        );
        theme::paint_icon(
            &painter,
            icon_box(minus_rect.center()),
            Icon::Minus,
            color::DIM,
        );
        painter.galley(text_rect.center() - galley.size() / 2.0, galley, color::TEXT);
        let plus = plus.on_hover_text("확대 (Ctrl+=)");
        let minus = minus.on_hover_text("축소 (Ctrl+-)");
        let reset = reset.on_hover_text("배율 100%로 되돌리기 (Ctrl+0)");
        (plus.clicked(), reset.clicked(), minus.clicked())
    }

    /// 기록 폴더를 탐색기로 연다. 폴더가 없으면 먼저 만든다.
    fn open_logs_folder(&mut self) {
        let Some(dir) = logs_dir() else {
            self.push_log("기록 폴더를 열지 못했습니다: APPDATA 환경 변수가 없습니다");
            return;
        };
        let _ = std::fs::create_dir_all(&dir);
        match std::process::Command::new("explorer").arg(&dir).spawn() {
            Ok(_) => self.push_log(format!("기록 폴더 열기: {}", dir.display())),
            Err(e) => self.push_log(format!("기록 폴더를 열지 못했습니다: {e}")),
        }
    }

    /// 우회 칩 패널 내용: 머리(호스트·연결/실패), 우회 스위치 3종, 가림막·광고 차단, 팝업 정책,
    /// 차단된 팝업 목록, 이 사이트에만 적용과 자동재생 차단, 사이트 설정 지우기.
    fn bypass_panel_ui(&mut self, ui: &mut egui::Ui) {
        let host = self.current_host();
        let domain = host
            .as_deref()
            .map(dns::registrable_domain)
            .filter(|d| !d.is_empty());
        // 경로만 있는 규칙은 사이트 설정이 아니므로 "이 사이트에만 적용"을 켜지 않는다.
        let has_rule = host
            .as_deref()
            .is_some_and(|h| self.sites.rule_for_host(h).is_some_and(|rule| rule.has_site_settings()));
        let site_route = domain.as_deref().map(|d| self.routes.override_for(d));
        let site_country = domain.as_deref().and_then(|d| self.routes.country_for(d));
        let country_options = country_choices(&self.vpn_status.exits);
        let scope_now = self.routes.scope();
        let stats = proxy::stats();
        let sni = self.settings.split_sni.load(Ordering::Relaxed);
        let doh = self.settings.use_doh.load(Ordering::Relaxed);
        let record = self.settings.tls_record_split.load(Ordering::Relaxed);
        let overlays_now = host
            .as_deref()
            .map(|h| self.effective_remove_overlays(h))
            .unwrap_or(self.remove_overlays);
        let popup_now = host
            .as_deref()
            .map(|h| self.effective_popup_policy(h))
            .unwrap_or(self.popup_policy);
        let autoplay_blocked = host
            .as_deref()
            .map(|h| self.effective_autoplay_mode(h) == 2)
            .unwrap_or(false);
        let block_ads = self.settings.block_ads.load(Ordering::Relaxed);
        let blocked_count = self.blocked_count;
        let blocked_recent = self.blocked_recent.clone();
        let blocked_list_open = self.blocked_list_open;

        let mut toggle_log = false;
        let mut new_sni: Option<bool> = None;
        let mut new_doh: Option<bool> = None;
        let mut new_record: Option<bool> = None;
        let mut new_overlays: Option<bool> = None;
        let mut new_block_ads: Option<bool> = None;
        let mut new_check_updates: Option<bool> = None;
        let mut new_popup: Option<PopupPolicy> = None;
        let mut new_site_only: Option<bool> = None;
        let mut new_autoplay: Option<bool> = None;
        let mut clear_rule = false;
        let mut toggle_blocked_list = false;
        let mut open_blocked: Option<String> = None;
        let mut block_host: Option<String> = None;
        let mut block_this_site = false;
        let mut new_vpn: Option<bool> = None;
        let mut new_scope: Option<VpnScope> = None;
        let mut new_site_route: Option<SiteRoute> = None;
        let mut new_site_country: Option<Option<String>> = None;

        // 맨 위: VPN 모드 스위치, 상태 한 줄, 첫 켬 뒤의 안내. 켜고 끄는 일은 아래에서 start_vpn·stop_vpn이 한다.
        let vpn_on = self.vpn_mode;
        let vpn_line = vpn_status_line(vpn_on, &self.vpn_status);
        let mut v = vpn_on;
        if widgets::switch_row(ui, "VPN 모드 (무료 공개 VPN 병렬)", Some(vpn_line.as_str()), &mut v) {
            new_vpn = Some(v);
        }
        if vpn_on {
            ui.label(egui::RichText::new(VPN_NOTICE).size(11.0).color(color::ALERT));
        }
        // 범위: 자동은 막힌 사이트만 VPN, 전체는 모든 연결을 VPN. 꺼져 있어도 고르고 저장한다.
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("범위").size(13.0).color(color::TEXT));
            if let Some(scope) = widgets::choice_cells(
                ui,
                &[(VpnScope::Auto, "자동"), (VpnScope::All, "전체")],
                scope_now,
            ) {
                new_scope = Some(scope);
            }
        });
        let scope_hint = match scope_now {
            VpnScope::Auto => "막힌 사이트만 VPN으로 보냅니다",
            VpnScope::All => "모든 연결을 VPN으로 보냅니다",
        };
        ui.label(egui::RichText::new(scope_hint).size(11.0).color(color::DIM));
        // 이 사이트: 현재 탭 호스트의 등록 도메인 기준 세 칸. 꺼져 있으면 저장만 하고 지금은 직접 연결이다.
        if let (Some(domain), Some(current)) = (&domain, site_route) {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("이 사이트").size(13.0).color(color::TEXT));
                if let Some(route) = widgets::choice_cells(
                    ui,
                    &[
                        (SiteRoute::Auto, "자동"),
                        (SiteRoute::Direct, "직접"),
                        (SiteRoute::Vpn, "VPN"),
                    ],
                    current,
                ) {
                    new_site_route = Some(route);
                }
            });
            let site_hint = if vpn_on {
                format!("{domain}에 적용합니다")
            } else {
                "VPN 모드가 꺼져 있어 지금은 직접 연결".to_owned()
            };
            ui.label(egui::RichText::new(site_hint).size(11.0).color(color::DIM));
            // VPN으로 고른 사이트만 출구 나라를 고른다. 직접·자동이면 나라 지정은 남기고 보이지 않는다.
            if current == SiteRoute::Vpn {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("출구 나라").size(13.0).color(color::TEXT));
                    if let Some(pick) = widgets::choice_cells(
                        ui,
                        &[(None, "아무 나라"), (Some("KR"), "KR"), (Some("JP"), "JP"), (Some("US"), "US")],
                        site_country.as_deref(),
                    ) {
                        new_site_country = Some(pick.map(str::to_owned));
                    }
                    let mut chosen = site_country.clone();
                    egui::ComboBox::from_id_salt("site_country_list")
                        .width(150.0)
                        .selected_text(match &site_country {
                            Some(code) => country_label(code),
                            None => "다른 나라".to_owned(),
                        })
                        .show_ui(ui, |ui| {
                            for code in &country_options {
                                ui.selectable_value(&mut chosen, Some(code.clone()), country_label(code));
                            }
                        })
                        .response
                        .on_hover_text("이 사이트의 VPN 연결을 그 나라 출구로만 보냅니다. 그 나라 출구가 없으면 다른 나라로 넘어가지 않고 연결이 실패합니다.");
                    if chosen != site_country {
                        new_site_country = Some(chosen);
                    }
                });
            }
        }
        ui.separator();

        ui.horizontal(|ui| {
            let title = host.clone().unwrap_or_else(|| "페이지 없음".to_string());
            ui.label(egui::RichText::new(title).size(13.0).strong().color(color::TEXT));
            if has_rule {
                ui.label(egui::RichText::new("이 사이트 설정").size(11.0).color(color::SIGNAL));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let label = format!("연결 {} · 실패 {}", stats.connections, stats.failures);
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new(label).size(12.0).color(color::DIM),
                        )
                        .frame(false),
                    )
                    .on_hover_text("패킷 처리 기록 패널 열기/접기")
                    .clicked()
                {
                    toggle_log = true;
                }
            });
        });
        ui.separator();
        let mut v = sni;
        if widgets::switch_row(
            ui,
            "SNI 쪼개기",
            Some(if sni {
                "켬: 서버 이름을 TCP 조각으로 나눔"
            } else {
                "끔: 한 조각으로 보냄"
            }),
            &mut v,
        ) {
            new_sni = Some(v);
        }
        let mut v = doh;
        if widgets::switch_row(
            ui,
            "암호화 DNS",
            Some(if doh {
                "켬: 1.1.1.1 등으로 암호화 조회"
            } else {
                "끔: 시스템 DNS 사용 중"
            }),
            &mut v,
        ) {
            new_doh = Some(v);
        }
        let mut v = record;
        if widgets::switch_row(
            ui,
            "TLS 레코드 분할",
            Some(if record {
                "켬: TLS 레코드를 나눠 보냄"
            } else {
                "끔: 하나의 레코드로 보냄"
            }),
            &mut v,
        ) {
            new_record = Some(v);
        }
        ui.separator();
        let mut v = overlays_now;
        if widgets::switch_row(ui, "가림막·레이어 광고 제거", None, &mut v) {
            new_overlays = Some(v);
        }
        let mut v = block_ads;
        if widgets::switch_row(ui, "광고 도메인 차단", None, &mut v) {
            new_block_ads = Some(v);
        }
        let mut v = self.check_updates;
        if widgets::switch_row(
            ui,
            "업데이트 확인",
            Some(if self.check_updates {
                "켬: 하루 1회 새 버전 확인"
            } else {
                "끔: 확인하지 않음"
            }),
            &mut v,
        ) {
            new_check_updates = Some(v);
        }
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("팝업").size(13.0).color(color::TEXT));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut policy = popup_now;
                egui::ComboBox::from_id_salt("bypass_popup_policy")
                    .width(170.0)
                    .selected_text(popup_policy_label(policy))
                    .show_ui(ui, |ui| {
                        for p in POPUP_POLICIES {
                            ui.selectable_value(&mut policy, p, popup_policy_label(p));
                        }
                    })
                    .response
                    .on_hover_text("뒤에서 열기: 화면에 보이지 않는 웹뷰에서 팝업 주소를 15초간 실제로 연 뒤 닫습니다(권장). 가짜 열기: 새 창 없이 열린 것처럼 보이는 창을 돌려줍니다. 바꾼 값은 다음 페이지 로드부터 적용됩니다.");
                if policy != popup_now {
                    new_popup = Some(policy);
                }
            });
        });
        if blocked_count > 0 {
            let label = format!("차단된 팝업 {blocked_count}");
            let right = if blocked_list_open { "접기" } else { "목록" };
            if menu_row(ui, &label, Some(right)).clicked() {
                toggle_blocked_list = true;
            }
            if blocked_list_open {
                for entry in &blocked_recent {
                    let short: String = entry.chars().take(28).collect();
                    match blocked_open_target(entry) {
                        Some(target) => {
                            ui.horizontal(|ui| {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(170.0, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new(short.clone())
                                                        .size(12.0)
                                                        .color(color::TEXT),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_text(entry)
                                            .clicked()
                                        {
                                            open_blocked = Some(target.to_string());
                                        }
                                    },
                                );
                                if let Some(block_host_name) = blocked_entry_host(entry) {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new("이 도메인 차단")
                                                    .size(11.0)
                                                    .color(color::DIM),
                                            )
                                            .frame(false),
                                        )
                                        .on_hover_text(format!(
                                            "{block_host_name} 도메인을 차단 목록에 추가합니다."
                                        ))
                                        .clicked()
                                    {
                                        block_host = Some(block_host_name);
                                    }
                                }
                            });
                        }
                        None => {
                            ui.add_enabled(
                                false,
                                egui::Button::new(
                                    egui::RichText::new(short).size(12.0).color(color::DIM),
                                )
                                .frame(false),
                            )
                            .on_hover_text("주소가 없어 다시 열 수 없습니다.");
                        }
                    }
                }
            }
        }
        ui.separator();
        let mut v = has_rule;
        if widgets::switch_row(
            ui,
            "이 사이트에만 적용",
            Some(if has_rule {
                "켬: 이 도메인 규칙을 씁니다"
            } else {
                "끔: 전역 설정을 씁니다"
            }),
            &mut v,
        ) && domain.is_some()
        {
            new_site_only = Some(v);
        }
        egui::Frame::none()
            .outer_margin(egui::Margin {
                left: 14.0,
                right: 0.0,
                top: 0.0,
                bottom: 0.0,
            })
            .show(ui, |ui| {
                let mut v = autoplay_blocked;
                let hint = if has_rule {
                    if autoplay_blocked {
                        "켬: 영상이 저절로 재생되지 않음"
                    } else {
                        "끔: 자동재생 허용"
                    }
                } else {
                    "이 사이트에만 적용을 켜면 바꿀 수 있습니다"
                };
                if widgets::switch_row(ui, "자동재생 차단", Some(hint), &mut v) && has_rule {
                    new_autoplay = Some(v);
                }
            });
        if has_rule && ui.button("이 사이트 설정 지우기").clicked() {
            clear_rule = true;
        }
        if let Some(domain) = &domain {
            if menu_row(ui, "이 사이트 차단", Some(domain))
                .on_hover_text("차단 도메인 목록에 넣고 이전 페이지로 돌아갑니다. ⋯ 메뉴의 차단 도메인에서 풀 수 있습니다")
                .clicked()
            {
                block_this_site = true;
            }
        }

        if toggle_log {
            self.toggle_log_panel();
        }
        if let Some(on) = new_vpn {
            if on {
                self.start_vpn();
            } else {
                self.stop_vpn();
            }
        }
        if let Some(scope) = new_scope {
            self.set_vpn_scope(scope);
        }
        if let Some(route) = new_site_route {
            if let Some(domain) = &domain {
                self.set_site_route(domain, route);
            }
        }
        if let Some(country) = new_site_country {
            if let Some(domain) = &domain {
                self.set_site_country(domain, country.as_deref());
            }
        }
        if let Some(on) = new_sni {
            self.settings.split_sni.store(on, Ordering::Relaxed);
            self.on_setting_changed("SNI 쪼개기", on);
        }
        if let Some(on) = new_doh {
            self.settings.use_doh.store(on, Ordering::Relaxed);
            self.on_setting_changed("암호화 DNS", on);
        }
        if let Some(on) = new_record {
            self.settings.tls_record_split.store(on, Ordering::Relaxed);
            self.on_setting_changed("TLS 레코드 분할", on);
        }
        if let Some(on) = new_block_ads {
            self.settings.block_ads.store(on, Ordering::Relaxed);
            self.on_setting_changed("광고 도메인 차단", on);
        }
        if let Some(on) = new_check_updates {
            self.check_updates = on;
            if !on {
                // 끄면 진행 중인 확인과 내려받기 결과를 버리고 상태를 비운다.
                self.update_rx = None;
                self.download_rx = None;
                self.update_state = UpdateState::None;
            }
            self.push_log(format!(
                "업데이트 확인: {}. {}",
                onoff(on),
                if on {
                    "하루 1회 GitHub 최신 릴리스를 확인합니다."
                } else {
                    "조회하지 않습니다."
                }
            ));
            self.save_current_settings();
        }
        if toggle_blocked_list {
            self.blocked_list_open = !self.blocked_list_open;
        }
        if let Some(url) = open_blocked {
            self.web_cmd(|v| v.open_in_view(&url));
            self.close_overlays();
        }
        if let Some(h) = block_host {
            self.block_domain(&h);
        }
        if block_this_site {
            if let Some(domain) = &domain {
                let domain = domain.clone();
                self.block_domain(&domain);
                self.user_block_domains = proxy::list_user_block_domains();
                self.web_cmd(|v| v.go_back());
                self.close_overlays();
            }
        }
        if clear_rule {
            if let Some(domain) = &domain {
                // 사이트 경로(VPN·직접)는 따로 고르는 값이므로 남긴다.
                site_settings::clear_site_settings(&mut self.sites, domain);
                let note = format!("사이트별 설정 지움: {domain}");
                self.commit_site_settings(note);
            }
        } else if let Some(enable) = new_site_only {
            if let Some(domain) = &domain {
                if enable {
                    let key = popup_policy_key(popup_now).to_string();
                    self.sites.set(domain, |rule| {
                        rule.remove_overlays = Some(overlays_now);
                        rule.popup_policy = Some(key);
                        rule.autoplay = Some(!autoplay_blocked);
                    });
                    let note = format!(
                        "사이트별 설정 켬: {domain} (가림막 {}, 팝업 {}, 자동재생 {})",
                        onoff(overlays_now),
                        popup_policy_label(popup_now),
                        if autoplay_blocked { "차단" } else { "허용" }
                    );
                    self.commit_site_settings(note);
                } else {
                    site_settings::clear_site_settings(&mut self.sites, domain);
                    let note = format!("사이트별 설정 지움: {domain}");
                    self.commit_site_settings(note);
                }
            }
        } else if let Some(on) = new_overlays {
            if has_rule {
                if let Some(domain) = &domain {
                    self.sites.set(domain, |rule| rule.remove_overlays = Some(on));
                    let note = format!("사이트별 설정: {domain} 가림막 {}", onoff(on));
                    self.commit_site_settings(note);
                }
            } else {
                self.remove_overlays = on;
                self.on_remove_overlays_changed();
            }
        } else if let Some(policy) = new_popup {
            if has_rule {
                if let Some(domain) = &domain {
                    let key = popup_policy_key(policy).to_string();
                    self.sites.set(domain, |rule| rule.popup_policy = Some(key));
                    let note =
                        format!("사이트별 설정: {domain} 팝업 {}", popup_policy_label(policy));
                    self.commit_site_settings(note);
                }
            } else {
                self.popup_policy = policy;
                self.on_popup_policy_changed();
            }
        } else if let Some(blocked) = new_autoplay {
            if has_rule {
                if let Some(domain) = &domain {
                    let allow = !blocked;
                    self.sites.set(domain, |rule| rule.autoplay = Some(allow));
                    let note = format!(
                        "사이트별 설정: {domain} 자동재생 {}",
                        if allow { "허용" } else { "차단" }
                    );
                    self.commit_site_settings(note);
                }
            }
        }
    }

    /// 더보기(⋯) 메뉴 내용. 항목 순서는 명세를 따른다.
    fn more_menu_ui(&mut self, ui: &mut egui::Ui) {
        let history_count = self.history.entries().len();
        let history_text = history_count.to_string();
        let dl_count = self.downloads.items().len();
        let dl_text = dl_count.to_string();
        let engine_label = self.search_engine.label();
        let percent = (self.zoom * 100.0).round() as u32;
        let history_open = self.more_history_open;
        let downloads_open = self.more_downloads_open;
        let blocklist_open = self.more_blocklist_open;
        let block_domains = self.user_block_domains.clone();
        let vpn_menu_open = self.vpn_menu_open;
        let mut toggle_vpn_menu = false;
        let mut toggle_blocklist = false;
        let mut add_block = false;
        let mut remove_block: Option<String> = None;
        let mut clear_blocks = false;
        let search_open = self.more_search_open;
        let history_rows: Vec<(String, String)> = self
            .history
            .entries()
            .iter()
            .rev()
            .take(10)
            .map(|v| {
                let label = if v.title.trim().is_empty() {
                    v.url.clone()
                } else {
                    format!("{} — {}", v.title, v.url)
                };
                (label, v.url.clone())
            })
            .collect();
        let download_rows: Vec<(String, PathBuf)> = self
            .downloads
            .items()
            .iter()
            .rev()
            .map(|item| {
                let state = match item.state {
                    downloads::DlState::Started => "받는 중",
                    downloads::DlState::Completed => "완료",
                    downloads::DlState::Failed => "실패",
                };
                (
                    format!("{} ({state})", downloads::display_name(&item.path)),
                    item.path.clone(),
                )
            })
            .collect();

        let mut new_tab = false;
        let mut reopen = false;
        let mut toggle_history = false;
        let mut toggle_downloads = false;
        let mut open_find = false;
        let mut zoom_in = false;
        let mut zoom_out = false;
        let mut zoom_reset = false;
        let mut toggle_search = false;
        let mut toggle_log = false;
        let mut open_logs = false;
        let mut clear_history = false;
        let mut open_history_url: Option<String> = None;
        let mut clear_finished = false;
        let mut open_dl_path: Option<PathBuf> = None;
        let mut set_engine: Option<SearchEngine> = None;
        let mut open_update: Option<String> = None;
        let mut install_update: Option<PathBuf> = None;

        // 새 버전이 있으면 메뉴 맨 위에 업데이트 항목을 둔다. 받는 중이면 비활성,
        // 준비됨이면 설치하고 다시 시작, 실패하거나 해시가 없으면 릴리스 페이지 열기다.
        // 자동 확인을 꺼 두었어도 "업데이트 확인"으로 직접 찾은 새 버전은 보인다.
        if self.check_updates || self.update_state.shows_update() {
            if let Some(item) = update_menu_item(&self.update_state) {
                match item.action {
                    UpdateAction::None => menu_row_disabled(ui, &item.label),
                    UpdateAction::Install(path) => {
                        if menu_row(ui, &item.label, None)
                            .on_hover_text(item.hover.as_str())
                            .clicked()
                        {
                            install_update = Some(path);
                        }
                    }
                    UpdateAction::OpenPage(url) => {
                        if menu_row(ui, &item.label, None)
                            .on_hover_text(item.hover.as_str())
                            .clicked()
                        {
                            open_update = Some(url);
                        }
                    }
                }
                ui.separator();
            }
        }
        if menu_row(ui, "새 탭", Some("Ctrl+T")).clicked() {
            new_tab = true;
        }
        if menu_row(ui, "닫은 탭 다시 열기", Some("Ctrl+Shift+T")).clicked() {
            reopen = true;
        }
        if menu_row(ui, "방문 기록", Some(&history_text)).clicked() {
            toggle_history = true;
        }
        if history_open {
            if menu_sub_row(ui, "기록 지우기", None, false).clicked() {
                clear_history = true;
            }
            if history_rows.is_empty() {
                menu_empty_row(ui, "방문 기록이 없습니다");
            }
            for (label, url) in &history_rows {
                let short: String = label.chars().take(36).collect();
                if menu_sub_row(ui, &short, Some("열기"), false)
                    .on_hover_text(url.as_str())
                    .clicked()
                {
                    open_history_url = Some(url.clone());
                }
            }
        }
        if menu_row(ui, "다운로드", Some(&dl_text)).clicked() {
            toggle_downloads = true;
        }
        if downloads_open {
            if menu_sub_row(ui, "완료 항목 지우기", None, false).clicked() {
                clear_finished = true;
            }
            if download_rows.is_empty() {
                menu_empty_row(ui, "다운로드가 없습니다");
            }
            for (label, path) in &download_rows {
                let short: String = label.chars().take(30).collect();
                if menu_sub_row(ui, &short, Some("폴더 열기"), false)
                    .on_hover_text(path.display().to_string())
                    .clicked()
                {
                    open_dl_path = Some(path.clone());
                }
            }
        }
        let block_count = block_domains.len().to_string();
        if menu_row(ui, "차단 도메인", Some(&block_count))
            .on_hover_text("이 목록의 도메인과 하위 도메인으로는 연결하지 않습니다")
            .clicked()
        {
            toggle_blocklist = true;
        }
        if blocklist_open {
            ui.horizontal(|ui| {
                ui.add_space(14.0);
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.block_input)
                        .hint_text("도메인·주소 (여러 개는 쉼표·공백)")
                        .desired_width(ui.available_width() - 56.0),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.button("추가").clicked() || enter {
                    add_block = true;
                }
            });
            if block_domains.is_empty() {
                menu_empty_row(ui, "차단한 도메인이 없습니다");
            }
            if block_domains.len() > BLOCK_CLEAR_ALL_MIN {
                let (label, hint) = if self.block_clear_armed {
                    ("한 번 더 누르면 모두 삭제", "확인")
                } else {
                    ("모두 삭제", "")
                };
                if menu_sub_row(ui, label, Some(hint), self.block_clear_armed)
                    .on_hover_text("차단 도메인 목록을 모두 비웁니다")
                    .clicked()
                {
                    clear_blocks = true;
                }
            }
            for domain in &block_domains {
                if menu_sub_row(ui, domain, Some("삭제"), false)
                    .on_hover_text("누르면 차단 목록에서 뺍니다")
                    .clicked()
                {
                    remove_block = Some(domain.clone());
                }
            }
        }
        let vpn_right = if self.vpn_mode { "켬" } else { "끔" };
        if menu_row(ui, "VPN 출구", Some(vpn_right))
            .on_hover_text("무료 공개 VPN 출구의 상태와 설정")
            .clicked()
        {
            toggle_vpn_menu = true;
        }
        if vpn_menu_open {
            self.vpn_menu_ui(ui);
        }
        if menu_row(ui, "페이지에서 찾기", Some("Ctrl+F")).clicked() {
            open_find = true;
        }
        let (zin, zreset, zout) = Self::zoom_menu_row(ui, percent);
        zoom_in |= zin;
        zoom_reset |= zreset;
        zoom_out |= zout;
        if menu_row(ui, "검색 엔진", Some(engine_label)).clicked() {
            toggle_search = true;
        }
        if search_open {
            for engine in SearchEngine::ALL {
                let active = engine == self.search_engine;
                let right = if active { Some("현재") } else { None };
                if menu_sub_row(ui, engine.label(), right, active).clicked() {
                    set_engine = Some(engine);
                }
            }
        }
        if menu_row(ui, "패킷 처리 기록 보기", None).clicked() {
            toggle_log = true;
        }
        if menu_row(ui, "기록 폴더 열기", None).clicked() {
            open_logs = true;
        }
        let mut check_update = false;
        let current_version = update::current_version();
        let check_right = update_check_row_right(self.update_check_note.as_deref(), &current_version);
        if self.update_rx.is_some() || self.download_rx.is_some() {
            menu_row_disabled(ui, &format!("업데이트 확인 · {check_right}"));
        } else if menu_row(ui, "업데이트 확인", Some(&check_right))
            .on_hover_text("GitHub 최신 릴리스를 지금 확인합니다")
            .clicked()
        {
            check_update = true;
        }

        if toggle_blocklist {
            self.more_blocklist_open = !self.more_blocklist_open;
            if self.more_blocklist_open {
                self.user_block_domains = proxy::list_user_block_domains();
            }
        } else if toggle_vpn_menu {
            self.vpn_menu_open = !self.vpn_menu_open;
        } else if add_block {
            self.block_clear_armed = false;
            let items = block_input_items(&self.block_input);
            if items.is_empty() {
                self.push_log("도메인 차단 추가 실패: 입력이 비어 있습니다".to_string());
            } else {
                let mut added: Vec<String> = Vec::new();
                let mut failed_tokens: Vec<String> = Vec::new();
                for (token, rule) in items {
                    match rule {
                        Some(domain) => match proxy::add_user_block_domain(&domain) {
                            Ok(()) => added.push(domain),
                            Err(e) => {
                                self.push_log(format!("도메인 차단 추가 실패: {token}: {e}"));
                                failed_tokens.push(token);
                            }
                        },
                        None => {
                            self.push_log(format!("도메인 차단 추가 실패: {token}: 주소에서 호스트를 찾지 못했습니다"));
                            failed_tokens.push(token);
                        }
                    }
                }
                self.push_log(block_add_summary(&added, failed_tokens.len()));
                // 실패한 항목만 입력칸에 남겨 고쳐 다시 넣을 수 있게 한다.
                self.block_input = failed_tokens.join(", ");
                self.user_block_domains = proxy::list_user_block_domains();
            }
        } else if clear_blocks {
            if self.block_clear_armed {
                self.block_clear_armed = false;
                let mut removed = 0usize;
                for domain in self.user_block_domains.clone() {
                    match proxy::remove_user_block_domain(&domain) {
                        Ok(()) => removed += 1,
                        Err(e) => self.push_log(format!("도메인 차단 해제 실패: {domain}: {e}")),
                    }
                }
                self.push_log(format!("도메인 차단 모두 해제: {removed}개"));
                self.user_block_domains = proxy::list_user_block_domains();
            } else {
                self.block_clear_armed = true;
            }
        } else if let Some(domain) = remove_block {
            self.block_clear_armed = false;
            match proxy::remove_user_block_domain(&domain) {
                Ok(()) => self.push_log(format!("도메인 차단 해제: {domain}")),
                Err(e) => self.push_log(format!("도메인 차단 해제 실패: {domain}: {e}")),
            }
            self.user_block_domains = proxy::list_user_block_domains();
        } else if let Some(path) = install_update {
            let ctx = ui.ctx().clone();
            self.install_update(&ctx, &path);
        } else if let Some(url) = open_update {
            self.open_tab(&url, false, true);
            self.push_log(format!("업데이트 페이지 열기: {url}"));
            self.close_overlays();
        } else if new_tab {
            self.open_tab(HOME_URL, false, true);
            self.close_overlays();
        } else if reopen {
            self.reopen_closed_tab();
            self.close_overlays();
        } else if toggle_history {
            self.more_history_open = !self.more_history_open;
        } else if toggle_downloads {
            self.more_downloads_open = !self.more_downloads_open;
        } else if open_find {
            self.open_find();
            self.close_overlays();
        } else if zoom_in {
            let next = page_tools::zoom_in(self.zoom);
            self.set_zoom(next);
        } else if zoom_out {
            let next = page_tools::zoom_out(self.zoom);
            self.set_zoom(next);
        } else if zoom_reset {
            let next = page_tools::zoom_reset();
            self.set_zoom(next);
        } else if let Some(engine) = set_engine {
            self.search_engine = engine;
            self.push_log(format!(
                "검색 엔진: {}. 주소창 검색에 사용합니다.",
                engine.label()
            ));
            self.save_current_settings();
            self.more_search_open = false;
        } else if toggle_search {
            self.more_search_open = !self.more_search_open;
        } else if toggle_log {
            self.toggle_log_panel();
            self.close_overlays();
        } else if open_logs {
            self.open_logs_folder();
            self.close_overlays();
        } else if check_update {
            // 메뉴는 열어 둔 채 결과를 오른쪽 글자로 보여 준다.
            let ctx = ui.ctx().clone();
            self.start_manual_update_check(&ctx);
        } else if clear_history {
            self.clear_history();
        } else if let Some(url) = open_history_url {
            self.navigate_to(&url);
            self.close_overlays();
        } else if clear_finished {
            self.downloads.clear_finished();
        } else if let Some(path) = open_dl_path {
            let (program, args) = downloads::open_folder_command(&path);
            if let Err(e) = std::process::Command::new(&program).args(&args).spawn() {
                self.push_log(format!("다운로드 폴더를 열지 못했습니다: {e}"));
            }
        }
    }

    /// ⋯ 메뉴의 "VPN 출구" 펼침 목록. 상태 줄, 출구별 한 줄, 사이트 고정(최대 10줄, 나머지는 "외 N개"),
    /// 출구 수(1~6, −/+), 국가 입력(예 "KR,JP"). 입력이 끝나면 정규화해 저장한다.
    fn vpn_menu_ui(&mut self, ui: &mut egui::Ui) {
        let status = self.vpn_status.clone();
        vpn_info_row(ui, &vpn_status_line(self.vpn_mode, &status));
        if status.exits.is_empty() {
            menu_empty_row(ui, "출구가 아직 없습니다");
        }
        for exit in &status.exits {
            vpn_info_row(ui, &vpn_exit_line(exit));
        }
        if status.pins.is_empty() {
            menu_empty_row(ui, "고정된 사이트가 없습니다");
        }
        for (site, id) in status.pins.iter().take(VPN_PIN_LIST_MAX) {
            vpn_info_row(ui, &vpn_pin_line(site, *id, &status.exits));
        }
        if status.pins.len() > VPN_PIN_LIST_MAX {
            let rest = status.pins.len() - VPN_PIN_LIST_MAX;
            vpn_info_row(ui, &format!("외 {rest}개"));
        }
        ui.separator();
        // VPN을 쓰는 사이트: sites.json에서 사용자가 지정한 사이트(route)와 자동으로 배운 사이트.
        // "해제"는 지정을 자동으로 되돌린다.
        let pinned_sites: Vec<(String, SiteRoute, Option<String>)> = self
            .sites
            .list()
            .into_iter()
            .filter_map(|rule| {
                let route = rule.route.as_deref().and_then(SiteRoute::parse)?;
                Some((rule.domain.clone(), route, rule.country.clone()))
            })
            .collect();
        let learned: Vec<(String, String)> = self.routes.learned();
        let mut forget_site: Option<String> = None;
        let mut release_site: Option<String> = None;
        if pinned_sites.is_empty() && learned.is_empty() {
            menu_empty_row(ui, "VPN을 쓰는 사이트가 없습니다");
        }
        for (domain, route, country) in &pinned_sites {
            ui.horizontal(|ui| {
                ui.add_space(18.0);
                ui.label(
                    egui::RichText::new(format!("{domain} → {}", site_route_text(*route, country.as_deref())))
                        .size(12.0)
                        .color(color::TEXT),
                );
                if ui.small_button("해제").clicked() {
                    release_site = Some(domain.clone());
                }
            });
        }
        for (domain, reason) in &learned {
            // 자동으로 배운 사이트도 VPN으로 가므로 정해 둔 나라가 있으면 함께 보인다.
            let shown = match self.routes.country_for(domain) {
                Some(code) => format!("{domain} → VPN (자동, {code})"),
                None => format!("{domain} → VPN (자동)"),
            };
            ui.horizontal(|ui| {
                ui.add_space(18.0);
                ui.label(egui::RichText::new(shown).size(12.0).color(color::TEXT));
                if ui.small_button("해제").on_hover_text(reason.as_str()).clicked() {
                    forget_site = Some(domain.clone());
                }
            });
        }
        if let Some(domain) = forget_site {
            if self.routes.forget(&domain) {
                self.push_log(format!("자동 VPN 사이트 해제: {domain}"));
                let closed = proxy::close_site_connections(&domain);
                if closed > 0 {
                    self.push_log(format!("열린 연결 {closed}개를 닫아 새 경로로 다시 연결합니다"));
                }
            }
        }
        if let Some(domain) = release_site {
            self.set_site_route(&domain, SiteRoute::Auto);
        }
        ui.separator();
        let mut exits_request: Option<usize> = None;
        ui.horizontal(|ui| {
            ui.add_space(18.0);
            ui.label(egui::RichText::new("출구 수").size(12.0).color(color::TEXT));
            if ui.small_button("−").clicked() {
                exits_request = Some(self.vpn_exits.saturating_sub(1));
            }
            ui.label(egui::RichText::new(self.vpn_exits.to_string()).size(12.0).color(color::TEXT));
            if ui.small_button("+").clicked() {
                exits_request = Some(self.vpn_exits + 1);
            }
        });
        let mut commit_countries = false;
        ui.horizontal(|ui| {
            ui.add_space(18.0);
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.vpn_countries_input)
                    .hint_text("국가 약자 (예 KR,JP, 비우면 전체)")
                    .desired_width(ui.available_width() - 4.0),
            );
            commit_countries = edit.lost_focus();
        });
        if let Some(count) = exits_request {
            self.set_vpn_exits(count);
        }
        if commit_countries {
            self.commit_vpn_countries();
        }
    }

    /// 북마크 목록 패널. 항목을 누르면 이동하고 "삭제"를 누르면 목록에서 뺀다.
    fn bookmarks_panel_ui(&mut self, ui: &mut egui::Ui) {
        let mut open_url: Option<String> = None;
        let mut remove_url: Option<String> = None;
        ui.label(
            egui::RichText::new(format!("북마크 {}", self.bookmarks.list().len()))
                .size(13.0)
                .strong()
                .color(color::TEXT),
        );
        ui.separator();
        if self.bookmarks.list().is_empty() {
            menu_empty_row(ui, "북마크가 없습니다");
        }
        for mark in self.bookmarks.list() {
            let label: String = if mark.title.trim().is_empty() {
                mark.url.clone()
            } else {
                mark.title.clone()
            };
            let short: String = label.chars().take(30).collect();
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(egui::RichText::new(short).size(12.0).color(color::TEXT))
                            .frame(false),
                    )
                    .on_hover_text(&mark.url)
                    .clicked()
                {
                    open_url = Some(mark.url.clone());
                }
                if ui
                    .add(
                        egui::Button::new(egui::RichText::new("삭제").size(11.0).color(color::DIM))
                            .frame(false),
                    )
                    .on_hover_text("북마크에서 뺍니다")
                    .clicked()
                {
                    remove_url = Some(mark.url.clone());
                }
            });
        }
        if let Some(url) = remove_url {
            self.bookmarks.remove(&url);
            if let Err(e) = self.bookmarks.save() {
                self.push_log(format!("북마크 저장 실패: {e}"));
            } else {
                self.push_log(format!("북마크 삭제: {url}"));
            }
        }
        if let Some(url) = open_url {
            self.navigate_to(&url);
            self.close_overlays();
        }
    }

    /// 주소창 자동완성 목록. 항목을 누르면 이동하고 주소창 포커스를 웹뷰로 넘긴다.
    fn suggestions_ui(&mut self, ui: &mut egui::Ui) {
        let mut chosen: Option<String> = None;
        for (i, (url, label)) in self.suggestions.iter().enumerate() {
            let selected = self.suggest_index == Some(i);
            let (rect, resp) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 28.0), egui::Sense::click());
            let painter = ui.painter();
            if resp.hovered() || selected {
                painter.rect_filled(rect, 5.0, color::LINE);
            }
            painter
                .with_clip_rect(rect.shrink2(egui::vec2(6.0, 0.0)))
                .text(
                    egui::pos2(rect.left() + 8.0, rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    label,
                    egui::FontId::proportional(12.0),
                    if selected { color::SIGNAL } else { color::TEXT },
                );
            let resp = resp.on_hover_text(url.as_str());
            if resp.clicked() {
                chosen = Some(url.clone());
            }
        }
        if let Some(url) = chosen {
            self.navigate_to(&url);
            ui.ctx().memory_mut(|m| m.surrender_focus(addr_id()));
            self.addr_focused = false;
            self.web_cmd(|v| v.focus());
        }
    }

    /// 주소창 편집을 끝내고 egui의 포커스를 놓는다. 편집하던 글자는 현재 페이지 주소로 되돌린다.
    fn release_address_focus(&mut self, ctx: &egui::Context) {
        if self.addr_focused {
            ctx.memory_mut(|m| m.surrender_focus(addr_id()));
            self.addr_focused = false;
            // 편집 중에는 웹뷰 주소 변경을 무시했으므로 지금 주소로 맞춘다.
            let active = self.tabs.active_id();
            if let Some(url) = self.views.get(&active).and_then(|v| v.url()) {
                self.addr = url;
            }
        }
    }

    /// 단축키 하나를 처리한다. 웹뷰와 egui 중 어디에 포커스가 있든 같게 동작한다.
    fn apply_shortcut(&mut self, ctx: &egui::Context, sc: Shortcut) {
        match sc {
            Shortcut::FocusAddress => {
                // 웹뷰가 포커스를 가졌다면 부모 창으로 돌려야 egui가 키 입력을 받는다.
                self.web_cmd(|v| v.focus_parent());
                self.focus_addr = true;
                self.select_addr = true;
            }
            Shortcut::Back => self.web_cmd(|v| v.go_back()),
            Shortcut::Forward => self.web_cmd(|v| v.go_forward()),
            Shortcut::Reload => self.web_cmd(|v| v.reload()),
            Shortcut::Escape => {
                if self.find_open {
                    // 찾기 입력줄이 열려 있으면 찾기를 닫고 페이지로 포커스를 준다.
                    self.close_find(ctx);
                } else if self.overlay_open()
                    || ctx.memory(|m| m.any_popup_open())
                    || ctx.is_context_menu_open()
                {
                    // 열린 오버레이·팝업 드롭다운·컨텍스트 메뉴를 모두 닫는다.
                    self.overlay_close_reason = Some("Escape");
                    self.close_all_overlays(ctx);
                } else if self.addr_focused {
                    // 입력 중인 글자를 버리고(release가 현재 페이지 주소로 되돌린다) 웹뷰로 포커스를 준다.
                    self.release_address_focus(ctx);
                    self.web_cmd(|v| v.focus());
                }
            }
            Shortcut::ZoomIn => {
                let next = page_tools::zoom_in(self.zoom);
                self.set_zoom(next);
            }
            Shortcut::ZoomOut => {
                let next = page_tools::zoom_out(self.zoom);
                self.set_zoom(next);
            }
            Shortcut::ZoomReset => {
                let next = page_tools::zoom_reset();
                self.set_zoom(next);
            }
            Shortcut::ToggleBookmark => self.toggle_bookmark(),
            Shortcut::Find => self.open_find(),
            Shortcut::NewTab => {
                self.open_tab(HOME_URL, false, true);
            }
            Shortcut::CloseTab => {
                let active = self.tabs.active_id();
                self.close_tab(active);
            }
            Shortcut::NextTab => {
                if let Some(id) = neighbor_tab_id(&self.tabs, true) {
                    self.activate_tab(id);
                }
            }
            Shortcut::PrevTab => {
                if let Some(id) = neighbor_tab_id(&self.tabs, false) {
                    self.activate_tab(id);
                }
            }
            Shortcut::ReopenTab => self.reopen_closed_tab(),
            Shortcut::SelectTab(number) => {
                if let Some(id) = select_tab_id(&self.tabs, number) {
                    self.activate_tab(id);
                }
            }
        }
    }

    /// 웹뷰에 명령을 보낸다. 웹뷰가 없거나 명령이 실패하면 기록에 남긴다.
    fn web_cmd(&mut self, f: impl FnOnce(&BrowserView) -> Result<(), String>) {
        let active = self.tabs.active_id();
        let Some(view) = self.views.get(&active) else {
            return;
        };
        if let Err(e) = f(view) {
            self.push_log(format!("웹뷰 오류: {e}"));
        }
    }

    /// 진행 중인 페이지 로드를 멈춘다. 멈춘 결과는 기록 패널의 로드 완료 줄로 확인한다.
    fn stop_loading(&mut self) {
        self.push_log("페이지 불러오기 중지 요청");
        self.web_cmd(|v| v.stop());
        self.loading = false;
        let active = self.tabs.active_id();
        self.tabs.set_loading(active, false);
    }

    /// 설정 저장을 300ms 뒤로 예약한다. 스위치를 연달아 눌러도 매번 파일을 쓰지 않는다.
    /// 종료할 때는 on_exit가 지금 값을 바로 저장한다.
    fn save_current_settings(&mut self) {
        self.settings_save_due =
            Some(Instant::now() + std::time::Duration::from_millis(SETTINGS_SAVE_DELAY_MS));
    }

    /// 예약한 설정 저장을 지금 한다. 실패하면 기록 패널에 남긴다.
    fn flush_settings(&mut self) {
        self.settings_save_due = None;
        let settings = self.current_settings();
        if let Err(e) = save_settings(&settings) {
            self.push_log(format!("설정 저장 실패: {e}"));
        }
    }

    /// 체크박스 값이 바뀌었을 때 기록 패널에 한 줄을 남기고 설정 파일에 저장한다.
    fn on_setting_changed(&mut self, name: &str, on: bool) {
        self.push_log(format!(
            "{name}: {}. 새 연결부터 적용되며, 이미 열린 연결은 그대로입니다.",
            onoff(on)
        ));
        self.save_current_settings();
    }

    /// 팝업 콤보가 바뀌었을 때 웹뷰 정책을 바꾸고 설정 파일에 저장한다.
    /// window.open을 감싼 스크립트는 페이지에 심겨 있으므로 다음 페이지 로드부터 새 정책을 쓴다.
    fn on_popup_policy_changed(&mut self) {
        // 사이트 규칙이 있으면 그 사이트에는 규칙의 정책을 그대로 둔다.
        let effective = self
            .current_host()
            .map(|h| self.effective_popup_policy(&h))
            .unwrap_or(self.popup_policy);
        let active = self.tabs.active_id();
        if let Some(view) = self.views.get(&active) {
            view.set_popup_policy(effective);
        }
        self.push_log(format!(
            "팝업 설정: {}. 다음 페이지 로드부터 적용됩니다.",
            popup_policy_label(self.popup_policy)
        ));
        self.save_current_settings();
    }

    /// 가림막·레이어 광고 제거 체크박스가 바뀌었을 때 모든 프레임에 바로 반영하고 설정 파일에 저장한다.
    fn on_remove_overlays_changed(&mut self) {
        let effective = self
            .current_host()
            .map(|h| self.effective_remove_overlays(&h))
            .unwrap_or(self.remove_overlays);
        let active = self.tabs.active_id();
        if let Some(view) = self.views.get(&active) {
            view.set_remove_overlays(effective);
        }
        self.push_log(format!(
            "가림막·레이어 광고 제거: {}. 지금 페이지부터 바로 적용됩니다.",
            onoff(self.remove_overlays)
        ));
        self.save_current_settings();
    }

    /// VPN 출구 풀을 만든다. VPN 모드의 실제 연결은 이 한 곳에서만 만든다.
    fn make_vpn_dialer(&self) -> Option<Arc<dyn VpnDialer>> {
        // 목록은 프록시의 직접 경로로 받는다. 프록시가 없거나 스크린샷 모드면 풀을 만들지 않는다.
        let port = self.proxy_port?;
        if self.screenshot_path.is_some() {
            return None;
        }
        let opts = vpn::pool::PoolOptions {
            exits: self.vpn_exits,
            countries: self
                .vpn_countries
                .split(',')
                .map(|c| c.trim().to_owned())
                .filter(|c| !c.is_empty())
                .collect(),
            appdata_dir: appdata_dir()?,
            // 프록시(rustls)로 먼저 받고, 서버가 CBC 암호만 받아 실패하면 시스템 curl(Schannel)로 받는다.
            list_fetch: {
                let via_proxy = proxy::vpn_list_fetcher(port);
                Box::new(move |url: &str| {
                    via_proxy(url).or_else(|e| vpngate::http_get_system_curl(url).map_err(|e2| format!("{e}; {e2}")))
                })
            },
        };
        let router: Arc<dyn vpn_api::Router> = Arc::new(vpn::router::SiteRouter::new());
        let pool: Arc<dyn VpnDialer> = vpn::pool::ExitPool::start(opts, router, self.vpn_log_tx.clone());
        Some(pool)
    }

    /// 프록시가 VPN 모드와 출구 풀을 보게 한다. 꺼짐이면 풀을 떼어 직접 연결로 돌아간다.
    fn apply_vpn_to_proxy(&self) {
        *self.settings.vpn.lock().unwrap_or_else(|e| e.into_inner()) = self.vpn_dialer.clone();
        self.settings.vpn_mode.store(self.vpn_mode, Ordering::Relaxed);
    }

    /// VPN 모드를 켠다. 첫 켬이면 안내를 기록에 한 번 남기고 저장한다.
    fn start_vpn(&mut self) {
        self.vpn_mode = true;
        if !self.vpn_notice_seen {
            self.vpn_notice_seen = true;
            self.push_log(VPN_NOTICE);
            self.push_log(VPN_SCOPE_NOTICE);
        }
        self.vpn_dialer = self.make_vpn_dialer();
        self.vpn_status = VpnStatus::default();
        self.vpn_status_at = None;
        self.apply_vpn_to_proxy();
        let closed = proxy::close_all_connections();
        if closed > 0 {
            self.push_log(format!("열린 연결 {closed}개를 닫아 새 경로로 다시 연결합니다"));
        }
        let line = if self.vpn_dialer.is_some() {
            format!("VPN 모드 켬: 출구 {}개를 연결합니다. 새 연결부터 적용됩니다.", self.vpn_exits)
        } else {
            "VPN 모드 켬: 출구 풀을 만들지 못해 VPN 연결이 실패합니다(직접 연결로 새지 않음).".to_owned()
        };
        self.push_log(line);
        self.save_current_settings();
    }

    /// VPN 모드를 끈다. 출구 풀이 있으면 모든 출구 세션을 닫는다.
    fn stop_vpn(&mut self) {
        self.vpn_mode = false;
        if let Some(dialer) = self.vpn_dialer.take() {
            dialer.shutdown();
        }
        self.vpn_status = VpnStatus::default();
        self.vpn_status_at = None;
        self.apply_vpn_to_proxy();
        let closed = proxy::close_all_connections();
        if closed > 0 {
            self.push_log(format!("열린 연결 {closed}개를 닫아 새 경로로 다시 연결합니다"));
        }
        self.push_log("VPN 모드 끔: 새 연결부터 직접 연결을 씁니다.");
        self.save_current_settings();
    }

    /// 패널이나 출구 목록이 열려 있을 때 출구 상태를 1초마다 다시 읽는다. 닫혀 있으면 읽지 않는다.
    fn poll_vpn_status(&mut self, ctx: &egui::Context) {
        let shown = self.bypass_panel_open || (self.more_open && self.vpn_menu_open);
        if !shown {
            return;
        }
        ctx.request_repaint_after(VPN_STATUS_INTERVAL);
        let due = self
            .vpn_status_at
            .map_or(true, |at| at.elapsed() >= VPN_STATUS_INTERVAL);
        if !due {
            return;
        }
        self.vpn_status_at = Some(Instant::now());
        self.vpn_status = match &self.vpn_dialer {
            Some(dialer) => dialer.status(),
            None if self.vpn_fake => fake_vpn_status(),
            None => VpnStatus::default(),
        };
    }

    /// 출구 수를 1~6으로 자르고 저장한다. 출구 풀은 다음 켬부터 새 수로 만든다.
    fn set_vpn_exits(&mut self, count: usize) {
        let next = clamp_vpn_exits(count as i64);
        if next == self.vpn_exits {
            return;
        }
        self.vpn_exits = next;
        self.push_log(format!("VPN 출구 수: {next}개. 다음 VPN 켬부터 적용됩니다."));
        self.save_current_settings();
    }

    /// VPN 범위를 바꾼다. 표에 바로 넣고 저장한다. VPN 모드가 꺼져 있어도 저장한다. 다음 연결부터 적용된다.
    fn set_vpn_scope(&mut self, scope: VpnScope) {
        if scope == self.routes.scope() {
            return;
        }
        self.routes.set_scope(scope);
        let closed = proxy::close_all_connections();
        if closed > 0 {
            self.push_log(format!("열린 연결 {closed}개를 닫아 새 경로로 다시 연결합니다"));
        }
        let shown = match scope {
            VpnScope::Auto => "자동(막힌 사이트만)",
            VpnScope::All => "전체(모든 연결)",
        };
        self.push_log(format!("VPN 범위: {shown}. 새 연결부터 적용됩니다."));
        self.save_current_settings();
    }

    /// 이 사이트(등록 도메인)의 경로를 바꾼다. 규칙과 표를 함께 갱신하고 저장한다. VPN 모드가 꺼져 있어도 저장한다.
    fn set_site_route(&mut self, domain: &str, route: SiteRoute) {
        site_settings::set_site_route(&mut self.sites, &self.routes, domain, route);
        let note = format!("사이트 경로: {domain} → {}", site_route_label(route));
        self.commit_site_settings(note);
        let closed = proxy::close_site_connections(domain);
        if closed > 0 {
            self.push_log(format!("열린 연결 {closed}개를 닫아 새 경로로 다시 연결합니다"));
        }
    }

    /// 이 사이트(등록 도메인)의 VPN 출구 나라를 바꾼다. `None`이면 아무 나라다. 규칙과 표를 함께 갱신하고 저장한 뒤 열린 연결을 닫는다.
    fn set_site_country(&mut self, domain: &str, country: Option<&str>) {
        site_settings::set_site_country(&mut self.sites, &self.routes, domain, country);
        let note = format!("사이트 출구 나라: {domain} → {}", country.unwrap_or("아무 나라"));
        self.commit_site_settings(note);
        let closed = proxy::close_site_connections(domain);
        if closed > 0 {
            self.push_log(format!("열린 연결 {closed}개를 닫아 새 경로로 다시 연결합니다"));
        }
    }

    /// 국가 입력을 정규화해 저장한다. 값이 그대로면 기록을 남기지 않는다.
    fn commit_vpn_countries(&mut self) {
        let next = normalize_vpn_countries(&self.vpn_countries_input);
        self.vpn_countries_input = next.clone();
        if next == self.vpn_countries {
            return;
        }
        let shown = if next.is_empty() { "전체".to_owned() } else { next.clone() };
        self.vpn_countries = next;
        self.push_log(format!("VPN 국가: {shown}. 다음 VPN 켬부터 적용됩니다."));
        self.save_current_settings();
    }

    /// 활성 탭의 웹뷰가 없으면 지금 만든다(지연 생성). 첫 웹뷰는 새 WebView2 환경으로 만들고,
    /// 이후 탭 웹뷰는 이미 있는 웹뷰의 환경을 공유해 만든다. 같은 프록시 포트도 함께 넘긴다.
    fn ensure_active_view(
        &mut self,
        ctx: &egui::Context,
        frame: &eframe::Frame,
        rect: egui::Rect,
        ppp: f32,
    ) {
        let id = self.tabs.active_id();
        if self.views.contains_key(&id) || self.view_error.is_some() {
            return;
        }
        let tab = self.tabs.active().clone();
        let url = if tab.url.trim().is_empty() {
            "about:blank".to_string()
        } else {
            tab.url.clone()
        };
        let host = url_host(&url);
        let policy = match host.as_deref() {
            Some(h) => self.effective_popup_policy(h),
            None => self.popup_policy,
        };
        let overlays = match host.as_deref() {
            Some(h) => self.effective_remove_overlays(h),
            None => self.remove_overlays,
        };
        let autoplay = host.as_deref().map(|h| self.effective_autoplay_mode(h)).unwrap_or(0);
        let source_id = self.views.keys().next().copied();
        let built = match source_id {
            Some(src) => {
                let source = &self.views[&src];
                BrowserView::new_with_shared_environment(
                    &*frame,
                    &url,
                    self.proxy_port,
                    rect,
                    ppp,
                    policy,
                    overlays,
                    source,
                )
            }
            None => BrowserView::new_with_options(
                &*frame,
                &url,
                self.proxy_port,
                rect,
                ppp,
                policy,
                overlays,
            ),
        };
        match built {
            Ok(view) => {
                view.set_repaint_context(ctx.clone());
                // 새 탭 웹뷰는 숨긴 채로 두고, 보이기는 apply_webview_visibility가 활성 탭 기준으로 맞춘다.
                let _ = view.set_visible(false);
                let _ = view.set_zoom(self.zoom);
                view.set_site_autoplay(autoplay);
                self.views.insert(id, view);
                self.touch_tab(id);
                self.visibility_for = None;
                // 방금 만든 웹뷰에 사이트별 설정을 다시 적용한다. 규칙이 있으면 적용 줄도 남는다.
                self.applied_site_host = None;
                let active_url = self.tabs.get(id).map(|t| t.url.clone()).unwrap_or_default();
                self.apply_site_for_tab(id, &active_url);
                self.evict_tab_views();
            }
            Err(e) => self.view_error = Some(e),
        }
    }

    /// 지금 값을 설정 항목으로 모은다.
    fn current_settings(&self) -> Settings {
        Settings {
            split_sni: self.settings.split_sni.load(Ordering::Relaxed),
            use_doh: self.settings.use_doh.load(Ordering::Relaxed),
            tls_record_split: self.settings.tls_record_split.load(Ordering::Relaxed),
            popup_policy: self.popup_policy,
            block_ads: self.settings.block_ads.load(Ordering::Relaxed),
            remove_overlays: self.remove_overlays,
            search_engine: self.search_engine,
            window: self.window,
            restore_session: self.restore_session,
            log_panel_open: self.log_open,
            check_updates: self.check_updates,
            last_update_check: self.last_update_check,
            vpn_mode: self.vpn_mode,
            vpn_exits: self.vpn_exits,
            vpn_countries: self.vpn_countries.clone(),
            vpn_notice_seen: self.vpn_notice_seen,
            vpn_scope: self.routes.scope(),
        }
    }
}

impl eframe::App for App {
    /// 프레임의 입력 이벤트를 egui가 읽기 전에 실행된다. 웹뷰 밖을 누르면 키보드 포커스를 부모 창으로 돌린다.
    /// 웹뷰 영역 클릭은 웹뷰가 받으므로 건드리지 않는다.
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        // SNI_INPUT_TRACE=1이면 이번 프레임에 egui로 들어온 포인터 입력을 기록 파일에만 남긴다.
        if input_trace_enabled() {
            let mut last = self.last_pointer_pos;
            for line in input_trace_lines(&raw_input.events, &mut last) {
                self.logfile_only(&line);
            }
            self.last_pointer_pos = last;
        }
        let outside_press = raw_input.events.iter().any(|e| {
            matches!(e, egui::Event::PointerButton { pos, pressed: true, .. } if !self.web_rect.contains(*pos))
        });
        if outside_press {
            self.web_cmd(|v| v.focus_parent());
        }
    }

    /// 창이 닫힐 때 설정과 마지막 창 크기, 열린 탭 세션을 저장한다. 스크린샷 모드는 설정·세션 파일을 건드리지 않는다.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.screenshot_path.is_none() {
            let _ = save_settings(&self.current_settings());
            self.save_session_now(false);
        }
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.drain_logs();
        // 프레임을 그리기 전에 이미 열려 있던 오버레이. 같은 프레임에 누름·뗌이 들어와 방금 연 메뉴는 바깥 클릭으로 닫지 않는다.
        let overlay_was_open = self.overlay_open() || widgets::any_overlay_open(ctx);
        self.watch_window_state(ctx);
        // 백그라운드 업데이트 확인·내려받기 결과를 반영하고, 조건이 되면 새 확인을 시작한다.
        self.poll_update_check(ctx);
        self.poll_update_download();
        self.maybe_start_update_check(ctx);
        // 예약한 설정 저장이 때가 되면 지금 한다. 아직이면 그 시각에 다시 그리게 한다.
        if let Some(due) = self.settings_save_due {
            let now = Instant::now();
            if now >= due {
                self.flush_settings();
            } else {
                ctx.request_repaint_after(due - now);
            }
        }
        // 복원한 탭의 파비콘을 디스크 캐시에서 처음 한 번 불러오고, 받아 둔 파비콘 결과를 반영한다.
        if !self.favicons_loaded {
            self.favicons_loaded = true;
            let entries: Vec<(TabId, String)> = self
                .tabs
                .iter()
                .map(|t| (t.id, t.url.clone()))
                .collect();
            for (id, url) in entries {
                self.refresh_tab_favicon(ctx, id, &url);
            }
        }
        self.poll_favicon_results(ctx);
        // 30초마다 열린 탭 세션을 저장한다. 스크린샷 모드는 세션 파일을 건드리지 않는다.
        if self.last_session_save.elapsed() >= std::time::Duration::from_secs(SESSION_SAVE_SECS) {
            self.last_session_save = Instant::now();
            if self.screenshot_path.is_none() {
                self.save_session_now(true);
            }
        }
        // 활성 탭 제목이 바뀌면 창 제목도 맞춘다.
        let want_title = if self.title.trim().is_empty() {
            APP_NAME.to_string()
        } else {
            format!("{} - {APP_NAME}", self.title)
        };
        if self.window_title != want_title {
            self.window_title = want_title.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(want_title));
        }
        // egui에 포커스가 있을 때의 단축키. 웹뷰에 포커스가 있을 때는 엔진 이벤트의 UiEvent가 처리한다.
        if let Some(sc) = ctx.input(egui_shortcut) {
            self.apply_shortcut(ctx, sc);
        }
        // 웹뷰 사건을 발생 순서대로 처리한다. 로드 시작·주소 변경 때 이전 페이지 상태를 비운다.
        self.drain_engine_events(ctx);
        self.update_suggestions();

        // 전체 화면이 아닐 때의 창 크기를 기억해 두었다가 종료할 때 저장한다.
        if !self.fullscreen {
            if let Some(rect) = ctx.input(|i| i.viewport().inner_rect) {
                self.window = [rect.width(), rect.height()];
            }
        }

        if self.screenshot_path.is_some() {
            self.frames += 1;
            ctx.request_repaint();
            let shot_delay = std::time::Duration::from_millis(screenshot_shot_delay_ms());
            if self.frames >= 120
                && self.started_at.elapsed() >= shot_delay
                && !self.shot_requested
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
                self.shot_requested = true;
            }
        }

        // Collect a screenshot reply if it arrived.
        let mut shot: Option<Arc<egui::ColorImage>> = None;
        ctx.input(|i| {
            for ev in &i.events {
                if let egui::Event::Screenshot { image, .. } = ev {
                    shot = Some(image.clone());
                }
            }
        });
        if let (Some(img), Some(path)) = (shot, self.screenshot_path.clone()) {
            if !self.shot_saved {
                let [w, h] = img.size;
                let mut buf = Vec::with_capacity(w * h * 4);
                for p in &img.pixels {
                    let [r, g, b, a] = p.to_srgba_unmultiplied();
                    buf.extend_from_slice(&[r, g, b, a]);
                }
                match image::save_buffer(&path, &buf, w as u32, h as u32, image::ExtendedColorType::Rgba8) {
                    Ok(()) => {
                        let _ = std::fs::write(format!("{path}.log"), self.logs.join("\n"));
                        self.shot_saved = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    Err(e) => {
                        eprintln!("스크린샷 저장 실패: {e}");
                        self.shot_saved = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }

        // 전체 화면이면 툴바와 기록 패널을 숨긴다. 상단 오버레이도 함께 닫는다.
        if self.fullscreen {
            self.overlay_close_reason = Some("전체 화면");
            self.close_overlays();
        }
        if !self.fullscreen {
            // 프록시 연결 실패가 새로 생기면 우회 칩 막대를 0.6초 깜박인다.
            let stats = proxy::stats();
            if stats.failures > self.last_failures {
                self.failure_flash_until = ctx.input(|i| i.time) + 0.6;
            }
            self.last_failures = stats.failures;
            egui::TopBottomPanel::top("bar")
                .frame(egui::Frame::none().fill(color::SURFACE))
                .show_separator_line(false)
                .show(ctx, |ui| {
                    let panel = ui.max_rect();
                    self.top_bar(ui);
                    // 탐색 줄 아래 1px 검은 선 하나.
                    let line_y = panel.top() + TAB_ROW_H + NAV_ROW_H - 0.5;
                    ui.painter().line_segment(
                        [
                            egui::pos2(panel.left(), line_y),
                            egui::pos2(panel.right(), line_y),
                        ],
                        egui::Stroke::new(1.0_f32, egui::Color32::BLACK),
                    );
                });
            // 접힌 기록 패널은 크기 조절을 막아 제목 줄 높이만 차지하게 한다.
            let log_panel = egui::TopBottomPanel::bottom("log").resizable(self.log_open);
            let log_panel = if self.log_open {
                log_panel.default_height(170.0)
            } else {
                log_panel
            };
            log_panel.show(ctx, |ui| self.log_panel_ui(ui));
            let screen = ctx.input(|i| i.screen_rect());
            let overlay_rects = self.draw_overlays(ctx, screen);
            // 오버레이와 열기 버튼 바깥을 누르면 모두 닫는다. 콤보 드롭다운이 열려 있으면 그 클릭은 콤보가 처리한다.
            // 오버레이가 열려 있는 동안에는 웹뷰를 숨기므로, 페이지 영역을 누른 클릭도 egui로 들어와 여기서 닫힌다.
            // 프레임 시작에 열려 있던 오버레이가 있고, 누른 곳이 패널·열기 버튼·컨텍스트 메뉴 안이 아니면 닫는다.
            // 같은 프레임에 누름·뗌이 함께 들어온 우클릭으로 방금 열린 탭 메뉴는 여기서 닫지 않는다.
            if ctx.input(|i| i.pointer.any_pressed()) && !ctx.memory(|m| m.any_popup_open()) {
                if let Some(pos) = ctx.input(|i| i.pointer.interact_pos()) {
                    let triggers = [
                        self.chip_rect,
                        self.more_rect,
                        self.bookmarks_rect,
                        self.download_rect,
                    ];
                    let inside = overlay_rects.iter().any(|r| r.contains(pos))
                        || triggers.iter().any(|r| r.is_positive() && r.contains(pos))
                        || context_menu_rect(ctx).is_some_and(|r| r.contains(pos));
                    if overlay_was_open && !inside {
                        self.overlay_close_reason = Some("바깥 클릭");
                        self.close_all_overlays(ctx);
                    }
                }
            }
        }
        // 웹뷰 숨김 판단은 widgets::any_overlay_open 하나로 한다. 탭 우클릭 메뉴, ⋯ 메뉴, 우회 칩 패널,
        // 북마크 목록, 팝업 드롭다운, 주소창 자동완성이 모두 이 경로로 판정된다.
        let overlay_open = widgets::any_overlay_open(ctx);
        let cover = webview_cover_reason(self.fullscreen, overlay_open);
        let ppp = ctx.pixels_per_point();
        // 여백 없는 중앙 영역에 웹뷰를 맞춘다. 웹뷰는 첫 프레임에 만들고 매 프레임 위치를 갱신한다.
        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                self.web_rect = rect;
                self.ensure_active_view(ctx, &*frame, rect, ppp);
                let active = self.tabs.active_id();
                if let Some(view) = self.views.get(&active) {
                    if let Err(e) = view.set_rect(rect, ppp) {
                        self.push_log(format!("웹뷰 위치 오류: {e}"));
                    }
                }
                self.apply_webview_visibility(cover);
                // 웹뷰를 숨긴 동안에는 페이지 영역에 빈 배경을 그린다.
                if cover.is_some() {
                    ui.painter().rect_filled(rect, 0.0, ctx.style().visuals.panel_fill);
                }
                if let Some(err) = &self.view_error {
                    ui.centered_and_justified(|ui| {
                        ui.label(egui::RichText::new(err).color(color::ALERT).size(16.0));
                    });
                }
            });
        // SNI_INPUT_TRACE=1이면 이번 프레임의 오버레이 열림·닫힘 변화를 기록 파일에 남긴다.
        if input_trace_enabled() {
            self.trace_overlay_changes(ctx);
        }
    }
}

/// 한 번의 불러오기: 주소를 풀고, 연결하고, 요청을 보내고, 3xx면 Location을 따라간다.
fn fetch(
    cfg: &Arc<ClientConfig>,
    url: &str,
    split_sni: bool,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<Page, String> {
    let mut current = url.to_string();
    let mut redirects = 0;
    let (host, head, body) = loop {
        let (scheme, rest) = current
            .split_once("://")
            .ok_or_else(|| "주소 형식이 잘못되었습니다".to_string())?;
        let scheme = scheme.to_ascii_lowercase();
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(if scheme == "https" { 443 } else { 80 })),
            None => (hostport.to_string(), if scheme == "https" { 443 } else { 80 }),
        };
        logs.push(format!("호스트 {host}, 포트 {port}, 경로 {path}"));

        let ip = dns::resolve(cfg, &host, use_doh, logs)?;
        logs.push(format!("{host} → {ip}"));

        let request_head = format!(
            "GET {path} HTTP/1.1\r\nHost: {hostport}\r\nUser-Agent: SNIBrowser/{}\r\nAccept: text/html,application/xhtml+xml,text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        );

        let raw = if scheme == "https" {
            let (mut conn, mut stream) =
                tls::connect_tls(cfg, &host, ip, port, split_sni, logs)?;
            tls::http_over_tls(&mut conn, &mut stream, &host, request_head.as_bytes())?
        } else {
            logs.push("암호화 없이 HTTP로 요청합니다".into());
            tls::http_plain(ip, port, request_head.as_bytes())?
        };

        let Some(pos) = tls::find_sub(&raw, b"\r\n\r\n") else {
            return Err("응답에 헤더가 없습니다".into());
        };
        let head = String::from_utf8_lossy(&raw[..pos]).to_string();
        let body = raw[pos + 4..].to_vec();
        let status = head.lines().next().unwrap_or("").to_string();
        logs.push(format!("응답: {status} (본문 {}바이트)", body.len()));

        let Some(loc) = redirect_location(&head) else {
            break (host, head, body);
        };
        redirects += 1;
        if redirects > MAX_REDIRECTS {
            return Err(format!("리다이렉트가 {MAX_REDIRECTS}회를 넘었습니다"));
        }
        let next = resolve_location(&current, &loc);
        logs.push(format!("리다이렉트 {redirects}/{MAX_REDIRECTS}: {status} → {next}"));
        current = next;
    };

    let ctype = header_value(&head, "content-type").unwrap_or_default();
    let is_html = ctype.to_ascii_lowercase().contains("html")
        || body[..body.len().min(512)]
            .to_ascii_lowercase()
            .iter()
            .copied()
            .collect::<Vec<u8>>()
            .windows(5)
            .any(|w| w == b"<html")
        || find_byte_seq(&body[..body.len().min(512)], b"<!doc").is_some();

    let body = decode_body(&head, body);
    let charset = html::charset_from(&head, &body);

    let title = if is_html {
        html::extract_title(&body, charset.as_deref()).unwrap_or_else(|| host.clone())
    } else {
        host.clone()
    };
    let text = if is_html {
        html::html_to_text(&body, charset.as_deref())
    } else {
        let s = String::from_utf8_lossy(&body).to_string();
        if s.chars().take(512).all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t') {
            s
        } else {
            String::new()
        }
    };
    Ok(Page {
        url: current,
        title,
        text,
    })
}

/// `fetch`가 돌려주는 진단용 결과. 최종 주소, 제목, 본문 텍스트다.
struct Page {
    url: String,
    title: String,
    text: String,
}

fn find_byte_seq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    tls::find_sub(hay, needle)
}

/// `--selftest <url>` runs one fetch without opening a window and prints what
/// the SNI splitter and the encrypted DNS did. Useful to check the two core
/// behaviours on a machine.
fn run_selftest(url: &str) {
    let cfg = tls::build_config();
    let mut logs = Vec::new();
    let started = Instant::now();
    let urlish = if url.contains("://") {
        url.to_string()
    } else {
        format!("https://{url}/")
    };
    match fetch(&cfg, &urlish, true, true, &mut logs) {
        Ok(p) => {
            println!("OK {}", p.title);
            println!("최종 주소: {}", p.url);
            println!(
                "본문: {}",
                p.text.chars().take(200).collect::<String>().replace('\n', " ")
            );
        }
        Err(e) => println!("FAIL {e}"),
    }
    for l in &logs {
        println!("[{}ms] {l}", started.elapsed().as_millis());
    }
    std::fs::write("selftest.log", logs.join("\n")).ok();
}

/// `--proxy-only <port>`: 창 없이 프록시만 실행하고 로그를 표준 출력에 쓴다. 종료하지 않는다.
fn run_proxy_only(port: u16) {
    let (log_tx, log_rx) = channel::<String>();
    let settings = Arc::new(ProxyConfig {
        split_sni: AtomicBool::new(true),
        use_doh: AtomicBool::new(true),
        tls_record_split: AtomicBool::new(true),
        block_ads: AtomicBool::new(false),
        vpn_mode: std::sync::atomic::AtomicBool::new(false),
        vpn: std::sync::Mutex::new(None),
        routes: std::sync::Arc::new(site_route::RouteTable::new(site_route::VpnScope::Auto)),
    });
    match proxy::start(port, tls::build_config(), settings, log_tx) {
        Ok((_, handle)) => {
            // 수락 스레드가 송신단을 쥐고 있으므로 이 루프는 프로세스가 끝날 때까지 돈다.
            for line in log_rx {
                println!("{line}");
            }
            let _ = handle.join();
        }
        Err(e) => eprintln!("프록시 시작 실패: {e}"),
    }
}

fn header_value(head: &str, name: &str) -> Option<String> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// 응답 헤더에 chunked가 있을 때만 본문을 푼다. 없으면 본문 모양과 상관없이 그대로 둔다.
fn decode_body(head: &str, body: Vec<u8>) -> Vec<u8> {
    if is_chunked(head) {
        tls::dechunk(&body)
    } else {
        body
    }
}

/// 응답 헤더의 Transfer-Encoding 목록에 chunked가 있는지 본다.
fn is_chunked(head: &str) -> bool {
    header_value(head, "transfer-encoding")
        .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")))
}

/// 3xx 응답이고 Location 헤더가 있으면 그 값을 돌려준다.
fn redirect_location(head: &str) -> Option<String> {
    let status: u16 = head.lines().next()?.split_whitespace().nth(1)?.parse().ok()?;
    if (300..400).contains(&status) {
        header_value(head, "location")
    } else {
        None
    }
}

/// Location 값을 요청한 주소 기준의 절대 주소로 바꾼다. 점 세그먼트(`../`)는 정리하지 않는다.
fn resolve_location(base: &str, loc: &str) -> String {
    let loc = loc.trim();
    if loc.contains("://") {
        return loc.to_string();
    }
    let (scheme, rest) = base.split_once("://").unwrap_or(("https", base));
    if let Some(rel) = loc.strip_prefix("//") {
        return format!("{scheme}://{rel}");
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if loc.starts_with('/') {
        return format!("{scheme}://{authority}{loc}");
    }
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
    format!("{scheme}://{authority}{dir}{loc}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_header_is_read_as_token_list() {
        assert!(is_chunked("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"));
        assert!(is_chunked("HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, CHUNKED\r\n"));
        assert!(!is_chunked("HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n"));
        assert!(!is_chunked("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"));
    }

    #[test]
    fn dechunk_runs_only_when_header_says_chunked() {
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n";
        let plain = "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n";
        assert_eq!(decode_body(chunked, b"5\r\nhello\r\n0\r\n\r\n".to_vec()), b"hello");
        // 헤더가 없으면 본문 첫 줄이 16진수처럼 보여도 자르지 않는다.
        assert_eq!(decode_body(plain, b"1a\r\nnot chunked".to_vec()), b"1a\r\nnot chunked");
    }

    #[test]
    fn redirect_needs_3xx_and_location() {
        assert_eq!(
            redirect_location("HTTP/1.1 301 Moved Permanently\r\nLocation: https://a.com/\r\n").as_deref(),
            Some("https://a.com/")
        );
        assert_eq!(redirect_location("HTTP/1.1 200 OK\r\nLocation: https://a.com/\r\n"), None);
        assert_eq!(redirect_location("HTTP/1.1 304 Not Modified\r\n"), None);
    }

    #[test]
    fn location_absolute_and_relative_forms() {
        assert_eq!(resolve_location("http://a.com/x/y", "https://b.com/z"), "https://b.com/z");
        assert_eq!(resolve_location("https://a.com/x/y?q=1", "z"), "https://a.com/x/z");
        assert_eq!(resolve_location("https://a.com:8443/x/y", "/k"), "https://a.com:8443/k");
        assert_eq!(resolve_location("http://a.com/x", "//cdn.b.com/p"), "http://cdn.b.com/p");
    }

    #[test]
    fn settings_round_trip_through_text() {
        let s = Settings {
            split_sni: false,
            use_doh: true,
            tls_record_split: false,
            popup_policy: PopupPolicy::Block,
            block_ads: true,
            remove_overlays: false,
            search_engine: SearchEngine::DuckDuckGo,
            window: [900.5, 640.0],
            restore_session: false,
            log_panel_open: true,
            check_updates: false,
            last_update_check: 1_700_000_000,
            vpn_mode: true,
            vpn_exits: 2,
            vpn_countries: "KR,JP".to_owned(),
            vpn_notice_seen: true,
            vpn_scope: VpnScope::All,
        };
        let text = format_settings(&s);
        assert!(text.contains("\"vpn_mode\": true"));
        assert!(text.contains("\"vpn_scope\": \"all\""));
        assert!(text.contains("\"popup_policy\": \"block\""));
        assert!(text.contains("\"block_ads\": true"));
        assert!(text.contains("\"remove_overlays\": false"));
        assert!(text.contains("\"restore_session\": false"));
        assert!(text.contains("\"log_panel_open\": true"));
        assert!(text.contains("\"search_engine\": \"duckduckgo\""));
        // 예전 bool 키는 더 이상 쓰지 않는다.
        assert!(!text.contains("popup_block"));
        assert_eq!(parse_settings(&text), s);
    }

    #[test]
    fn log_panel_open_defaults_to_closed_and_round_trips() {
        assert!(!Settings::default().log_panel_open);
        assert!(!parse_settings("").log_panel_open);
        assert!(parse_settings("{\"log_panel_open\": true}").log_panel_open);
        let mut s = Settings::default();
        s.log_panel_open = true;
        let text = format_settings(&s);
        assert!(text.contains("\"log_panel_open\": true"));
        assert!(parse_settings(&text).log_panel_open);
        // 잘못된 값은 기본값(접힘)을 쓴다.
        assert!(!parse_settings("{\"log_panel_open\": \"yes\"}").log_panel_open);
    }

    #[test]
    fn shot_size_parses_wxh_inside_range() {
        assert_eq!(parse_shot_size("720x480"), Some([720.0, 480.0]));
        assert_eq!(parse_shot_size(" 1120X760 "), Some([1120.0, 760.0]));
        assert_eq!(parse_shot_size("200x10000"), Some([200.0, 10000.0]));
        assert_eq!(parse_shot_size("199x480"), None);
        assert_eq!(parse_shot_size("720x"), None);
        assert_eq!(parse_shot_size("abc"), None);
        assert_eq!(parse_shot_size(""), None);
    }

    #[test]
    fn overlay_x_stays_inside_minimum_window_width() {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(720.0, 480.0));
        assert_eq!(overlay_x(126.0, 300.0, screen), 126.0);
        // 오른쪽으로 넘치면 화면 오른쪽 여백 8을 남기고 당긴다.
        assert_eq!(overlay_x(700.0, 300.0, screen), 720.0 - 8.0 - 300.0);
        // 오른쪽 정렬 메뉴(오른쪽 끝 - 폭)와 왼쪽 음수 값도 화면 안으로 들어온다.
        assert_eq!(overlay_x(720.0 - 8.0 - 32.0 - 240.0, 240.0, screen), 440.0);
        assert_eq!(overlay_x(-50.0, 240.0, screen), 8.0);
    }

    #[test]
    fn search_engine_defaults_to_google_and_round_trips() {
        assert_eq!(Settings::default().search_engine, SearchEngine::Google);
        assert_eq!(parse_settings("").search_engine, SearchEngine::Google);
        assert!(format_settings(&Settings::default()).contains("\"search_engine\": \"google\""));
        for (key, engine) in [
            ("duckduckgo", SearchEngine::DuckDuckGo),
            ("bing", SearchEngine::Bing),
            ("naver", SearchEngine::Naver),
            ("google", SearchEngine::Google),
        ] {
            let text = format!("{{\"search_engine\": \"{key}\"}}");
            assert_eq!(parse_settings(&text).search_engine, engine);
        }
        // 모르는 값은 기본값 Google이다.
        assert_eq!(
            parse_settings("{\"search_engine\": \"wat\"}").search_engine,
            SearchEngine::Google
        );
    }

    #[test]
    fn block_input_domain_accepts_domain_or_url() {
        assert_eq!(block_input_domain("  ads.example.org "), Some("ads.example.org".to_string()));
        assert_eq!(
            block_input_domain("https://ko.example.io/room?x=1&y=2"),
            Some("example.io".to_string())
        );
        assert_eq!(block_input_domain("   "), None);
        assert_eq!(block_input_domain("ftp://example.org/"), None);
    }

    #[test]
    fn block_input_items_splits_and_dedupes() {
        let items = block_input_items("a.example.org, https://ko.example.io/x?y=1\nb.example.org;a.example.org  ftp://z.org/");
        assert_eq!(
            items,
            vec![
                ("a.example.org".to_string(), Some("a.example.org".to_string())),
                ("https://ko.example.io/x?y=1".to_string(), Some("example.io".to_string())),
                ("b.example.org".to_string(), Some("b.example.org".to_string())),
                ("ftp://z.org/".to_string(), None),
            ]
        );
        assert!(block_input_items(" , ;\n ").is_empty());
    }

    #[test]
    fn block_add_summary_counts() {
        assert_eq!(block_add_summary(&["a.org".to_string()], 0), "도메인 차단 추가: a.org");
        assert_eq!(
            block_add_summary(&["a.org".to_string(), "b.org".to_string()], 1),
            "도메인 차단 추가: 2개 (a.org, b.org), 실패 1개"
        );
        assert_eq!(block_add_summary(&[], 2), "도메인 차단 추가 실패: 2개");
    }

    #[test]
    fn url_host_reads_http_hosts_only() {
        assert_eq!(url_host("https://Example.COM:8443/a?b#c"), Some("example.com".to_string()));
        assert_eq!(url_host("http://user:pw@sub.example.org/x"), Some("sub.example.org".to_string()));
        assert_eq!(url_host("https://example.com."), Some("example.com".to_string()));
        assert_eq!(url_host("file:///C:/x.html"), None);
        assert_eq!(url_host("about:blank"), None);
        assert_eq!(url_host("https:///nohost"), None);
    }

    #[test]
    fn popup_policy_serializes_and_parses_all_values() {
        for (policy, key) in [
            (PopupPolicy::Background, "background"),
            (PopupPolicy::FakeOpen, "fake"),
            (PopupPolicy::Block, "block"),
            (PopupPolicy::SameView, "same"),
            (PopupPolicy::Tab, "tab"),
        ] {
            assert_eq!(popup_policy_key(policy), key);
            assert_eq!(parse_popup_policy(&format!("\"{key}\"")), Some(policy));
            assert_eq!(parse_popup_policy(key), Some(policy));
        }
        assert_eq!(parse_popup_policy("\"other\""), None);
    }

    #[test]
    fn popup_policy_labels_put_recommended_on_background() {
        assert_eq!(popup_policy_label(PopupPolicy::Background), "뒤에서 열기(권장)");
        assert_eq!(popup_policy_label(PopupPolicy::FakeOpen), "가짜 열기");
        assert_eq!(popup_policy_label(PopupPolicy::Block), "차단");
        assert_eq!(popup_policy_label(PopupPolicy::SameView), "같은 화면");
        assert_eq!(popup_policy_label(PopupPolicy::Tab), "새 탭");
        assert_eq!(POPUP_POLICIES.len(), 5);
        assert!(POPUP_POLICIES.contains(&PopupPolicy::Tab));
        assert!(POPUP_POLICIES.contains(&PopupPolicy::Background));
    }

    #[test]
    fn settings_popup_policy_defaults_to_background_and_ignores_legacy_block() {
        // 기본값은 뒤에서 열기이고, 저장하면 background로 쓴다.
        assert_eq!(Settings::default().popup_policy, PopupPolicy::Background);
        assert!(format_settings(&Settings::default()).contains("\"popup_policy\": \"background\""));
        // 키가 없는 예전 설정 파일은 뒤에서 열기(새 기본 정책)로 읽는다.
        let old = "{\"split_sni\": true, \"use_doh\": true, \"tls_record_split\": true, \"window_width\": 1120, \"window_height\": 760}";
        assert_eq!(parse_settings(old).popup_policy, PopupPolicy::Background);
        // 예전 popup_block(bool)만 있는 설정도 뒤에서 열기로 읽는다.
        assert_eq!(parse_settings("{\"popup_block\": true}").popup_policy, PopupPolicy::Background);
        assert_eq!(parse_settings("{\"popup_block\": false}").popup_policy, PopupPolicy::Background);
        // popup_policy가 있으면 그 값이 우선이다.
        let both = "{\"popup_policy\": \"block\", \"popup_block\": true}";
        assert_eq!(parse_settings(both).popup_policy, PopupPolicy::Block);
        assert_eq!(
            parse_settings("{\"popup_policy\": \"same\"}").popup_policy,
            PopupPolicy::SameView
        );
        assert_eq!(
            parse_settings("{\"popup_policy\": \"fake\"}").popup_policy,
            PopupPolicy::FakeOpen
        );
        assert_eq!(
            parse_settings("{\"popup_policy\": \"background\"}").popup_policy,
            PopupPolicy::Background
        );
        assert_eq!(
            parse_settings("{\"popup_policy\": \"tab\"}").popup_policy,
            PopupPolicy::Tab
        );
        // 모르는 문자열은 기본값 background다.
        assert_eq!(parse_settings("{\"popup_policy\": \"wat\"}").popup_policy, PopupPolicy::Background);
    }

    #[test]
    fn block_ads_defaults_to_off_and_round_trips() {
        assert!(!Settings::default().block_ads);
        assert!(!parse_settings("").block_ads);
        assert!(parse_settings("{\"block_ads\": true}").block_ads);
        assert!(!parse_settings("{\"block_ads\": false}").block_ads);
    }

    #[test]
    fn remove_overlays_defaults_to_on_and_round_trips() {
        // 가림막·레이어 광고 제거는 기본이 켬이고 settings.json에 저장·로드한다.
        assert!(Settings::default().remove_overlays);
        assert!(parse_settings("").remove_overlays);
        assert!(parse_settings("{\"split_sni\": false}").remove_overlays);
        assert!(format_settings(&Settings::default()).contains("\"remove_overlays\": true"));
        assert!(!parse_settings("{\"remove_overlays\": false}").remove_overlays);
        assert!(parse_settings("{\"remove_overlays\": true}").remove_overlays);
        // 잘못된 값은 기본값(켬)을 쓴다.
        assert!(parse_settings("{\"remove_overlays\": \"no\"}").remove_overlays);
    }

    #[test]
    fn overlay_log_uses_required_wording_and_groups_repeats_per_page() {
        let removal = |kind: &str, url: &str| OverlayRemoval {
            frame_url: url.to_string(),
            kind: kind.to_string(),
        };
        let mut log = OverlayLog::default();
        assert_eq!(
            log.update(&removal("catcher", "https://watch.example/play")),
            Some("가림막 제거: watch.example".to_string())
        );
        // 같은 페이지에서 같은 종류·호스트가 반복되면 한 줄로 묶는다.
        assert_eq!(log.update(&removal("catcher", "https://watch.example/other")), None);
        // 종류가 다르거나 호스트가 다르면 따로 남긴다.
        assert_eq!(
            log.update(&removal("layer", "https://watch.example/play")),
            Some("레이어 광고 제거: watch.example".to_string())
        );
        assert_eq!(
            log.update(&removal("layer", "https://ads.example/embed")),
            Some("레이어 광고 제거: ads.example".to_string())
        );
        // 페이지가 바뀌면 묶음 상태를 잊어 다시 남긴다.
        log.clear();
        assert_eq!(
            log.update(&removal("catcher", "https://watch.example/play")),
            Some("가림막 제거: watch.example".to_string())
        );
        // 모르는 종류는 기록하지 않는다.
        assert_eq!(log.update(&removal("other", "https://watch.example/")), None);
    }

    #[test]
    fn blocked_popup_menu_does_not_open_display_labels() {
        // 실제 주소는 다시 열 수 있다.
        assert_eq!(blocked_open_target("https://example.com/ad"), Some("https://example.com/ad"));
        assert!(can_open_blocked("http://example.com/blank"));
        assert!(can_open_blocked("https://example.com/a(b)"));
        // 가짜 열기 항목은 접두사를 떼고 실제 주소를 연다.
        assert_eq!(
            blocked_open_target("가짜 열기: https://example.com/ad"),
            Some("https://example.com/ad")
        );
        assert!(!can_open_blocked("가짜 열기: (빈 주소)"));
        // 뒤에서 열기 항목도 접두사를 떼고 실제 주소를 연다.
        assert_eq!(
            blocked_open_target("뒤에서 열기: https://example.com/ad"),
            Some("https://example.com/ad")
        );
        assert!(!can_open_blocked("뒤에서 열기: (빈 주소)"));
        // '(빈 주소)' 같은 표시용 라벨과 빈 값은 다시 열지 않는다.
        assert!(!can_open_blocked("(빈 주소)"));
        assert!(!can_open_blocked("  (빈 주소)  "));
        assert!(!can_open_blocked(""));
        assert!(!can_open_blocked("   "));
    }

    #[test]
    fn video_log_reports_start_periodic_and_pause_once() {
        let mut log = VideoLog::default();
        let status = |url: &str, t: f64, paused: bool| VideoStatus {
            frame_url: url.to_string(),
            current_time: t,
            paused,
        };
        let player = "https://player.example/embed/1";
        // 처음 일시정지 보고는 기록하지 않는다.
        assert_eq!(log.update(&status(player, 0.0, true)), None);
        // 재생 시작은 한 번만 남긴다.
        assert_eq!(
            log.update(&status(player, 0.5, false)),
            Some("영상 재생 시작: player.example".to_string())
        );
        assert_eq!(log.update(&status(player, 2.5, false)), None);
        assert_eq!(log.update(&status(player, 9.9, false)), None);
        // 시작 위치(0.5)에서 10초가 지나면 한 줄 남기고, 그 뒤 다시 10초를 센다.
        assert_eq!(
            log.update(&status(player, 10.6, false)),
            Some("영상 재생 중: player.example t=10.6초".to_string())
        );
        assert_eq!(log.update(&status(player, 15.0, false)), None);
        assert_eq!(
            log.update(&status(player, 20.7, false)),
            Some("영상 재생 중: player.example t=20.7초".to_string())
        );
        // 반복 재생으로 위치가 뒤로 가면 새 위치부터 다시 센다.
        assert_eq!(log.update(&status(player, 0.2, false)), None);
        assert_eq!(log.update(&status(player, 10.3, false)),
            Some("영상 재생 중: player.example t=10.3초".to_string()));
        // 일시정지는 재생 중이던 프레임에서 한 번만 남긴다.
        assert_eq!(log.update(&status(player, 11.0, true)), Some("영상 일시정지".to_string()));
        assert_eq!(log.update(&status(player, 11.0, true)), None);
        // 다른 프레임은 따로 센다.
        let other = "https://video.example:8443/watch";
        assert_eq!(
            log.update(&status(other, 3.0, false)),
            Some("영상 재생 시작: video.example".to_string())
        );
        assert_eq!(log.update(&status(other, 13.0, false)),
            Some("영상 재생 중: video.example t=13.0초".to_string()));
        log.clear();
        assert_eq!(
            log.update(&status(player, 1.0, false)),
            Some("영상 재생 시작: player.example".to_string())
        );
    }

    #[test]
    fn blocked_entry_host_reads_http_hosts_only() {
        assert_eq!(
            blocked_entry_host("https://example.com/ad"),
            Some("example.com".to_string())
        );
        assert_eq!(
            blocked_entry_host("가짜 열기: http://user:pw@Example.COM:8080/x"),
            Some("example.com".to_string())
        );
        assert_eq!(
            blocked_entry_host("뒤에서 열기: https://example.com./ad"),
            Some("example.com".to_string())
        );
        assert_eq!(
            blocked_entry_host("뒤에서 열기: http://[::1]:8000/"),
            Some("::1".to_string())
        );
        // 빈 주소 라벨, http(s)가 아닌 주소, 호스트 없는 주소는 차단할 도메인이 없다.
        assert_eq!(blocked_entry_host("뒤에서 열기: (빈 주소)"), None);
        assert_eq!(blocked_entry_host("(빈 주소)"), None);
        assert_eq!(blocked_entry_host("file:///C:/tmp/a.html"), None);
        assert_eq!(blocked_entry_host("https:///path"), None);
        assert_eq!(blocked_entry_host(""), None);
    }

    #[test]
    fn domain_block_uses_the_registrable_domain() {
        // 메뉴 항목의 호스트에서 등록 도메인을 만들어 차단 목록에 넣는다.
        let host = blocked_entry_host("뒤에서 열기: https://ads.images.example.co.kr/x").unwrap();
        assert_eq!(host, "ads.images.example.co.kr");
        assert_eq!(dns::registrable_domain(&host), "example.co.kr");
        let host = blocked_entry_host("가짜 열기: http://a.tracker.example.com:8080/ad").unwrap();
        assert_eq!(dns::registrable_domain(&host), "example.com");
        assert_eq!(dns::registrable_domain("localhost"), "localhost");
    }

    #[test]
    fn background_popup_logs_match_the_required_wording() {
        assert_eq!(
            background_open_log("https://ad.example/landing"),
            "뒤에서 연 팝업: https://ad.example/landing (15초 후 닫음)"
        );
        assert_eq!(
            background_open_log("(빈 주소)"),
            "뒤에서 연 팝업: (빈 주소) (15초 후 닫음)"
        );
        assert_eq!(
            background_closed_log("ad.example"),
            "뒤에서 연 팝업 닫음: ad.example"
        );
    }

    #[test]
    fn block_domain_log_reports_success_and_stub_failure() {
        assert_eq!(
            block_domain_log("ad.example", &Ok(())),
            "도메인 차단 추가: ad.example"
        );
        assert_eq!(
            block_domain_log("ad.example", &Err("아직 구현되지 않았다".to_string())),
            "도메인 차단 추가 실패: ad.example: 아직 구현되지 않았다"
        );
    }

    #[test]
    fn frame_host_extracts_hostname_without_port() {
        assert_eq!(frame_host("https://www.youtube.com/embed/abc?x=1"), "www.youtube.com");
        assert_eq!(frame_host("http://player.example:8080/x"), "player.example");
        assert_eq!(frame_host("https://user@cdn.example/a"), "cdn.example");
        assert_eq!(frame_host("http://[::1]:8080/x"), "::1");
        assert_eq!(frame_host("file:///C:/tmp/a.html"), "로컬 파일");
        assert_eq!(frame_host(""), "알 수 없음");
    }

    #[test]
    fn recent_blocked_keeps_last_ten() {
        let mut list = Vec::new();
        for i in 0..12 {
            keep_recent(&mut list, format!("https://ad/{i}"));
        }
        assert_eq!(list.len(), BLOCKED_LIMIT);
        assert_eq!(list.first().map(String::as_str), Some("https://ad/2"));
        assert_eq!(list.last().map(String::as_str), Some("https://ad/11"));
    }

    #[test]
    fn settings_bad_values_fall_back_per_field() {
        let text = "{\"split_sni\": false, \"use_doh\": \"yes\", \"window_width\": 50, \"window_height\": 600}";
        let s = parse_settings(text);
        assert!(!s.split_sni);
        // 잘못된 값과 없는 키는 각각 기본값을 쓴다.
        assert!(s.use_doh);
        assert!(s.tls_record_split);
        assert_eq!(s.popup_policy, PopupPolicy::Background);
        assert!(!s.block_ads);
        // 너무 작은 너비는 버리고 기본 너비를 쓴다.
        assert_eq!(s.window, [DEFAULT_WINDOW[0], 600.0]);
    }

    #[test]
    fn settings_empty_text_gives_defaults() {
        assert_eq!(parse_settings(""), Settings::default());
    }

    #[test]
    fn webview_hides_while_overlay_open() {
        // 오버레이가 없으면 웹뷰를 보여 준다.
        assert_eq!(webview_cover_reason(false, false), None);
        // 탭 우클릭 메뉴·⋯ 메뉴·우회 패널·북마크 목록·팝업·자동완성 중 하나라도 열려 있으면 웹뷰를 숨긴다.
        assert_eq!(webview_cover_reason(false, true), Some("오버레이"));
    }

    #[test]
    fn fullscreen_never_hides_webview_for_overlays() {
        // 전체 화면에서는 툴바를 그리지 않으므로 웹뷰를 가리는 오버레이도 없다.
        assert_eq!(webview_cover_reason(true, true), None);
        assert_eq!(webview_cover_reason(true, false), None);
    }

    #[test]
    fn close_egui_context_menu_clears_open_menu_state() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("__egui::context_menu");
        // 탭 우클릭 메뉴가 열린 상태를 egui와 같은 자리(BarState)에 직접 넣는다.
        let mut state = egui::menu::BarState::load(&ctx, id);
        **state = Some(egui::menu::MenuRoot::new(egui::pos2(10.0, 10.0), egui::Id::new("tab")));
        state.store(&ctx, id);
        assert!(ctx.is_context_menu_open());
        close_egui_context_menu(&ctx);
        assert!(!ctx.is_context_menu_open());
    }

    #[test]
    fn context_menu_rect_reports_open_menu_area() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("__egui::context_menu");
        assert_eq!(context_menu_rect(&ctx), None);
        let mut state = egui::menu::BarState::load(&ctx, id);
        let root = egui::menu::MenuRoot::new(egui::pos2(10.0, 20.0), egui::Id::new("tab"));
        root.menu_state.write().rect = egui::Rect::from_min_size(egui::pos2(10.0, 20.0), egui::vec2(160.0, 120.0));
        **state = Some(root);
        state.store(&ctx, id);
        // 메뉴 안 좌표(누른 클릭)는 메뉴 사각형 안이고, 바깥 좌표는 아니다.
        let rect = context_menu_rect(&ctx).expect("열린 메뉴 사각형");
        assert!(rect.contains(egui::pos2(40.0, 40.0)));
        assert!(!rect.contains(egui::pos2(300.0, 300.0)));
    }

    #[test]
    fn input_trace_lines_name_each_pointer_event() {
        let pos = |x, y| egui::pos2(x, y);
        let button = |button, pressed, p| egui::Event::PointerButton {
            pos: p,
            button,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let events = vec![
            egui::Event::PointerMoved(pos(300.4, 70.6)),
            button(egui::PointerButton::Primary, true, pos(300.4, 70.6)),
            button(egui::PointerButton::Primary, false, pos(300.4, 70.6)),
            button(egui::PointerButton::Secondary, true, pos(100.0, 20.0)),
            button(egui::PointerButton::Secondary, false, pos(100.0, 20.0)),
            button(egui::PointerButton::Middle, true, pos(120.0, 21.0)),
            button(egui::PointerButton::Middle, false, pos(120.0, 21.0)),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Line,
                delta: egui::vec2(0.0, -1.0),
                modifiers: egui::Modifiers::NONE,
            },
            button(egui::PointerButton::Extra1, true, pos(1.0, 2.0)),
        ];
        let mut last = None;
        let lines = input_trace_lines(&events, &mut last);
        assert_eq!(
            lines,
            vec![
                "입력: move 300,71",
                "입력: left-down 300,71",
                "입력: left-up 300,71",
                "입력: right-down 100,20",
                "입력: right-up 100,20",
                "입력: middle-down 120,21",
                "입력: middle-up 120,21",
                // 휠 줄에는 직전에 본 포인터 위치를 쓴다.
                "입력: wheel 120,21",
            ]
        );
        // X 버튼은 종류 목록에 없으므로 줄을 만들지 않지만 마지막 포인터 위치는 갱신한다.
        assert_eq!(last, Some(pos(1.0, 2.0)));
    }

    mod overlay_scroll_regression {
        use super::*;
        use egui::{Context, Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Vec2};

        fn press(pos: Pos2, pressed: bool) -> Event {
            Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE }
        }

        /// 우회 패널과 같은 구조(Area → 팝업 틀 → overlay_scroll_area → 여러 행 + 오른쪽 끝 스위치)를 한 프레임 그린다.
        fn panel_frame(ctx: &Context, time: f64, events: Vec<Event>, on: &mut bool) -> (Rect, Vec2) {
            let mut switch_rect = Rect::NOTHING;
            let mut offset = Vec2::ZERO;
            let input = RawInput {
                time: Some(time),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(400.0, 300.0))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::Area::new(egui::Id::new("overlay_scroll_test"))
                    .order(egui::Order::Foreground)
                    .fixed_pos(Pos2::new(10.0, 10.0))
                    .show(ctx, |ui| {
                        egui::Frame::popup(ui.style())
                            .inner_margin(egui::Margin::same(11.0))
                            .show(ui, |ui| {
                                ui.set_width(300.0);
                                let out = overlay_scroll_area(120.0).show(ui, |ui| {
                                    for row in 0..12 {
                                        ui.horizontal(|ui| {
                                            ui.vertical(|ui| {
                                                ui.label(format!("항목 {row}"));
                                                ui.label("설명");
                                            });
                                            if row == 0 {
                                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                    switch_rect = widgets::toggle_switch(ui, on).rect;
                                                });
                                            }
                                        });
                                    }
                                });
                                offset = out.state.offset;
                            });
                    });
            });
            (switch_rect, offset)
        }

        #[test]
        fn right_edge_switch_clicks_twice_and_wheel_still_scrolls() {
            let ctx = Context::default();
            let mut on = false;
            panel_frame(&ctx, 0.0, vec![], &mut on);
            let (rect, _) = panel_frame(&ctx, 0.05, vec![], &mut on);
            // 스위치 오른쪽 끝 2px. 0.11.1의 스크롤바 띠가 보이던 때에는 이 자리를 띠가 가로채 두 번째 클릭이 먹히지 않았다.
            let edge = Pos2::new(rect.right() - 2.0, rect.center().y);
            panel_frame(&ctx, 0.1, vec![Event::PointerMoved(edge)], &mut on);
            panel_frame(&ctx, 0.2, vec![press(edge, true)], &mut on);
            panel_frame(&ctx, 0.25, vec![press(edge, false)], &mut on);
            assert!(on, "오른쪽 끝 첫 클릭에서 켜져야 한다");
            panel_frame(&ctx, 0.4, vec![Event::PointerMoved(edge)], &mut on);
            panel_frame(&ctx, 0.5, vec![press(edge, true)], &mut on);
            panel_frame(&ctx, 0.55, vec![press(edge, false)], &mut on);
            assert!(!on, "오른쪽 끝 같은 픽셀 두 번째 클릭에서 꺼져야 한다");

            // 패널 위에서 휠을 굴리면 스크롤바가 안 보여도 내용이 내려가야 한다.
            let over_panel = Pos2::new(100.0, 100.0);
            let mut offset_y = 0.0;
            for step in 0..20 {
                let t = 1.0 + step as f64 * 0.05;
                let events = vec![
                    Event::PointerMoved(over_panel),
                    Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Line,
                        delta: Vec2::new(0.0, -1.0),
                        modifiers: Modifiers::NONE,
                    },
                ];
                let (_, off) = panel_frame(&ctx, t, events, &mut on);
                offset_y = off.y;
                if offset_y > 0.0 {
                    break;
                }
            }
            assert!(offset_y > 0.0, "휠 스크롤로 내용이 내려가야 한다 (offset {offset_y})");
        }
    }    /// (주소, 제목) 쌍 목록을 만든다.
    fn hits(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(u, t)| (u.to_string(), t.to_string())).collect()
    }

    #[test]
    fn suggestions_merge_same_page_by_normalized_key() {
        // 기록은 끝 슬래시가 있고 북마크는 없어도 같은 페이지로 보고 한 줄만 남긴다.
        let history = hits(&[("https://example.com/", "Example")]);
        let marks = hits(&[("https://example.com", "Example Bookmark")]);
        let list = merge_suggestions(&history, &marks, 8);
        assert_eq!(list.len(), 1);
        // 겹치면 북마크(★) 표시를 남기고 북마크 주소를 쓴다.
        assert_eq!(list[0].0, "https://example.com");
        assert_eq!(list[0].1, "★ Example Bookmark — https://example.com");
    }

    #[test]
    fn suggestions_merge_ignores_trailing_slash_fragment_case_and_default_port() {
        let history = hits(&[
            ("https://example.com/", "A"),
            ("https://example.com/#top", "A"),
            ("https://EXAMPLE.com:443", "A"),
            ("http://example.com:80/", "B"),
        ]);
        let marks = hits(&[
            ("https://example.com", "A mark"),
            ("http://example.com", "B mark"),
        ]);
        let list = merge_suggestions(&history, &marks, 8);
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|(_, label)| label.starts_with('★')));
        assert_eq!(list[0].0, "https://example.com");
        assert_eq!(list[1].0, "http://example.com");
    }

    #[test]
    fn suggestions_keep_history_order_then_append_bookmarks_within_limit() {
        let history = hits(&[("https://a.example/", "A"), ("https://b.example/", "")]);
        let marks = hits(&[
            ("https://c.example", "C mark"),
            ("https://a.example/", "A mark"),
            ("https://d.example", ""),
        ]);
        let list = merge_suggestions(&history, &marks, 3);
        // 기록 순서를 지키고, 겹치는 북마크는 제자리에서 ★로 바뀐다.
        assert_eq!(list[0].0, "https://a.example/");
        assert_eq!(list[0].1, "★ A mark — https://a.example/");
        // 제목이 없는 기록은 주소만 보인다.
        assert_eq!(list[1], ("https://b.example/".to_string(), "https://b.example/".to_string()));
        // 기록에 없는 북마크는 뒤에 붙고, 세 번째에서 자른다.
        assert_eq!(list[2].0, "https://c.example");
        assert_eq!(list[2].1, "★ C mark — https://c.example");
        assert_eq!(list.len(), 3);
    }

    #[test]
    fn suggestions_do_not_merge_different_query_or_path() {
        let history = hits(&[("https://example.com/?a=1", "A"), ("https://example.com/x", "X")]);
        let marks = hits(&[("https://example.com/?a=2", "A2"), ("https://example.com", "Root")]);
        let list = merge_suggestions(&history, &marks, 8);
        assert_eq!(list.len(), 4);
    }

    #[test]
    fn suggestions_with_empty_limit_return_nothing() {
        let history = hits(&[("https://example.com/", "A")]);
        assert!(merge_suggestions(&history, &[], 0).is_empty());
        assert!(merge_suggestions(&[], &[], 8).is_empty());
    }

    #[test]
    fn star_is_on_uses_page_url_and_normalized_comparison() {
        // 페이지 주소의 끝 슬래시·프래그먼트·대소문자·기본 포트를 무시하고 북마크 와 비교한다.
        assert!(star_is_on("https://example.com/", ["https://example.com"]));
        assert!(star_is_on("https://EXAMPLE.com:443/#top", ["https://example.com"]));
        assert!(star_is_on("http://example.com:80/", ["http://example.com"]));
        // 쿼리가 다르면 다른 페이지다.
        assert!(!star_is_on("https://example.com/?a=1", ["https://example.com/?a=2"]));
        // 빈 쿼리(`?`만 붙음)는 같은 페이지로 본다. 쿼리 값이 다르면 다른 페이지다.
        assert!(star_is_on("https://example.com/?", ["https://example.com"]));
        assert!(!star_is_on("https://example.com/?q=1/", ["https://example.com/?q=1"]));
        // 목록에 없거나 빈 주소·about: 주소면 ☆다.
        assert!(!star_is_on("https://example.com/", ["https://other.example"]));
        assert!(!star_is_on("", ["https://example.com"]));
        assert!(!star_is_on("about:blank", ["about:blank"]));
        assert!(!star_is_on("https://example.com/", std::iter::empty()));
    }

    #[test]
    fn current_url_changes_only_on_url_changed_event() {
        assert_eq!(
            url_from_web_event(&WebEvent::UrlChanged("https://example.com/".to_string())),
            Some("https://example.com/")
        );
        // 로드 시작·완료·제목 사건은 현재 페이지 주소를 바꾸지 않는다.
        assert_eq!(url_from_web_event(&WebEvent::LoadStarted), None);
        assert_eq!(url_from_web_event(&WebEvent::LoadFinished), None);
        assert_eq!(url_from_web_event(&WebEvent::TitleChanged("제목".to_string())), None);
    }

    #[test]
    fn bookmarkable_url_rejects_empty_and_about_urls() {
        // 첫 UrlChanged 전(빈 current_url)과 about: 주소는 북마크할 수 없다.
        assert_eq!(bookmarkable_url(""), None);
        assert_eq!(bookmarkable_url("   "), None);
        assert_eq!(bookmarkable_url("about:blank"), None);
        assert_eq!(bookmarkable_url("ABOUT:config"), None);
        assert_eq!(bookmarkable_url("  https://example.com/  "), Some("https://example.com/"));
    }

    #[test]
    fn app_egui_context_turns_off_keyboard_zoom() {
        let ctx = egui::Context::default();
        // egui 0.29의 기본값은 키보드로 UI 배율까지 바꾸는 기능이 켜져 있다.
        assert!(ctx.options(|o| o.zoom_with_keyboard));
        configure_egui(&ctx);
        // 앱 컨텍스트에서는 꺼져 페이지 배율만 바뀐다.
        assert!(!ctx.options(|o| o.zoom_with_keyboard));
    }

    #[test]
    fn startup_restore_reason_restores_minimized_or_hidden_window_once() {
        // 첫 프레임은 eframe이 창을 숨겨 둔 때라 판정하지 않는다.
        assert_eq!(startup_restore_reason(0, Some(true), Some(true), false), None);
        // 최소화되었거나 보이지 않으면 이유를 돌려준다.
        assert_eq!(startup_restore_reason(1, Some(true), Some(true), false), Some("최소화됨"));
        assert_eq!(startup_restore_reason(1, Some(false), Some(false), false), Some("보이지 않음"));
        // 둘 다 해당하면 최소화를 먼저 알린다.
        assert_eq!(startup_restore_reason(5, Some(true), Some(false), false), Some("최소화됨"));
        // 정상 창과 알 수 없는 상태는 복원하지 않는다.
        assert_eq!(startup_restore_reason(1, Some(false), Some(true), false), None);
        assert_eq!(startup_restore_reason(1, None, None, false), None);
        // 한 번 복원했으면 사용자가 나중에 최소화해도 건드리지 않는다.
        assert_eq!(startup_restore_reason(2, Some(true), Some(false), true), None);
        // 관찰 기간이 지나면 최소화·숨김 상태여도 건드리지 않는다.
        assert_eq!(startup_restore_reason(STARTUP_RESTORE_FRAMES - 1, Some(true), Some(true), false), Some("최소화됨"));
        assert_eq!(startup_restore_reason(STARTUP_RESTORE_FRAMES, Some(true), Some(false), false), None);
        assert_eq!(startup_restore_reason(STARTUP_RESTORE_FRAMES + 20, Some(true), Some(false), false), None);
    }

    #[test]
    fn window_state_changes_log_minimize_restore_focus_visibility_size_and_fullscreen() {
        let s = |lines: &[&str]| lines.iter().map(|l| l.to_string()).collect::<Vec<String>>();
        let normal = WindowState { minimized: false, focused: true, visible: true, fullscreen: false, size: Some((1120, 760)) };
        let minimized = WindowState { minimized: true, focused: false, visible: true, fullscreen: false, size: None };
        let hidden = WindowState { minimized: false, focused: false, visible: false, fullscreen: false, size: Some((1120, 760)) };
        // 처음 본 상태가 정상이면 남길 줄이 없다. 문제가 있으면 드러난 것만 남긴다.
        assert!(window_state_changes(None, normal).is_empty());
        assert_eq!(window_state_changes(None, minimized), s(&["창 상태: 최소화"]));
        assert_eq!(window_state_changes(None, hidden), s(&["창 상태: 숨겨짐"]));
        // 최소화 진입과 해제. 최소화 중에는 크기를 잴 수 없어 크기 변화도 함께 남는다.
        assert_eq!(
            window_state_changes(Some(normal), minimized),
            s(&["창 상태: 최소화", "창 상태: 포커스 잃음", "창 상태: 크기 없음"])
        );
        // 크기가 이미 같으면 복원만 남는다.
        assert_eq!(
            window_state_changes(Some(WindowState { focused: true, size: Some((1120, 760)), ..minimized }), normal),
            s(&["창 상태: 복원"])
        );
        assert_eq!(
            window_state_changes(Some(minimized), normal),
            s(&["창 상태: 복원", "창 상태: 포커스 얻음", "창 상태: 크기 1120x760"])
        );
        // 포커스와 보임 변화.
        let unfocused = WindowState { focused: false, ..normal };
        assert_eq!(window_state_changes(Some(normal), unfocused), s(&["창 상태: 포커스 잃음"]));
        assert_eq!(window_state_changes(Some(unfocused), normal), s(&["창 상태: 포커스 얻음"]));
        assert_eq!(
            window_state_changes(Some(normal), hidden),
            s(&["창 상태: 포커스 잃음", "창 상태: 숨겨짐"])
        );
        assert_eq!(
            window_state_changes(Some(hidden), normal),
            s(&["창 상태: 포커스 얻음", "창 상태: 보임"])
        );
        // 크기와 전체 화면 변화.
        let resized = WindowState { size: Some((1280, 800)), ..normal };
        assert_eq!(window_state_changes(Some(normal), resized), s(&["창 상태: 크기 1280x800"]));
        let full = WindowState { fullscreen: true, focused: false, ..normal };
        assert_eq!(
            window_state_changes(Some(normal), full),
            s(&["창 상태: 포커스 잃음", "창 상태: 전체 화면"])
        );
        assert_eq!(window_state_changes(Some(full), normal), s(&["창 상태: 포커스 얻음", "창 상태: 전체 화면 해제"]));
        // 바뀐 것이 없으면 빈 목록이다.
        assert!(window_state_changes(Some(normal), normal).is_empty());
        // 진단 꼬리표에는 시작 뒤 경과 시간과 모든 상태가 들어간다.
        let detail = window_state_detail(normal, 0.421);
        assert!(detail.contains("시작 후 0.42초"));
        assert!(detail.contains("최소화 끔"));
        assert!(detail.contains("포커스 켬"));
        assert!(detail.contains("보임 켬"));
        assert!(detail.contains("전체 화면 끔"));
        assert!(detail.contains("크기 1120x760"));
    }

    #[test]
    fn restore_session_defaults_to_on_and_round_trips() {
        assert!(Settings::default().restore_session);
        assert!(parse_settings("").restore_session);
        assert!(!parse_settings("{\"restore_session\": false}").restore_session);
        // 잘못된 값은 기본값(켬)을 쓴다.
        assert!(parse_settings("{\"restore_session\": \"no\"}").restore_session);
        let off = format_settings(&Settings {
            restore_session: false,
            ..Settings::default()
        });
        assert!(off.contains("\"restore_session\": false"));
        assert!(!parse_settings(&off).restore_session);
        let on = format_settings(&Settings::default());
        assert!(on.contains("\"restore_session\": true"));
        assert!(parse_settings(&on).restore_session);
    }

    #[test]
    fn session_round_trip_preserves_tabs_order_titles_pins_and_active() {
        let mut t = Tabs::new("https://a.example/");
        let a = t.active_id();
        t.set_title(a, "A");
        t.get_mut(a).unwrap().pinned = true;
        let b = t.open("https://b.example/", true, false);
        t.set_title(b, "B");
        let c = t.open("https://c.example/", true, false);
        t.set_title(c, "C");
        t.activate(b);

        let sess = session_from_tabs(&t);
        assert_eq!(sess.tabs.len(), 3);
        assert_eq!(sess.active, 1);
        assert_eq!(sess.tabs[0].url, "https://a.example/");
        assert!(sess.tabs[0].pinned);
        assert!(!sess.tabs[1].pinned);

        let restored = tabs_from_session(&sess);
        assert_eq!(restored.len(), 3);
        assert_eq!(
            restored.iter().map(|x| x.url.as_str()).collect::<Vec<_>>(),
            vec!["https://a.example/", "https://b.example/", "https://c.example/"]
        );
        assert_eq!(
            restored.iter().map(|x| x.title.as_str()).collect::<Vec<_>>(),
            vec!["A", "B", "C"]
        );
        assert!(restored.iter().next().unwrap().pinned);
        assert_eq!(
            restored.active_id(),
            restored.iter().nth(1).unwrap().id
        );
    }

    #[test]
    fn initial_tabs_restores_session_and_opens_command_line_url_as_new_active_tab() {
        let mut t = Tabs::new("https://a.example/");
        let b = t.open("https://b.example/", true, false);
        t.activate(b);
        let sess = session_from_tabs(&t);

        // 명령줄 주소가 없으면 저장된 활성 탭이 활성으로 돌아온다.
        let restored = initial_tabs(Some(&sess), None);
        assert_eq!(restored.len(), 2);
        assert_eq!(restored.active().url, "https://b.example/");

        // 명령줄 주소가 있으면 복원한 뒤 그 주소를 새 활성 탭으로 연다.
        let with_cmd = initial_tabs(Some(&sess), Some("https://cmd.example/"));
        assert_eq!(with_cmd.len(), 3);
        assert_eq!(with_cmd.active().url, "https://cmd.example/");
        assert_eq!(with_cmd.iter().nth(1).unwrap().url, "https://b.example/");

        // 빈 세션은 무시하고 시작 주소(없으면 HOME_URL)로 첫 탭을 연다.
        let empty = session::Session {
            tabs: Vec::new(),
            active: 0,
        };
        let fresh = initial_tabs(Some(&empty), Some("https://start.example/"));
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh.active().url, "https://start.example/");
        let home = initial_tabs(None, None);
        assert_eq!(home.len(), 1);
        assert_eq!(home.active().url, HOME_URL);
    }

    #[test]
    fn lru_eviction_victim_picks_least_recent_background_tab() {
        let used = [(1, 10), (2, 3), (3, 7), (4, 1)];
        // 한도 이하면 해제하지 않는다.
        assert_eq!(lru_eviction_victim(1, &used, 4), None);
        // 한도를 넘으면 가장 오래 안 쓴 백그라운드 탭(4)을 고른다.
        assert_eq!(lru_eviction_victim(1, &used, 3), Some(4));
        // 가장 오래된 탭이 활성이면 그 다음으로 오래된 백그라운드 탭(2)을 고른다.
        assert_eq!(lru_eviction_victim(4, &used, 3), Some(2));
        // 활성 탭 말고는 골 수 없다.
        assert_eq!(lru_eviction_victim(1, &[(1, 1)], 0), None);
    }

    #[test]
    fn select_tab_id_maps_number_keys_and_nine_to_last() {
        let mut t = Tabs::new("https://a.example/");
        t.open("https://b.example/", true, false);
        t.open("https://c.example/", true, false);
        let ids: Vec<TabId> = t.iter().map(|x| x.id).collect();
        assert_eq!(select_tab_id(&t, 1), Some(ids[0]));
        assert_eq!(select_tab_id(&t, 3), Some(ids[2]));
        assert_eq!(select_tab_id(&t, 4), None);
        assert_eq!(select_tab_id(&t, 9), Some(ids[2]));
        assert_eq!(select_tab_id(&t, 0), None);
    }

    #[test]
    fn neighbor_tab_id_wraps_and_single_tab_has_none() {
        let mut t = Tabs::new("https://a.example/");
        assert_eq!(neighbor_tab_id(&t, true), None);
        let b = t.open("https://b.example/", true, false);
        let ids: Vec<TabId> = t.iter().map(|x| x.id).collect();
        t.activate(ids[0]);
        assert_eq!(neighbor_tab_id(&t, true), Some(b));
        assert_eq!(neighbor_tab_id(&t, false), Some(b));
        t.activate(b);
        assert_eq!(neighbor_tab_id(&t, true), Some(ids[0]));
        assert_eq!(neighbor_tab_id(&t, false), Some(ids[0]));
    }

    #[test]
    fn background_tab_log_line_prefixes_tab_label() {
        assert_eq!(
            background_tab_log_line("동영상", "영상 재생 시작: watch.example"),
            "[탭 동영상] 영상 재생 시작: watch.example"
        );
    }

    #[test]
    fn update_menu_label_drops_leading_v() {
        assert_eq!(update_menu_label("v0.12.0"), "업데이트 0.12.0 받기");
        assert_eq!(update_menu_label("0.12.0"), "업데이트 0.12.0 받기");
        assert_eq!(update_menu_label(" V1.0.0 "), "업데이트 1.0.0 받기");
    }

    /// 테스트용 릴리스. setup이 true면 설치 주소와 64자 SHA256 해시를 채운다.
    fn test_release(version: (u32, u32, u32), setup: bool) -> update::Release {
        let text = format!("{}.{}.{}", version.0, version.1, version.2);
        update::Release {
            tag: format!("v{text}"),
            version,
            html_url: format!("https://github.com/mikichat/sni-browser/releases/tag/v{text}"),
            setup_url: setup.then(|| {
                format!("https://github.com/mikichat/sni-browser/releases/download/v{text}/sni-browser-{text}-setup.exe")
            }),
            setup_sha256: setup.then(|| "ab".repeat(32)),
        }
    }

    #[test]
    fn update_menu_item_downloading_shows_progress_and_is_disabled() {
        let state = UpdateState::Downloading {
            release: test_release((0, 12, 0), true),
            received: 250,
            total: Some(1000),
        };
        let item = update_menu_item(&state).expect("받는 중 항목");
        assert_eq!(item.label, "업데이트 0.12.0 받는 중 25%");
        assert_eq!(item.action, UpdateAction::None);

        let unknown_total = UpdateState::Downloading {
            release: test_release((0, 12, 0), true),
            received: 250,
            total: None,
        };
        let item = update_menu_item(&unknown_total).expect("받는 중 항목");
        assert_eq!(item.label, "업데이트 0.12.0 받는 중");
        assert_eq!(item.action, UpdateAction::None);
    }

    #[test]
    fn update_menu_item_ready_offers_install_and_restart() {
        let path = PathBuf::from("C:/x/sni-browser-0.12.0-setup.exe");
        let state = UpdateState::Ready {
            release: test_release((0, 12, 0), true),
            path: path.clone(),
        };
        let item = update_menu_item(&state).expect("설치 항목");
        assert_eq!(item.label, "업데이트 0.12.0 설치하고 다시 시작");
        assert_eq!(item.action, UpdateAction::Install(path));
    }

    #[test]
    fn update_menu_item_failed_returns_to_release_page() {
        let release = test_release((0, 12, 0), false);
        let state = UpdateState::Failed {
            release: release.clone(),
            reason: "SHA256 정보 없음".to_string(),
        };
        let item = update_menu_item(&state).expect("받기 항목");
        assert_eq!(item.label, "업데이트 0.12.0 받기");
        assert_eq!(item.action, UpdateAction::OpenPage(release.html_url.clone()));
        assert!(item.hover.contains("SHA256 정보 없음"), "{}", item.hover);
    }

    #[test]
    fn update_menu_item_hidden_without_release() {
        assert_eq!(update_menu_item(&UpdateState::None), None);
    }

    #[test]
    fn update_check_row_right_shows_note_or_current_version() {
        assert_eq!(update_check_row_right(None, "0.12.2"), "현재 0.12.2");
        assert_eq!(update_check_row_right(Some("최신 버전"), "0.12.2"), "최신 버전 · 0.12.2");
    }

    #[test]
    fn manual_check_note_reflects_result() {
        let rel = |v: (u32, u32, u32)| update::Release {
            tag: format!("v{}.{}.{}", v.0, v.1, v.2),
            version: v,
            html_url: "https://github.com/x/y/releases/tag/v".to_string(),
            setup_url: None,
            setup_sha256: None,
        };
        assert_eq!(manual_check_note(&Ok(rel((0, 12, 3))), "0.12.2"), None);
        assert_eq!(manual_check_note(&Ok(rel((0, 12, 2))), "0.12.2").as_deref(), Some("최신 버전"));
        assert_eq!(manual_check_note(&Err("x".to_string()), "0.12.2").as_deref(), Some("확인 실패"));
    }

    #[test]
    fn update_percent_handles_ranges_and_missing_total() {
        assert_eq!(update_percent(0, Some(1000)), Some(0));
        assert_eq!(update_percent(500, Some(1000)), Some(50));
        assert_eq!(update_percent(1000, Some(1000)), Some(100));
        assert_eq!(update_percent(1500, Some(1000)), Some(100));
        assert_eq!(update_percent(500, None), None);
        assert_eq!(update_percent(0, Some(0)), None);
        assert_eq!(update_percent(u64::MAX, Some(u64::MAX)), Some(100));
    }

    #[test]
    fn progress_throttle_sends_first_then_one_percent_or_half_second() {
        let start = Instant::now();
        let mut throttle = ProgressThrottle::new();
        assert!(throttle.should_send(0, Some(1000), start));
        // 같은 퍼센트에 시간도 지나지 않으면 보내지 않는다.
        assert!(!throttle.should_send(4, Some(1000), start + Duration::from_millis(100)));
        // 1% 이상 늘면 바로 보낸다.
        assert!(throttle.should_send(10, Some(1000), start + Duration::from_millis(120)));
        assert!(!throttle.should_send(15, Some(1000), start + Duration::from_millis(200)));
        // 퍼센트가 그대로여도 0.5초가 지나면 보낸다.
        assert!(throttle.should_send(15, Some(1000), start + Duration::from_millis(620)));
    }

    #[test]
    fn progress_throttle_without_total_uses_time_only() {
        let start = Instant::now();
        let mut throttle = ProgressThrottle::new();
        assert!(throttle.should_send(100, None, start));
        assert!(!throttle.should_send(200, None, start + Duration::from_millis(300)));
        assert!(throttle.should_send(200, None, start + Duration::from_millis(500)));
        // 전체를 알게 되면 퍼센트가 새로 생기므로 바로 보낸다.
        assert!(throttle.should_send(200, Some(500), start + Duration::from_millis(520)));
    }

    #[test]
    fn initial_state_downloads_only_with_url_and_hash() {
        let release = test_release((0, 12, 0), true);
        match initial_update_state(release.clone()) {
            UpdateState::Downloading { release: r, received, total } => {
                assert_eq!(r, release);
                assert_eq!(received, 0);
                assert_eq!(total, None);
            }
            other => panic!("받는 중이어야 한다: {other:?}"),
        }
        let no_hash = update::Release {
            setup_sha256: None,
            ..test_release((0, 12, 0), true)
        };
        assert!(matches!(
            initial_update_state(no_hash),
            UpdateState::Failed { .. }
        ));
        let no_url = update::Release {
            setup_url: None,
            ..test_release((0, 12, 0), true)
        };
        assert!(matches!(
            initial_update_state(no_url),
            UpdateState::Failed { .. }
        ));
    }

    #[test]
    fn update_state_transitions_follow_download_result() {
        let release = test_release((0, 12, 0), true);
        let mut state = initial_update_state(release.clone());
        assert!(state.shows_update());
        assert_eq!(state.release(), Some(&release));
        apply_update_progress(&mut state, 400, Some(1000));
        assert_eq!(
            state,
            UpdateState::Downloading {
                release: release.clone(),
                received: 400,
                total: Some(1000),
            }
        );
        let ready = update_state_after_download(
            release.clone(),
            Ok(PathBuf::from("C:/x/sni-browser-0.12.0-setup.exe")),
        );
        assert_eq!(
            ready,
            UpdateState::Ready {
                release: release.clone(),
                path: PathBuf::from("C:/x/sni-browser-0.12.0-setup.exe"),
            }
        );
        // 준비된 뒤에 늦게 온 진행 메시지는 상태를 바꾸지 않는다.
        let mut late = ready.clone();
        apply_update_progress(&mut late, 999, Some(1000));
        assert_eq!(late, ready);
        let failed = update_state_after_download(release.clone(), Err("해시 불일치".to_string()));
        assert_eq!(
            failed,
            UpdateState::Failed {
                release,
                reason: "해시 불일치".to_string(),
            }
        );
        assert!(!UpdateState::None.shows_update());
        assert_eq!(UpdateState::None.release(), None);
    }

    #[test]
    fn update_check_interval_is_skipped_only_for_test_override() {
        // 테스트 기준 버전이 없으면 하루 간격을 그대로 지킨다.
        assert!(update_check_is_due(0, 1_800_000_000, false));
        assert!(!update_check_is_due(1_000, 1_000 + 10, false));
        assert!(update_check_is_due(1_000, 1_000 + 24 * 60 * 60, false));
        // 테스트 기준 버전이 있으면 방금 확인했어도 다시 확인한다.
        assert!(update_check_is_due(1_000, 1_010, true));
    }
    #[test]
    fn check_updates_defaults_to_on_and_round_trips() {
        assert!(Settings::default().check_updates);
        assert_eq!(Settings::default().last_update_check, 0);
        assert!(parse_settings("").check_updates);
        assert!(!parse_settings("{\"check_updates\": false}").check_updates);
        // 잘못된 값은 기본값(켬)을 쓴다.
        assert!(parse_settings("{\"check_updates\": \"no\"}").check_updates);
        let text = format_settings(&Settings {
            check_updates: false,
            last_update_check: 1_700_000_123,
            ..Settings::default()
        });
        assert!(text.contains("\"check_updates\": false"));
        assert!(text.contains("\"last_update_check\": 1700000123"));
        let back = parse_settings(&text);
        assert!(!back.check_updates);
        assert_eq!(back.last_update_check, 1_700_000_123);
        // 숫자가 아닌 last_update_check는 0으로 읽는다.
        assert_eq!(
            parse_settings("{\"last_update_check\": \"soon\"}").last_update_check,
            0
        );
    }

    #[test]
    fn parsed_latest_release_older_than_current_does_not_notify() {
        // 공개 최신 릴리스가 0.8.0일 때 현재 0.11.0 앱은 업데이트 알림을 띄우지 않는다.
        let json = r#"{"tag_name":"v0.8.0","html_url":"https://github.com/mikichat/sni-browser/releases/tag/v0.8.0"}"#;
        let release = update::parse_latest(json).expect("릴리스 해석");
        assert_eq!(release.version, (0, 8, 0));
        assert!(!update::is_newer(env!("CARGO_PKG_VERSION"), release.version));
        assert_eq!(update_menu_label(&release.tag), "업데이트 0.8.0 받기");
        // 더 높은 버전이 오면 알림 대상이 된다.
        assert!(update::is_newer(env!("CARGO_PKG_VERSION"), (99, 0, 0)));
    }

    /// 실제 GitHub API를 로컬 프록시 경유로 한 번 조회한다. 네트워크가 필요해 평소에는 건너뛴다.
    /// 실행: cargo test live_update_check -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live_update_check_via_proxy_reads_latest_release() {
        let settings = Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(true),
            use_doh: AtomicBool::new(true),
            tls_record_split: AtomicBool::new(true),
            block_ads: AtomicBool::new(false),
            vpn_mode: std::sync::atomic::AtomicBool::new(false),
            vpn: std::sync::Mutex::new(None),
            routes: std::sync::Arc::new(site_route::RouteTable::new(site_route::VpnScope::Auto)),
        });
        let (tx, _rx) = channel::<String>();
        let (port, _handle) = proxy::start(0, tls::build_config(), settings, tx).expect("프록시 시작");
        let json = update::fetch_latest(port).expect("최신 릴리스 조회");
        let release = update::parse_latest(&json).expect("릴리스 해석");
        println!(
            "LIVE_UPDATE_CHECK tag={} version={:?} url={} setup={:?}",
            release.tag, release.version, release.html_url, release.setup_url
        );
        assert!(!release.tag.is_empty());
        assert!(!update::is_newer(env!("CARGO_PKG_VERSION"), release.version));
    }

    #[test]
    fn vpn_scope_defaults_to_auto_and_migrates_from_vpn_mode() {
        // 새 설치는 auto다. 키가 없는 예전 설정은 vpn_mode가 켜져 있었을 때만 all이다.
        assert_eq!(Settings::default().vpn_scope, VpnScope::Auto);
        assert_eq!(parse_settings("").vpn_scope, VpnScope::Auto);
        assert_eq!(parse_settings("{\"vpn_mode\": false}").vpn_scope, VpnScope::Auto);
        assert_eq!(parse_settings("{\"vpn_mode\": true}").vpn_scope, VpnScope::All);
        // 키가 있으면 키 값이 이긴다.
        assert_eq!(parse_settings("{\"vpn_mode\": true, \"vpn_scope\": \"auto\"}").vpn_scope, VpnScope::Auto);
        assert_eq!(parse_settings("{\"vpn_mode\": false, \"vpn_scope\": \"all\"}").vpn_scope, VpnScope::All);
        // 모르는 값은 키가 없는 것과 같다.
        assert_eq!(parse_settings("{\"vpn_mode\": true, \"vpn_scope\": \"many\"}").vpn_scope, VpnScope::All);
        assert_eq!(parse_settings("{\"vpn_scope\": 3}").vpn_scope, VpnScope::Auto);
        // 저장한 범위는 그대로 돌아온다.
        for scope in [VpnScope::Auto, VpnScope::All] {
            let s = Settings { vpn_scope: scope, ..Settings::default() };
            let text = format_settings(&s);
            assert!(text.contains(&format!("\"vpn_scope\": \"{}\"", scope.as_str())));
            assert_eq!(parse_settings(&text), s);
        }
    }

    #[test]
    fn site_route_and_chip_words_match_panel() {
        assert_eq!(site_route_label(SiteRoute::Auto), "자동");
        assert_eq!(site_route_label(SiteRoute::Direct), "직접");
        assert_eq!(site_route_label(SiteRoute::Vpn), "VPN");
        assert_eq!(vpn_chip_label(Decision::Vpn, None), "VPN");
        assert_eq!(vpn_chip_label(Decision::DirectThenVpn, None), "자동");
        assert_eq!(vpn_chip_label(Decision::Direct, None), "직접");
    }

    #[test]
    fn vpn_chip_shows_country_only_when_routed_to_vpn() {
        assert_eq!(vpn_chip_label(Decision::Vpn, Some("JP")), "VPN JP");
        // 나라 지정이 남아 있어도 자동·직접 경로에서는 표시하지 않는다.
        assert_eq!(vpn_chip_label(Decision::DirectThenVpn, Some("JP")), "자동");
        assert_eq!(vpn_chip_label(Decision::Direct, Some("JP")), "직접");
    }

    #[test]
    fn site_route_text_shows_country_only_for_vpn() {
        assert_eq!(site_route_text(SiteRoute::Vpn, Some("JP")), "VPN (JP)");
        assert_eq!(site_route_text(SiteRoute::Vpn, None), "VPN");
        assert_eq!(site_route_text(SiteRoute::Direct, Some("JP")), "직접");
        assert_eq!(site_route_text(SiteRoute::Auto, Some("JP")), "자동");
    }

    #[test]
    fn country_choices_merge_fixed_list_and_exit_countries_sorted() {
        let exit = |id: ExitId, country: &str| ExitStatus {
            id,
            server_host: String::new(),
            country: country.to_owned(),
            state: String::new(),
            tunnel_ip: None,
            latency_ms: None,
            open_streams: 0,
            bytes_in: 0,
            bytes_out: 0,
        };
        let codes = country_choices(&[exit(1, "JP"), exit(2, "ID"), exit(3, "??")]);
        assert_eq!(codes.len(), SITE_COUNTRY_CHOICES.len() + 1, "고정 목록에 없는 ID만 더한다");
        assert!(codes.contains(&"ID".to_owned()));
        assert!(!codes.iter().any(|c| c == "??"));
        assert!(codes.windows(2).all(|w| w[0] < w[1]), "약자 순");
        assert_eq!(country_label("JP"), "JP 일본");
        assert_eq!(country_label("ID"), "ID");
    }

    #[test]
    fn vpn_settings_default_to_off_and_round_trip() {
        // VPN 모드는 기본이 끔, 출구 3개, 국가 전체, 안내 아직 안 봄이다.
        let d = Settings::default();
        assert!(!d.vpn_mode);
        assert_eq!(d.vpn_exits, 3);
        assert_eq!(d.vpn_countries, "");
        assert!(!d.vpn_notice_seen);
        assert_eq!(parse_settings(""), d);
        // 저장한 값은 그대로 돌아온다. 쉼표가 든 국가 목록도 한 값으로 읽는다.
        let text = format_settings(&Settings {
            vpn_mode: true,
            vpn_exits: 5,
            vpn_countries: "KR,JP".to_owned(),
            vpn_notice_seen: true,
            ..Settings::default()
        });
        assert!(text.contains("\"vpn_countries\": \"KR,JP\""));
        let back = parse_settings(&text);
        assert!(back.vpn_mode);
        assert_eq!(back.vpn_exits, 5);
        assert_eq!(back.vpn_countries, "KR,JP");
        assert!(back.vpn_notice_seen);
    }

    #[test]
    fn vpn_exits_are_clamped_to_one_to_six() {
        assert_eq!(clamp_vpn_exits(0), 1);
        assert_eq!(clamp_vpn_exits(-4), 1);
        assert_eq!(clamp_vpn_exits(3), 3);
        assert_eq!(clamp_vpn_exits(6), 6);
        assert_eq!(clamp_vpn_exits(99), 6);
        // 설정 파일의 범위 밖 값은 잘라서 읽고, 숫자가 아니면 기본값(3)이다.
        assert_eq!(parse_settings("{\"vpn_exits\": 9}").vpn_exits, 6);
        assert_eq!(parse_settings("{\"vpn_exits\": \"many\"}").vpn_exits, 3);
    }

    #[test]
    fn vpn_countries_normalize_case_blanks_and_duplicates() {
        assert_eq!(normalize_vpn_countries("kr, JP ,kr"), "KR,JP");
        assert_eq!(normalize_vpn_countries("  jp  kr;jp\n"), "JP,KR");
        assert_eq!(normalize_vpn_countries(" , ; "), "");
        assert_eq!(normalize_vpn_countries(""), "");
        // 따옴표 같은 글자는 구분자로 빠져서 설정 파일의 JSON을 깨지 않는다.
        assert_eq!(normalize_vpn_countries("kr\"x"), "KR,X");
        // 설정 파일의 문자열 값도 정규화해서 읽는다.
        assert_eq!(parse_settings("{\"vpn_countries\": \"kr, jp\"}").vpn_countries, "KR,JP");
    }

    #[test]
    fn vpn_status_line_shows_off_then_pool_summary() {
        let empty = VpnStatus::default();
        assert_eq!(vpn_status_line(false, &empty), "꺼짐");
        let summary = VpnStatus {
            summary: " 출구 3/3 연결됨 ".to_owned(),
            ..VpnStatus::default()
        };
        assert_eq!(vpn_status_line(false, &summary), "꺼짐");
        assert_eq!(vpn_status_line(true, &empty), "출구 풀 미연결");
        assert_eq!(vpn_status_line(true, &summary), "출구 3/3 연결됨");
    }

    #[test]
    fn vpn_exit_and_pin_lines_read_status_fields() {
        let exits = fake_vpn_status().exits;
        assert_eq!(vpn_exit_line(&exits[1]), "KR · 203.0.113.12 · 정상 · 9 ms · 연결 2");
        assert_eq!(
            vpn_exit_line(&exits[2]),
            "JP · 203.0.113.13 · 실패: 시간 초과 · 지연 측정 전 · 연결 0"
        );
        assert_eq!(vpn_pin_line("example.com", 1, &exits), "example.com → 출구 1 (JP)");
        assert_eq!(vpn_pin_line("example.org", 9, &exits), "example.org → 출구 9 (?)");
    }
}
