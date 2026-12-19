#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Simple browser with built-in SNI splitting and encrypted DNS.
//!
//! Modelled on the behaviour of the original engine in UnicornHTTPS-core.dll
//! (see MECHANICS.md). Instead of diverting packets with the WinDivert driver,
//! this browser splits its own TLS handshake and resolves names over HTTPS.
//!
//! 본문은 WebView2 자식 웹뷰가 맡고, 웹뷰는 앱 안의 로컬 프록시(`proxy.rs`)만 쓴다.
//! 진단용 텍스트 경로(`fetch`)와 `--selftest`는 그대로 남아 있다.

mod bookmarks;
mod dns;
mod doh;
mod downloads;
mod hello;
mod history;
mod html;
mod logfile;
mod omnibox;
mod page_tools;
mod proxy;
mod site_settings;
mod strategy;
mod tls;
mod webview;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Instant;

use eframe::egui;
use rustls::ClientConfig;

use proxy::ProxyConfig;
use webview::{
    BackgroundPopupEvent, BrowserView, OverlayRemoval, PopupPolicy, Shortcut, UiEvent, VideoStatus,
    WebEvent, HIDDEN_POPUP_TTL_SECS,
};

const FONT_PATH: &str = r"C:\Windows\Fonts\malgun.ttf";

/// 창 제목과 툴바에 쓰는 앱 표시 이름.
const APP_NAME: &str = "SNI Browser";

/// 3xx 리다이렉트를 따라갈 최대 횟수.
const MAX_REDIRECTS: usize = 5;

/// 패킷 처리 기록 패널에 남기는 최대 줄 수.
const LOG_LIMIT: usize = 400;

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

    // 설정 파일을 읽는다. 실패하면 기본값을 쓰고, 그 사실을 기록 패널 첫 줄에 남긴다.
    let (saved, load_note) = match load_settings() {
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

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(saved.window)
        .with_min_inner_size([720.0, 480.0])
        .with_title(APP_NAME);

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
            install_fonts(&cc.egui_ctx);
            Ok(Box::new(App::new(
                screenshot,
                start_url.unwrap_or_else(|| HOME_URL.to_owned()),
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
#[derive(Clone, Copy, Debug, PartialEq)]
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
    /// 마지막으로 연 창의 안쪽 크기. 전체 화면일 때는 갱신하지 않는다.
    window: [f32; 2],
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
            window: DEFAULT_WINDOW,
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
    }
}

/// 화면에 보여 주는 팝업 정책 이름.
fn popup_policy_label(policy: PopupPolicy) -> &'static str {
    match policy {
        PopupPolicy::Background => "뒤에서 열기(권장)",
        PopupPolicy::FakeOpen => "가짜 열기",
        PopupPolicy::Block => "차단",
        PopupPolicy::SameView => "같은 화면",
    }
}

/// 설정 파일의 popup_policy 값("background"/"fake"/"block"/"same", 따옴표 포함 가능)을 정책으로 바꾼다. 모르는 값이면 None이다.
fn parse_popup_policy(value: &str) -> Option<PopupPolicy> {
    match value.trim().trim_matches('"') {
        "background" => Some(PopupPolicy::Background),
        "fake" => Some(PopupPolicy::FakeOpen),
        "block" => Some(PopupPolicy::Block),
        "same" => Some(PopupPolicy::SameView),
        _ => None,
    }
}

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
    let target = blocked_open_target(entry)?;
    let (scheme, rest) = target.split_once("://")?;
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

/// '이 도메인 차단' 결과를 기록 패널에 남기는 줄.
fn block_domain_log(host: &str, result: &Result<(), String>) -> String {
    match result {
        Ok(()) => format!("도메인 차단 추가: {host}"),
        Err(e) => format!("도메인 차단 추가 실패: {host}: {e}"),
    }
}

/// 차단 목록 항목을 메뉴에서 다시 열 수 있는지 본다.
#[allow(dead_code)]
fn can_open_blocked(entry: &str) -> bool {
    blocked_open_target(entry).is_some()
}

/// 설정 파일 경로. `APPDATA` 환경 변수가 없으면 실패한다.
fn settings_path() -> Result<std::path::PathBuf, String> {
    let appdata = std::env::var_os("APPDATA").ok_or("APPDATA 환경 변수가 없습니다")?;
    Ok(std::path::PathBuf::from(appdata).join("SNI Browser").join("settings.json"))
}

/// 설정 파일을 읽는다. 파일을 읽지 못하면 실패하며, 항목 값이 잘못되면 그 항목만 기본값을 쓴다.
fn load_settings() -> Result<Settings, String> {
    let path = settings_path()?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(parse_settings(&text))
}

/// 설정 파일을 쓴다. 상위 폴더가 없으면 만든다.
fn save_settings(s: &Settings) -> Result<(), String> {
    let path = settings_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(&path, format_settings(s)).map_err(|e| format!("{}: {e}", path.display()))
}

/// 설정 값을 JSON 텍스트로 만든다. 값이 bool, 숫자, 문자열뿐이라 직접 쓴다.
fn format_settings(s: &Settings) -> String {
    format!(
        "{{\n  \"split_sni\": {},\n  \"use_doh\": {},\n  \"tls_record_split\": {},\n  \"popup_policy\": \"{}\",\n  \"block_ads\": {},\n  \"remove_overlays\": {},\n  \"window_width\": {},\n  \"window_height\": {}\n}}\n",
        s.split_sni,
        s.use_doh,
        s.tls_record_split,
        popup_policy_key(s.popup_policy),
        s.block_ads,
        s.remove_overlays,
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
    Settings {
        split_sni: flag("split_sni", d.split_sni),
        use_doh: flag("use_doh", d.use_doh),
        tls_record_split: flag("tls_record_split", d.tls_record_split),
        popup_policy: policy,
        block_ads: flag("block_ads", d.block_ads),
        remove_overlays: flag("remove_overlays", d.remove_overlays),
        window: [size("window_width", d.window[0]), size("window_height", d.window[1])],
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

/// egui에 포커스가 있을 때 누른 단축키를 찾는다. 수정키는 키 이벤트에 붙은 값으로 본다.
/// 프레임의 수정키 상태는 빠르게 눌렀다 뗀 키를 놓치므로 쓰지 않는다. Shift가 섞이면 단축키가 아니다.
fn egui_shortcut(i: &egui::InputState) -> Option<Shortcut> {
    use egui::Key;
    // (Ctrl 필요, Alt 필요, 키, 단축키). 웹뷰 쪽 조합과 같아야 한다.
    const TABLE: [(bool, bool, Key, Shortcut); 7] = [
        (true, false, Key::L, Shortcut::FocusAddress),
        (false, false, Key::F6, Shortcut::FocusAddress),
        (false, true, Key::ArrowLeft, Shortcut::Back),
        (false, true, Key::ArrowRight, Shortcut::Forward),
        (false, false, Key::F5, Shortcut::Reload),
        (true, false, Key::R, Shortcut::Reload),
        (false, false, Key::Escape, Shortcut::Escape),
    ];
    i.events.iter().find_map(|event| match event {
        egui::Event::Key { key, pressed: true, repeat: false, modifiers, .. } if !modifiers.shift => TABLE
            .iter()
            .find(|(ctrl, alt, k, _)| k == key && *ctrl == modifiers.ctrl && *alt == modifiers.alt)
            .map(|(_, _, _, sc)| *sc),
        _ => None,
    })
}

struct App {
    // 주소창 글자. 웹뷰가 주소를 바꾸면 여기에 반영한다.
    addr: String,
    // 지난 프레임에 주소창에 포커스가 있었는지. 입력 중에는 웹뷰 주소로 덮어쓰지 않는다.
    addr_focused: bool,
    // 다음 프레임에 주소창에 포커스를 주고 / 전체를 선택할지.
    focus_addr: bool,
    select_addr: bool,
    // 처음 여는 주소.
    start_url: String,
    title: String,
    loading: bool,
    // 웹뷰가 차지하는 중앙 영역(egui 논리 좌표). 이 밖에서 누르면 키보드 포커스를 부모 창으로 돌린다.
    web_rect: egui::Rect,
    // 전체 화면이면 툴바와 기록 패널을 숨긴다. 웹뷰가 창 전체를 쓴다.
    fullscreen: bool,
    // 기록 패널을 펼쳤는지. 기본은 펼침이다.
    log_open: bool,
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
    view: Option<BrowserView>,
    // 프록시나 웹뷰 생성 실패 문구. 있으면 본문 자리에 보여 준다.
    view_error: Option<String>,
    logs: Vec<String>,
    log_rx: Receiver<String>,
    // screenshot mode
    screenshot_path: Option<String>,
    frames: u32,
    shot_requested: bool,
    shot_saved: bool,
}

impl App {
    fn new(screenshot_path: Option<String>, start_url: String, saved: Settings, load_note: String) -> Self {
        let (log_tx, log_rx) = channel::<String>();
        let settings = Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(saved.split_sni),
            use_doh: AtomicBool::new(saved.use_doh),
            tls_record_split: AtomicBool::new(saved.tls_record_split),
            block_ads: AtomicBool::new(saved.block_ads),
        });
        // 포트 0은 빈 포트를 고른다. 실제 포트는 프록시 시작 로그에 남는다.
        let (proxy_port, view_error) =
            match proxy::start(0, tls::build_config(), settings.clone(), log_tx) {
                Ok((port, _handle)) => (Some(port), None),
                Err(e) => (None, Some(format!("프록시를 시작하지 못했습니다: {e}"))),
            };

        Self {
            addr: start_url.clone(),
            addr_focused: false,
            focus_addr: false,
            select_addr: false,
            start_url,
            title: APP_NAME.to_owned(),
            loading: false,
            web_rect: egui::Rect::NOTHING,
            fullscreen: false,
            log_open: true,
            settings,
            window: saved.window,
            popup_policy: saved.popup_policy,
            remove_overlays: saved.remove_overlays,
            overlay_log: OverlayLog::default(),
            blocked_count: 0,
            blocked_recent: Vec::new(),
            video_log: VideoLog::default(),
            proxy_port,
            view: None,
            view_error,
            logs: vec![load_note],
            log_rx,
            screenshot_path,
            frames: 0,
            shot_requested: false,
            shot_saved: false,
        }
    }

    /// 프록시 로그를 가져와 기록 패널에 붙인다. 최근 `LOG_LIMIT`줄만 남긴다.
    fn drain_logs(&mut self) {
        self.logs.extend(self.log_rx.try_iter());
        if self.logs.len() > LOG_LIMIT {
            let extra = self.logs.len() - LOG_LIMIT;
            self.logs.drain(0..extra);
        }
    }

    /// 웹뷰가 차단한 새 창 요청을 기록 패널에 남기고 차단 목록에 넣는다.
    fn drain_blocked_popups(&mut self) {
        let Some(view) = &self.view else {
            return;
        };
        for url in view.poll_blocked_popups() {
            self.logs.push(format!("팝업 차단: {url}"));
            self.blocked_count += 1;
            keep_recent(&mut self.blocked_recent, url);
        }
    }

    /// 숨긴 팝업 웹뷰의 열기·닫힘 사건을 기록 패널에 남기고, 연 팝업은 차단 목록 메뉴에도 넣는다.
    fn drain_background_popups(&mut self) {
        let Some(view) = &self.view else {
            return;
        };
        for event in view.poll_background_popups() {
            match event {
                BackgroundPopupEvent::Opened { url } => {
                    self.logs.push(background_open_log(&url));
                    self.blocked_count += 1;
                    keep_recent(
                        &mut self.blocked_recent,
                        format!("{BACKGROUND_OPEN_PREFIX}{url}"),
                    );
                }
                BackgroundPopupEvent::Closed { host } => {
                    self.logs.push(background_closed_log(&host));
                }
            }
        }
    }

    /// '이 도메인 차단' 버튼 처리. 호스트에서 등록 도메인을 만들어 도메인 차단 목록에 넣고 결과를 기록 패널에 남긴다.
    fn block_domain(&mut self, host: &str) {
        let domain = dns::registrable_domain(host);
        let result = proxy::add_user_block_domain(&domain);
        self.logs.push(block_domain_log(&domain, &result));
    }

    /// 모든 프레임이 보고한 가림막·레이어 광고 제거 결과를 받아 기록 패널에 남긴다.
    /// 같은 페이지에서 같은 종류·호스트가 반복되면 한 줄로 묶는다.
    fn drain_overlay_removals(&mut self) {
        let Some(view) = &self.view else {
            return;
        };
        for removal in view.poll_overlay_removals() {
            if let Some(line) = self.overlay_log.update(&removal) {
                self.logs.push(line);
            }
        }
    }

    /// 모든 프레임이 보고한 video 재생 상태를 받아 기록 패널에 남긴다.
    fn drain_video_status(&mut self) {
        let Some(view) = &self.view else {
            return;
        };
        for status in view.poll_video_status() {
            if let Some(line) = self.video_log.update(&status) {
                self.logs.push(line);
            }
        }
    }

    /// 웹뷰 이벤트를 처리한다. 주소창에 입력 중이면 주소는 바꾸지 않는다.
    fn drain_web_events(&mut self, ctx: &egui::Context) {
        let Some(view) = &self.view else {
            return;
        };
        for event in view.poll_events() {
            match event {
                WebEvent::UrlChanged(url) => {
                    // 최상위 주소가 바뀌면 이전 페이지에서 차단된 팝업 기록과 영상 상태를 비운다.
                    self.blocked_count = 0;
                    self.blocked_recent.clear();
                    self.video_log.clear();
                    self.overlay_log.clear();
                    if !self.addr_focused {
                        self.addr = url;
                    }
                }
                WebEvent::TitleChanged(title) => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!(
                        "{title} - {APP_NAME}"
                    )));
                    self.title = title;
                }
                WebEvent::LoadStarted => {
                    self.loading = true;
                    self.logs.push("페이지 불러오기 시작".to_owned());
                }
                WebEvent::LoadFinished => {
                    self.loading = false;
                    self.logs.push("페이지 불러오기 완료".to_owned());
                }
            }
        }
    }

    /// 웹뷰에서 온 단축키·포커스·전체 화면 이벤트를 처리한다.
    fn drain_ui_events(&mut self, ctx: &egui::Context) {
        let events = match &self.view {
            Some(view) => view.poll_ui_events(),
            None => return,
        };
        for event in events {
            match event {
                UiEvent::Shortcut(sc) => self.apply_shortcut(ctx, sc),
                UiEvent::PageFocused => self.release_address_focus(ctx),
                UiEvent::PagePressed => {
                    self.release_address_focus(ctx);
                    self.web_cmd(|v| v.focus());
                }
                UiEvent::Fullscreen(on) => {
                    self.fullscreen = on;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(on));
                }
            }
        }
    }

    /// 주소창 편집을 끝내고 egui의 포커스를 놓는다. 편집하던 글자는 현재 페이지 주소로 되돌린다.
    fn release_address_focus(&mut self, ctx: &egui::Context) {
        if self.addr_focused {
            ctx.memory_mut(|m| m.surrender_focus(addr_id()));
            self.addr_focused = false;
            // 편집 중에는 웹뷰 주소 변경을 무시했으므로 지금 주소로 맞춘다.
            if let Some(url) = self.view.as_ref().and_then(|v| v.url()) {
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
                if self.addr_focused {
                    // 입력 중인 글자를 버리고(release가 현재 페이지 주소로 되돌린다) 웹뷰로 포커스를 준다.
                    self.release_address_focus(ctx);
                    self.web_cmd(|v| v.focus());
                }
            }
        }
    }

    /// 웹뷰에 명령을 보낸다. 웹뷰가 없거나 명령이 실패하면 기록에 남긴다.
    fn web_cmd(&mut self, f: impl FnOnce(&BrowserView) -> Result<(), String>) {
        let Some(view) = &self.view else {
            return;
        };
        if let Err(e) = f(view) {
            self.logs.push(format!("웹뷰 오류: {e}"));
        }
    }

    /// 진행 중인 페이지 로드를 멈춘다. 멈춘 결과는 기록 패널의 로드 완료 줄로 확인한다.
    fn stop_loading(&mut self) {
        self.logs.push("페이지 불러오기 중지 요청".to_owned());
        self.web_cmd(|v| v.stop());
        self.loading = false;
    }

    /// 주소창의 내용으로 이동한다. 스킴이 없으면 https://를 붙인다.
    fn go(&mut self) {
        let url = self.addr.trim().to_string();
        if url.is_empty() {
            return;
        }
        let url = if url.starts_with("http://") || url.starts_with("https://") {
            url
        } else {
            format!("https://{url}")
        };
        self.addr = url.clone();
        self.web_cmd(|v| v.navigate(&url));
    }

    /// 체크박스 값이 바뀌었을 때 기록 패널에 한 줄을 남기고 설정 파일에 저장한다.
    fn on_setting_changed(&mut self, name: &str, on: bool) {
        self.logs.push(format!(
            "{name}: {}. 새 연결부터 적용되며, 이미 열린 연결은 그대로입니다.",
            onoff(on)
        ));
        if let Err(e) = save_settings(&self.current_settings()) {
            self.logs.push(format!("설정 저장 실패: {e}"));
        }
    }

    /// 팝업 콤보가 바뀌었을 때 웹뷰 정책을 바꾸고 설정 파일에 저장한다.
    /// window.open을 감싼 스크립트는 페이지에 심겨 있으므로 다음 페이지 로드부터 새 정책을 쓴다.
    fn on_popup_policy_changed(&mut self) {
        if let Some(view) = &self.view {
            view.set_popup_policy(self.popup_policy);
        }
        self.logs.push(format!(
            "팝업 설정: {}. 다음 페이지 로드부터 적용됩니다.",
            popup_policy_label(self.popup_policy)
        ));
        if let Err(e) = save_settings(&self.current_settings()) {
            self.logs.push(format!("설정 저장 실패: {e}"));
        }
    }

    /// 가림막·레이어 광고 제거 체크박스가 바뀌었을 때 모든 프레임에 바로 반영하고 설정 파일에 저장한다.
    fn on_remove_overlays_changed(&mut self) {
        if let Some(view) = &self.view {
            view.set_remove_overlays(self.remove_overlays);
        }
        self.logs.push(format!(
            "가림막·레이어 광고 제거: {}. 지금 페이지부터 바로 적용됩니다.",
            onoff(self.remove_overlays)
        ));
        if let Err(e) = save_settings(&self.current_settings()) {
            self.logs.push(format!("설정 저장 실패: {e}"));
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
            window: self.window,
        }
    }
}

impl eframe::App for App {
    /// 프레임의 입력 이벤트를 egui가 읽기 전에 실행된다. 웹뷰 밖을 누르면 키보드 포커스를 부모 창으로 돌린다.
    /// 웹뷰 영역 클릭은 웹뷰가 받으므로 건드리지 않는다.
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        let outside_press = raw_input.events.iter().any(|e| {
            matches!(e, egui::Event::PointerButton { pos, pressed: true, .. } if !self.web_rect.contains(*pos))
        });
        if outside_press {
            self.web_cmd(|v| v.focus_parent());
        }
    }

    /// 창이 닫힐 때 설정과 마지막 창 크기를 저장한다. 스크린샷 모드는 설정 파일을 건드리지 않는다.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.screenshot_path.is_none() {
            let _ = save_settings(&self.current_settings());
        }
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.drain_logs();
        // egui에 포커스가 있을 때의 단축키. 웹뷰에 포커스가 있을 때는 drain_ui_events가 처리한다.
        if let Some(sc) = ctx.input(egui_shortcut) {
            self.apply_shortcut(ctx, sc);
        }
        // 차단 기록을 먼저 받은 뒤 주소 변경을 처리해야, 같은 프레임에서 이전 페이지의 기록이 비워진다.
        self.drain_blocked_popups();
        self.drain_background_popups();
        self.drain_overlay_removals();
        self.drain_web_events(ctx);
        self.drain_video_status();
        self.drain_ui_events(ctx);

        // 전체 화면이 아닐 때의 창 크기를 기억해 두었다가 종료할 때 저장한다.
        if !self.fullscreen {
            if let Some(rect) = ctx.input(|i| i.viewport().inner_rect) {
                self.window = [rect.width(), rect.height()];
            }
        }

        if self.screenshot_path.is_some() {
            self.frames += 1;
            ctx.request_repaint();
            if self.frames >= 120 && !self.shot_requested {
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

        // 전체 화면이면 툴바와 기록 패널을 숨긴다.
        if !self.fullscreen {
            egui::TopBottomPanel::top("bar").show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("◀").clicked() {
                        self.web_cmd(|v| v.go_back());
                    }
                    if ui.button("▶").clicked() {
                        self.web_cmd(|v| v.go_forward());
                    }
                    if ui.button("⟳").clicked() {
                        self.web_cmd(|v| v.reload());
                    }
                    if ui.button("■").clicked() {
                        self.stop_loading();
                    }
                    ui.separator();
                    if self.loading {
                        ui.spinner();
                    }
                    ui.label(egui::RichText::new(&self.title).strong());
                });
                ui.horizontal(|ui| {
                    // 포커스와 전체 선택은 TextEdit를 그리기 전에 적용해야 같은 프레임에 보인다.
                    if self.focus_addr {
                        ui.ctx().memory_mut(|m| m.request_focus(addr_id()));
                        self.focus_addr = false;
                    }
                    if self.select_addr {
                        // 주소 전체를 고른다. 입력 상태는 TextEdit가 프레임마다 저장하므로 그 값을 고쳐 다시 넣는다.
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
                            .hint_text("주소를 입력하세요 (예: https://example.com)")
                            .desired_width(ui.available_width() - 70.0),
                    );
                    self.addr_focused = edit.has_focus();
                    if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        self.go();
                    }
                    if ui.button("이동").clicked() {
                        self.go();
                    }
                });
                ui.horizontal(|ui| {
                    let mut split = self.settings.split_sni.load(Ordering::Relaxed);
                    let r = ui
                        .checkbox(&mut split, "SNI 쪼개기")
                        .on_hover_text("ClientHello를 TCP 조각으로 나눠, 서버 이름이 첫 조각에 온전히 실리지 않게 합니다.");
                    if r.changed() {
                        self.settings.split_sni.store(split, Ordering::Relaxed);
                        self.on_setting_changed("SNI 쪼개기", split);
                    }
                    let mut doh = self.settings.use_doh.load(Ordering::Relaxed);
                    let r = ui
                        .checkbox(&mut doh, "암호화 DNS (DoH)")
                        .on_hover_text("호스트 이름을 DoH(1.1.1.1 등)로 해석합니다. 끄면 시스템 DNS를 쓰고 질의가 평문으로 나갑니다.");
                    if r.changed() {
                        self.settings.use_doh.store(doh, Ordering::Relaxed);
                        self.on_setting_changed("암호화 DNS", doh);
                    }
                    let mut record = self.settings.tls_record_split.load(Ordering::Relaxed);
                    let r = ui
                        .checkbox(&mut record, "TLS 레코드 분할")
                        .on_hover_text("ClientHello를 여러 TLS 레코드로 나눠, 호스트 이름 중간에 레코드 경계를 둡니다.");
                    if r.changed() {
                        self.settings.tls_record_split.store(record, Ordering::Relaxed);
                        self.on_setting_changed("TLS 레코드 분할", record);
                    }
                    ui.separator();
                    ui.label("팝업:");
                    let mut policy = self.popup_policy;
                    egui::ComboBox::from_id_salt("popup_policy")
                        .selected_text(popup_policy_label(policy))
                        .show_ui(ui, |ui| {
                            for p in [
                                PopupPolicy::Background,
                                PopupPolicy::FakeOpen,
                                PopupPolicy::Block,
                                PopupPolicy::SameView,
                            ] {
                                ui.selectable_value(&mut policy, p, popup_policy_label(p));
                            }
                        })
                        .response
                        .on_hover_text("뒤에서 열기: 화면에 보이지 않는 웹뷰에서 팝업 주소를 15초간 실제로 연 뒤 닫습니다(권장). 가짜 열기: 새 창 없이 열린 것처럼 보이는 창을 돌려줍니다. 바꾼 값은 다음 페이지 로드부터 적용됩니다.");
                    if policy != self.popup_policy {
                        self.popup_policy = policy;
                        self.on_popup_policy_changed();
                    }
                    let mut block_ads = self.settings.block_ads.load(Ordering::Relaxed);
                    let r = ui
                        .checkbox(&mut block_ads, "광고 도메인 차단")
                        .on_hover_text("광고 도메인 목록에 있는 호스트로 가는 연결을 거부합니다.");
                    if r.changed() {
                        self.settings.block_ads.store(block_ads, Ordering::Relaxed);
                        self.on_setting_changed("광고 도메인 차단", block_ads);
                    }
                    let mut remove_overlays = self.remove_overlays;
                    let r = ui
                        .checkbox(&mut remove_overlays, "가림막·레이어 광고 제거")
                        .on_hover_text("투명 전체 화면 클릭 가림막과 고정 위치 레이어 광고를 지워 첫 클릭이 플레이어에 바로 닿게 합니다. 바꾼 값은 지금 페이지부터 바로 적용됩니다.");
                    if r.changed() {
                        self.remove_overlays = remove_overlays;
                        self.on_remove_overlays_changed();
                    }
                    if self.blocked_count > 0 {
                        let mut open: Option<String> = None;
                        let mut block_host: Option<String> = None;
                        ui.menu_button(format!("차단된 팝업 {}", self.blocked_count), |ui| {
                            for entry in &self.blocked_recent {
                                let label: String = entry.chars().take(80).collect();
                                match blocked_open_target(entry) {
                                    Some(target) => {
                                        ui.horizontal(|ui| {
                                            if ui.button(label).on_hover_text(entry).clicked() {
                                                open = Some(target.to_string());
                                                ui.close_menu();
                                            }
                                            // 주소에서 호스트를 읽을 수 있으면 그 도메인을 차단 목록에 넣는 버튼을 붙인다.
                                            if let Some(host) = blocked_entry_host(entry) {
                                                if ui
                                                    .button("이 도메인 차단")
                                                    .on_hover_text(format!("{host} 도메인을 차단 목록에 추가합니다."))
                                                    .clicked()
                                                {
                                                    block_host = Some(host);
                                                    ui.close_menu();
                                                }
                                            }
                                        });
                                    }
                                    None => {
                                        // '(빈 주소)' 같은 표시용 라벨은 실제 주소가 아니므로 클릭할 수 없게 보여 준다.
                                        ui.add_enabled(false, egui::Button::new(label))
                                            .on_hover_text("주소가 없어 다시 열 수 없습니다.");
                                    }
                                }
                            }
                        });
                        // 차단 주소는 같은 웹뷰에서 연다(open_in_view). 이동하면 목록이 비워진다.
                        if let Some(url) = open {
                            self.web_cmd(|v| v.open_in_view(&url));
                        }
                        if let Some(host) = block_host {
                            self.block_domain(&host);
                        }
                    }
                });
                ui.add_space(4.0);
            });

            // 접힌 기록 패널은 크기 조절을 막아 제목 줄 높이만 차지하게 한다.
            let log_panel = egui::TopBottomPanel::bottom("log").resizable(self.log_open);
            let log_panel = if self.log_open { log_panel.default_height(170.0) } else { log_panel };
            log_panel.show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("패킷 처리 기록").strong());
                    if ui.button("지우기").clicked() {
                        self.logs.clear();
                    }
                    let toggle = if self.log_open { "접기" } else { "펼치기" };
                    if ui.button(toggle).clicked() {
                        self.log_open = !self.log_open;
                    }
                });
                if self.log_open {
                    egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                        for line in &self.logs {
                            ui.label(egui::RichText::new(line).monospace().size(12.0));
                        }
                    });
                }
            });
        }

        let ppp = ctx.pixels_per_point();
        // 여백 없는 중앙 영역에 웹뷰를 맞춘다. 웹뷰는 첫 프레임에 만들고 매 프레임 위치를 갱신한다.
        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                self.web_rect = rect;
                if self.view.is_none() && self.view_error.is_none() {
                    match BrowserView::new_with_options(
                        &*frame,
                        &self.start_url,
                        self.proxy_port,
                        rect,
                        ppp,
                        self.popup_policy,
                        self.remove_overlays,
                    ) {
                        Ok(view) => {
                            view.set_repaint_context(ctx.clone());
                            self.view = Some(view);
                        }
                        Err(e) => self.view_error = Some(e),
                    }
                }
                if let Some(view) = &self.view {
                    if let Err(e) = view.set_rect(rect, ppp) {
                        self.logs.push(format!("웹뷰 위치 오류: {e}"));
                    }
                }
                if let Some(err) = &self.view_error {
                    ui.centered_and_justified(|ui| {
                        ui.label(egui::RichText::new(err).color(egui::Color32::RED).size(16.0));
                    });
                }
            });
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
            "GET {path} HTTP/1.1\r\nHost: {hostport}\r\nUser-Agent: UnicornHTTPSBrowser/0.1\r\nAccept: text/html,application/xhtml+xml,text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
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
            window: [900.5, 640.0],
        };
        let text = format_settings(&s);
        assert!(text.contains("\"popup_policy\": \"block\""));
        assert!(text.contains("\"block_ads\": true"));
        assert!(text.contains("\"remove_overlays\": false"));
        // 예전 bool 키는 더 이상 쓰지 않는다.
        assert!(!text.contains("popup_block"));
        assert_eq!(parse_settings(&text), s);
    }

    #[test]
    fn popup_policy_serializes_and_parses_all_values() {
        for (policy, key) in [
            (PopupPolicy::Background, "background"),
            (PopupPolicy::FakeOpen, "fake"),
            (PopupPolicy::Block, "block"),
            (PopupPolicy::SameView, "same"),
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
}
