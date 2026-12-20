// 유튜브 재생 판정 하네스. URL마다 자식 프로세스의 웹뷰로 재생·탐색·버퍼를 측정하고 요약과 마지막 RESULT_JSON을 출력한다.
//
// 사용법: play_check <url>... [--urls-file 파일] [--proxy] [--no-split] [--no-doh] [--no-tlsrec]
//                    [--compare] [--seek] [--play-secs N] [--timeout-secs N]
//                    [--popup-policy fake|block|same|background] [--click <선택자> [--click-count N] [--click-interval-ms M] [--click-until-play | --first-click]]
//         play_check --handshake-only <호스트>
//   <url>             검사할 주소. 여러 개를 나열할 수 있다.
//   --urls-file       주소를 한 줄에 하나씩 적은 파일. 빈 줄과 #으로 시작하는 줄은 건너뛴다.
//   --proxy           앱의 로컬 프록시를 거쳐 연다.
//   --no-split        프록시의 SNI 분할을 끈다(--proxy와 함께 쓴다).
//   --no-doh          프록시의 DoH 해석을 끈다(--proxy와 함께 쓴다).
//   --no-tlsrec       프록시의 TLS 레코드 분할을 끈다(--proxy와 함께 쓴다).
//   --compare         분할 켬+레코드 켬, 분할 켬+레코드 끔, 분할 끔, 프록시 없음 순서로 돌려 표로 비교한다(--proxy, --no-* 는 무시).
//   --seek            재생이 확인되면 길이의 절반으로 옮기고 3초 더 재생되는지 본다(SEEK_OK/SEEK_FAIL).
//   --play-secs N     currentTime이 N초 이상 늘면 PLAY_OK다(기본 5).
//   --timeout-secs N  재생 확인 제한 시간(기본 60초). 탐색 확인도 같은 시간을 따로 쓴다.
//   --handshake-only  웹뷰 없이 프로세스 안의 프록시에 CONNECT해 rustls로 TLS 핸드셰이크만 해 본다. 설정 조합마다 OK/FAIL을 낸다. 페이지 본문은 읽지 않는다.
//   --popup-policy    새 창 요청 처리 방식(기본 background). background는 주소를 화면에 보이지 않는 웹뷰에서 잠시 로드한 뒤 닫고, fake는 실제 창 없이 가짜 창 객체를 돌려주고, block은 열지 않고, same은 같은 화면에서 연다. 차단 목록 수와 숨긴 팝업 최댓값을 결과에 싣는다.
//   --click           로드가 끝나면 최상위 문서의 선택자 요소를 element.click()으로 누른다. 클릭 전후 최상위 주소가 바뀌면 NAV_CHANGED를 낸다.
//   --click-count     클릭 횟수(기본 1). --click-interval-ms는 클릭 간격(기본 1000ms)이다. 클릭 뒤에도 영상 상태를 계속 본다.
//   --click-until-play  재생이 시작될 때까지만 클릭한다(--click과 함께 쓴다). 최상위와 모든 프레임의 영상 상태로 재생 시작을 보고, 시작 때까지 보낸 클릭 수를 PLAY_AFTER_CLICKS=n으로 낸다. 이 모드에서는 판정기가 멈춘 최상위 영상을 직접 재생하지 않는다. 0이면 클릭 없이 이미 재생 중이었다.
//   --first-click     클릭을 딱 한 번만 보낸다(--click과 함께 쓴다. --click-until-play, --click-count와는 함께 쓸 수 없다). 클릭은 선택자 요소 가운데에서 맨 위에 있는 요소에 보낸다. 가림막이 있으면 가림막이 받는다. 재생이 그 클릭으로 시작돼야 PLAY_OK다. 클릭 전에 이미 재생 중이었으면 PLAY_FAIL이다. PLAY_AFTER_CLICKS는 1 또는 0(클릭 전 재생), 시작하지 못하면 none이다.
//   영상은 최상위 문서의 video뿐 아니라 모든 프레임의 보고(BrowserView::poll_video_status)로도 판정한다. 프레임 판정은 호스트만 보여 준다.
//
// 창 이벤트 루프는 프로세스당 한 번만 만들 수 있어서 URL마다 자식 프로세스(--child --result-file <파일>)를 띄운다.

#[allow(dead_code)]
#[path = "../src/dns.rs"]
mod dns;
#[allow(dead_code)]
#[path = "../src/doh.rs"]
mod doh;
#[allow(dead_code)]
#[path = "../src/hello.rs"]
mod hello;
#[allow(dead_code)]
#[path = "../src/tls.rs"]
mod tls;
#[allow(dead_code)]
#[path = "../src/strategy.rs"]
mod strategy;
#[allow(dead_code)]
#[path = "../src/vpn_api.rs"]
mod vpn_api;
#[allow(dead_code)]
#[path = "../src/site_route.rs"]
mod site_route;
#[allow(dead_code)]
#[path = "../src/proxy.rs"]
mod proxy;
#[allow(dead_code)]
#[path = "../src/webview.rs"]
mod webview;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use proxy::ProxyConfig;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use webview::{BrowserView, PopupPolicy, VideoStatus, WebEvent};

/// 영상 상태를 읽는 주기.
const PROBE_EVERY: Duration = Duration::from_secs(2);
/// 재생 확인 기본 기준(초). --play-secs로 바꾼다.
const PLAY_DEFAULT_SECS: f64 = 5.0;
/// 탐색 뒤 재생 확인 기준(초).
const SEEK_PLAY_SECS: f64 = 3.0;
/// 탐색 목표보다 이 값(초)만큼 앞에 와도 도착으로 본다.
const SEEK_LAND_SLACK: f64 = 1.0;
/// 제한 시간 기본값(초).
const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// 재생을 막는 화면의 호스트. 이 주소로 이동하면 알린다.
const BLOCK_HOSTS: [&str; 3] = ["consent.youtube.com", "consent.google.com", "accounts.google.com"];
/// 창 크기(논리 픽셀).
const WINDOW_SIZE: [f32; 2] = [1280.0, 800.0];
/// 상단 상태 줄 높이.
const TOP_BAR_HEIGHT: f32 = 40.0;
/// 요약 줄에 싣는 사유의 최대 글자 수.
const REASON_CHARS: usize = 160;
/// --click 기본 횟수와 간격(ms).
const DEFAULT_CLICK_COUNT: u32 = 1;
const DEFAULT_CLICK_INTERVAL_MS: u64 = 1000;
/// 로드 완료 이벤트가 없어도 클릭을 시작하는 시각. 광고 때문에 로드가 끝나지 않는 페이지를 위한 대비다.
const CLICK_START_FALLBACK: Duration = Duration::from_secs(10);

/// 영상 상태를 읽는 JS. 재생 시작 시각은 페이지 안에서 50ms마다 살펴 한 번 기록한다. __FORCE_PLAY__가 true이고 일시정지면 음소거 후 재생을 시도한다.
const PROBE_JS: &str = r#"(() => {
  const w = window.__pc || (window.__pc = { firstMs: null, timer: null });
  if (!w.timer) {
    w.timer = setInterval(() => {
      const el = document.querySelector('video');
      if (w.firstMs === null && el && el.currentTime > 0) w.firstMs = Math.round(performance.now());
    }, 50);
  }
  const v = document.querySelector('video');
  if (!v) return { ps: w.firstMs };
  if (v.paused && __FORCE_PLAY__) { v.muted = true; v.play().catch(() => {}); }
  const q = v.getVideoPlaybackQuality ? v.getVideoPlaybackQuality() : null;
  let buf = 0;
  for (let i = 0; i < v.buffered.length; i++) {
    if (v.buffered.start(i) <= v.currentTime && v.currentTime <= v.buffered.end(i)) buf = v.buffered.end(i) - v.currentTime;
  }
  return { t: v.currentTime, dur: v.duration, w: v.videoWidth, h: v.videoHeight,
    tf: q ? q.totalVideoFrames : null, df: q ? q.droppedVideoFrames : null, buf: buf, ps: w.firstMs };
})()"#;

/// 자식 프로세스가 돌려주는 결과 항목. 값은 JSON 리터럴 문자열이다.
type Fields = Vec<(&'static str, String)>;

/// 명령줄 옵션
struct Cli {
    urls: Vec<String>,
    proxy: bool,
    split: bool,
    doh: bool,
    /// 프록시의 TLS 레코드 분할. --no-tlsrec로 끈다.
    record: bool,
    seek: bool,
    compare: bool,
    timeout_secs: u64,
    play_secs: f64,
    child: bool,
    result_file: Option<PathBuf>,
    /// --handshake-only 대상 호스트. 있으면 재생 판정 대신 핸드셰이크만 본다.
    handshake_only: Option<String>,
    /// 새 창 요청 처리 방식. --popup-policy로 고르고 기본은 뒤에서 열기(Background)다.
    popup: PopupPolicy,
    /// --click 선택자. 있으면 로드 뒤 이 요소를 클릭한다.
    click: Option<String>,
    click_count: u32,
    click_interval_ms: u64,
    /// --click-until-play. 재생이 시작될 때까지만 클릭한다.
    click_until_play: bool,
    /// --first-click. 클릭을 한 번만 보내고, 그 클릭으로 재생이 시작돼야 통과한다.
    first_click: bool,
}

impl Cli {
    /// 명령줄의 프록시 설정을 모드 하나로 본다.
    fn mode(&self) -> Mode {
        Mode {
            proxy: self.proxy,
            split: self.split,
            record: self.record,
        }
    }
}

fn next_value(it: &mut impl Iterator<Item = String>, name: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("{name} 값이 없다"))
}

fn read_urls_file(path: &str) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("URL 파일을 읽지 못했다 {path}: {e}"))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect())
}

fn parse_args() -> Result<Cli, String> {
    let mut cli = Cli {
        urls: Vec::new(),
        proxy: false,
        split: true,
        doh: true,
        record: true,
        seek: false,
        compare: false,
        timeout_secs: DEFAULT_TIMEOUT_SECS,
        play_secs: PLAY_DEFAULT_SECS,
        child: false,
        result_file: None,
        handshake_only: None,
        popup: PopupPolicy::Background,
        click: None,
        click_count: DEFAULT_CLICK_COUNT,
        click_interval_ms: DEFAULT_CLICK_INTERVAL_MS,
        click_until_play: false,
        first_click: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--proxy" => cli.proxy = true,
            "--popup-policy" => {
                cli.popup = parse_popup_policy(&next_value(&mut it, "--popup-policy")?)?;
            }
            "--click" => cli.click = Some(next_value(&mut it, "--click")?),
            "--click-until-play" => cli.click_until_play = true,
            "--first-click" => cli.first_click = true,
            "--click-count" => {
                let v = next_value(&mut it, "--click-count")?;
                cli.click_count = v
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n >= 1)
                    .ok_or_else(|| format!("잘못된 클릭 횟수: {v}"))?;
            }
            "--click-interval-ms" => {
                let v = next_value(&mut it, "--click-interval-ms")?;
                cli.click_interval_ms = v.parse().map_err(|_| format!("잘못된 클릭 간격(ms): {v}"))?;
            }
            "--no-split" => cli.split = false,
            "--no-doh" => cli.doh = false,
            "--no-tlsrec" => cli.record = false,
            "--seek" => cli.seek = true,
            "--compare" => cli.compare = true,
            "--child" => cli.child = true,
            "--handshake-only" => {
                cli.handshake_only = Some(next_value(&mut it, "--handshake-only")?);
            }
            "--timeout-secs" => {
                let v = next_value(&mut it, "--timeout-secs")?;
                cli.timeout_secs = v.parse().map_err(|_| format!("잘못된 초 값: {v}"))?;
            }
            "--play-secs" => {
                let v = next_value(&mut it, "--play-secs")?;
                cli.play_secs = v
                    .parse::<f64>()
                    .ok()
                    .filter(|x| *x > 0.0)
                    .ok_or_else(|| format!("잘못된 재생 기준 초: {v}"))?;
            }
            "--urls-file" => {
                let path = next_value(&mut it, "--urls-file")?;
                cli.urls.extend(read_urls_file(&path)?);
            }
            "--result-file" => {
                cli.result_file = Some(PathBuf::from(next_value(&mut it, "--result-file")?));
            }
            _ if arg.starts_with("--") => return Err(format!("알 수 없는 인자: {arg}")),
            _ => cli.urls.push(arg),
        }
    }
    if cli.handshake_only.is_some() && !cli.urls.is_empty() {
        return Err("--handshake-only는 URL과 함께 쓸 수 없다".into());
    }
    if cli.urls.is_empty() && cli.handshake_only.is_none() {
        return Err("URL이 필요하다".into());
    }
    if cli.child && (cli.urls.len() != 1 || cli.result_file.is_none()) {
        return Err("자식 모드는 URL 하나와 --result-file이 필요하다".into());
    }
    if cli.click_until_play && cli.click.is_none() {
        return Err("--click-until-play는 --click과 함께 써야 한다".into());
    }
    if cli.first_click && cli.click.is_none() {
        return Err("--first-click은 --click과 함께 써야 한다".into());
    }
    if cli.first_click && cli.click_until_play {
        return Err("--first-click과 --click-until-play는 함께 쓸 수 없다".into());
    }
    if cli.first_click && cli.click_count != DEFAULT_CLICK_COUNT {
        return Err("--first-click은 클릭을 한 번만 보낸다. --click-count와 함께 쓸 수 없다".into());
    }
    Ok(cli)
}

/// JSON 문자열 리터럴을 만든다.
fn jstr(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 문자열 리터럴을 원래 문자열로 되돌린다. 리터럴이 아니면 그대로 돌려준다.
fn unjson(lit: &str) -> String {
    let Some(inner) = lit.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return lit.to_string();
    };
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// 값이 있고 유한하면 소수 셋째 자리 숫자, 아니면 null이다.
fn jnum(v: Option<f64>) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.3}"),
        _ => "null".into(),
    }
}

fn jint(v: Option<u64>) -> String {
    v.map_or_else(|| "null".into(), |x| x.to_string())
}

/// 측정 JSON에서 키의 값 토큰(숫자·true·false·null)을 꺼낸다. 측정 JSON에는 문자열 값이 없다.
fn json_token<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":");
    let rest = json.split(pat.as_str()).nth(1)?;
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

/// URL에서 호스트(포트 포함)만 남긴다. 경로, 쿼리, 사용자 정보는 뺀다. 스킴이 없으면 원문을 그대로 돌려준다.
fn host_of(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if host.is_empty() {
        "(호스트 없음)".to_string()
    } else {
        host.to_string()
    }
}

/// --popup-policy 값을 새 창 정책으로 바꾼다.
fn parse_popup_policy(v: &str) -> Result<PopupPolicy, String> {
    match v {
        "fake" => Ok(PopupPolicy::FakeOpen),
        "block" => Ok(PopupPolicy::Block),
        "same" => Ok(PopupPolicy::SameView),
        "background" => Ok(PopupPolicy::Background),
        _ => Err(format!("잘못된 팝업 정책: {v} (fake, block, same, background 중 하나)")),
    }
}

/// 정책의 명령줄 이름. 자식 프로세스에 넘기고 결과 JSON에도 쓴다.
fn popup_arg(p: PopupPolicy) -> &'static str {
    match p {
        PopupPolicy::FakeOpen => "fake",
        PopupPolicy::Block => "block",
        PopupPolicy::SameView => "same",
        PopupPolicy::Background => "background",
        PopupPolicy::Tab => "tab",
    }
}

/// 선택자 요소를 클릭하는 JS. 요소가 없으면 missing, 선택자가 잘못되면 bad-selector를 돌려준다.
fn click_js(selector: &str) -> String {
    format!(
        "(() => {{ try {{ const el = document.querySelector({}); if (!el) return 'missing'; el.click(); return 'ok'; }} catch (e) {{ return 'bad-selector'; }} }})()",
        jstr(selector)
    )
}

/// --first-click용 클릭 JS. 선택자 요소 가운데에서 맨 위에 보이는 요소를 찾아 누른다. 그 요소가 선택자 요소나 그 자식이 아니면(가림막 등) 누르고 covered:<태그>를 낸다.
fn first_click_js(selector: &str) -> String {
    format!(
        "(() => {{ try {{ const el = document.querySelector({sel}); if (!el) return 'missing'; el.scrollIntoView({{block: 'center', inline: 'center'}}); const r = el.getBoundingClientRect(); const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); if (!top || top === el || el.contains(top)) {{ el.click(); return 'ok'; }} top.click(); return 'covered:' + top.tagName.toLowerCase(); }} catch (e) {{ return 'bad-selector'; }} }})()",
        sel = jstr(selector)
    )
}

/// 영상 상태 JS를 만든다. force_play가 true면 멈춘 최상위 영상을 재생한다. --click-until-play와 --first-click에서는 false로 둔다.
fn probe_js(force_play: bool) -> String {
    PROBE_JS.replace("__FORCE_PLAY__", if force_play { "true" } else { "false" })
}

/// 클릭을 한 번 더 보낼지 정한다. 횟수를 다 썼거나, --click-until-play이고 재생이 이미 시작됐으면 보내지 않는다.
fn more_clicks_allowed(sent: u32, total: u32, started: Option<u32>, until_play: bool) -> bool {
    sent < total && !(until_play && started.is_some())
}

/// 영상 한 번 측정한 값. 빠진 값은 None이다.
#[derive(Default)]
struct Sample {
    /// currentTime(초). 영상이 없으면 None이다.
    t: Option<f64>,
    /// duration(초). 라이브나 미로딩이면 None이다.
    dur: Option<f64>,
    width: Option<u64>,
    height: Option<u64>,
    total: Option<u64>,
    dropped: Option<u64>,
    /// 현재 위치가 속한 버퍼 구간 끝 - currentTime(초).
    buffer: Option<f64>,
    /// 페이지 로드 뒤 currentTime이 0보다 커진 시각(ms).
    first_ms: Option<f64>,
    raw: String,
}

impl Sample {
    fn parse(json: &str) -> Self {
        let num = |key: &str| json_token(json, key).and_then(|s| s.parse::<f64>().ok());
        Self {
            t: num("t"),
            dur: num("dur"),
            width: num("w").map(|x| x as u64),
            height: num("h").map(|x| x as u64),
            total: num("tf").map(|x| x as u64),
            dropped: num("df").map(|x| x as u64),
            buffer: num("buf"),
            first_ms: num("ps"),
            raw: json.to_string(),
        }
    }
}

/// 재생 확인이 지금 어느 단계인지
#[derive(Clone, Copy)]
enum Phase {
    /// 재생 확인 중. 처음 본 currentTime을 기준으로 play_secs만큼 늘어야 한다.
    Play,
    /// 탐색 확인 중. base는 목표 근처에 도착한 뒤 처음 본 currentTime이다.
    Seek {
        target: f64,
        base: Option<f64>,
        since: Instant,
    },
}

/// 판정 한 단계(재생 또는 탐색)의 결과
#[derive(Clone)]
struct Step {
    ok: bool,
    detail: String,
}

/// 자식 프로세스가 끝나며 남기는 결과
struct Outcome {
    ok: bool,
    fields: Fields,
}

/// --click 설정. 선택자 요소를 total번 interval 간격으로 클릭한다. until_play면 재생이 시작되는 순간 멈춘다.
/// first_click이면 total은 1이고, 클릭은 맨 위 요소에 보내며 그 클릭으로 재생이 시작돼야 통과한다.
struct ClickPlan {
    selector: String,
    total: u32,
    interval: Duration,
    until_play: bool,
    first_click: bool,
}

/// 판정 한 번을 담당하는 앱. 웹뷰, 측정 결과 채널, 판정 상태를 든다.
struct Check {
    view: BrowserView,
    proxy_logs: Option<Receiver<String>>,
    probe_tx: Sender<String>,
    probe_rx: Receiver<String>,
    outcome: Arc<Mutex<Option<Outcome>>>,
    timeout: Duration,
    play_secs: f64,
    seek_on: bool,
    started: Instant,
    last_probe: Option<Instant>,
    base_t: Option<f64>,
    play_start: Option<f64>,
    seek_target: Option<f64>,
    phase: Phase,
    play: Option<Step>,
    last: Sample,
    url: String,
    title: String,
    blocked: bool,
    done: bool,
    /// 클릭 스크립트 결과 채널. 결과 문자열(ok, missing, bad-selector)이 들어온다.
    click_tx: Sender<String>,
    click_rx: Receiver<String>,
    click: Option<ClickPlan>,
    /// 페이지 로드 완료 이벤트를 받았는지. 클릭은 로드 뒤에 시작한다.
    load_done: bool,
    clicks_sent: u32,
    clicks_ok: u32,
    last_click: Option<Instant>,
    /// 첫 클릭 직전의 최상위 주소. 이 주소와 달라지면 NAV_CHANGED다.
    nav_base: Option<String>,
    nav_changed: bool,
    /// 프레임별 최신 영상 상태. 키는 프레임 주소다.
    frames: BTreeMap<String, VideoStatus>,
    /// 프레임별로 처음 본 재생 위치. 여기서 play_secs만큼 늘면 재생 성공이다.
    frame_base: BTreeMap<String, f64>,
    /// 영상이 있는 프레임의 호스트(경로·쿼리 제외).
    frame_hosts: BTreeSet<String>,
    popup_name: &'static str,
    /// 차단된 새 창 요청 수.
    blocked_count: u32,
    /// 숨긴 팝업(뒤에서 로드 중인 웹뷰)의 최댓값.
    hidden_max: usize,
    /// 영상 상태 JS. 재생 확인 방식(최상위 재생 시도 여부)에 따라 만든다.
    probe_js: String,
    /// --click-until-play에서 재생 시작을 본 시점까지 보낸 클릭 수. None이면 아직 시작 전이다.
    started_clicks: Option<u32>,
}

impl Check {
    /// 측정 스크립트를 실행한다. 결과는 채널로 돌아온다.
    fn probe(&self) {
        let tx = self.probe_tx.clone();
        if let Err(e) = self.view.eval_with_callback(&self.probe_js, move |json| {
            let _ = tx.send(json);
        }) {
            println!("[측정] 스크립트 실행 실패: {e}");
        }
    }

    /// 측정 결과 한 개를 출력하고 재생 또는 탐색 기준을 확인한다.
    fn on_sample(&mut self, ctx: &egui::Context, json: String) {
        println!("[측정 {:>3}초] {json}", self.started.elapsed().as_secs());
        let sample = Sample::parse(&json);
        if self.play_start.is_none() {
            self.play_start = sample.first_ms.map(|ms| ms / 1000.0);
        }
        let t = sample.t;
        self.last = sample;
        let Some(t) = t else { return };
        match self.phase {
            Phase::Play => {
                let base = *self.base_t.get_or_insert(t);
                if t - base >= self.play_secs {
                    self.play_passed(ctx, format!("PLAY_OK t={t:.2}"));
                }
            }
            Phase::Seek {
                target,
                base: None,
                since,
            } => {
                if t >= target - SEEK_LAND_SLACK {
                    println!("[탐색] 목표 {target:.2}초 근처에 도착했다 t={t:.2}");
                    self.phase = Phase::Seek {
                        target,
                        base: Some(t),
                        since,
                    };
                }
            }
            Phase::Seek {
                base: Some(base), ..
            } => {
                if t - base >= SEEK_PLAY_SECS {
                    let detail = format!("SEEK_OK t={t:.2}");
                    self.finish(ctx, Some(Step { ok: true, detail }));
                }
            }
        }
    }

    /// 재생 확인을 통과했다. detail은 근거(최상위 t 또는 프레임 호스트)다. 탐색 옵션이 없으면 끝내고, 있으면 길이의 절반으로 옮긴다.
    fn play_passed(&mut self, ctx: &egui::Context, detail: String) {
        if let Some(reason) = self.first_click_violation() {
            self.play = Some(Step { ok: false, detail: reason });
            self.finish(ctx, None);
            return;
        }
        self.play = Some(Step { ok: true, detail });
        if !self.seek_on {
            self.finish(ctx, None);
            return;
        }
        let Some(dur) = self.last.dur.filter(|d| *d > 0.0) else {
            let detail = "SEEK_FAIL 길이를 알 수 없다(라이브 또는 미로딩)".to_string();
            self.finish(ctx, Some(Step { ok: false, detail }));
            return;
        };
        let target = dur * 0.5;
        println!("[탐색] {target:.2}초로 이동한다(길이 {dur:.2}초)");
        let js = format!(
            "(() => {{ const v = document.querySelector('video'); if (v) v.currentTime = {target:.3}; }})()"
        );
        if let Err(e) = self.view.eval_with_callback(&js, |_: String| {}) {
            let detail = format!("SEEK_FAIL 이동 명령 실패: {e}");
            self.finish(ctx, Some(Step { ok: false, detail }));
            return;
        }
        self.seek_target = Some(target);
        self.phase = Phase::Seek {
            target,
            base: None,
            since: Instant::now(),
        };
    }

    /// 제한 시간을 넘었는지 본다. 재생 확인은 시작부터, 탐색 확인은 이동부터 센다.
    fn check_timeout(&mut self, ctx: &egui::Context) {
        match self.phase {
            Phase::Play if self.started.elapsed() >= self.timeout => {
                let detail = format!(
                    "PLAY_FAIL 시간 초과 {}초 · 마지막 측정 {}",
                    self.timeout.as_secs(),
                    self.last.raw
                );
                self.play = Some(Step { ok: false, detail });
                self.finish(ctx, None);
            }
            Phase::Seek {
                target,
                base,
                since,
            } if since.elapsed() >= self.timeout => {
                let detail = match base {
                    None => format!(
                        "SEEK_FAIL 목표 {target:.1}초에 도착하지 않았다 · 마지막 t={}",
                        fmt_num(self.last.t)
                    ),
                    Some(_) => format!(
                        "SEEK_FAIL 도착 뒤 {SEEK_PLAY_SECS:.0}초 동안 재생되지 않았다 · 마지막 t={}",
                        fmt_num(self.last.t)
                    ),
                };
                self.finish(ctx, Some(Step { ok: false, detail }));
            }
            _ => {}
        }
    }

    /// 차단된 새 창 요청을 센다.
    fn on_popups(&mut self) {
        for url in self.view.poll_blocked_popups() {
            self.blocked_count += 1;
            println!("[팝업] 차단 {} (합계 {})", host_of(&url), self.blocked_count);
        }
    }

    /// 모든 프레임의 영상 보고를 받아 프레임별 최신 상태를 갱신한다. 영상 프레임 호스트는 처음 볼 때 한 번 알린다.
    fn on_frames(&mut self, ctx: &egui::Context) {
        for status in self.view.poll_video_status() {
            let host = host_of(&status.frame_url);
            if self.frame_hosts.insert(host.clone()) {
                println!("[프레임] 영상 호스트 {host} · 재생 위치 {:.2}초", status.current_time);
            }
            self.frames.insert(status.frame_url.clone(), status);
        }
        if !self.done && matches!(self.phase, Phase::Play) {
            self.check_frames(ctx);
        }
    }

    /// 프레임마다 처음 본 재생 위치에서 play_secs만큼 늘었는지 본다. 하나라도 늘면 재생 성공이다.
    fn check_frames(&mut self, ctx: &egui::Context) {
        let mut hit: Option<(String, f64)> = None;
        for (url, status) in &self.frames {
            let base = *self.frame_base.entry(url.clone()).or_insert(status.current_time);
            if hit.is_none() && status.current_time - base >= self.play_secs {
                hit = Some((host_of(url), status.current_time));
            }
        }
        if let Some((host, t)) = hit {
            self.play_passed(ctx, format!("PLAY_OK 프레임 {host} t={t:.2}"));
        }
    }

    /// --click이 있으면 로드가 끝난 뒤(또는 대비 시각 뒤) 선택자 요소를 간격을 두고 클릭한다.
    fn drive_clicks(&mut self) {
        let Some(plan) = self.click.as_ref() else {
            return;
        };
        if !more_clicks_allowed(self.clicks_sent, plan.total, self.started_clicks, plan.until_play || plan.first_click) {
            return;
        }
        if !self.load_done && self.started.elapsed() < CLICK_START_FALLBACK {
            return;
        }
        if self.last_click.map_or(false, |t| t.elapsed() < plan.interval) {
            return;
        }
        let js = if plan.first_click {
            first_click_js(&plan.selector)
        } else {
            click_js(&plan.selector)
        };
        let total = plan.total;
        if self.clicks_sent == 0 {
            self.nav_base = Some(self.url.clone());
        }
        self.clicks_sent += 1;
        self.last_click = Some(Instant::now());
        println!("[클릭] {}/{total} 시도", self.clicks_sent);
        let tx = self.click_tx.clone();
        if let Err(e) = self.view.eval_with_callback(&js, move |json| {
            let _ = tx.send(json);
        }) {
            println!("[클릭] 스크립트 실행 실패: {e}");
        }
    }

    /// 클릭 스크립트의 결과를 센다. ok는 요소를 찾아 클릭했다는 뜻이다.
    fn on_click_results(&mut self) {
        while let Ok(json) = self.click_rx.try_recv() {
            let res = unjson(&json);
            if res == "ok" {
                self.clicks_ok += 1;
            }
            println!("[클릭] 결과 {res}");
        }
    }

    /// 재생이 시작되면 클릭을 멈추는 모드인지(--click-until-play 또는 --first-click)
    fn stops_on_play(&self) -> bool {
        self.click.as_ref().map_or(false, |p| p.until_play || p.first_click)
    }

    /// --first-click에서 재생이 첫 클릭 뒤에 시작됐는지 본다. 클릭 전에 이미 재생 중이었으면 사유를 돌려준다.
    fn first_click_violation(&mut self) -> Option<String> {
        if !self.click.as_ref().map_or(false, |p| p.first_click) {
            return None;
        }
        self.check_started();
        let started = *self.started_clicks.get_or_insert(self.clicks_sent);
        (started == 0).then(|| "PLAY_FAIL 첫 클릭 전에 이미 재생 중이었다".to_string())
    }

    /// --click-until-play와 --first-click에서 재생 시작을 본다. 최상위 재생 위치가 0보다 커졌거나 어떤 프레임의 영상이 재생 중이면, 그때까지 보낸 클릭 수를 기록한다.
    fn check_started(&mut self) {
        if !self.stops_on_play() || self.started_clicks.is_some() {
            return;
        }
        if self.play_start.is_some() || self.frames.values().any(|s| !s.paused) {
            self.started_clicks = Some(self.clicks_sent);
            println!("[클릭] 재생 시작을 감지했다. 클릭 {}회 뒤", self.clicks_sent);
        }
    }

    /// 뒤에서 로드 중인 팝업 수를 보고 최댓값을 갱신한다. 늘어날 때만 알린다.
    fn on_hidden(&mut self) {
        let hidden = self.view.hidden_popup_count();
        if hidden > self.hidden_max {
            self.hidden_max = hidden;
            println!("[숨김] 뒤에서 열린 팝업 최대 {hidden}개");
        }
    }

    /// 클릭 전 최상위 주소와 지금 주소가 다르면 한 번 알린다.
    fn check_nav(&mut self) {
        if self.nav_changed {
            return;
        }
        if let Some(base) = &self.nav_base {
            if *base != self.url {
                println!("NAV_CHANGED {base} -> {}", self.url);
                self.nav_changed = true;
            }
        }
    }

    /// 주소 변경을 기록하고, 동의·로그인 화면이면 한 번 알린다.
    fn on_url(&mut self, url: String) {
        if !self.blocked {
            if let Some(host) = BLOCK_HOSTS.iter().copied().find(|h| url.contains(*h)) {
                self.blocked = true;
                println!("[차단] {host} 화면으로 이동해 재생이 막혔다: {url}");
            }
        }
        self.url = url;
    }

    /// 판정을 확정한다. 결과 항목을 공유 칸에 넣고 창을 닫는다.
    fn finish(&mut self, ctx: &egui::Context, seek: Option<Step>) {
        if self.done {
            return;
        }
        self.done = true;
        let play = self.play.clone().unwrap_or_else(|| Step {
            ok: false,
            detail: "PLAY_FAIL 판정 없이 끝났다".into(),
        });
        let ok = play.ok && seek.as_ref().map_or(true, |s| s.ok);
        let reason = if !play.ok {
            play.detail.clone()
        } else {
            seek.as_ref()
                .filter(|s| !s.ok)
                .map(|s| s.detail.clone())
                .unwrap_or_default()
        };
        if self.stops_on_play() {
            match self.started_clicks {
                Some(n) => println!("PLAY_AFTER_CLICKS={n}"),
                None => println!("PLAY_AFTER_CLICKS=none"),
            }
        }
        println!("[판정] 마지막 주소: {}", self.url);
        println!("{}", play.detail);
        if let Some(s) = &seek {
            println!("{}", s.detail);
        }
        let seek_lit = match &seek {
            Some(s) if s.ok => jstr("SEEK_OK"),
            Some(_) => jstr("SEEK_FAIL"),
            None => "null".into(),
        };
        let frame_hosts = if self.frame_hosts.is_empty() {
            "null".to_string()
        } else {
            let list: Vec<&str> = self.frame_hosts.iter().map(String::as_str).collect();
            jstr(&list.join(", "))
        };
        let click_on = self.click.is_some();
        let clicks_sent = if click_on { self.clicks_sent.to_string() } else { "null".into() };
        let clicks_ok = if click_on { self.clicks_ok.to_string() } else { "null".into() };
        let fields: Fields = vec![
            ("verdict", jstr(if play.ok { "PLAY_OK" } else { "PLAY_FAIL" })),
            ("seek", seek_lit),
            ("reason", jstr(&reason)),
            ("play_start", jnum(self.play_start)),
            ("seek_target", jnum(self.seek_target)),
            ("current_time", jnum(self.last.t)),
            ("duration", jnum(self.last.dur)),
            ("width", jint(self.last.width)),
            ("height", jint(self.last.height)),
            ("total_frames", jint(self.last.total)),
            ("dropped_frames", jint(self.last.dropped)),
            ("buffer_headroom", jnum(self.last.buffer)),
            ("elapsed_secs", jnum(Some(self.started.elapsed().as_secs_f64()))),
            ("title", jstr(&self.title)),
            ("final_url", jstr(&self.url)),
            ("blocked", self.blocked.to_string()),
            ("video_frame_hosts", frame_hosts),
            ("popup_policy", jstr(self.popup_name)),
            ("blocked_popups", self.blocked_count.to_string()),
            ("clicks_sent", clicks_sent),
            ("clicks_ok", clicks_ok),
            ("nav_changed", self.nav_changed.to_string()),
            ("hidden_popup_count_max", self.hidden_max.to_string()),
            ("play_after_clicks", jint(self.started_clicks.map(u64::from))),
        ];
        if let Ok(mut slot) = self.outcome.lock() {
            *slot = Some(Outcome { ok, fields });
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

impl eframe::App for Check {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(logs) = &self.proxy_logs {
            for line in logs.try_iter() {
                println!("[proxy] {line}");
            }
        }

        for event in self.view.poll_events() {
            match event {
                WebEvent::UrlChanged(url) => self.on_url(url),
                WebEvent::TitleChanged(title) => self.title = title,
                WebEvent::LoadStarted => {}
                WebEvent::LoadFinished => self.load_done = true,
            }
        }

        while let Ok(json) = self.probe_rx.try_recv() {
            self.on_sample(ctx, json);
        }
        self.on_popups();
        self.on_frames(ctx);
        self.on_hidden();
        self.check_started();
        self.on_click_results();
        self.check_nav();

        if !self.done {
            self.check_timeout(ctx);
            self.drive_clicks();
            if !self.done && self.last_probe.map_or(true, |t| t.elapsed() >= PROBE_EVERY) {
                self.last_probe = Some(Instant::now());
                self.probe();
            }
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        let phase = match self.phase {
            Phase::Play => "재생",
            Phase::Seek { .. } => "탐색",
        };
        egui::TopBottomPanel::top("status")
            .exact_height(TOP_BAR_HEIGHT)
            .show(ctx, |ui| {
                let state: String = self.last.raw.chars().take(160).collect();
                ui.label(format!(
                    "{phase} 판정 {}초/{}초  |  {}  |  {}  |  {}",
                    self.started.elapsed().as_secs(),
                    self.timeout.as_secs(),
                    self.title,
                    self.url,
                    state
                ));
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show(ctx, |ui| {
                // 매 프레임 웹뷰를 이 패널 영역에 맞춘다.
                if let Err(e) = self.view.set_rect(ui.max_rect(), ctx.pixels_per_point()) {
                    eprintln!("웹뷰 위치 설정 실패: {e}");
                }
            });
    }
}

fn on_off(on: bool) -> &'static str {
    if on {
        "켬"
    } else {
        "끔"
    }
}

fn fmt_num(v: Option<f64>) -> String {
    v.map_or_else(|| "-".to_string(), |x| format!("{x:.2}"))
}

/// 프록시 설정 조합 하나. proxy는 프록시 경유 여부, split은 SNI 분할, record는 TLS 레코드 분할이다.
#[derive(Clone, Copy)]
struct Mode {
    proxy: bool,
    split: bool,
    record: bool,
}

/// --compare와 --handshake-only가 함께 쓰는 설정 조합 네 개.
fn compare_modes() -> [Mode; 4] {
    [
        Mode { proxy: true, split: true, record: true },
        Mode { proxy: true, split: true, record: false },
        Mode { proxy: true, split: false, record: true },
        Mode { proxy: false, split: false, record: true },
    ]
}

/// 모드 식별자(RESULT_JSON의 mode 값). 프록시 없음은 direct다.
fn mode_id(m: Mode) -> &'static str {
    match (m.proxy, m.split, m.record) {
        (false, _, _) => "direct",
        (true, true, true) => "proxy-split",
        (true, true, false) => "proxy-split-norec",
        (true, false, true) => "proxy-nosplit",
        (true, false, false) => "proxy-nosplit-norec",
    }
}

fn mode_label(m: Mode, doh: bool) -> String {
    if !m.proxy {
        return "프록시 없음".to_string();
    }
    let base = format!(
        "프록시 분할 {} · 레코드 분할 {}",
        on_off(m.split),
        on_off(m.record)
    );
    if !doh {
        format!("{base} · DoH 끔")
    } else {
        base
    }
}

/// 오류로 판정하지 못했을 때의 결과 항목
fn error_fields(reason: String) -> (bool, Fields) {
    (
        false,
        vec![("verdict", jstr("ERROR")), ("reason", jstr(&reason))],
    )
}

/// 자식 프로세스 한 번을 실행하고 결과 항목을 돌려준다.
fn child_session(cli: &Cli) -> (bool, Fields) {
    let url = cli.urls[0].clone();
    let (proxy_port, proxy_logs) = if cli.proxy {
        let settings = Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(cli.split),
            use_doh: AtomicBool::new(cli.doh),
            tls_record_split: AtomicBool::new(cli.record),
            block_ads: AtomicBool::new(false),
            vpn_mode: std::sync::atomic::AtomicBool::new(false),
            vpn: std::sync::Mutex::new(None),
            routes: std::sync::Arc::new(site_route::RouteTable::new(site_route::VpnScope::Auto)),
        });
        let (log_tx, log_rx) = channel::<String>();
        match proxy::start(0, tls::build_config(), settings, log_tx) {
            Ok((port, _handle)) => (Some(port), Some(log_rx)),
            Err(e) => return error_fields(format!("프록시 시작 실패: {e}")),
        }
    } else {
        (None, None)
    };
    println!(
        "[설정] 주소 {url} · 모드 {} · 재생 기준 {}초 · 탐색 {} · 제한 {}초",
        mode_label(cli.mode(), cli.doh),
        cli.play_secs,
        on_off(cli.seek),
        cli.timeout_secs
    );

    let outcome: Arc<Mutex<Option<Outcome>>> = Arc::new(Mutex::new(None));
    let slot = outcome.clone();
    let timeout = Duration::from_secs(cli.timeout_secs);
    let play_secs = cli.play_secs;
    let seek_on = cli.seek;
    let popup = cli.popup;
    let probe = probe_js(!(cli.click_until_play || cli.first_click));
    let click = cli.click.clone().map(|selector| ClickPlan {
        selector,
        total: if cli.first_click { 1 } else { cli.click_count },
        interval: Duration::from_millis(cli.click_interval_ms),
        until_play: cli.click_until_play,
        first_click: cli.first_click,
    });
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(WINDOW_SIZE)
            .with_title("play_check"),
        ..Default::default()
    };

    let run = eframe::run_native(
        "play-check",
        options,
        Box::new(move |cc| {
            let (probe_tx, probe_rx) = channel::<String>();
            let (click_tx, click_rx) = channel::<String>();
            // 처음 위치는 임시값이다. 첫 프레임의 set_rect가 패널 영역에 맞춘다.
            let placeholder = egui::Rect::from_min_size(
                egui::pos2(0.0, TOP_BAR_HEIGHT),
                egui::vec2(WINDOW_SIZE[0], WINDOW_SIZE[1] - TOP_BAR_HEIGHT),
            );
            let view = BrowserView::new(
                cc,
                &url,
                proxy_port,
                placeholder,
                cc.egui_ctx.pixels_per_point(),
            )?;
            view.set_popup_policy(popup);
            view.set_repaint_context(cc.egui_ctx.clone());
            Ok(Box::new(Check {
                view,
                proxy_logs,
                probe_tx,
                probe_rx,
                outcome: slot,
                timeout,
                play_secs,
                seek_on,
                started: Instant::now(),
                last_probe: None,
                base_t: None,
                play_start: None,
                seek_target: None,
                phase: Phase::Play,
                play: None,
                last: Sample {
                    raw: "측정값 없음".into(),
                    ..Default::default()
                },
                url: url.clone(),
                title: String::new(),
                blocked: false,
                done: false,
                click_tx,
                click_rx,
                click,
                load_done: false,
                clicks_sent: 0,
                clicks_ok: 0,
                last_click: None,
                nav_base: None,
                nav_changed: false,
                frames: BTreeMap::new(),
                frame_base: BTreeMap::new(),
                frame_hosts: BTreeSet::new(),
                popup_name: popup_arg(popup),
                blocked_count: 0,
                hidden_max: 0,
                probe_js: probe,
                started_clicks: None,
            }))
        }),
    );

    match run {
        Err(e) => error_fields(format!("창 실행 실패: {e}")),
        Ok(()) => match outcome.lock().ok().and_then(|mut slot| slot.take()) {
            Some(o) => (o.ok, o.fields),
            None => (
                false,
                vec![
                    ("verdict", jstr("PLAY_FAIL")),
                    ("reason", jstr("판정 전에 창이 닫혔다")),
                ],
            ),
        },
    }
}

/// 자식 모드. 결과를 --result-file에 `키<TAB>JSON값` 줄로 쓰고 종료 코드로 판정을 알린다.
fn run_child(cli: &Cli) -> ! {
    let (ok, fields) = child_session(cli);
    let Some(path) = cli.result_file.as_ref() else {
        eprintln!("자식 모드에는 --result-file이 필요하다");
        process::exit(1);
    };
    let text: String = fields.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect();
    if let Err(e) = fs::write(path, text) {
        eprintln!("결과 파일 쓰기 실패 {}: {e}", path.display());
        process::exit(1);
    }
    process::exit(if ok { 0 } else { 1 });
}

/// 자식 프로세스 한 번의 결과. rec는 키와 JSON 값 문자열 쌍이다.
struct Run {
    url: String,
    mode: Mode,
    code: i32,
    rec: Vec<(String, String)>,
}

fn parse_record(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// 키의 JSON 값 문자열. 없으면 "null"이다.
fn get<'a>(rec: &'a [(String, String)], key: &str) -> &'a str {
    rec.iter()
        .find(|(k, _)| k == key)
        .map_or("null", |(_, v)| v.as_str())
}

fn get_num(rec: &[(String, String)], key: &str) -> Option<f64> {
    get(rec, key).parse().ok()
}

/// 문자열 값을 풀어 쓴다. 없거나 null이면 "-"다.
fn text_or_dash(rec: &[(String, String)], key: &str) -> String {
    match get(rec, key) {
        "null" => "-".into(),
        lit => unjson(lit),
    }
}

fn res_cell(rec: &[(String, String)]) -> String {
    match (get_num(rec, "width"), get_num(rec, "height")) {
        (Some(w), Some(h)) => format!("{w:.0}x{h:.0}"),
        _ => "-".into(),
    }
}

fn drop_cell(rec: &[(String, String)]) -> String {
    match (get_num(rec, "dropped_frames"), get_num(rec, "total_frames")) {
        (Some(d), Some(t)) => format!("{d:.0}/{t:.0}"),
        _ => "-".into(),
    }
}

fn summary_line(run: &Run, doh: bool) -> String {
    let r = &run.rec;
    let mut parts = vec![
        format!("[요약] {}", run.url),
        mode_label(run.mode, doh),
        text_or_dash(r, "verdict"),
    ];
    let seek = text_or_dash(r, "seek");
    if seek != "-" {
        parts.push(seek);
    }
    parts.push(format!("재생 시작 {}초", fmt_num(get_num(r, "play_start"))));
    parts.push(format!("해상도 {}", res_cell(r)));
    parts.push(format!("버퍼 여유 {}초", fmt_num(get_num(r, "buffer_headroom"))));
    parts.push(format!("드롭 {}", drop_cell(r)));
    let hosts = text_or_dash(r, "video_frame_hosts");
    if hosts != "-" {
        parts.push(format!("영상 프레임 {hosts}"));
    }
    parts.push(format!(
        "팝업 {} 차단 {}",
        text_or_dash(r, "popup_policy"),
        text_or_dash(r, "blocked_popups")
    ));
    parts.push(format!("숨김 팝업 최대 {}", text_or_dash(r, "hidden_popup_count_max")));
    let after = text_or_dash(r, "play_after_clicks");
    if after != "-" {
        parts.push(format!("클릭 {after}회 뒤 재생"));
    }
    if run.code != 0 {
        let reason: String = text_or_dash(r, "reason").chars().take(REASON_CHARS).collect();
        parts.push(format!("사유 {reason}"));
    }
    parts.join(" | ")
}

fn print_table(url: &str, runs: &[Run], doh: bool) {
    println!();
    println!("[비교] {url}");
    println!("| 모드 | 재생 시작(초) | 판정 | 탐색 | 해상도 | 드롭/전체 프레임 | 버퍼 여유(초) |");
    println!("|---|---|---|---|---|---|---|");
    for run in runs {
        let r = &run.rec;
        println!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            mode_label(run.mode, doh),
            fmt_num(get_num(r, "play_start")),
            text_or_dash(r, "verdict"),
            text_or_dash(r, "seek"),
            res_cell(r),
            drop_cell(r),
            fmt_num(get_num(r, "buffer_headroom")),
        );
    }
}

/// 모든 실행 결과를 한 줄 JSON으로 만든다.
fn result_json(groups: &[(String, Vec<Run>)]) -> String {
    let runs: Vec<String> = groups
        .iter()
        .flat_map(|(_, runs)| runs.iter())
        .map(|run| {
            let mut pairs = vec![
                format!("\"url\":{}", jstr(&run.url)),
                format!("\"mode\":{}", jstr(mode_id(run.mode))),
                format!("\"exit\":{}", run.code),
            ];
            pairs.extend(run.rec.iter().map(|(k, v)| format!("\"{k}\":{v}")));
            format!("{{{}}}", pairs.join(","))
        })
        .collect();
    format!("{{\"runs\":[{}]}}", runs.join(","))
}

/// 자식 프로세스를 한 번 실행하고 결과 파일을 읽는다.
fn run_child_process(
    exe: &Path,
    work: &Path,
    cli: &Cli,
    url: &str,
    mode: Mode,
    seq: u32,
) -> Run {
    let file = work.join(format!("play_check_{}_{seq}.kv", process::id()));
    let mut cmd = Command::new(exe);
    cmd.current_dir(work)
        .arg("--child")
        .arg("--result-file")
        .arg(&file)
        .arg("--timeout-secs")
        .arg(cli.timeout_secs.to_string())
        .arg("--play-secs")
        .arg(cli.play_secs.to_string());
    if mode.proxy {
        cmd.arg("--proxy");
        if !mode.split {
            cmd.arg("--no-split");
        }
        if !mode.record {
            cmd.arg("--no-tlsrec");
        }
        if !cli.doh {
            cmd.arg("--no-doh");
        }
    }
    if cli.seek {
        cmd.arg("--seek");
    }
    cmd.arg("--popup-policy").arg(popup_arg(cli.popup));
    if let Some(selector) = &cli.click {
        cmd.arg("--click")
            .arg(selector)
            .arg("--click-count")
            .arg(cli.click_count.to_string())
            .arg("--click-interval-ms")
            .arg(cli.click_interval_ms.to_string());
        if cli.click_until_play {
            cmd.arg("--click-until-play");
        }
        if cli.first_click {
            cmd.arg("--first-click");
        }
    }
    cmd.arg(url);

    let code = match cmd.status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            eprintln!("자식 프로세스 실행 실패: {e}");
            1
        }
    };
    let rec = match fs::read_to_string(&file) {
        Ok(text) => parse_record(&text),
        Err(_) => vec![
            ("verdict".to_string(), jstr("CRASH")),
            (
                "reason".to_string(),
                jstr(&format!("결과 파일 없음(종료 코드 {code})")),
            ),
        ],
    };
    let _ = fs::remove_file(&file);
    Run {
        url: url.to_string(),
        mode,
        code,
        rec,
    }
}

/// 부모 모드. URL과 모드마다 자식 프로세스를 차례로 띄우고 요약·표·RESULT_JSON을 출력한다.
fn run_parent(cli: &Cli) -> ! {
    let modes: Vec<Mode> = if cli.compare {
        compare_modes().to_vec()
    } else {
        vec![cli.mode()]
    };
    if !cli.compare && !cli.proxy && (!cli.split || !cli.doh || !cli.record) {
        eprintln!("[설정] --no-split, --no-doh, --no-tlsrec는 --proxy와 함께 써야 효과가 있다");
    }
    println!(
        "[설정] 주소 {}개 · 비교 {} · 재생 기준 {}초 · 탐색 {} · 제한 {}초",
        cli.urls.len(),
        on_off(cli.compare),
        cli.play_secs,
        on_off(cli.seek),
        cli.timeout_secs
    );

    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("실행 파일 경로를 찾지 못했다: {e}");
            process::exit(1);
        }
    };
    let work = std::env::temp_dir();
    let mut groups: Vec<(String, Vec<Run>)> = Vec::new();
    let mut seq = 0;
    for url in &cli.urls {
        let mut runs = Vec::new();
        for &mode in &modes {
            seq += 1;
            let run = run_child_process(&exe, &work, cli, url, mode, seq);
            println!("{}", summary_line(&run, cli.doh));
            runs.push(run);
        }
        groups.push((url.clone(), runs));
    }
    if cli.compare {
        for (url, runs) in &groups {
            print_table(url, runs, cli.doh);
        }
    }
    println!("RESULT_JSON {}", result_json(&groups));
    let all_ok = groups
        .iter()
        .flat_map(|(_, runs)| runs.iter())
        .all(|run| run.code == 0);
    process::exit(if all_ok { 0 } else { 1 });
}

/// 핸드셰이크 한 단계의 제한 시간(초). 프록시가 CONNECT 응답과 업스트림 연결을 기다리는 시간을 함께 본다.
const HANDSHAKE_TIMEOUT_SECS: u64 = 30;
/// CONNECT 응답 헤더의 최대 길이(바이트).
const MAX_HEAD_BYTES: usize = 8192;

fn set_timeouts(sock: &TcpStream) {
    let limit = Some(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS));
    let _ = sock.set_read_timeout(limit);
    let _ = sock.set_write_timeout(limit);
}

/// CONNECT 응답의 헤더 끝(\r\n\r\n)까지 한 바이트씩 읽는다. 뒤따르는 TLS 바이트를 먹지 않으려고 버퍼링하지 않는다.
fn read_head(sock: &mut TcpStream) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() >= MAX_HEAD_BYTES {
            return Err("CONNECT 응답 헤더가 너무 길다".into());
        }
        let n = sock
            .read(&mut byte)
            .map_err(|e| format!("CONNECT 응답 읽기 실패: {e}"))?;
        if n == 0 {
            return Err("CONNECT 응답 전에 연결이 닫혔다".into());
        }
        buf.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// rustls로 핸드셰이크를 끝까지 한다. 성공이면 협상된 TLS 버전을 돌려준다. 본문은 주고받지 않는다.
fn handshake<T: Read + Write>(host: &str, cfg: &Arc<ClientConfig>, io: &mut T) -> Result<String, String> {
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("호스트 이름 오류: {e}"))?;
    let mut conn = ClientConnection::new(cfg.clone(), name).map_err(|e| format!("TLS 준비 실패: {e}"))?;
    conn.complete_io(io).map_err(|e| format!("TLS 핸드셰이크 실패: {e}"))?;
    Ok(conn
        .protocol_version()
        .map_or_else(|| "버전 미상".to_string(), |v| format!("{v:?}")))
}

/// 프록시에 CONNECT해 200을 받은 뒤 터널 위에서 핸드셰이크한다. ClientHello는 한 번에 보내고, 나누는 일은 프록시가 한다.
fn handshake_via_proxy(host: &str, port: u16, cfg: &Arc<ClientConfig>) -> Result<String, String> {
    let mut sock =
        TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("프록시 연결 실패: {e}"))?;
    set_timeouts(&sock);
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    sock.write_all(req.as_bytes())
        .map_err(|e| format!("CONNECT 전송 실패: {e}"))?;
    let head = read_head(&mut sock)?;
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("CONNECT 실패: {status}"));
    }
    handshake(host, cfg, &mut sock)
}

/// 프록시 없이 직접 연결해 핸드셰이크한다. ClientHello를 나누지 않는다.
fn handshake_direct(host: &str, cfg: &Arc<ClientConfig>) -> Result<String, String> {
    let mut sock = TcpStream::connect((host, 443)).map_err(|e| format!("연결 실패: {e}"))?;
    set_timeouts(&sock);
    handshake(host, cfg, &mut sock)
}

/// 핸드셰이크 전용 모드. 웹뷰 없이 프로세스 안의 프록시를 띄우고, 설정 조합마다 OK 또는 FAIL을 낸다. 페이지 본문은 읽지 않는다.
fn run_handshake(host: &str, cli: &Cli) -> ! {
    let cfg = tls::build_config();
    let settings = Arc::new(ProxyConfig {
        split_sni: AtomicBool::new(true),
        use_doh: AtomicBool::new(cli.doh),
        tls_record_split: AtomicBool::new(true),
        block_ads: AtomicBool::new(false),
        vpn_mode: std::sync::atomic::AtomicBool::new(false),
        vpn: std::sync::Mutex::new(None),
        routes: std::sync::Arc::new(site_route::RouteTable::new(site_route::VpnScope::Auto)),
    });
    let (log_tx, log_rx) = channel::<String>();
    let port = match proxy::start(0, cfg.clone(), settings.clone(), log_tx) {
        Ok((port, _handle)) => port,
        Err(e) => {
            eprintln!("프록시 시작 실패: {e}");
            process::exit(1);
        }
    };
    println!(
        "[설정] 핸드셰이크 전용 · 호스트 {host} · 프록시 127.0.0.1:{port} · DoH {} · 본문 읽지 않음",
        on_off(cli.doh)
    );

    let mut all_ok = true;
    for mode in compare_modes() {
        settings.split_sni.store(mode.split, Ordering::Relaxed);
        settings.tls_record_split.store(mode.record, Ordering::Relaxed);
        let started = Instant::now();
        let result = if mode.proxy {
            handshake_via_proxy(host, port, &cfg)
        } else {
            handshake_direct(host, &cfg)
        };
        let secs = started.elapsed().as_secs_f64();
        for line in log_rx.try_iter() {
            println!("[proxy] {line}");
        }
        let label = mode_label(mode, cli.doh);
        match result {
            Ok(version) => println!("[핸드셰이크] {label} | OK | {version} | {secs:.2}초"),
            Err(e) => {
                all_ok = false;
                println!("[핸드셰이크] {label} | FAIL | {secs:.2}초 | {e}");
            }
        }
    }
    process::exit(if all_ok { 0 } else { 1 });
}

fn main() {
    let cli = match parse_args() {
        Ok(cli) => cli,
        Err(e) => {
            eprintln!(
                "{e}\n사용법: play_check <url>... [--urls-file 파일] [--proxy] [--no-split] [--no-doh] [--no-tlsrec] [--compare] [--seek] [--play-secs N] [--timeout-secs N] [--popup-policy fake|block|same|background] [--click 선택자] [--click-count N] [--click-interval-ms M] [--click-until-play | --first-click]\n        play_check --handshake-only <호스트>"
            );
            process::exit(2);
        }
    };
    if let Some(host) = cli.handshake_only.as_deref() {
        run_handshake(host, &cli);
    }
    if cli.child {
        run_child(&cli);
    }
    run_parent(&cli);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_parses_measurements() {
        let json = r#"{"t":12.5,"dur":600.25,"w":1280,"h":720,"tf":1500,"df":3,"buf":8.75,"ps":2431}"#;
        let s = Sample::parse(json);
        assert_eq!(s.t, Some(12.5));
        assert_eq!(s.dur, Some(600.25));
        assert_eq!((s.width, s.height), (Some(1280), Some(720)));
        assert_eq!((s.total, s.dropped), (Some(1500), Some(3)));
        assert_eq!(s.buffer, Some(8.75));
        assert_eq!(s.first_ms, Some(2431.0));
    }

    #[test]
    fn sample_null_duration_and_missing_video() {
        // 라이브나 미로딩이면 duration이 null이고, 영상이 없으면 t 키가 없다.
        let live = Sample::parse(r#"{"t":4.0,"dur":null,"tf":null,"ps":null}"#);
        assert_eq!(live.dur, None);
        assert_eq!(live.total, None);
        assert_eq!(live.first_ms, None);
        let none = Sample::parse(r#"{"ps":100}"#);
        assert_eq!(none.t, None);
        assert_eq!(none.first_ms, Some(100.0));
    }

    #[test]
    fn json_string_round_trips() {
        let s = "a\"b\\c\nd\te 한글";
        assert_eq!(unjson(&jstr(s)), s);
    }

    #[test]
    fn host_drops_path_query_and_userinfo() {
        assert_eq!(host_of("https://ads.example.test:8443/a/b?x=1#f"), "ads.example.test:8443");
        assert_eq!(host_of("http://user:pw@127.0.0.1:8000/x"), "127.0.0.1:8000");
        assert_eq!(host_of("https://h.example.test"), "h.example.test");
        assert_eq!(host_of("about:blank"), "about:blank");
        assert_eq!(host_of("file:///C:/x/y.html"), "(호스트 없음)");
    }

    #[test]
    fn popup_policy_names_round_trip() {
        for name in ["fake", "block", "same", "background"] {
            assert_eq!(popup_arg(parse_popup_policy(name).unwrap()), name);
        }
        assert!(parse_popup_policy("open").is_err());
    }

    #[test]
    fn probe_js_forces_play_only_when_asked() {
        assert!(probe_js(true).contains("if (v.paused && true)"));
        assert!(probe_js(false).contains("if (v.paused && false)"));
        assert!(!probe_js(false).contains("__FORCE_PLAY__"));
    }

    #[test]
    fn click_until_play_stops_after_start() {
        // 재생 전에는 횟수가 남은 동안 계속 클릭한다.
        assert!(more_clicks_allowed(0, 3, None, true));
        assert!(more_clicks_allowed(2, 3, None, true));
        // 재생이 시작되면 횟수가 남아도 멈춘다.
        assert!(!more_clicks_allowed(1, 3, Some(1), true));
        // 일반 --click은 재생과 무관하게 횟수만큼만 보낸다.
        assert!(more_clicks_allowed(1, 3, Some(1), false));
        assert!(!more_clicks_allowed(3, 3, None, false));
    }

    #[test]
    fn click_script_quotes_selector() {
        let sel = "button[data-x=\"a\"]";
        let js = click_js(sel);
        assert!(js.contains(&format!("querySelector({})", jstr(sel))));
        assert!(js.contains("'missing'") && js.contains("'ok'"));
    }

    #[test]
    fn first_click_sends_one_click_and_skips_when_already_playing() {
        // 클릭은 한 번뿐이다. 클릭 전에 이미 재생 중이었으면(Some(0)) 클릭을 보내지 않는다.
        assert!(more_clicks_allowed(0, 1, None, true));
        assert!(!more_clicks_allowed(1, 1, Some(1), true));
        assert!(!more_clicks_allowed(0, 1, Some(0), true));
    }

    #[test]
    fn first_click_script_hits_topmost_element() {
        // 맨 위 요소가 선택자 요소가 아니면(가림막) 그 요소를 누르고 covered를 낸다.
        let js = first_click_js("#play");
        assert!(js.contains("document.elementFromPoint("));
        assert!(js.contains("'covered:'"));
        assert!(js.contains(&format!("querySelector({})", jstr("#play"))));
    }

    #[test]
    fn record_parses_tab_lines() {
        let rec = parse_record("verdict\t\"PLAY_OK\"\nplay_start\t2.100\nseek\tnull\n");
        assert_eq!(text_or_dash(&rec, "verdict"), "PLAY_OK");
        assert_eq!(get_num(&rec, "play_start"), Some(2.1));
        assert_eq!(text_or_dash(&rec, "seek"), "-");
        assert_eq!(text_or_dash(&rec, "missing"), "-");
    }
}
