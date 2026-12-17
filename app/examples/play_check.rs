// 유튜브 재생 완료 기준을 자동 판정한다. WebView2 창에서 video.currentTime이 늘면 PLAY_OK, 시간 초과면 PLAY_FAIL을 출력한다.
//
// 사용법: play_check <url> [--proxy] [--timeout-secs N] [--no-split] [--no-doh]
//   --proxy         프로세스 안에서 로컬 프록시를 띄우고 그 포트로 웹뷰를 연다.
//   --timeout-secs  판정 제한 시간(기본 60초).
//   --no-split      프록시의 ClientHello 분할을 끈다(--proxy와 함께 써야 한다).
//   --no-doh        프록시의 DoH 해석을 끈다(--proxy와 함께 써야 한다).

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
#[path = "../src/proxy.rs"]
mod proxy;
#[allow(dead_code)]
#[path = "../src/webview.rs"]
mod webview;

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use proxy::ProxyConfig;
use webview::{BrowserView, WebEvent};

/// 판정 전 상태. 종료 코드 값으로도 쓴다.
const PENDING: i32 = -1;
/// 영상 상태를 읽는 주기.
const PROBE_EVERY: Duration = Duration::from_secs(2);
/// 재생 성공 기준. currentTime이 이만큼 늘어야 한다(초).
const PLAY_NEEDED_SECS: f64 = 5.0;
/// 재생을 막는 화면의 호스트. 이 주소로 이동하면 알린다.
const BLOCK_HOSTS: [&str; 3] = ["consent.youtube.com", "consent.google.com", "accounts.google.com"];
/// 창 크기(논리 픽셀).
const WINDOW_SIZE: [f32; 2] = [1280.0, 800.0];
/// 상단 상태 줄 높이.
const TOP_BAR_HEIGHT: f32 = 40.0;

/// 영상 상태를 읽는 JS. 일시정지면 음소거 후 재생을 시도한다.
const PROBE_JS: &str = "(() => { const v = document.querySelector('video'); if (!v) return {video:false, title:document.title}; if (v.paused) { v.muted = true; v.play().catch(()=>{}); } return {video:true, t:v.currentTime, paused:v.paused, rs:v.readyState, err: v.error && v.error.code, title:document.title}; })()";

/// 명령줄 인자
struct Args {
    url: String,
    use_proxy: bool,
    timeout: Duration,
    split: bool,
    doh: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut url = None;
    let mut use_proxy = false;
    let mut timeout = Duration::from_secs(60);
    let mut split = true;
    let mut doh = true;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--proxy" => use_proxy = true,
            "--no-split" => split = false,
            "--no-doh" => doh = false,
            "--timeout-secs" => {
                let value = it.next().ok_or("--timeout-secs 값이 없다")?;
                let secs: u64 = value
                    .parse()
                    .map_err(|_| format!("잘못된 초 값: {value}"))?;
                timeout = Duration::from_secs(secs);
            }
            _ if url.is_none() && !arg.starts_with("--") => url = Some(arg),
            _ => return Err(format!("알 수 없는 인자: {arg}")),
        }
    }
    Ok(Args {
        url: url.ok_or("URL이 필요하다")?,
        use_proxy,
        timeout,
        split,
        doh,
    })
}

/// 측정 JSON에서 video.currentTime을 꺼낸다. video가 없으면 None이다.
/// `"t":`는 키 정렬상 title보다 앞에 오고, 문자열 안의 따옴표는 이스케이프되어 매치되지 않는다.
fn current_time(json: &str) -> Option<f64> {
    let rest = json.split("\"t\":").nth(1)?;
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().ok()
}

/// 판정 한 번을 담당하는 앱. 웹뷰, 측정 결과 채널, 판정 상태를 든다.
struct Check {
    view: BrowserView,
    proxy_logs: Option<Receiver<String>>,
    probe_tx: Sender<String>,
    probe_rx: Receiver<String>,
    result: Arc<AtomicI32>,
    timeout: Duration,
    started: Instant,
    last_probe: Option<Instant>,
    base_t: Option<f64>,
    last_state: String,
    url: String,
    title: String,
    blocked_reported: bool,
    done: bool,
}

impl Check {
    /// 측정 스크립트를 실행한다. 결과는 채널로 돌아온다.
    fn probe(&self) {
        let tx = self.probe_tx.clone();
        if let Err(e) = self.view.eval_with_callback(PROBE_JS, move |json| {
            let _ = tx.send(json);
        }) {
            println!("[측정] 스크립트 실행 실패: {e}");
        }
    }

    /// 측정 결과 한 개를 출력하고 재생 기준을 확인한다.
    fn on_sample(&mut self, ctx: &egui::Context, json: String) {
        println!("[측정 {:>3}초] {json}", self.started.elapsed().as_secs());
        self.last_state = json.clone();
        if let Some(t) = current_time(&json) {
            let base = *self.base_t.get_or_insert(t);
            if t - base >= PLAY_NEEDED_SECS {
                self.finish(ctx, true, format!("PLAY_OK t={t:.2}"));
            }
        }
    }

    /// 주소 변경을 기록하고, 동의·로그인 화면이면 한 번 알린다.
    fn on_url(&mut self, url: String) {
        if !self.blocked_reported {
            if let Some(host) = BLOCK_HOSTS.iter().copied().find(|h| url.contains(*h)) {
                self.blocked_reported = true;
                println!("[차단] {host} 화면으로 이동해 재생이 막혔다: {url}");
            }
        }
        self.url = url;
    }

    /// 판정을 확정한다. 마지막 주소를 먼저 찍고 판정 줄을 마지막에 찍은 뒤 창을 닫는다.
    fn finish(&mut self, ctx: &egui::Context, ok: bool, line: String) {
        if self.done {
            return;
        }
        self.done = true;
        println!("[판정] 마지막 주소: {}", self.url);
        println!("{line}");
        self.result
            .store(if ok { 0 } else { 1 }, Ordering::SeqCst);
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
                WebEvent::LoadStarted | WebEvent::LoadFinished => {}
            }
        }

        while let Ok(json) = self.probe_rx.try_recv() {
            self.on_sample(ctx, json);
        }

        if !self.done {
            if self.started.elapsed() >= self.timeout {
                println!("[판정] 시간 초과 {}초", self.timeout.as_secs());
                let line = format!("PLAY_FAIL {}", self.last_state);
                self.finish(ctx, false, line);
            } else if self.last_probe.map_or(true, |t| t.elapsed() >= PROBE_EVERY) {
                self.last_probe = Some(Instant::now());
                self.probe();
            }
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        egui::TopBottomPanel::top("status")
            .exact_height(TOP_BAR_HEIGHT)
            .show(ctx, |ui| {
                let state: String = self.last_state.chars().take(160).collect();
                ui.label(format!(
                    "재생 판정 {}초/{}초  |  {}  |  {}  |  {}",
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

fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!(
                "{e}\n사용법: play_check <url> [--proxy] [--timeout-secs N] [--no-split] [--no-doh]"
            );
            std::process::exit(2);
        }
    };
    if !args.use_proxy && (!args.split || !args.doh) {
        eprintln!("[설정] --no-split과 --no-doh는 --proxy와 함께 써야 효과가 있다");
    }

    let (proxy_port, proxy_logs) = if args.use_proxy {
        let settings = Arc::new(ProxyConfig {
            split_sni: AtomicBool::new(args.split),
            use_doh: AtomicBool::new(args.doh),
        });
        let (log_tx, log_rx) = channel::<String>();
        match proxy::start(0, tls::build_config(), settings, log_tx) {
            Ok((port, _handle)) => (Some(port), Some(log_rx)),
            Err(e) => {
                eprintln!("프록시 시작 실패: {e}");
                std::process::exit(1);
            }
        }
    } else {
        (None, None)
    };
    println!(
        "[설정] 주소 {} · 프록시 {} · 분할 {} · DoH {} · 제한 {}초",
        args.url,
        if args.use_proxy { "켜짐" } else { "꺼짐" },
        if args.use_proxy && args.split { "켜짐" } else { "꺼짐" },
        if args.use_proxy && args.doh { "켜짐" } else { "꺼짐" },
        args.timeout.as_secs()
    );

    let result = Arc::new(AtomicI32::new(PENDING));
    let verdict = result.clone();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(WINDOW_SIZE)
            .with_title("play_check"),
        ..Default::default()
    };

    let outcome = eframe::run_native(
        "play-check",
        options,
        Box::new(move |cc| {
            let (probe_tx, probe_rx) = channel::<String>();
            // 처음 위치는 임시값이다. 첫 프레임의 set_rect가 패널 영역에 맞춘다.
            let placeholder = egui::Rect::from_min_size(
                egui::pos2(0.0, TOP_BAR_HEIGHT),
                egui::vec2(WINDOW_SIZE[0], WINDOW_SIZE[1] - TOP_BAR_HEIGHT),
            );
            let view = BrowserView::new(
                cc,
                &args.url,
                proxy_port,
                placeholder,
                cc.egui_ctx.pixels_per_point(),
            )?;
            view.set_repaint_context(cc.egui_ctx.clone());
            Ok(Box::new(Check {
                view,
                proxy_logs,
                probe_tx,
                probe_rx,
                result,
                timeout: args.timeout,
                started: Instant::now(),
                last_probe: None,
                base_t: None,
                last_state: "측정값 없음".to_string(),
                url: args.url.clone(),
                title: String::new(),
                blocked_reported: false,
                done: false,
            }))
        }),
    );
    if let Err(e) = outcome {
        eprintln!("창 실행 실패: {e}");
        std::process::exit(1);
    }

    let code = match verdict.load(Ordering::SeqCst) {
        PENDING => {
            println!("PLAY_FAIL 판정 전에 창이 닫혔다");
            1
        }
        code => code,
    };
    std::process::exit(code);
}
