//! Simple browser with built-in SNI splitting and encrypted DNS.
//!
//! Modelled on the behaviour of the original engine in UnicornHTTPS-core.dll
//! (see MECHANICS.md). Instead of diverting packets with the WinDivert driver,
//! this browser splits its own TLS handshake and resolves names over HTTPS.

// tls.rs의 ring 기본 제공자가 deprecated로 표시되어 있다. tls.rs는 이번 작업 범위 밖이라 여기서 이 경고만 끈다.
#![allow(deprecated)]

mod dns;
mod doh;
mod hello;
mod html;
mod proxy;
mod tls;

use std::net::Ipv4Addr;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Instant;

use eframe::egui;
use rustls::ClientConfig;

const FONT_PATH: &str = r"C:\Windows\Fonts\malgun.ttf";

/// 3xx 리다이렉트를 따라갈 최대 횟수.
const MAX_REDIRECTS: usize = 5;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut screenshot: Option<String> = None;
    let mut selftest: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--screenshot" && i + 1 < args.len() {
            screenshot = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--selftest" && i + 1 < args.len() {
            selftest = Some(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    if let Some(url) = selftest {
        run_selftest(&url);
        return Ok(());
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1120.0, 760.0])
        .with_min_inner_size([720.0, 480.0])
        .with_title("Unicorn HTTPS Browser");

    // The window must not take focus when it opens.
    viewport = viewport.with_active(false);
    #[cfg(windows)]
    {
        viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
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
            Ok(Box::new(App::new(screenshot)))
        }),
    )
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

struct Page {
    url: String,
    title: String,
    text: String,
    raw: Vec<u8>,
    is_html: bool,
}

enum Job {
    Fetch {
        generation: u64,
        url: String,
        split_sni: bool,
        use_doh: bool,
    },
}

// 모든 결과에 요청의 세대 번호를 붙인다. 현재 세대와 다르면 UI가 버린다.
enum Done {
    Log(u64, String),
    Page(u64, Page),
    Error(u64, String),
    Busy(u64, bool),
}

struct App {
    addr: String,
    page: Option<Page>,
    logs: Vec<String>,
    split_sni: bool,
    use_doh: bool,
    busy: bool,
    tx: Sender<Job>,
    rx: Receiver<Done>,
    // 요청마다 1씩 늘어나는 세대 번호. 중지하거나 새 요청을 시작하면 바뀐다.
    generation: u64,
    history: Vec<String>,
    history_pos: usize,
    // screenshot mode
    screenshot_path: Option<String>,
    frames: u32,
    shot_requested: bool,
    shot_saved: bool,
    started: Instant,
}

impl App {
    fn new(screenshot_path: Option<String>) -> Self {
        let (jtx, jrx) = channel::<Job>();
        let (dtx, drx) = channel::<Done>();

        // One worker thread runs every fetch, so the window keeps drawing.
        std::thread::spawn(move || {
            let cfg = tls::build_config();
            while let Ok(job) = jrx.recv() {
                match job {
                    Job::Fetch {
                        generation,
                        url,
                        split_sni,
                        use_doh,
                    } => {
                        let _ = dtx.send(Done::Busy(generation, true));
                        let mut logs = Vec::new();
                        match fetch(&cfg, &url, split_sni, use_doh, &mut logs) {
                            Ok(page) => {
                                let _ = dtx.send(Done::Page(generation, page));
                            }
                            Err(e) => {
                                let _ = dtx.send(Done::Error(generation, e));
                            }
                        }
                        for l in logs {
                            let _ = dtx.send(Done::Log(generation, l));
                        }
                        let _ = dtx.send(Done::Busy(generation, false));
                    }
                }
            }
        });

        Self {
            addr: "https://example.com/".to_owned(),
            page: None,
            logs: Vec::new(),
            split_sni: true,
            use_doh: true,
            busy: false,
            tx: jtx,
            rx: drx,
            generation: 0,
            history: Vec::new(),
            history_pos: 0,
            screenshot_path,
            frames: 0,
            shot_requested: false,
            shot_saved: false,
            started: Instant::now(),
        }
    }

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
        history_visit(&mut self.history, &mut self.history_pos, &url);
        self.logs.push(format!("▶ {url}"));
        self.start_fetch(url);
    }

    /// 기록의 `idx` 위치 주소로 이동한다. 기록 자체는 바꾸지 않는다.
    fn jump(&mut self, idx: usize) {
        self.history_pos = idx;
        let url = self.history[idx].clone();
        self.addr = url.clone();
        self.start_fetch(url);
    }

    /// 새 세대 번호를 붙여 워커에 요청한다. 이전 세대의 결과는 `drain`에서 버린다.
    fn start_fetch(&mut self, url: String) {
        self.generation += 1;
        self.busy = true;
        let _ = self.tx.send(Job::Fetch {
            generation: self.generation,
            url,
            split_sni: self.split_sni,
            use_doh: self.use_doh,
        });
    }

    fn drain(&mut self) {
        while let Ok(d) = self.rx.try_recv() {
            match d {
                Done::Log(g, l) if g == self.generation => self.logs.push(l),
                Done::Busy(g, b) if g == self.generation => self.busy = b,
                Done::Error(g, e) if g == self.generation => {
                    self.logs.push(format!("오류: {e}"));
                    self.page = Some(Page {
                        url: self.addr.clone(),
                        title: "불러오지 못했습니다".into(),
                        text: format!("페이지를 불러오지 못했습니다.\n{e}"),
                        raw: Vec::new(),
                        // 오류 문구를 본문 텍스트로 보여 주려고 true로 둔다.
                        is_html: true,
                    });
                }
                Done::Page(g, p) if g == self.generation => self.page = Some(p),
                // 중지되었거나 새 요청으로 밀려난 이전 세대의 결과는 버린다.
                _ => {}
            }
        }
        if self.logs.len() > 400 {
            let extra = self.logs.len() - 400;
            self.logs.drain(0..extra);
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain();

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

        egui::TopBottomPanel::top("bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Unicorn HTTPS Browser").strong());
                ui.separator();
                let back_to = history_target(self.history.len(), self.history_pos, true);
                let back = ui.add_enabled(back_to.is_some(), egui::Button::new("◀"));
                if back.clicked() {
                    if let Some(idx) = back_to {
                        self.jump(idx);
                    }
                }
                let fwd_to = history_target(self.history.len(), self.history_pos, false);
                let fwd = ui.add_enabled(fwd_to.is_some(), egui::Button::new("▶"));
                if fwd.clicked() {
                    if let Some(idx) = fwd_to {
                        self.jump(idx);
                    }
                }
                if ui.button("⟳").clicked() {
                    self.go();
                }
                if ui.button("■").clicked() {
                    // 세대를 올려 진행 중인 요청의 결과를 모두 무시한다.
                    self.generation += 1;
                    self.busy = false;
                    self.logs.push("중지됨".into());
                }
            });
            ui.horizontal(|ui| {
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.addr)
                        .hint_text("주소를 입력하세요 (예: https://example.com)")
                        .desired_width(ui.available_width() - 70.0),
                );
                if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.go();
                }
                if ui.button("이동").clicked() {
                    self.go();
                }
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.split_sni, "SNI 쪼개기");
                ui.checkbox(&mut self.use_doh, "암호화 DNS (DoH)");
                if self.busy {
                    ui.spinner();
                    ui.label("불러오는 중…");
                }
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("log")
            .resizable(true)
            .default_height(170.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("패킷 처리 기록").strong());
                    if ui.button("지우기").clicked() {
                        self.logs.clear();
                    }
                });
                egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                    for line in &self.logs {
                        ui.label(egui::RichText::new(line).monospace().size(12.0));
                    }
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            match &self.page {
                Some(p) => {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(&p.title).strong().size(16.0));
                        ui.separator();
                        ui.label(egui::RichText::new(&p.url).weak().size(12.0));
                    });
                    ui.separator();
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        if p.is_html {
                            ui.label(&p.text);
                        } else {
                            ui.label(
                                egui::RichText::new(format!(
                                    "텍스트가 아닌 내용 ({}바이트) — 텍스트로 표시할 수 없습니다.",
                                    p.raw.len()
                                ))
                                .weak(),
                            );
                        }
                    });
                }
                None => {
                    ui.centered_and_justified(|ui| {
                        ui.label(
                            egui::RichText::new("주소를 입력하고 이동을 누르세요.")
                                .weak()
                                .size(16.0),
                        );
                    });
                }
            }
        });

        let _ = self.started;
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

        let ip = resolve(cfg, &host, use_doh, logs)?;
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
    let keep_raw = !is_html && text.is_empty();
    let has_text = is_html || !text.is_empty();
    Ok(Page {
        url: current,
        title,
        text,
        raw: if keep_raw { body } else { Vec::new() },
        is_html: has_text,
    })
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
        dechunk(&body)
    } else {
        body
    }
}

/// 응답 헤더의 Transfer-Encoding 목록에 chunked가 있는지 본다.
fn is_chunked(head: &str) -> bool {
    header_value(head, "transfer-encoding")
        .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")))
}

/// 청크 전송 인코딩을 푼다. 호출하기 전에 `is_chunked`로 헤더를 확인해야 한다.
fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < body.len() {
        let Some((size, line_len)) = chunk_size_line(&body[p..]) else {
            // 첫 청크 줄을 읽지 못하면 깨진 본문으로 보고 원본을 그대로 쓴다.
            return if p == 0 { body.to_vec() } else { out };
        };
        p += line_len;
        if size == 0 {
            break;
        }
        if p + size > body.len() {
            out.extend_from_slice(&body[p..]);
            break;
        }
        out.extend_from_slice(&body[p..p + size]);
        p += size + 2;
    }
    out
}

/// 청크 크기 줄(`16진수[;확장]\r\n`)을 읽는다. (크기, CRLF를 포함한 줄 길이)를 돌려준다.
fn chunk_size_line(data: &[u8]) -> Option<(usize, usize)> {
    let eol = tls::find_sub(data, b"\r\n")?;
    let line = std::str::from_utf8(&data[..eol]).ok()?;
    let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
    Some((size, eol + 2))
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

/// 새 주소로 이동한 기록을 반영한다. 현재 위치와 같은 주소면 아무것도 하지 않는다.
/// 다르면 현재 위치 뒤의 기록을 버리고 새 주소를 붙인다.
fn history_visit(history: &mut Vec<String>, pos: &mut usize, url: &str) {
    if history.get(*pos).map(String::as_str) == Some(url) {
        return;
    }
    let keep = if history.is_empty() { 0 } else { *pos + 1 };
    history.truncate(keep);
    history.push(url.to_string());
    *pos = history.len() - 1;
}

/// 기록에서 한 칸 뒤(`back`) 또는 앞으로 갈 위치를 돌려준다. 갈 곳이 없으면 None.
fn history_target(len: usize, pos: usize, back: bool) -> Option<usize> {
    if back {
        (pos > 0 && pos < len).then(|| pos - 1)
    } else {
        (pos + 1 < len).then_some(pos + 1)
    }
}

/// Resolves `host` to an IPv4 address, with DoH when asked.
fn resolve(
    cfg: &Arc<ClientConfig>,
    host: &str,
    use_doh: bool,
    logs: &mut Vec<String>,
) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        logs.push("주소가 이미 IP입니다".into());
        return Ok(ip);
    }
    let mut doh_err = None;
    if use_doh {
        let id = next_id();
        let q = doh::build_query(id, host);
        match tls::doh_query(cfg, &q, logs) {
            Ok(resp) => match doh::parse_answers(&resp, id) {
                Ok(list) if !list.is_empty() => {
                    logs.push(format!("DoH(1.1.1.1) 응답: {}개 주소", list.len()));
                    return Ok(list[0]);
                }
                Ok(_) => {
                    logs.push("DoH 응답에 A 레코드가 없습니다".into());
                    doh_err = Some("DoH 응답에 A 레코드가 없습니다".to_string());
                }
                Err(e) => {
                    logs.push(format!("DoH 응답 해석 실패: {e}"));
                    doh_err = Some(e);
                }
            },
            Err(e) => {
                logs.push(format!("DoH 실패: {e}"));
                doh_err = Some(e);
            }
        }
    } else {
        logs.push("암호화 DNS가 꺼져 있어 시스템 확인자를 사용합니다".into());
    }
    // Fall back to the system resolver.
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("시스템 DNS 확인 실패: {e}"))?
        .collect();
    for a in addrs {
        if let std::net::IpAddr::V4(v4) = a.ip() {
            logs.push(format!("시스템 확인자 결과: {v4}"));
            return Ok(v4);
        }
    }
    Err(doh_err.unwrap_or_else(|| "주소를 찾지 못했습니다".to_string()))
}

fn next_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1);
    (n & 0xffff) as u16 | 1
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
    fn dechunk_joins_chunks_and_skips_extensions() {
        let body = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(dechunk(body), b"hello world");
    }

    #[test]
    fn dechunk_keeps_body_when_first_line_is_not_hex() {
        let body = b"<html>not framed</html>";
        assert_eq!(dechunk(body), body.to_vec());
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
    fn history_same_address_is_not_added_twice() {
        let mut h = vec!["https://a/".to_string()];
        let mut pos = 0;
        history_visit(&mut h, &mut pos, "https://a/");
        assert_eq!((h.len(), pos), (1, 0));
    }

    #[test]
    fn history_new_address_drops_forward_entries() {
        let mut h: Vec<String> = ["A", "B", "C"].iter().map(|s| s.to_string()).collect();
        let mut pos = 1;
        history_visit(&mut h, &mut pos, "D");
        assert_eq!(h, ["A", "B", "D"]);
        assert_eq!(pos, 2);
    }

    #[test]
    fn history_position_stays_inside_after_cut_and_same_address() {
        // 잘라낸 뒤 현재 주소로 다시 이동해도 위치가 길이를 넘으면 안 된다.
        let mut h: Vec<String> = ["A", "B", "C"].iter().map(|s| s.to_string()).collect();
        let mut pos = 2;
        history_visit(&mut h, &mut pos, "B");
        assert_eq!(h, ["A", "B", "C", "B"]);
        assert_eq!(pos, 3);
        assert_eq!(history_target(h.len(), pos, true), Some(2));
    }

    #[test]
    fn history_target_stays_in_range() {
        assert_eq!(history_target(0, 0, true), None);
        assert_eq!(history_target(0, 0, false), None);
        assert_eq!(history_target(3, 0, true), None);
        assert_eq!(history_target(3, 0, false), Some(1));
        assert_eq!(history_target(3, 2, false), None);
        assert_eq!(history_target(3, 2, true), Some(1));
    }
}
