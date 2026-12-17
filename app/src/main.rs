//! Simple browser with built-in SNI splitting and encrypted DNS.
//!
//! Modelled on the behaviour of the original engine in UnicornHTTPS-core.dll
//! (see MECHANICS.md). Instead of diverting packets with the WinDivert driver,
//! this browser splits its own TLS handshake and resolves names over HTTPS.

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
use rustls::{ClientConfig, ClientConnection};

const FONT_PATH: &str = r"C:\Windows\Fonts\malgun.ttf";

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
        url: String,
        split_sni: bool,
        use_doh: bool,
    },
}

enum Done {
    Log(String),
    Page(Page),
    Error(String),
    Busy(bool),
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
    cfg: Arc<ClientConfig>,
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
                        url,
                        split_sni,
                        use_doh,
                    } => {
                        let _ = dtx.send(Done::Busy(true));
                        let mut logs = Vec::new();
                        match fetch(&cfg, &url, split_sni, use_doh, &mut logs, &dtx) {
                            Ok(page) => {
                                let _ = dtx.send(Done::Page(page));
                            }
                            Err(e) => {
                                let _ = dtx.send(Done::Error(e));
                            }
                        }
                        for l in logs {
                            let _ = dtx.send(Done::Log(l));
                        }
                        let _ = dtx.send(Done::Busy(false));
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
            cfg: tls::build_config(),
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
        if self.history_pos < self.history.len() && self.history.get(self.history_pos) != Some(&url) {
            self.history.truncate(self.history_pos);
        }
        if self.history.last() != Some(&url) {
            self.history.push(url.clone());
            self.history_pos = self.history.len() - 1;
        }
        self.logs.push(format!("▶ {url}"));
        let _ = self.tx.send(Job::Fetch {
            url,
            split_sni: self.split_sni,
            use_doh: self.use_doh,
        });
    }

    fn drain(&mut self) {
        while let Ok(d) = self.rx.try_recv() {
            match d {
                Done::Log(l) => self.logs.push(l),
                Done::Busy(b) => self.busy = b,
                Done::Error(e) => {
                    self.logs.push(format!("오류: {e}"));
                    self.page = Some(Page {
                        url: self.addr.clone(),
                        title: "불러오지 못했습니다".into(),
                        text: format!("페이지를 불러오지 못했습니다.\n{e}"),
                        raw: Vec::new(),
                        is_html: false,
                    });
                }
                Done::Page(p) => self.page = Some(p),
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
                let back = ui.add_enabled(self.history_pos > 0, egui::Button::new("◀"));
                if back.clicked() {
                    self.history_pos -= 1;
                    let u = self.history[self.history_pos].clone();
                    self.addr = u.clone();
                    let _ = self.tx.send(Job::Fetch {
                        url: u,
                        split_sni: self.split_sni,
                        use_doh: self.use_doh,
                    });
                }
                let fwd = ui.add_enabled(
                    self.history_pos + 1 < self.history.len(),
                    egui::Button::new("▶"),
                );
                if fwd.clicked() {
                    self.history_pos += 1;
                    let u = self.history[self.history_pos].clone();
                    self.addr = u.clone();
                    let _ = self.tx.send(Job::Fetch {
                        url: u,
                        split_sni: self.split_sni,
                        use_doh: self.use_doh,
                    });
                }
                if ui.button("⟳").clicked() {
                    self.go();
                }
                if ui.button("■").clicked() {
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

/// One fetch: resolve the name, connect, send the request, read the response.
fn fetch(
    cfg: &Arc<ClientConfig>,
    url: &str,
    split_sni: bool,
    use_doh: bool,
    logs: &mut Vec<String>,
    dtx: &Sender<Done>,
) -> Result<Page, String> {
    let (scheme, rest) = url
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
    let _ = dtx.send(Done::Log(format!("{host} → {ip}")));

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
    let body = &raw[pos + 4..];
    let status = head.lines().next().unwrap_or("").to_string();
    logs.push(format!("응답: {status} (본문 {}바이트)", body.len()));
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

    let body_plain = tls::find_sub(body, b"\r\n\r\n");
    let _ = body_plain;
    // Undo chunked transfer-encoding when present.
    let body = dechunk(body);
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
        url: url.to_string(),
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
    let (tx, _rx) = channel();
    let started = Instant::now();
    let urlish = if url.contains("://") {
        url.to_string()
    } else {
        format!("https://{url}/")
    };
    match fetch(&cfg, &urlish, true, true, &mut logs, &tx) {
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

/// Removes chunked transfer-encoding framing if the body uses it.
fn dechunk(body: &[u8]) -> Vec<u8> {
    // Heuristic: a chunked body starts with hex digits then CRLF.
    let mut out = Vec::new();
    let mut p = 0;
    let mut saw_chunk = false;
    while p < body.len() {
        let Some(eol) = tls::find_sub(&body[p..], b"\r\n") else {
            break;
        };
        let line = &body[p..p + eol];
        let Ok(size_str) = std::str::from_utf8(line) else {
            break;
        };
        let size_str = size_str.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            if !saw_chunk {
                return body.to_vec();
            }
            break;
        };
        saw_chunk = true;
        p += eol + 2;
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
    if saw_chunk {
        out
    } else {
        body.to_vec()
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

// Unused-import guard for ClientConnection in signatures.
#[allow(dead_code)]
fn _typecheck(_c: &ClientConnection) {}
