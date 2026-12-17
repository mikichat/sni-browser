// webview.rs 래퍼를 eframe 창에 붙여 로드 완료 시 제목과 주소를 stdout에 찍는 데모
//
// 사용법: webview_demo <url> [proxy_port] [--exit-after-secs N]

#[allow(dead_code)]
#[path = "../src/webview.rs"]
mod webview;

use std::time::{Duration, Instant};

use eframe::egui;
use webview::{BrowserView, WebEvent};

/// 명령줄 인자
struct Args {
    url: String,
    proxy_port: Option<u16>,
    exit_after: Option<Duration>,
}

fn parse_args() -> Result<Args, String> {
    let mut url = None;
    let mut proxy_port = None;
    let mut exit_after = None;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        if arg == "--exit-after-secs" {
            let value = it.next().ok_or("--exit-after-secs 값이 없다")?;
            let secs: u64 = value
                .parse()
                .map_err(|_| format!("잘못된 초 값: {value}"))?;
            exit_after = Some(Duration::from_secs(secs));
        } else if url.is_none() {
            url = Some(arg);
        } else if proxy_port.is_none() {
            let port = arg
                .parse::<u16>()
                .map_err(|_| format!("잘못된 프록시 포트: {arg}"))?;
            proxy_port = Some(port);
        } else {
            return Err(format!("알 수 없는 인자: {arg}"));
        }
    }
    Ok(Args {
        url: url.ok_or("URL이 필요하다")?,
        proxy_port,
        exit_after,
    })
}

struct Demo {
    view: BrowserView,
    title: String,
    address: String,
    started: Instant,
    exit_after: Option<Duration>,
}

impl Demo {
    /// 로드가 끝난 페이지의 제목과 주소를 JS로 읽어 stdout에 찍는다.
    fn report_page(&self) {
        let result = self
            .view
            .eval_with_callback("[document.title, location.href]", |json| {
                println!("[데모] 제목과 주소: {json}");
            });
        if let Err(e) = result {
            eprintln!("페이지 정보 읽기 실패: {e}");
        }
    }
}

impl eframe::App for Demo {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(limit) = self.exit_after {
            if self.started.elapsed() >= limit {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                // 웹뷰 이벤트가 없어도 시간 검사가 돌도록 주기적으로 다시 그린다.
                ctx.request_repaint_after(Duration::from_millis(200));
            }
        }

        egui::TopBottomPanel::top("address_bar")
            .exact_height(40.0)
            .show(ctx, |ui| {
                ui.label(format!("{}  |  {}", self.title, self.address));
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show(ctx, |ui| {
                // 매 프레임 웹뷰를 이 패널 영역에 맞춘다. 창 크기가 바뀌어도 여기서 따라간다.
                if let Err(e) = self.view.set_rect(ui.max_rect(), ctx.pixels_per_point()) {
                    eprintln!("웹뷰 위치 설정 실패: {e}");
                }
            });

        for event in self.view.poll_events() {
            match event {
                WebEvent::LoadStarted => {}
                WebEvent::LoadFinished => self.report_page(),
                WebEvent::UrlChanged(url) => self.address = url,
                WebEvent::TitleChanged(title) => self.title = title,
            }
        }
    }
}

fn main() -> eframe::Result<()> {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{e}\n사용법: webview_demo <url> [proxy_port] [--exit-after-secs N]");
            std::process::exit(2);
        }
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 700.0])
            .with_title("webview demo"),
        ..Default::default()
    };

    eframe::run_native(
        "webview-demo",
        options,
        Box::new(move |cc| {
            // 처음 위치는 임시값이다. 첫 프레임의 set_rect가 패널 영역에 맞춘다.
            let placeholder =
                egui::Rect::from_min_size(egui::pos2(0.0, 40.0), egui::vec2(800.0, 600.0));
            let view = BrowserView::new(
                cc,
                &args.url,
                args.proxy_port,
                placeholder,
                cc.egui_ctx.pixels_per_point(),
            )?;
            view.set_repaint_context(cc.egui_ctx.clone());
            Ok(Box::new(Demo {
                view,
                title: String::new(),
                address: args.url.clone(),
                started: Instant::now(),
                exit_after: args.exit_after,
            }))
        }),
    )
}
