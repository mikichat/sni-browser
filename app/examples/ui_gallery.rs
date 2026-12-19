// UI 갤러리 예제. 명세 목업의 세 화면(기본, 우회 패널 열림, ⋯ 메뉴)을 eframe·egui만으로 그려 색과 치수가 명세와 맞는지 본다.
//
// 사용법: cargo run --example ui_gallery [-- --screenshot <저장경로.png>]
//   인자가 없으면 창에 세 화면을 쌓아 보여 준다. --screenshot을 주면 몇 프레임 뒤 PNG로 저장하고 종료한다.
//   글꼴은 맑은 고딕(malgun.ttf, malgunbd.ttf)을 쓴다. 없으면 egui 기본 글꼴로 그린다.
//   정적 그림이라 메뉴 항목 hover와 긴 제목의 말줄임(…)은 그리지 않는다.

use std::hash::Hash;
use std::path::{Path, PathBuf};

use eframe::egui::{
    self, Align2, Color32, FontFamily, FontId, Id, Painter, Pos2, Rect, Response, Rounding, Sense,
    Shape, Stroke, Ui, Vec2,
};
use eframe::egui::epaint::{RectShape, Shadow};

// 색 토큰(명세 표)
const CHROME: Color32 = Color32::from_rgb(0x20, 0x25, 0x2D);
const SURFACE: Color32 = Color32::from_rgb(0x2A, 0x30, 0x39);
const FIELD: Color32 = Color32::from_rgb(0x17, 0x1B, 0x21);
const LINE: Color32 = Color32::from_rgb(0x36, 0x3D, 0x48);
const TEXT: Color32 = Color32::from_rgb(0xDC, 0xE3, 0xEA);
const DIM: Color32 = Color32::from_rgb(0x8A, 0x95, 0xA3);
const SIGNAL: Color32 = Color32::from_rgb(0xF0, 0xB2, 0x3A);
const ALERT: Color32 = Color32::from_rgb(0xE5, 0x67, 0x5A);
// 명세 밖의 목업 값(목업 HTML에서 가져옴)
const POPUP: Color32 = Color32::from_rgb(0x2E, 0x35, 0x40);
const CHIP: Color32 = Color32::from_rgb(0x23, 0x2A, 0x33);
const OFF: Color32 = Color32::from_rgb(0x4A, 0x53, 0x5F);
const KNOB_OFF: Color32 = Color32::from_rgb(0xAE, 0xB6, 0xC0);
const KNOB_ON: Color32 = Color32::from_rgb(0x1D, 0x1D, 0x1D);
const DISABLED: Color32 = Color32::from_rgb(0x55, 0x60, 0x6D);
const PAGE: Color32 = Color32::from_rgb(0x1B, 0x1F, 0x26);
const PAGE_TEXT: Color32 = Color32::from_rgb(0x59, 0x63, 0x6F);
const BODY: Color32 = Color32::from_rgb(0x0F, 0x12, 0x16);
const FAV_RED: Color32 = Color32::from_rgb(0xCC, 0x33, 0x33);
const FAV_GREEN: Color32 = Color32::from_rgb(0x44, 0xAA, 0x77);
const BADGE_TEXT: Color32 = Color32::from_rgb(0x1B, 0x1B, 0x1B);

// 치수(명세 배치 절)
const WIN_W: f32 = 1120.0;
const TAB_ROW_H: f32 = 36.0;
const NAV_H: f32 = 44.0;
const PAGE_H: f32 = 120.0;
const SPACER_H: f32 = 300.0;
const TAB_W: f32 = 220.0;
const TAB_H: f32 = 30.0;
const ICON_BTN: f32 = 32.0;
const OMNI_H: f32 = 32.0;
const CHIP_H: f32 = 24.0;
const RADIUS_BTN: f32 = 6.0;
const POPUP_RADIUS: f32 = 10.0;
const PANEL_W: f32 = 300.0;
const MENU_W: f32 = 240.0;
const HEAD_H: f32 = 18.0;
const SECTION_GAP: f32 = 28.0;
const BODY_PAD: f32 = 24.0;
const GALLERY_W: f32 = WIN_W + 2.0 * BODY_PAD;
const GALLERY_H: f32 =
    2.0 * BODY_PAD + 3.0 * (HEAD_H + 8.0) + 3.0 * (TAB_ROW_H + NAV_H) + PAGE_H + 2.0 * SPACER_H + 2.0 * SECTION_GAP;

const MALGUN: &str = r"C:\Windows\Fonts\malgun.ttf";
const MALGUN_BOLD: &str = r"C:\Windows\Fonts\malgunbd.ttf";
const WARMUP_FRAMES: u32 = 5;
const TIMEOUT_FRAMES: u32 = 600;

#[derive(Clone, Copy, PartialEq)]
enum Body {
    Page,
    Spacer,
}

#[derive(Clone, Copy, PartialEq)]
enum Overlay {
    Closed,
    Panel,
    Menu,
}

struct TabSpec {
    title: &'static str,
    fav: Color32,
    loading: bool,
    active: bool,
}

struct Screen {
    heading: &'static str,
    tabs: &'static [TabSpec],
    host: &'static str,
    path: &'static str,
    focused: bool,
    zoom: u32,
    chip: [bool; 3],
    star: bool,
    download: Option<u32>,
    body: Body,
    overlay: Overlay,
}

const SCREENS: [Screen; 3] = [
    Screen {
        heading: "기본 상태 · 탭 2개, 우회 정상, 배율 125%, 다운로드 1건",
        tabs: &[
            TabSpec { title: "YouTube", fav: FAV_RED, loading: false, active: true },
            TabSpec { title: "Example Domain", fav: DIM, loading: true, active: false },
        ],
        host: "youtube.com",
        path: "/watch?v=…",
        focused: false,
        zoom: 125,
        chip: [true, true, true],
        star: true,
        download: Some(1),
        body: Body::Page,
        overlay: Overlay::Closed,
    },
    Screen {
        heading: "우회 칩을 누른 상태 · 이 사이트와 전역 설정 패널 (웹뷰는 숨김)",
        tabs: &[TabSpec { title: "Example Domain", fav: FAV_GREEN, loading: false, active: true }],
        host: "example.com",
        path: "/",
        focused: true,
        zoom: 100,
        chip: [true, false, true],
        star: false,
        download: None,
        body: Body::Spacer,
        overlay: Overlay::Panel,
    },
    Screen {
        heading: "더보기 메뉴",
        tabs: &[TabSpec { title: "Example Domain", fav: FAV_GREEN, loading: false, active: true }],
        host: "example.com",
        path: "/",
        focused: false,
        zoom: 100,
        chip: [true, true, true],
        star: false,
        download: None,
        body: Body::Spacer,
        overlay: Overlay::Menu,
    },
];

#[derive(Clone, Copy)]
enum Icon {
    Back,
    Forward,
    Reload,
    Download,
    Bookmark,
    More,
    Plus,
    Minus,
    Close,
}

#[derive(Clone, Copy)]
enum MenuRight {
    None,
    Text(&'static str),
    Zoom,
}

const MENU_ITEMS: [(&str, MenuRight); 9] = [
    ("새 탭", MenuRight::Text("Ctrl+T")),
    ("닫은 탭 다시 열기", MenuRight::Text("Ctrl+Shift+T")),
    ("방문 기록", MenuRight::Text("8")),
    ("다운로드", MenuRight::Text("0")),
    ("페이지에서 찾기", MenuRight::Text("Ctrl+F")),
    ("확대·축소", MenuRight::Zoom),
    ("검색 엔진", MenuRight::Text("Google")),
    ("패킷 처리 기록 보기", MenuRight::None),
    ("기록 폴더 열기", MenuRight::None),
];

/// 우회 칩 글자를 정한다. 세 막대가 모두 켜졌으면 "우회", 일부가 꺼졌으면 "우회 n/3"이고 두 번째 값이 true다.
fn chip_label(on: [bool; 3]) -> (String, bool) {
    let n = on.iter().filter(|&&b| b).count();
    if n == 3 {
        ("우회".to_owned(), false)
    } else {
        (format!("우회 {n}/3"), true)
    }
}

fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

fn text_w(p: &Painter, s: &str, size: f32) -> f32 {
    p.layout_no_wrap(s.to_owned(), FontId::proportional(size), TEXT).size().x
}

/// 상호작용 영역을 잡고 hover 여부와 응답을 돌려준다. 스크린샷 모드에서는 hover 상태를 그리지 않아 결과가 고정된다.
fn hit(ui: &Ui, rect: Rect, id: impl Hash, interactive: bool) -> (bool, Response) {
    let resp = ui.interact(rect, Id::new(id), Sense::click());
    (interactive && resp.hovered(), resp)
}

/// 선을 그리고 양 끝에 같은 굵기의 점을 찍어 둥근 끝을 흉내 낸다.
fn polyline(p: &Painter, pts: Vec<Pos2>, stroke: Stroke) {
    let r = stroke.width / 2.0;
    for end in [pts[0], pts[pts.len() - 1]] {
        p.circle_filled(end, r, stroke.color);
    }
    p.add(Shape::line(pts, stroke));
}

/// 아이콘을 Painter 선으로 그린다. 좌표는 명세 목업의 16단위 SVG 격자이고 c는 격자 중심(8, 8)의 화면 위치다.
fn draw_icon(p: &Painter, c: Pos2, icon: Icon, color: Color32) {
    let stroke = Stroke::new(1.8_f32, color);
    let g = |x: f32, y: f32| c + Vec2::new(x - 8.0, y - 8.0);
    match icon {
        Icon::Back => polyline(p, vec![g(10.0, 3.0), g(5.0, 8.0), g(10.0, 13.0)], stroke),
        Icon::Forward => polyline(p, vec![g(6.0, 3.0), g(11.0, 8.0), g(6.0, 13.0)], stroke),
        Icon::Reload => {
            // 반지름 5짜리 원호를 오른쪽 점에서 시계 방향으로 314.2도 돌린다.
            let arc: Vec<Pos2> = (0..=48)
                .map(|i| {
                    let a = (i as f32 / 48.0 * 314.2_f32).to_radians();
                    g(8.0 + 5.0 * a.cos(), 8.0 + 5.0 * a.sin())
                })
                .collect();
            polyline(p, arc, stroke);
            polyline(p, vec![g(13.0, 2.5), g(13.0, 5.0), g(10.5, 5.0)], stroke);
        }
        Icon::Download => {
            polyline(p, vec![g(8.0, 2.0), g(8.0, 10.0)], stroke);
            polyline(p, vec![g(4.5, 7.0), g(8.0, 10.5), g(11.5, 7.0)], stroke);
            polyline(p, vec![g(3.0, 13.0), g(13.0, 13.0)], stroke);
        }
        Icon::Bookmark => {
            p.add(Shape::closed_line(
                vec![g(4.0, 2.0), g(12.0, 2.0), g(12.0, 14.0), g(8.0, 11.0), g(4.0, 14.0)],
                stroke,
            ));
        }
        Icon::More => {
            for x in [3.5, 8.0, 12.5] {
                p.circle_filled(g(x, 8.0), 1.5, color);
            }
        }
        Icon::Plus => {
            polyline(p, vec![g(8.0, 3.0), g(8.0, 13.0)], stroke);
            polyline(p, vec![g(3.0, 8.0), g(13.0, 8.0)], stroke);
        }
        Icon::Minus => polyline(p, vec![g(3.0, 8.0), g(13.0, 8.0)], stroke),
        Icon::Close => {
            polyline(p, vec![g(4.5, 4.5), g(11.5, 11.5)], stroke);
            polyline(p, vec![g(11.5, 4.5), g(4.5, 11.5)], stroke);
        }
    }
}

/// 로딩 중인 탭의 회전 원호다. 배경 원은 dim, 위쪽 원호는 signal 색이다.
fn spinner(p: &Painter, c: Pos2) {
    p.circle_stroke(c, 5.0, Stroke::new(2.0_f32, DIM));
    let arc: Vec<Pos2> = (0..=8)
        .map(|i| {
            let a = (-135.0_f32 + i as f32 * 11.25).to_radians();
            c + Vec2::new(5.0 * a.cos(), 5.0 * a.sin())
        })
        .collect();
    p.add(Shape::line(arc, Stroke::new(2.0_f32, SIGNAL)));
}

/// 아이콘 버튼 하나를 그린다. 툴팁은 실제 실행 중에만 단다.
#[allow(clippy::too_many_arguments)]
fn icon_button(
    ui: &Ui,
    p: &Painter,
    rect: Rect,
    id: impl Hash,
    icon: Icon,
    color: Color32,
    active: bool,
    tip: &str,
    interactive: bool,
) {
    let (hov, resp) = hit(ui, rect, id, interactive);
    if active || hov {
        p.rect_filled(rect, RADIUS_BTN, LINE);
    }
    draw_icon(p, rect.center(), icon, color);
    if interactive {
        let _ = resp.on_hover_text(tip);
    }
}

/// 명세 치수의 세그먼트 컨트롤을 오른쪽 끝에 맞춰 그리고 왼쪽 끝 x를 돌려준다.
fn segment(p: &Painter, right: f32, cy: f32, labels: &[&str], active: usize) -> f32 {
    let widths: Vec<f32> = labels.iter().map(|l| text_w(p, l, 12.0) + 14.0).collect();
    let inner: f32 = widths.iter().sum::<f32>() + 2.0 * (labels.len() as f32 - 1.0);
    let bg = Rect::from_min_max(Pos2::new(right - inner - 4.0, cy - 12.0), Pos2::new(right, cy + 12.0));
    p.rect_filled(bg, 6.0, FIELD);
    let mut x = bg.left() + 2.0;
    for (i, (label, w)) in labels.iter().zip(&widths).enumerate() {
        let r = Rect::from_min_size(Pos2::new(x, cy - 10.0), Vec2::new(*w, 20.0));
        let on = i == active;
        if on {
            p.rect_filled(r, 4.0, LINE);
        }
        p.text(r.center(), Align2::CENTER_CENTER, *label, FontId::proportional(12.0), if on { TEXT } else { DIM });
        x += w + 2.0;
    }
    bg.left()
}

/// 스위치 30×16. 켜짐은 signal 바탕에 어두운 손잡이, 꺼짐은 회색 바탕에 밝은 손잡이다.
fn switch(p: &Painter, right: f32, cy: f32, on: bool) {
    let track = Rect::from_min_size(Pos2::new(right - 30.0, cy - 8.0), Vec2::new(30.0, 16.0));
    p.rect_filled(track, 8.0, if on { SIGNAL } else { OFF });
    let (kx, kc) = if on { (right - 8.0, KNOB_ON) } else { (right - 22.0, KNOB_OFF) };
    p.circle_filled(Pos2::new(kx, cy), 6.0, kc);
}

fn hline(p: &Painter, x0: f32, x1: f32, y: f32) {
    p.line_segment([Pos2::new(x0, y), Pos2::new(x1, y)], Stroke::new(1.0_f32, LINE));
}

/// 팝업과 메뉴 공통 배경(그림자, 채움, 테두리). 명세: 반경 10, 그림자 0 10 30 rgba(0,0,0,.45).
fn popup_bg(rect: Rect) -> Shape {
    let shadow = Shadow {
        offset: Vec2::new(0.0, 10.0),
        blur: 30.0,
        spread: 0.0,
        color: Color32::from_black_alpha(115),
    };
    Shape::Vec(vec![
        shadow.as_shape(rect, POPUP_RADIUS).into(),
        RectShape::filled(rect, POPUP_RADIUS, POPUP).into(),
        RectShape::stroke(rect, POPUP_RADIUS, Stroke::new(1.0_f32, LINE)).into(),
    ])
}

/// 우회 칩 패널의 스위치 행. 보조 설명이 있으면 행 높이 49, 없으면 32다(패딩 7px 4px).
fn switch_row(p: &Painter, x0: f32, x1: f32, y: &mut f32, label: &str, small: Option<&str>, on: bool) {
    let h = if small.is_some() { 49.0 } else { 32.0 };
    p.text(Pos2::new(x0 + 4.0, *y + 16.0), Align2::LEFT_CENTER, label, FontId::proportional(13.0), TEXT);
    if let Some(s) = small {
        p.text(Pos2::new(x0 + 4.0, *y + 34.5), Align2::LEFT_CENTER, s, FontId::proportional(11.0), DIM);
    }
    switch(p, x1 - 4.0, *y + h / 2.0, on);
    *y += h;
}

/// 구분선 하나(위아래 여백 6px 포함, 전체 13px).
fn sep(p: &Painter, x0: f32, x1: f32, y: &mut f32) {
    hline(p, x0, x1, *y + 6.0);
    *y += 13.0;
}

/// 우회 칩 패널. 목업 값을 그대로 쓴다(SNI 켬, DNS 끔, TLS 켬, 가림막 제거 켬, 광고 차단 끔, 팝업 뒤에서, 이 사이트 끔).
fn draw_panel(p: &Painter, left: f32, top: f32) {
    let x0 = left + 11.0;
    let x1 = left + PANEL_W - 11.0;
    let bg = p.add(Shape::Noop);
    let mut y = top + 11.0;

    p.text(Pos2::new(x0 + 4.0, y + 11.0), Align2::LEFT_CENTER, "example.com", bold(13.0), TEXT);
    p.text(Pos2::new(x1 - 4.0, y + 11.0), Align2::RIGHT_CENTER, "연결 3 · 실패 0", FontId::proportional(12.0), DIM);
    hline(p, x0, x1, y + 28.5);
    y += 35.0;

    switch_row(p, x0, x1, &mut y, "SNI 쪼개기", Some("서버 이름을 TCP 조각으로 나눔"), true);
    switch_row(p, x0, x1, &mut y, "암호화 DNS", Some("DoH 끔: 시스템 DNS 사용 중"), false);
    switch_row(p, x0, x1, &mut y, "TLS 레코드 분할", None, true);
    sep(p, x0, x1, &mut y);
    switch_row(p, x0, x1, &mut y, "가림막·레이어 광고 제거", None, true);
    switch_row(p, x0, x1, &mut y, "광고 도메인 차단", None, false);

    p.text(Pos2::new(x0 + 4.0, y + 16.0), Align2::LEFT_CENTER, "팝업", FontId::proportional(13.0), TEXT);
    segment(p, x1 - 4.0, y + 16.0, &["뒤에서", "새 탭", "차단", "가짜"], 0);
    y += 32.0;

    sep(p, x0, x1, &mut y);
    switch_row(p, x0, x1, &mut y, "이 사이트에만 적용", None, false);

    let rect = Rect::from_min_max(Pos2::new(left, top), Pos2::new(left + PANEL_W, y + 11.0));
    p.set(bg, popup_bg(rect));
}

/// ⋯ 메뉴. 항목 9개, 행 높이 32, 바깥 여백 6과 테두리 1이다.
fn draw_menu(p: &Painter, left: f32, top: f32) {
    let rect = Rect::from_min_size(Pos2::new(left, top), Vec2::new(MENU_W, 302.0));
    p.add(popup_bg(rect));
    let mut y = rect.top() + 7.0;
    for (label, right) in MENU_ITEMS {
        let row = Rect::from_min_size(Pos2::new(rect.left() + 7.0, y), Vec2::new(MENU_W - 14.0, 32.0));
        let cy = row.center().y;
        p.text(Pos2::new(row.left() + 10.0, cy), Align2::LEFT_CENTER, label, FontId::proportional(13.0), TEXT);
        match right {
            MenuRight::None => {}
            MenuRight::Text(t) => {
                p.text(Pos2::new(row.right() - 10.0, cy), Align2::RIGHT_CENTER, t, FontId::proportional(13.0), DIM);
            }
            MenuRight::Zoom => {
                draw_icon(p, Pos2::new(row.right() - 18.0, cy), Icon::Plus, DIM);
                let text_r = row.right() - 30.0;
                p.text(Pos2::new(text_r, cy), Align2::RIGHT_CENTER, "100%", FontId::proportional(13.0), DIM);
                let tw = text_w(p, "100%", 13.0);
                draw_icon(p, Pos2::new(text_r - tw - 12.0, cy), Icon::Minus, DIM);
            }
        }
        y += 32.0;
    }
}

/// 명세 목업 한 창을 그린다. 탭 줄 36, 탐색 줄 44, 본문(페이지 120 또는 여백 300)이다.
fn draw_window(ui: &mut Ui, win: usize, s: &Screen, interactive: bool) {
    let body_h = match s.body {
        Body::Page => PAGE_H,
        Body::Spacer => SPACER_H,
    };
    let (outer, _) = ui.allocate_exact_size(Vec2::new(WIN_W, TAB_ROW_H + NAV_H + body_h), Sense::hover());
    let p = ui.painter().with_clip_rect(outer);
    p.rect_filled(outer, Rounding::same(8.0), PAGE);

    // 탭 줄: 탭 220×30(위 모서리 8), 새 탭 버튼 32×32
    let row = Rect::from_min_size(outer.min, Vec2::new(WIN_W, TAB_ROW_H));
    let top_round = Rounding { nw: 8.0, ne: 8.0, sw: 0.0, se: 0.0 };
    p.rect_filled(row, Rounding { nw: 8.0, ne: 8.0, sw: 0.0, se: 0.0 }, CHROME);
    let mut x = row.left() + 8.0;
    for (i, t) in s.tabs.iter().enumerate() {
        let r = Rect::from_min_size(Pos2::new(x, row.bottom() - TAB_H), Vec2::new(TAB_W, TAB_H));
        if t.active {
            p.rect_filled(r, top_round, SURFACE);
        }
        let (hov, _) = hit(ui, r, (win, "tab", i), interactive);
        let fav = Pos2::new(x + 17.0, r.center().y);
        if t.loading {
            spinner(&p, fav);
        } else {
            p.rect_filled(Rect::from_center_size(fav, Vec2::splat(14.0)), 3.0, t.fav);
        }
        let title = Rect::from_min_max(Pos2::new(x + 32.0, r.top()), Pos2::new(x + TAB_W - 36.0, r.bottom()));
        p.with_clip_rect(title).text(
            Pos2::new(title.left(), r.center().y),
            Align2::LEFT_CENTER,
            t.title,
            FontId::proportional(13.0),
            if t.active { TEXT } else { DIM },
        );
        if t.active || hov {
            let xr = Rect::from_center_size(Pos2::new(x + TAB_W - 19.0, r.center().y), Vec2::splat(18.0));
            let (xh, _) = hit(ui, xr, (win, "close", i), interactive);
            if xh {
                p.rect_filled(xr, 4.0, LINE);
            }
            draw_icon(&p, xr.center(), Icon::Close, DIM);
        }
        x += TAB_W + 2.0;
    }
    let newtab = Rect::from_min_size(Pos2::new(x, row.bottom() - 2.0 - ICON_BTN), Vec2::splat(ICON_BTN));
    let (nh, _) = hit(ui, newtab, (win, "newtab"), interactive);
    if nh {
        p.rect_filled(newtab, RADIUS_BTN, LINE);
    }
    draw_icon(&p, newtab.center(), Icon::Plus, DIM);

    // 탐색 줄: 배경 surface, 아래 1px 검은 선
    let nav = Rect::from_min_size(Pos2::new(outer.left(), row.bottom()), Vec2::new(WIN_W, NAV_H));
    p.rect_filled(nav, 0.0, SURFACE);
    let cy = nav.top() + (NAV_H - 1.0) / 2.0;
    let slot = |x: f32| Rect::from_min_size(Pos2::new(x, cy - ICON_BTN / 2.0), Vec2::splat(ICON_BTN));
    let back = slot(nav.left() + 8.0);
    let fwd = slot(back.right() + 4.0);
    let reload = slot(fwd.right() + 4.0);
    let menu = slot(nav.right() - 8.0 - ICON_BTN);
    let bookmark = slot(menu.left() - 4.0 - ICON_BTN);
    let download = s.download.map(|_| slot(bookmark.left() - 4.0 - ICON_BTN));
    let first_right = download.unwrap_or(bookmark);
    let omni = Rect::from_min_max(
        Pos2::new(reload.right() + 10.0, cy - OMNI_H / 2.0),
        Pos2::new(first_right.left() - 10.0, cy + OMNI_H / 2.0),
    );

    icon_button(ui, &p, back, (win, "back"), Icon::Back, TEXT, false, "뒤로 (Alt+←)", interactive);
    icon_button(ui, &p, fwd, (win, "fwd"), Icon::Forward, DISABLED, false, "앞으로 (Alt+→)", interactive);
    icon_button(ui, &p, reload, (win, "reload"), Icon::Reload, TEXT, false, "새로고침 (F5)", interactive);

    // 주소창(알약형 32, 배경 field, 포커스 때 signal 테두리)
    p.rect_filled(omni, OMNI_H / 2.0, FIELD);
    if s.focused {
        p.rect_stroke(omni.shrink(0.5), OMNI_H / 2.0, Stroke::new(1.0_f32, SIGNAL));
    }
    let (label, partial) = chip_label(s.chip);
    let chip_w = 8.0 + 13.0 + 6.0 + text_w(&p, &label, 12.0) + 9.0;
    let chip = Rect::from_min_size(Pos2::new(omni.left() + 4.0, cy - CHIP_H / 2.0), Vec2::new(chip_w, CHIP_H));
    p.rect_filled(chip, CHIP_H / 2.0, CHIP);
    for (i, on) in s.chip.iter().enumerate() {
        let bar = Rect::from_min_size(Pos2::new(chip.left() + 8.0 + i as f32 * 5.0, cy - 6.0), Vec2::new(3.0, 12.0));
        p.rect_filled(bar, 1.0, if *on { SIGNAL } else { OFF });
    }
    p.text(
        Pos2::new(chip.left() + 27.0, cy),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(12.0),
        if partial { ALERT } else { SIGNAL },
    );

    let star = Rect::from_center_size(Pos2::new(omni.right() - 6.0 - 13.0, cy), Vec2::splat(26.0));
    let (glyph, star_color) = if s.star { ("★", SIGNAL) } else { ("☆", DIM) };
    p.text(star.center(), Align2::CENTER_CENTER, glyph, FontId::proportional(13.0), star_color);
    let mut right_limit = star.left() - 8.0;
    if s.zoom != 100 {
        let zt = format!("{}%", s.zoom);
        let zw = text_w(&p, &zt, 12.0) + 16.0;
        let zr = Rect::from_min_size(Pos2::new(right_limit - zw, cy - 9.0), Vec2::new(zw, 18.0));
        p.rect_filled(zr, 9.0, LINE);
        p.text(zr.center(), Align2::CENTER_CENTER, zt, FontId::proportional(12.0), TEXT);
        right_limit = zr.left() - 8.0;
    }
    let url = p.with_clip_rect(Rect::from_min_max(
        Pos2::new(chip.right() + 8.0, omni.top()),
        Pos2::new(right_limit, omni.bottom()),
    ));
    let host = url.text(Pos2::new(chip.right() + 8.0, cy), Align2::LEFT_CENTER, s.host, FontId::proportional(13.0), TEXT);
    url.text(
        Pos2::new(host.right(), cy),
        Align2::LEFT_CENTER,
        s.path,
        FontId::proportional(13.0),
        if s.focused { TEXT } else { DIM },
    );

    if let Some(n) = s.download {
        let dl = download.unwrap_or(bookmark);
        draw_icon(&p, dl.center(), Icon::Download, TEXT);
        let count = n.to_string();
        let bw = (text_w(&p, &count, 10.0) + 6.0).max(14.0);
        let badge = Rect::from_min_size(Pos2::new(dl.right() - 2.0 - bw, dl.top() + 2.0), Vec2::new(bw, 14.0));
        p.rect_filled(badge, 7.0, SIGNAL);
        p.text(badge.center(), Align2::CENTER_CENTER, count, FontId::proportional(10.0), BADGE_TEXT);
        icon_button(ui, &p, dl, (win, "download"), Icon::Download, TEXT, false, "다운로드", interactive);
    }
    icon_button(ui, &p, bookmark, (win, "bookmark"), Icon::Bookmark, TEXT, false, "북마크 목록", interactive);
    icon_button(
        ui,
        &p,
        menu,
        (win, "menu"),
        Icon::More,
        TEXT,
        s.overlay == Overlay::Menu,
        "더보기 메뉴",
        interactive,
    );
    p.line_segment(
        [Pos2::new(nav.left(), nav.bottom() - 0.5), Pos2::new(nav.right(), nav.bottom() - 0.5)],
        Stroke::new(1.0_f32, Color32::BLACK),
    );

    // 본문
    let body = Rect::from_min_size(Pos2::new(outer.left(), nav.bottom()), Vec2::new(WIN_W, body_h));
    p.rect_filled(body, Rounding { nw: 0.0, ne: 0.0, sw: 8.0, se: 8.0 }, PAGE);
    if s.body == Body::Page {
        p.text(body.center(), Align2::CENTER_CENTER, "페이지", FontId::proportional(13.0), PAGE_TEXT);
    }

    // 패널과 메뉴는 탐색 줄 아래 -4px에 붙고, 창 밖으로 나간 부분은 잘린다.
    let pop_top = nav.bottom() - 4.0;
    match s.overlay {
        Overlay::Closed => {}
        Overlay::Panel => draw_panel(&p, outer.left() + 96.0, pop_top),
        Overlay::Menu => draw_menu(&p, outer.right() - 8.0 - MENU_W, pop_top),
    }
    p.rect_stroke(outer.shrink(0.5), 8.0, Stroke::new(1.0_f32, Color32::BLACK));
}

fn draw_gallery(ui: &mut Ui, interactive: bool) {
    ui.spacing_mut().item_spacing = Vec2::ZERO;
    for (i, s) in SCREENS.iter().enumerate() {
        if i > 0 {
            ui.add_space(SECTION_GAP);
        }
        let (head, _) = ui.allocate_exact_size(Vec2::new(WIN_W, HEAD_H), Sense::hover());
        let _ = ui.painter().text(head.left_center(), Align2::LEFT_CENTER, s.heading, bold(13.0), DIM);
        ui.add_space(8.0);
        draw_window(ui, i, s, interactive);
    }
}

/// 글꼴과 색 토큰을 egui에 등록한다. 맑은 고딕이 없어도 실행되도록 파일이 없으면 건너뛴다.
fn install_theme(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut regular = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    if let Ok(bytes) = std::fs::read(MALGUN) {
        fonts.font_data.insert("malgun".to_owned(), egui::FontData::from_owned(bytes));
        regular.insert(0, "malgun".to_owned());
    }
    let mut bold_list = regular.clone();
    if let Ok(bytes) = std::fs::read(MALGUN_BOLD) {
        fonts.font_data.insert("malgun_bold".to_owned(), egui::FontData::from_owned(bytes));
        bold_list.insert(0, "malgun_bold".to_owned());
    }
    fonts.families.insert(FontFamily::Proportional, regular);
    fonts.families.insert(FontFamily::Name("bold".into()), bold_list);
    ctx.set_fonts(fonts);

    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT);
    v.window_fill = POPUP;
    v.panel_fill = BODY;
    v.extreme_bg_color = FIELD;
    v.selection.bg_fill = LINE;
    v.widgets.noninteractive.bg_fill = SURFACE;
    v.widgets.inactive.bg_fill = SURFACE;
    v.widgets.hovered.bg_fill = LINE;
    v.widgets.active.bg_fill = LINE;
    v.widgets.open.bg_fill = LINE;
    ctx.set_visuals(v);
}

/// PNG 저장 인자를 읽는다. 인자가 없으면 None이다.
fn parse_args() -> Result<Option<PathBuf>, String> {
    let mut args = std::env::args().skip(1);
    let mut shot = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--screenshot" => {
                let path = args.next().ok_or("--screenshot 뒤에 저장 경로가 필요합니다")?;
                shot = Some(PathBuf::from(path));
            }
            other => return Err(format!("알 수 없는 인자: {other}")),
        }
    }
    Ok(shot)
}

fn save_png(image: &egui::ColorImage, path: &Path) -> Result<(), String> {
    let [w, h] = image.size;
    let raw: Vec<u8> = image.pixels.iter().flat_map(|px| px.to_srgba_unmultiplied()).collect();
    let buf = image::RgbaImage::from_raw(w as u32, h as u32, raw).ok_or("픽셀 버퍼 크기가 맞지 않습니다")?;
    buf.save(path).map_err(|e| e.to_string())
}

struct Gallery {
    shot: Option<PathBuf>,
    frames: u32,
}

impl eframe::App for Gallery {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(path) = &self.shot {
            let image = ctx.input(|i| {
                i.raw.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            });
            match image {
                Some(image) => {
                    if let Err(e) = save_png(&image, path) {
                        eprintln!("PNG 저장 실패: {e}");
                        std::process::exit(1);
                    }
                    println!("{}", path.display());
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                None => {
                    self.frames += 1;
                    if self.frames == WARMUP_FRAMES {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
                    }
                    if self.frames > TIMEOUT_FRAMES {
                        eprintln!("스크린샷 응답이 없습니다");
                        std::process::exit(1);
                    }
                    ctx.request_repaint();
                }
            }
        }
        let interactive = self.shot.is_none();
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BODY).inner_margin(BODY_PAD))
            .show(ctx, |ui| draw_gallery(ui, interactive));
    }
}

fn main() {
    let shot = match parse_args() {
        Ok(shot) => shot,
        Err(e) => {
            eprintln!("{e}\n사용법: ui_gallery [--screenshot <저장경로.png>]");
            std::process::exit(2);
        }
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([GALLERY_W, GALLERY_H])
            .with_title("UI 갤러리 · 명세 목업 검증"),
        ..Default::default()
    };
    let result = eframe::run_native(
        "ui-gallery",
        options,
        Box::new(move |cc| {
            install_theme(&cc.egui_ctx);
            Ok(Box::new(Gallery { shot, frames: 0 }))
        }),
    );
    if let Err(e) = result {
        eprintln!("창을 열지 못했습니다: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::chip_label;

    #[test]
    fn chip_label_모두_켜지면_우회() {
        assert_eq!(chip_label([true, true, true]), ("우회".to_owned(), false));
    }

    #[test]
    fn chip_label_일부_꺼지면_개수와_경고() {
        assert_eq!(chip_label([true, false, true]), ("우회 2/3".to_owned(), true));
    }
}
