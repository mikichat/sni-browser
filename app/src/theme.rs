// 테마 색 토큰, egui 스타일 적용, 선 아이콘 그리기를 담당하는 모듈

use eframe::egui;

/// 명세의 색 토큰. 화면 요소는 이 값만 쓴다.
pub mod color {
    use eframe::egui::Color32;

    pub const CHROME: Color32 = Color32::from_rgb(0x20, 0x25, 0x2D);
    pub const SURFACE: Color32 = Color32::from_rgb(0x2A, 0x30, 0x39);
    pub const FIELD: Color32 = Color32::from_rgb(0x17, 0x1B, 0x21);
    pub const LINE: Color32 = Color32::from_rgb(0x36, 0x3D, 0x48);
    pub const TEXT: Color32 = Color32::from_rgb(0xDC, 0xE3, 0xEA);
    pub const DIM: Color32 = Color32::from_rgb(0x8A, 0x95, 0xA3);
    pub const SIGNAL: Color32 = Color32::from_rgb(0xF0, 0xB2, 0x3A);
    pub const ALERT: Color32 = Color32::from_rgb(0xE5, 0x67, 0x5A);
    pub const PANEL: Color32 = Color32::from_rgb(0x2E, 0x35, 0x40);
    /// 우회 칩 바탕.
    pub const CHIP: Color32 = Color32::from_rgb(0x23, 0x2A, 0x33);
    /// 꺼진 막대와 꺼진 스위치 바탕.
    pub const OFF: Color32 = Color32::from_rgb(0x4A, 0x53, 0x5F);
    /// 켜진 스위치의 어두운 손잡이.
    pub const KNOB_ON: Color32 = Color32::from_rgb(0x1D, 0x1D, 0x1D);
    /// 꺼진 스위치의 밝은 손잡이.
    pub const KNOB_OFF: Color32 = Color32::from_rgb(0xAE, 0xB6, 0xC0);
}

/// 선 두께. 축척과 관계없이 고정한다.
const STROKE_WIDTH: f32 = 1.8;
/// 위젯 테두리와 포커스 테두리 두께.
const HAIRLINE: f32 = 1.0;
/// 아이콘 좌표의 기준 칸 크기.
const BASE: f32 = 16.0;
/// 아이콘 버튼 크기.
const BUTTON_SIZE: f32 = 32.0;
/// 아이콘 버튼과 위젯의 모서리 반경.
const BUTTON_ROUNDING: f32 = 6.0;
/// 버튼 안에 그리는 아이콘 크기.
const ICON_SIZE: f32 = 16.0;

/// 툴바 아이콘 종류.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Back,
    Forward,
    Reload,
    Stop,
    Download,
    Bookmarks,
    More,
    Plus,
    Close,
    Star,
    StarFilled,
    Minus,
}

/// egui 스타일을 토큰 값으로 덮어쓴다. 다크 기준이다.
pub fn apply(ctx: &egui::Context) {
    ctx.style_mut(|style| {
        style.visuals = visuals();
        style.spacing.item_spacing = egui::vec2(4.0, 4.0);
        style.spacing.button_padding = egui::vec2(8.0, 4.0);
        style.spacing.window_margin = egui::Margin::same(10.0);
        style.spacing.menu_margin = egui::Margin::same(6.0);
    });
}

fn visuals() -> egui::Visuals {
    let mut v = egui::Visuals::dark();
    v.window_fill = color::PANEL;
    v.panel_fill = color::SURFACE;
    v.extreme_bg_color = color::FIELD;
    v.window_stroke = egui::Stroke::new(HAIRLINE, color::LINE);
    v.window_rounding = egui::Rounding::same(10.0);
    v.menu_rounding = egui::Rounding::same(10.0);
    v.window_shadow = popup_shadow();
    v.popup_shadow = popup_shadow();
    v.selection.bg_fill = egui::Color32::from_rgba_unmultiplied(0xF0, 0xB2, 0x3A, 0x59);
    v.selection.stroke = egui::Stroke::new(HAIRLINE, color::SIGNAL);

    let line_stroke = egui::Stroke::new(HAIRLINE, color::LINE);
    v.widgets.noninteractive = widget(color::SURFACE, color::SURFACE, line_stroke, color::TEXT);
    v.widgets.inactive = widget(color::FIELD, color::SURFACE, egui::Stroke::NONE, color::TEXT);
    v.widgets.hovered = widget(color::LINE, color::LINE, egui::Stroke::NONE, color::TEXT);
    v.widgets.active = widget(color::LINE, color::LINE, egui::Stroke::NONE, color::TEXT);
    v.widgets.open = widget(color::PANEL, color::PANEL, line_stroke, color::TEXT);
    v
}

fn widget(
    bg: egui::Color32,
    weak: egui::Color32,
    stroke: egui::Stroke,
    fg: egui::Color32,
) -> egui::style::WidgetVisuals {
    egui::style::WidgetVisuals {
        bg_fill: bg,
        weak_bg_fill: weak,
        bg_stroke: stroke,
        rounding: egui::Rounding::same(BUTTON_ROUNDING),
        fg_stroke: egui::Stroke::new(HAIRLINE, fg),
        expansion: 0.0,
    }
}

/// 팝업과 메뉴 그림자. CSS의 `0 10 30 rgba(0,0,0,.45)`에 해당한다.
fn popup_shadow() -> egui::Shadow {
    egui::Shadow {
        offset: egui::vec2(0.0, 10.0),
        blur: 30.0,
        spread: 0.0,
        color: egui::Color32::from_black_alpha(115),
    }
}

/// 아이콘을 `painter`로 그린다. 도형 계산은 `icon_shapes`에 둔다.
pub fn paint_icon(
    painter: &egui::Painter,
    rect: egui::Rect,
    icon: Icon,
    color: egui::Color32,
) {
    painter.extend(icon_shapes(icon, rect, color));
}

/// 32×32 아이콘 버튼. hover는 LINE 배경, 비활성은 흐린 색이고 클릭을 받지 않는다.
pub fn icon_button(
    ui: &mut egui::Ui,
    icon: Icon,
    tooltip: &str,
    enabled: bool,
) -> egui::Response {
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(egui::vec2(BUTTON_SIZE, BUTTON_SIZE), sense);
    let painter = ui.painter();
    if enabled && response.hovered() {
        painter.rect_filled(rect, BUTTON_ROUNDING, color::LINE);
    }
    if response.has_focus() {
        painter.rect_stroke(rect, BUTTON_ROUNDING, egui::Stroke::new(HAIRLINE, color::SIGNAL));
    }
    let ink = if enabled { color::TEXT } else { color::DIM };
    let icon_rect = egui::Rect::from_center_size(rect.center(), egui::vec2(ICON_SIZE, ICON_SIZE));
    paint_icon(painter, icon_rect, icon, ink);
    response.on_hover_text(tooltip)
}

fn stroke(color: egui::Color32) -> egui::Stroke {
    egui::Stroke::new(STROKE_WIDTH, color)
}

/// 열린 선을 추가한다. egui 0.29는 선 끝 모양을 지원하지 않아서 양 끝에 원을 덧댄다.
fn open_path(out: &mut Vec<egui::Shape>, pts: &[egui::Pos2], color: egui::Color32) {
    out.push(egui::Shape::line(pts.to_vec(), stroke(color)));
    let r = STROKE_WIDTH / 2.0;
    out.push(egui::Shape::circle_filled(pts[0], r, color));
    out.push(egui::Shape::circle_filled(pts[pts.len() - 1], r, color));
}

/// 16×16 기준 좌표를 rect 가운데에 균일 축척으로 맞춘 도형 목록을 만든다.
fn icon_shapes(icon: Icon, rect: egui::Rect, color: egui::Color32) -> Vec<egui::Shape> {
    let scale = rect.width().min(rect.height()) / BASE;
    let origin = rect.center() - egui::vec2(BASE, BASE) * (scale / 2.0);
    let p = |x: f32, y: f32| origin + egui::vec2(x, y) * scale;
    let mut out = Vec::new();
    match icon {
        Icon::Back => {
            open_path(&mut out, &[p(10.0, 3.0), p(5.0, 8.0), p(10.0, 13.0)], color);
        }
        Icon::Forward => {
            open_path(&mut out, &[p(6.0, 3.0), p(11.0, 8.0), p(6.0, 13.0)], color);
        }
        Icon::Reload => {
            // 중심 (8, 8), 반지름 5의 원호를 약 314도 돈 뒤 화살촉을 붙인다.
            let arc: Vec<egui::Pos2> = (0..=32)
                .map(|i| {
                    let t = 314.2_f32.to_radians() * i as f32 / 32.0;
                    p(8.0 + 5.0 * t.cos(), 8.0 + 5.0 * t.sin())
                })
                .collect();
            open_path(&mut out, &arc, color);
            open_path(&mut out, &[p(13.0, 2.5), p(13.0, 5.0), p(10.5, 5.0)], color);
        }
        Icon::Stop => {
            open_path(&mut out, &[p(4.0, 4.0), p(12.0, 12.0)], color);
            open_path(&mut out, &[p(12.0, 4.0), p(4.0, 12.0)], color);
        }
        Icon::Close => {
            open_path(&mut out, &[p(4.5, 4.5), p(11.5, 11.5)], color);
            open_path(&mut out, &[p(11.5, 4.5), p(4.5, 11.5)], color);
        }
        Icon::Download => {
            open_path(&mut out, &[p(8.0, 2.0), p(8.0, 10.0)], color);
            open_path(&mut out, &[p(4.5, 7.0), p(8.0, 10.5), p(11.5, 7.0)], color);
            open_path(&mut out, &[p(3.0, 13.0), p(13.0, 13.0)], color);
        }
        Icon::Bookmarks => {
            let pts = vec![p(4.0, 2.0), p(12.0, 2.0), p(12.0, 14.0), p(8.0, 11.0), p(4.0, 14.0)];
            out.push(egui::Shape::closed_line(pts, stroke(color)));
        }
        Icon::More => {
            for x in [3.5, 8.0, 12.5] {
                out.push(egui::Shape::circle_filled(p(x, 8.0), STROKE_WIDTH / 2.0, color));
            }
        }
        Icon::Plus => {
            open_path(&mut out, &[p(8.0, 3.0), p(8.0, 13.0)], color);
            open_path(&mut out, &[p(3.0, 8.0), p(13.0, 8.0)], color);
        }
        Icon::Minus => {
            open_path(&mut out, &[p(3.0, 8.0), p(13.0, 8.0)], color);
        }
        Icon::Star | Icon::StarFilled => {
            // 바깥 반지름 6.5, 안쪽 반지름 2.6인 다섯 꼭짓점 별.
            let tips: Vec<egui::Pos2> = (0..10)
                .map(|i| {
                    let r = if i % 2 == 0 { 6.5 } else { 2.6 };
                    let a = (-90.0_f32 + 36.0 * i as f32).to_radians();
                    p(8.0 + r * a.cos(), 8.0 + r * a.sin())
                })
                .collect();
            if icon == Icon::StarFilled {
                // 별은 오목 다각형이라 중심에서 꼭짓점 쌍마다 볼록 삼각형으로 나눠 채운다.
                let center = p(8.0, 8.0);
                for i in 0..tips.len() {
                    let next = tips[(i + 1) % tips.len()];
                    let tri = vec![center, tips[i], next];
                    out.push(egui::Shape::convex_polygon(tri, color, egui::Stroke::NONE));
                }
            }
            out.push(egui::Shape::closed_line(tips, stroke(color)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Icon; 12] = [
        Icon::Back,
        Icon::Forward,
        Icon::Reload,
        Icon::Stop,
        Icon::Download,
        Icon::Bookmarks,
        Icon::More,
        Icon::Plus,
        Icon::Close,
        Icon::Star,
        Icon::StarFilled,
        Icon::Minus,
    ];

    fn test_rects() -> Vec<egui::Rect> {
        vec![
            // 아이콘 기본 크기.
            egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(16.0, 16.0)),
            // 원점에서 떨어진 위치.
            egui::Rect::from_min_size(egui::pos2(100.0, 50.0), egui::vec2(16.0, 16.0)),
            // 아이콘 버튼 크기.
            egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(32.0, 32.0)),
            // 가로세로가 다른 rect.
            egui::Rect::from_min_size(egui::pos2(10.0, 10.0), egui::vec2(12.0, 20.0)),
        ]
    }

    #[test]
    fn icon_shapes_stay_inside_rect() {
        for icon in ALL {
            for rect in test_rects() {
                let shapes = icon_shapes(icon, rect, color::TEXT);
                assert!(!shapes.is_empty(), "{icon:?}에 도형이 없다");
                let bound = rect.expand(0.01);
                for shape in &shapes {
                    let shape_rect = shape.visual_bounding_rect();
                    assert!(
                        bound.contains_rect(shape_rect),
                        "{icon:?}의 도형 {shape_rect:?}이 rect {rect:?} 밖에 있다"
                    );
                }
            }
        }
    }

    #[test]
    fn apply_sets_token_colors() {
        let ctx = egui::Context::default();
        apply(&ctx);
        let style = ctx.style();
        assert!(style.visuals.dark_mode);
        assert_eq!(style.visuals.window_fill, color::PANEL);
        assert_eq!(style.visuals.extreme_bg_color, color::FIELD);
    }
}
