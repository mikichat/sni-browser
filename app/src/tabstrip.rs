//! 탭 줄 위젯: 탭 그리기, 클릭·가운데 클릭·✕·드래그 판정, 가로 스크롤, 탭 폭과 제목 말줄임 계산 (r15-tabstrip)
#![allow(dead_code)]

use std::f32::consts::{PI, TAU};
use std::time::Duration;

use eframe::egui::{
    Align2, Color32, FontId, Mesh, Painter, Pos2, Rect, Rounding, Sense, Shape, Stroke, Ui, Vec2,
};

// 색 토큰은 toolbar-spec.md의 값이다. 다른 모듈과 공유하게 되면 한 곳으로 모은다.
const CHROME: Color32 = Color32::from_rgb(0x20, 0x25, 0x2D);
const SURFACE: Color32 = Color32::from_rgb(0x2A, 0x30, 0x39);
const LINE: Color32 = Color32::from_rgb(0x36, 0x3D, 0x48);
const TEXT: Color32 = Color32::from_rgb(0xDC, 0xE3, 0xEA);
const DIM: Color32 = Color32::from_rgb(0x8A, 0x95, 0xA3);
const SIGNAL: Color32 = Color32::from_rgb(0xF0, 0xB2, 0x3A);

const TAB_W_MAX: f32 = 220.0;
const TAB_W_MIN: f32 = 120.0;
const TAB_H: f32 = 30.0;
const TAB_RADIUS: f32 = 8.0;
const TAB_GAP: f32 = 2.0;
const STRIP_PAD: f32 = 8.0;
const PAD_X: f32 = 10.0;
const SPIN_SLOT: f32 = 12.0 + 8.0; // 회전 원호 지름 12와 제목 앞 간격 8
const SPIN_R: f32 = 5.0;
const SPIN_SPEED: f64 = 4.0; // 초당 라디안
const SPIN_FRAME: Duration = Duration::from_millis(33);
const CLOSE_SIZE: f32 = 18.0;
const CLOSE_GAP: f32 = 6.0; // ✕와 제목 사이 여백. ✕ 자리는 항상 비워 둬서 hover해도 제목이 움직이지 않는다.
const NEW_SIZE: f32 = 28.0;
const NEW_MARGIN_BOTTOM: f32 = 2.0;
const ICON_STROKE: f32 = 1.8;
const ICON_HALF: f32 = 4.5;
const FADE_W: f32 = 16.0; // 양 끝 흐림 그라데이션 폭
const DRAG_ALPHA: f32 = 0.55; // 끌리는 탭의 불투명도 배수
const DROP_LINE_W: f32 = 2.0;

/// 탭 하나의 표시 정보. 제목은 호출하는 쪽의 문자열을 빌린다.
#[derive(Debug, Clone, Copy)]
pub struct TabView<'a> {
    pub id: u64,
    pub title: &'a str,
    pub loading: bool,
    pub active: bool,
}

/// 탭 줄에서 사용자가 누른 동작. 호출하는 쪽이 탭 목록에 반영한다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TabAction {
    /// 탭 본문을 눌러 활성화한다.
    Activate(u64),
    /// ✕를 누르거나 가운데 버튼을 누른다.
    Close(u64),
    /// 끝의 + 버튼.
    New,
    /// 드래그를 놓았다. `to`는 옮긴 뒤의 최종 위치(0부터)다.
    Move { id: u64, to: usize },
}

/// 가로 스크롤 상태. 탭 줄의 `ui.id()`에 묶어 프레임 사이에 보관한다.
#[derive(Debug, Clone, Copy, Default)]
struct ScrollState {
    offset: f32,
    last_active: Option<u64>,
}

/// 탭 하나를 그리는 방식. `alpha`는 불투명도 배수다.
#[derive(Debug, Clone, Copy)]
struct TabStyle {
    show_close: bool,
    close_hover: bool,
    alpha: f32,
}

/// 탭 폭을 정한다. 220을 넘지 않고 120 아래로 내려가지 않는다. 남는 폭은 탭끼리 균등하게 나눈다.
pub fn layout_tab_widths(available: f32, count: usize) -> Vec<f32> {
    if count == 0 {
        return Vec::new();
    }
    let each = (available / count as f32).clamp(TAB_W_MIN, TAB_W_MAX);
    vec![each; count]
}

/// 제목을 `max_w` 안에 맞춘다. 넘치면 뒤를 `…`로 줄인다. `measure`는 문자열의 픽셀 폭을 돌려준다.
pub fn ellipsize(title: &str, max_w: f32, measure: impl Fn(&str) -> f32) -> String {
    if measure(title) <= max_w {
        return title.to_owned();
    }
    let chars: Vec<char> = title.chars().collect();
    let with_dots = |n: usize| chars[..n].iter().collect::<String>() + "…";
    // 맞는 가장 긴 앞부분을 이분 탐색으로 찾는다.
    let (mut lo, mut hi) = (0usize, chars.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if measure(&with_dots(mid)) <= max_w {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    with_dots(lo)
}

/// 드래그한 탭의 최종 위치. `centers`는 모든 탭의 가운데 x이고, `own`은 옮기는 탭의 현재 위치다.
/// 옮기는 탭을 뺀 나머지 중 포인터보다 왼쪽에 있는 탭 수가 최종 위치가 된다.
pub fn drop_index(own: usize, pointer_x: f32, centers: &[f32]) -> usize {
    centers
        .iter()
        .enumerate()
        .filter(|&(i, &c)| i != own && c < pointer_x)
        .count()
}

/// 가로 스크롤 최대 이동량. 내용이 보이는 폭 안에 다 들어가면 0이다.
pub fn max_scroll(content_w: f32, view_w: f32) -> f32 {
    (content_w - view_w).max(0.0)
}

/// 탭 `left..right`가 보이도록 스크롤 위치를 맞춘다. 이미 보이면 `offset`을 그대로 돌려준다.
pub fn reveal_offset(offset: f32, left: f32, right: f32, view_w: f32) -> f32 {
    if left < offset {
        left
    } else if right > offset + view_w {
        right - view_w
    } else {
        offset
    }
}

/// 드롭 선의 x. `spans`는 옮기는 탭을 뺀 나머지 탭의 (왼쪽, 오른쪽)이고 `to`는 최종 위치다.
/// 탭 사이면 간격 한가운데, 맨 앞이나 맨 뒤면 가장자리에서 간격 절반만큼 바깥이다. 나머지 탭이 없으면 None이다.
pub fn drop_line_x(spans: &[(f32, f32)], to: usize) -> Option<f32> {
    let (first, last) = (spans.first()?, spans.last()?);
    Some(if to == 0 {
        first.0 - TAB_GAP / 2.0
    } else if to >= spans.len() {
        last.1 + TAB_GAP / 2.0
    } else {
        (spans[to - 1].1 + spans[to].0) / 2.0
    })
}

/// 탭 줄을 `height` 높이로 그리고, 이번 프레임에 누른 동작을 돌려준다.
/// 탭은 높이 30으로 줄 아래에 맞춘다. + 버튼은 오른쪽에 고정하고, 탭은 그 왼쪽 칸 안에서 가로로 흐른다.
/// 내용이 넘치면 마우스 휠로 스크롤하고, 활성 탭이 바뀌면 그 탭이 보이도록 맞춘다.
pub fn tab_strip(ui: &mut Ui, tabs: &[TabView], height: f32) -> Vec<TabAction> {
    let mut actions = Vec::new();
    let (strip, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    let painter = ui.painter().clone();
    painter.rect_filled(strip, 0.0, CHROME);

    let n = tabs.len();
    let tab_h = TAB_H.min(height);
    let top = strip.bottom() - tab_h;
    let plus = Rect::from_min_size(
        Pos2::new(strip.right() - STRIP_PAD - NEW_SIZE, strip.bottom() - NEW_MARGIN_BOTTOM - NEW_SIZE),
        Vec2::splat(NEW_SIZE),
    );
    let view = Rect::from_min_max(
        Pos2::new(strip.left() + STRIP_PAD, top),
        Pos2::new(plus.left() - TAB_GAP, strip.bottom()),
    );
    let view_w = view.width();

    // 내용이 보이는 폭에 다 들어가면 균등하게 나누고, 넘치면 최소 폭으로 두고 스크롤한다.
    let widths = layout_tab_widths(view_w - TAB_GAP * n.saturating_sub(1) as f32, n);
    let mut lefts = Vec::with_capacity(n);
    let mut x = 0.0;
    for w in &widths {
        lefts.push(x);
        x += w + TAB_GAP;
    }
    let content_w = (x - TAB_GAP).max(0.0);

    let state_id = ui.id().with("tabstrip-scroll");
    let mut st: ScrollState = ui.data(|d| d.get_temp(state_id)).unwrap_or_default();
    let max = max_scroll(content_w, view_w);
    let active_idx = tabs.iter().position(|t| t.active);
    let active_id = active_idx.map(|i| tabs[i].id);
    if active_id != st.last_active {
        if let Some(i) = active_idx {
            st.offset = reveal_offset(st.offset, lefts[i], lefts[i] + widths[i], view_w);
        }
        st.last_active = active_id;
    }
    if max > 0.0 && ui.rect_contains_pointer(strip) {
        let d = ui.input(|i| i.raw_scroll_delta);
        // 세로 휠을 아래로 굴리면 탭 줄이 왼쪽으로 가고 오른쪽 탭이 보인다. 가로 휠과 Shift+휠도 같은 방향이다.
        st.offset -= d.x + d.y;
    }
    st.offset = st.offset.clamp(0.0, max);
    ui.data_mut(|d| d.insert_temp(state_id, st));

    let origin_x = view.left() - st.offset;
    let rects: Vec<Rect> = lefts
        .iter()
        .zip(&widths)
        .map(|(l, w)| Rect::from_min_size(Pos2::new(origin_x + l, top), Vec2::new(*w, tab_h)))
        .collect();
    let centers: Vec<f32> = rects.iter().map(|r| r.center().x).collect();

    let time = ui.input(|i| i.time);
    let clip = painter.with_clip_rect(view);
    let mut spinning = false;
    // 끌리는 탭은 루프 끝에서 따로 그린다: (탭 번호, 그리는 방식, 포인터 위치)
    let mut dragging: Option<(usize, TabStyle, Option<Pos2>)> = None;

    for (i, (tab, rect)) in tabs.iter().zip(&rects).enumerate() {
        let vis = rect.intersect(view);
        if !vis.is_positive() {
            continue;
        }
        let resp = ui.interact(vis, ui.id().with(("tab", tab.id)), Sense::click_and_drag());
        let show_close = tab.active || resp.hovered();
        let close_vis = close_rect(*rect).intersect(view);
        let close = (show_close && close_vis.is_positive())
            .then(|| ui.interact(close_vis, ui.id().with(("close", tab.id)), Sense::click()));
        let close_hover = close.as_ref().is_some_and(|c| c.hovered());
        let close_clicked = close.as_ref().is_some_and(|c| c.clicked());
        if tab.loading {
            spinning = true;
        }

        let style = TabStyle { show_close, close_hover, alpha: 1.0 };
        if resp.dragged() {
            dragging = Some((i, style, resp.interact_pointer_pos()));
        } else {
            draw_tab(ui, &clip, *rect, tab, style, time);
        }

        if close_clicked || resp.middle_clicked() {
            actions.push(TabAction::Close(tab.id));
        } else if resp.clicked() {
            actions.push(TabAction::Activate(tab.id));
        }
        if resp.drag_stopped() {
            if let Some(pos) = resp.interact_pointer_pos() {
                let to = drop_index(i, pos.x, &centers);
                if to != i {
                    actions.push(TabAction::Move { id: tab.id, to });
                }
            }
        }
    }

    // 끌리는 탭은 포인터를 따라 가로로 움직이고 반투명하게 그린다. 놓일 자리에는 SIGNAL 세로선을 긋는다.
    if let Some((i, style, pointer)) = dragging {
        if let (Some(p), Some(origin)) = (pointer, ui.input(|inp| inp.pointer.press_origin())) {
            let moved = rects[i].translate(Vec2::new(p.x - origin.x, 0.0));
            let ghost = TabStyle { close_hover: false, alpha: DRAG_ALPHA, ..style };
            draw_tab(ui, &clip, moved, &tabs[i], ghost, time);

            let spans: Vec<(f32, f32)> = rects
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, r)| (r.left(), r.right()))
                .collect();
            if let Some(line_x) = drop_line_x(&spans, drop_index(i, p.x, &centers)) {
                clip.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(line_x - DROP_LINE_W / 2.0, top),
                        Pos2::new(line_x + DROP_LINE_W / 2.0, strip.bottom()),
                    ),
                    0.0,
                    SIGNAL,
                );
            }
        }
    }

    // 양 끝 흐림은 내용이 넘칠 때, 그쪽으로 더 갈 수 있을 때만 그린다.
    if st.offset > 0.5 {
        paint_fade(&painter, Rect::from_min_size(view.min, Vec2::new(FADE_W, view.height())), true);
    }
    if st.offset < max - 0.5 {
        paint_fade(
            &painter,
            Rect::from_min_max(Pos2::new(view.right() - FADE_W, view.top()), view.max),
            false,
        );
    }

    let plus_resp = ui.interact(plus, ui.id().with("new-tab"), Sense::click());
    if plus_resp.hovered() {
        painter.rect_filled(plus, 6.0, LINE);
    }
    paint_plus(&painter, plus.center(), DIM);
    if plus_resp.clicked() {
        actions.push(TabAction::New);
    }

    if spinning {
        ui.ctx().request_repaint_after(SPIN_FRAME);
    }
    actions
}

/// 탭 오른쪽 안쪽의 ✕ 자리.
fn close_rect(rect: Rect) -> Rect {
    Rect::from_center_size(
        Pos2::new(rect.right() - PAD_X - CLOSE_SIZE / 2.0, rect.center().y),
        Vec2::splat(CLOSE_SIZE),
    )
}

/// 탭 하나를 칠한다. 활성 배경, 로딩 원호, 말줄임 제목, ✕를 `style`에 맞춰 그린다.
fn draw_tab(ui: &Ui, painter: &Painter, rect: Rect, tab: &TabView, style: TabStyle, time: f64) {
    let a = style.alpha;
    if tab.active {
        painter.rect_filled(
            rect,
            Rounding { nw: TAB_RADIUS, ne: TAB_RADIUS, sw: 0.0, se: 0.0 },
            SURFACE.gamma_multiply(a),
        );
    }

    let mut left = rect.left() + PAD_X;
    if tab.loading {
        paint_spinner(painter, Pos2::new(left + SPIN_R + 1.0, rect.center().y), time, a);
        left += SPIN_SLOT;
    }
    let font = FontId::proportional(13.0);
    let base = if tab.active { TEXT } else { DIM };
    let text_color = base.gamma_multiply(a);
    let max_w = (rect.right() - PAD_X - CLOSE_SIZE - CLOSE_GAP - left).max(0.0);
    let shown = ellipsize(tab.title, max_w, |s| {
        ui.fonts(|f| f.layout_no_wrap(s.to_owned(), font.clone(), text_color).size().x)
    });
    painter.text(Pos2::new(left, rect.center().y), Align2::LEFT_CENTER, shown, font, text_color);

    if style.show_close {
        let c = close_rect(rect);
        if style.close_hover {
            painter.rect_filled(c, 4.0, LINE.gamma_multiply(a));
        }
        let icon = if style.close_hover { TEXT } else { DIM };
        paint_x(painter, c.center(), icon.gamma_multiply(a));
    }
}

/// 로딩 중인 탭의 회전 원호. 원호 길이는 3/4 바퀴다.
fn paint_spinner(painter: &Painter, center: Pos2, time: f64, alpha: f32) {
    const SEGMENTS: usize = 16;
    let start = (time * SPIN_SPEED).rem_euclid(TAU as f64) as f32;
    let points: Vec<Pos2> = (0..=SEGMENTS)
        .map(|k| {
            let a = start + PI * 1.5 * k as f32 / SEGMENTS as f32;
            center + Vec2::new(a.cos(), a.sin()) * SPIN_R
        })
        .collect();
    painter.add(Shape::line(points, Stroke::new(2.0_f32, SIGNAL.gamma_multiply(alpha))));
}

/// 가장자리 흐림. `opaque_left`면 왼쪽 끝이 CHROME이고 오른쪽 끝으로 갈수록 투명해진다.
fn paint_fade(painter: &Painter, rect: Rect, opaque_left: bool) {
    let (near, far) = if opaque_left {
        (rect.left(), rect.right())
    } else {
        (rect.right(), rect.left())
    };
    let mut mesh = Mesh::default();
    // 색 값은 premultiplied로 보간되므로 투명 끝은 (0, 0, 0, 0)으로 둔다.
    mesh.colored_vertex(Pos2::new(near, rect.top()), CHROME);
    mesh.colored_vertex(Pos2::new(near, rect.bottom()), CHROME);
    mesh.colored_vertex(Pos2::new(far, rect.top()), Color32::TRANSPARENT);
    mesh.colored_vertex(Pos2::new(far, rect.bottom()), Color32::TRANSPARENT);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 2, 3);
    painter.add(Shape::mesh(mesh));
}

/// ✕ 아이콘. 글리프 대신 두 선으로 그린다.
fn paint_x(painter: &Painter, c: Pos2, color: Color32) {
    let d = ICON_HALF;
    let stroke = Stroke::new(ICON_STROKE, color);
    painter.line_segment([c + Vec2::new(-d, -d), c + Vec2::new(d, d)], stroke);
    painter.line_segment([c + Vec2::new(d, -d), c + Vec2::new(-d, d)], stroke);
}

/// + 아이콘. 글리프 대신 두 선으로 그린다.
fn paint_plus(painter: &Painter, c: Pos2, color: Color32) {
    let d = ICON_HALF;
    let stroke = Stroke::new(ICON_STROKE, color);
    painter.line_segment([c + Vec2::new(-d, 0.0), c + Vec2::new(d, 0.0)], stroke);
    painter.line_segment([c + Vec2::new(0.0, -d), c + Vec2::new(0.0, d)], stroke);
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{self, Event, Modifiers, MouseWheelUnit, PointerButton};

    #[test]
    fn widths_stay_at_max_when_space_is_wide() {
        assert_eq!(layout_tab_widths(1000.0, 1), vec![220.0]);
        assert_eq!(layout_tab_widths(1000.0, 3), vec![220.0; 3]);
    }

    #[test]
    fn widths_shrink_evenly_then_stop_at_min() {
        assert_eq!(layout_tab_widths(600.0, 3), vec![200.0; 3]);
        assert_eq!(layout_tab_widths(500.0, 4), vec![125.0; 4]);
        // 남은 폭이 120 아래로 내려가도 최소 폭은 지킨다.
        assert_eq!(layout_tab_widths(300.0, 3), vec![120.0; 3]);
    }

    #[test]
    fn widths_for_no_tabs_is_empty() {
        assert!(layout_tab_widths(800.0, 0).is_empty());
    }

    // 글자 하나를 10px로 재는 가짜 측정기.
    fn ten_per_char(s: &str) -> f32 {
        s.chars().count() as f32 * 10.0
    }

    #[test]
    fn short_title_is_kept_whole() {
        assert_eq!(ellipsize("abc", 30.0, ten_per_char), "abc");
    }

    #[test]
    fn long_title_keeps_longest_prefix_that_fits_with_ellipsis() {
        // 7글자 70px를 50px에 맞추면 4글자와 …(50px)만 남는다.
        assert_eq!(ellipsize("가나다라마바사", 50.0, ten_per_char), "가나다라…");
    }

    #[test]
    fn drop_index_counts_other_tabs_left_of_pointer() {
        let centers = [118.0, 340.0, 562.0];
        assert_eq!(drop_index(0, 50.0, &centers), 0);
        assert_eq!(drop_index(0, 400.0, &centers), 1);
        assert_eq!(drop_index(0, 600.0, &centers), 2);
        // 제자리에 놓으면 원래 위치가 나온다.
        assert_eq!(drop_index(2, 400.0, &centers), 2);
    }

    #[test]
    fn max_scroll_is_zero_when_content_fits() {
        assert_eq!(max_scroll(200.0, 300.0), 0.0);
        assert_eq!(max_scroll(974.0, 754.0), 220.0);
    }

    #[test]
    fn reveal_offset_moves_only_when_tab_is_hidden() {
        assert_eq!(reveal_offset(0.0, 100.0, 220.0, 300.0), 0.0); // 이미 보인다
        assert_eq!(reveal_offset(0.0, 400.0, 520.0, 300.0), 220.0); // 오른쪽에 가려져 있다
        assert_eq!(reveal_offset(200.0, 100.0, 220.0, 300.0), 100.0); // 왼쪽에 가려져 있다
    }

    #[test]
    fn drop_line_sits_between_neighbours_or_at_edges() {
        let spans = [(8.0, 128.0), (130.0, 250.0)];
        assert_eq!(drop_line_x(&spans, 0), Some(7.0));
        assert_eq!(drop_line_x(&spans, 1), Some(129.0));
        assert_eq!(drop_line_x(&spans, 2), Some(251.0));
        assert_eq!(drop_line_x(&[], 0), None);
    }

    // 탭 줄 800px, 높이 36 기준 좌표. 탭 1은 x 8~228, 탭 2는 x 230~450, + 버튼은 x 764~792다.
    // 탭 줄 y 중심은 21, + 버튼 y 중심은 20이다.
    fn tabs() -> [TabView<'static>; 2] {
        [
            TabView { id: 1, title: "첫 탭", loading: false, active: true },
            TabView { id: 2, title: "둘째 탭", loading: true, active: false },
        ]
    }

    // 탭 8개. 줄 800px에서 보이는 폭은 754, 탭은 최소 폭 120이라 내용은 974px이고 최대 스크롤은 220px다.
    const TITLES: [&str; 8] = ["탭 1", "탭 2", "탭 3", "탭 4", "탭 5", "탭 6", "탭 7", "탭 8"];

    fn eight_tabs(active: u64) -> Vec<TabView<'static>> {
        TITLES
            .iter()
            .enumerate()
            .map(|(i, t)| TabView {
                id: i as u64 + 1,
                title: t,
                loading: false,
                active: i as u64 + 1 == active,
            })
            .collect()
    }

    // 프레임 하나를 실행하고 그 프레임의 동작을 돌려준다.
    fn run_frame(ctx: &egui::Context, events: Vec<Event>, tabs: &[TabView]) -> Vec<TabAction> {
        let mut out = Vec::new();
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 600.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::Area::new(egui::Id::new("tabstrip-test"))
                .fixed_pos(Pos2::ZERO)
                .show(ctx, |ui| {
                    ui.set_width(800.0);
                    out = tab_strip(ui, tabs, 36.0);
                });
        });
        out
    }

    // 위치를 먼저 잡아 두고, 누름과 놓음을 프레임 단위로 보낸다.
    fn warm_up(ctx: &egui::Context, tabs: &[TabView]) {
        run_frame(ctx, Vec::new(), tabs);
        run_frame(ctx, Vec::new(), tabs);
    }

    fn click(ctx: &egui::Context, tabs: &[TabView], pos: Pos2, button: PointerButton) -> Vec<TabAction> {
        let mut out = run_frame(ctx, vec![Event::PointerMoved(pos)], tabs);
        out.extend(run_frame(ctx, vec![press(pos, button, true)], tabs));
        out.extend(run_frame(ctx, vec![press(pos, button, false)], tabs));
        out
    }

    fn press(pos: Pos2, button: PointerButton, pressed: bool) -> Event {
        Event::PointerButton { pos, button, pressed, modifiers: Modifiers::NONE }
    }

    #[test]
    fn primary_click_on_tab_body_activates_it() {
        let ctx = egui::Context::default();
        let tabs = tabs();
        warm_up(&ctx, &tabs);
        assert_eq!(click(&ctx, &tabs, Pos2::new(100.0, 21.0), PointerButton::Primary), vec![TabAction::Activate(1)]);
    }

    #[test]
    fn middle_click_on_tab_closes_it() {
        let ctx = egui::Context::default();
        let tabs = tabs();
        warm_up(&ctx, &tabs);
        assert_eq!(click(&ctx, &tabs, Pos2::new(340.0, 21.0), PointerButton::Middle), vec![TabAction::Close(2)]);
    }

    #[test]
    fn close_button_on_active_tab_closes_without_activating() {
        let ctx = egui::Context::default();
        let tabs = tabs();
        warm_up(&ctx, &tabs);
        // 활성 탭 1의 ✕는 x 209 근처에 있다.
        assert_eq!(click(&ctx, &tabs, Pos2::new(209.0, 21.0), PointerButton::Primary), vec![TabAction::Close(1)]);
    }

    #[test]
    fn plus_button_stays_at_right_edge_and_emits_new() {
        let ctx = egui::Context::default();
        let tabs = tabs();
        warm_up(&ctx, &tabs);
        assert_eq!(click(&ctx, &tabs, Pos2::new(778.0, 20.0), PointerButton::Primary), vec![TabAction::New]);
    }

    #[test]
    fn drag_past_neighbour_emits_move() {
        let ctx = egui::Context::default();
        let tabs = tabs();
        warm_up(&ctx, &tabs);
        let mut out = run_frame(&ctx, vec![Event::PointerMoved(Pos2::new(100.0, 21.0))], &tabs);
        out.extend(run_frame(&ctx, vec![press(Pos2::new(100.0, 21.0), PointerButton::Primary, true)], &tabs));
        out.extend(run_frame(&ctx, vec![Event::PointerMoved(Pos2::new(440.0, 21.0))], &tabs));
        out.extend(run_frame(&ctx, vec![press(Pos2::new(440.0, 21.0), PointerButton::Primary, false)], &tabs));
        assert_eq!(out, vec![TabAction::Move { id: 1, to: 1 }]);
    }

    #[test]
    fn wheel_scrolls_strip_so_later_tab_becomes_clickable() {
        let ctx = egui::Context::default();
        let tabs = eight_tabs(1);
        warm_up(&ctx, &tabs);
        let hover = Pos2::new(20.0, 21.0);
        let mut out = run_frame(&ctx, vec![Event::PointerMoved(hover)], &tabs);
        // 세로 휠을 아래로 200 굴리면 탭 줄이 200px 왼쪽으로 간다. 화면 x 20은 탭 2의 자리다.
        out.extend(run_frame(
            &ctx,
            vec![Event::MouseWheel { unit: MouseWheelUnit::Point, delta: Vec2::new(0.0, -200.0), modifiers: Modifiers::NONE }],
            &tabs,
        ));
        out.extend(click(&ctx, &tabs, hover, PointerButton::Primary));
        assert_eq!(out, vec![TabAction::Activate(2)]);
    }

    #[test]
    fn active_tab_change_scrolls_it_into_view() {
        let ctx = egui::Context::default();
        let tabs = eight_tabs(8);
        warm_up(&ctx, &tabs);
        // 마지막 탭 8이 활성이면 스크롤해서 보여 준다. 화면 x 700은 스크롤하지 않았다면 탭 6이다.
        assert_eq!(click(&ctx, &tabs, Pos2::new(700.0, 21.0), PointerButton::Primary), vec![TabAction::Activate(8)]);
    }
}
