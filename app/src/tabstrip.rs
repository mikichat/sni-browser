//! 탭 줄 위젯: 탭 그리기, 클릭·가운데 클릭·✕·드래그 판정, 가로 스크롤, 탭 폭과 제목 말줄임 계산 (r15-tabstrip)

use std::f32::consts::{PI, TAU};
use std::time::Duration;

use crate::theme::{self, color};
use crate::widgets::mark_overlay;
use eframe::egui::{
    Align2, Color32, FontId, Mesh, Painter, Pos2, Rect, Rounding, Sense, Shape, Stroke, TextureId,
    Ui, Vec2,
};

const TAB_W_MAX: f32 = 220.0;
const TAB_W_MIN: f32 = 120.0;
const PINNED_W: f32 = 36.0; // 고정 탭은 파비콘만 보이는 폭이다.
const PINNED_ICON: f32 = 16.0;
const ICON_SIZE: f32 = 14.0; // 일반 탭 파비콘(또는 이니셜 원) 지름
const ICON_SLOT: f32 = ICON_SIZE + 8.0; // 파비콘과 제목 사이 간격 8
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
    /// 고정 탭이면 true. 폭 36에 파비콘만 그리고 제목은 툴팁으로 보여 준다.
    pub pinned: bool,
    /// 파비콘 텍스처. None이면 제목 첫 글자를 넣은 원을 그린다.
    pub favicon: Option<TextureId>,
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
    /// 컨텍스트 메뉴: 새로고침.
    Reload(u64),
    /// 컨텍스트 메뉴: 복제.
    Duplicate(u64),
    /// 컨텍스트 메뉴: 고정.
    Pin(u64),
    /// 컨텍스트 메뉴: 고정 해제.
    Unpin(u64),
    /// 컨텍스트 메뉴: 다른 탭 닫기(고정 탭 제외).
    CloseOthers(u64),
    /// 컨텍스트 메뉴: 오른쪽 탭 닫기(고정 탭 제외).
    CloseToRight(u64),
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

/// 고정 여부별 탭 폭을 정한다. 고정 탭은 `PINNED_W`로 고정하고, 남은 폭을 일반 탭끼리 `layout_tab_widths`로 나눈다.
/// `available`은 탭 사이 간격을 빼기 전의 전체 폭이다.
pub fn layout_strip_widths(pinned: &[bool], available: f32) -> Vec<f32> {
    let n = pinned.len();
    let fixed = pinned.iter().filter(|&&p| p).count();
    let gaps = TAB_GAP * n.saturating_sub(1) as f32;
    let free_avail = (available - gaps - PINNED_W * fixed as f32).max(0.0);
    let free_w = layout_tab_widths(free_avail, n - fixed)
        .first()
        .copied()
        .unwrap_or(TAB_W_MAX);
    pinned
        .iter()
        .map(|&p| if p { PINNED_W } else { free_w })
        .collect()
}

/// 드롭 위치를 고정 묶음 경계 안으로 자른다. `pinned_others`는 옮기는 탭을 뺀 고정 탭 수다.
/// 고정 탭은 `[0, pinned_others]`, 일반 탭은 `[pinned_others, 끝]` 안에 놓인다.
pub fn clamp_drop_to_group(to: usize, pinned: bool, pinned_others: usize) -> usize {
    if pinned {
        to.min(pinned_others)
    } else {
        to.max(pinned_others)
    }
}

/// 제목 첫 글자를 대문자로 돌려준다. 공백만 있거나 비었으면 "?"다.
pub fn initial_of(title: &str) -> String {
    title
        .chars()
        .find(|c| !c.is_whitespace())
        .map_or_else(|| "?".to_owned(), |c| c.to_uppercase().collect())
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
    painter.rect_filled(strip, 0.0, color::CHROME);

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

    // 고정 탭은 폭 36으로 두고, 일반 탭은 내용이 보이는 폭에 다 들어가면 균등하게 나누고 넘치면 최소 폭으로 두고 스크롤한다.
    let pinned_flags: Vec<bool> = tabs.iter().map(|t| t.pinned).collect();
    let widths = layout_strip_widths(&pinned_flags, view_w);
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
        let mut resp = ui.interact(vis, ui.id().with(("tab", tab.id)), Sense::click_and_drag());
        if tab.pinned {
            resp = resp.on_hover_text(tab.title);
        }
        // 고정 탭에는 ✕가 없다.
        let show_close = !tab.pinned && (tab.active || resp.hovered());
        let close_vis = close_rect(*rect).intersect(view);
        let close = (show_close && close_vis.is_positive()).then(|| {
            ui.interact(close_vis, ui.id().with(("close", tab.id)), Sense::click())
                .on_hover_text("탭 닫기 (Ctrl+W)")
        });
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
                let to = clamp_drop_to_group(
                    drop_index(i, pos.x, &centers),
                    tab.pinned,
                    pinned_others(tabs, i),
                );
                if to != i {
                    actions.push(TabAction::Move { id: tab.id, to });
                }
            }
        }

        // 오른쪽 클릭 메뉴. 고정 탭 여부에 따라 고정/고정 해제 항목이 바뀐다.
        let (id, pinned) = (tab.id, tab.pinned);
        resp.context_menu(|ui| {
            let mut picked = None;
            if ui.button("새로고침").clicked() {
                picked = Some(TabAction::Reload(id));
            }
            if ui.button("복제").clicked() {
                picked = Some(TabAction::Duplicate(id));
            }
            let pin_label = if pinned { "고정 해제" } else { "고정" };
            if ui.button(pin_label).clicked() {
                picked = Some(if pinned { TabAction::Unpin(id) } else { TabAction::Pin(id) });
            }
            ui.separator();
            if ui.button("다른 탭 닫기").clicked() {
                picked = Some(TabAction::CloseOthers(id));
            }
            if ui.button("오른쪽 탭 닫기").clicked() {
                picked = Some(TabAction::CloseToRight(id));
            }
            ui.separator();
            if ui.button("닫기").clicked() {
                picked = Some(TabAction::Close(id));
            }
            if let Some(action) = picked {
                actions.push(action);
                ui.close_menu();
            }
        });
        // 열린 탭 메뉴를 오버레이로 등록해 웹뷰가 메뉴를 가리지 않게 한다.
        if resp.context_menu_opened() {
            mark_overlay(ui.ctx(), ui.id().with("tab-context-menu"));
        }
    }

    // 끌리는 탭은 포인터를 따라 가로로 움직이고 반투명하게 그린다. 놓일 자리에는 color::SIGNAL 세로선을 긋는다.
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
            let to = clamp_drop_to_group(
                drop_index(i, p.x, &centers),
                tabs[i].pinned,
                pinned_others(tabs, i),
            );
            if let Some(line_x) = drop_line_x(&spans, to) {
                clip.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(line_x - DROP_LINE_W / 2.0, top),
                        Pos2::new(line_x + DROP_LINE_W / 2.0, strip.bottom()),
                    ),
                    0.0,
                    color::SIGNAL,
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

    let plus_resp = ui.interact(plus, ui.id().with("new-tab"), Sense::click())
        .on_hover_text("새 탭 (Ctrl+T)");
    if plus_resp.hovered() {
        painter.rect_filled(plus, 6.0, color::LINE);
    }
    theme::paint_icon(
        &painter,
        Rect::from_center_size(plus.center(), Vec2::splat(16.0)),
        theme::Icon::Plus,
        color::DIM,
    );
    if plus_resp.clicked() {
        actions.push(TabAction::New);
    }

    if spinning {
        ui.ctx().request_repaint_after(SPIN_FRAME);
    }
    actions
}

/// `own`을 뺀 나머지 중 고정 탭 수.
fn pinned_others(tabs: &[TabView], own: usize) -> usize {
    tabs.iter()
        .enumerate()
        .filter(|(j, t)| *j != own && t.pinned)
        .count()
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
            color::SURFACE.gamma_multiply(a),
        );
    }

    // 고정 탭은 가운데에 파비콘(또는 원호)만 그리고, 제목과 ✕는 없다.
    if tab.pinned {
        if tab.loading {
            paint_spinner(painter, rect.center(), time, a);
        } else {
            paint_site_icon(painter, rect.center(), PINNED_ICON, tab, a);
        }
        return;
    }

    let mut left = rect.left() + PAD_X;
    if tab.loading {
        paint_spinner(painter, Pos2::new(left + SPIN_R + 1.0, rect.center().y), time, a);
        left += SPIN_SLOT;
    } else {
        let center = Pos2::new(left + ICON_SIZE / 2.0, rect.center().y);
        paint_site_icon(painter, center, ICON_SIZE, tab, a);
        left += ICON_SLOT;
    }
    let font = FontId::proportional(13.0);
    let base = if tab.active { color::TEXT } else { color::DIM };
    let text_color = base.gamma_multiply(a);
    let max_w = (rect.right() - PAD_X - CLOSE_SIZE - CLOSE_GAP - left).max(0.0);
    let shown = ellipsize(tab.title, max_w, |s| {
        ui.fonts(|f| f.layout_no_wrap(s.to_owned(), font.clone(), text_color).size().x)
    });
    painter.text(Pos2::new(left, rect.center().y), Align2::LEFT_CENTER, shown, font, text_color);

    if style.show_close {
        let c = close_rect(rect);
        if style.close_hover {
            painter.rect_filled(c, 4.0, color::LINE.gamma_multiply(a));
        }
        let icon = if style.close_hover { color::TEXT } else { color::DIM };
        theme::paint_icon(
            painter,
            Rect::from_center_size(c.center(), Vec2::splat(16.0)),
            theme::Icon::Close,
            icon.gamma_multiply(a),
        );
    }
}

/// 파비콘을 `center`에 지름 `size`로 그린다. 파비콘이 없으면 제목 첫 글자를 넣은 원을 그린다.
fn paint_site_icon(painter: &Painter, center: Pos2, size: f32, tab: &TabView, alpha: f32) {
    match tab.favicon {
        Some(texture) => {
            let rect = Rect::from_center_size(center, Vec2::splat(size));
            let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
            painter.image(texture, rect, uv, Color32::WHITE.gamma_multiply(alpha));
        }
        None => {
            painter.circle_filled(center, size / 2.0, color::LINE.gamma_multiply(alpha));
            painter.text(
                center,
                Align2::CENTER_CENTER,
                initial_of(tab.title),
                FontId::proportional(size * 0.6),
                color::TEXT.gamma_multiply(alpha),
            );
        }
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
    painter.add(Shape::line(points, Stroke::new(2.0_f32, color::SIGNAL.gamma_multiply(alpha))));
}

/// 가장자리 흐림. `opaque_left`면 왼쪽 끝이 color::CHROME이고 오른쪽 끝으로 갈수록 투명해진다.
fn paint_fade(painter: &Painter, rect: Rect, opaque_left: bool) {
    let (near, far) = if opaque_left {
        (rect.left(), rect.right())
    } else {
        (rect.right(), rect.left())
    };
    let mut mesh = Mesh::default();
    // 색 값은 premultiplied로 보간되므로 투명 끝은 (0, 0, 0, 0)으로 둔다.
    mesh.colored_vertex(Pos2::new(near, rect.top()), color::CHROME);
    mesh.colored_vertex(Pos2::new(near, rect.bottom()), color::CHROME);
    mesh.colored_vertex(Pos2::new(far, rect.top()), Color32::TRANSPARENT);
    mesh.colored_vertex(Pos2::new(far, rect.bottom()), Color32::TRANSPARENT);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 2, 3);
    painter.add(Shape::mesh(mesh));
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
            TabView { id: 1, title: "첫 탭", loading: false, active: true, pinned: false, favicon: None },
            TabView { id: 2, title: "둘째 탭", loading: true, active: false, pinned: false, favicon: None },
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
                pinned: false,
                favicon: None,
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

    #[test]
    fn pinned_tabs_are_36_wide_and_the_rest_share_the_space() {
        assert_eq!(layout_strip_widths(&[true, false, false], 400.0), vec![36.0, 180.0, 180.0]);
        // 남은 폭이 모자라도 일반 탭은 최소 폭 120을 지킨다.
        assert_eq!(layout_strip_widths(&[true, false], 100.0), vec![36.0, 120.0]);
        assert!(layout_strip_widths(&[], 800.0).is_empty());
    }

    #[test]
    fn drop_stays_on_its_side_of_the_pinned_group() {
        // 고정 탭 2개가 앞에 있다. 고정 탭은 고정 칸 안에서만, 일반 탭은 그 뒤에서만 놓인다.
        assert_eq!(clamp_drop_to_group(3, true, 2), 2);
        assert_eq!(clamp_drop_to_group(1, true, 2), 1);
        assert_eq!(clamp_drop_to_group(0, false, 2), 2);
        assert_eq!(clamp_drop_to_group(3, false, 2), 3);
    }

    #[test]
    fn initial_is_first_visible_char_uppercased() {
        assert_eq!(initial_of("example"), "E");
        assert_eq!(initial_of("  가나"), "가");
        assert_eq!(initial_of("   "), "?");
        assert_eq!(initial_of(""), "?");
    }

    #[test]
    fn pinned_tab_has_no_close_button_and_is_36_wide() {
        let ctx = egui::Context::default();
        let tabs = [
            TabView { id: 1, title: "고정", loading: false, active: true, pinned: true, favicon: None },
            TabView { id: 2, title: "둘째 탭", loading: false, active: false, pinned: false, favicon: None },
        ];
        warm_up(&ctx, &tabs);
        // 고정 탭은 x 8~44다. 활성이어도 ✕가 있었을 자리(x 25)를 누르면 닫지 않고 활성화한다.
        assert_eq!(click(&ctx, &tabs, Pos2::new(25.0, 21.0), PointerButton::Primary), vec![TabAction::Activate(1)]);
        // 고정 탭 뒤의 일반 탭은 x 46에서 시작한다.
        assert_eq!(click(&ctx, &tabs, Pos2::new(60.0, 21.0), PointerButton::Primary), vec![TabAction::Activate(2)]);
    }

    #[test]
    fn right_click_on_tab_opens_menu_and_it_counts_as_overlay() {
        let ctx = egui::Context::default();
        let tabs = tabs();
        warm_up(&ctx, &tabs);
        assert!(!crate::widgets::any_overlay_open(&ctx));
        click(&ctx, &tabs, Pos2::new(100.0, 21.0), PointerButton::Secondary);
        assert!(ctx.is_context_menu_open(), "우클릭으로 탭 메뉴가 열려야 한다");
        assert!(crate::widgets::any_overlay_open(&ctx), "열린 탭 메뉴는 오버레이로 잡혀야 한다");
    }

    #[test]
    fn press_outside_closes_tab_menu_and_overlay_clears() {
        let ctx = egui::Context::default();
        let tabs = tabs();
        warm_up(&ctx, &tabs);
        click(&ctx, &tabs, Pos2::new(100.0, 21.0), PointerButton::Secondary);
        let outside = Pos2::new(700.0, 500.0);
        run_frame(&ctx, vec![Event::PointerMoved(outside)], &tabs);
        run_frame(&ctx, vec![press(outside, PointerButton::Primary, true)], &tabs);
        run_frame(&ctx, vec![press(outside, PointerButton::Primary, false)], &tabs);
        assert!(!ctx.is_context_menu_open());
        assert!(!crate::widgets::any_overlay_open(&ctx));
    }
}
