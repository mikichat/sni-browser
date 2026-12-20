//! 우회 칩, 스위치, 주소창 알약 틀, 배율 배지 등 상단 메뉴용 위젯 (r15-widgets)

use std::collections::HashMap;
use std::time::Duration;

use crate::theme::color;
use egui::{
    Align, Context, Event, FontId, Frame, Id, Key, Layout, Margin, Painter, PointerButton, Pos2,
    Rect, Response, RichText, Sense, Stroke, Ui, Vec2,
};

const CHIP_H: f32 = 24.0;
const CHIP_PAD_L: f32 = 8.0;
const CHIP_PAD_R: f32 = 9.0;
const CHIP_GAP: f32 = 6.0;
const BAR_W: f32 = 3.0;
const BAR_H: f32 = 12.0;
const BAR_GAP: f32 = 2.0;
const BARS_W: f32 = BAR_W * 3.0 + BAR_GAP * 2.0;
const BYPASS_TOTAL: usize = 3;
const FLASH_SECS: f64 = 0.6;
const FLASH_STEP_SECS: f64 = 0.15;

const SWITCH_W: f32 = 30.0;
const SWITCH_H: f32 = 16.0;
const KNOB_D: f32 = 12.0;
const KNOB_INSET: f32 = 2.0;

const OMNI_H: f32 = 32.0;
const OMNI_R: f32 = 16.0;

const ZOOM_H: f32 = 18.0;
const ZOOM_PAD_X: f32 = 8.0;

/// 우회 칩: 막대 3개와 "우회" 또는 "우회 n/3" 글자를 그린다.
/// `vpn_label`이 있으면(VPN 모드 켬) 글자 대신 그 글(VPN·자동·직접)을 신호색으로 그린다.
/// `recent_failure`가 false에서 true로 바뀌는 순간부터 0.6초 동안 막대를 한 번 깜박인다.
pub fn bypass_chip(
    ui: &mut Ui,
    sni: bool,
    doh: bool,
    record: bool,
    recent_failure: bool,
    vpn_label: Option<&str>,
) -> Response {
    let on_count = bypass_on_count(sni, doh, record);
    let (label, text_color) = match vpn_label {
        Some(text) => (text.to_owned(), color::SIGNAL),
        None => {
            let color = if on_count == BYPASS_TOTAL { color::SIGNAL } else { color::ALERT };
            (chip_label(on_count), color)
        }
    };
    let galley = ui.painter().layout_no_wrap(
        label,
        FontId::proportional(12.0),
        text_color,
    );
    let width = CHIP_PAD_L + BARS_W + CHIP_GAP + galley.size().x + CHIP_PAD_R;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, CHIP_H), Sense::click());
    let flash = flash_lit(ui, response.id, recent_failure);

    let painter = ui.painter();
    painter.rect_filled(rect, CHIP_H / 2.0, color::CHIP);
    let mut x = rect.left() + CHIP_PAD_L;
    for on in [sni, doh, record] {
        let bar = Rect::from_min_size(
            Pos2::new(x, rect.center().y - BAR_H / 2.0),
            Vec2::new(BAR_W, BAR_H),
        );
        let color = match flash {
            Some(true) => color::ALERT,
            Some(false) => color::OFF,
            None if on => color::SIGNAL,
            None => color::OFF,
        };
        painter.rect_filled(bar, 1.0, color);
        x += BAR_W + BAR_GAP;
    }
    let text_pos = Pos2::new(
        rect.left() + CHIP_PAD_L + BARS_W + CHIP_GAP,
        rect.center().y - galley.size().y / 2.0,
    );
    painter.galley(text_pos, galley, text_color);
    focus_ring(painter, rect, CHIP_H / 2.0, &response);
    response
}

/// 30×16 알약 스위치. 누를 때마다 뒤집고, 값이 달라졌으면 `changed()`가 true가 된다.
pub fn toggle_switch(ui: &mut Ui, on: &mut bool) -> Response {
    let (rect, mut response) =
        ui.allocate_exact_size(Vec2::new(SWITCH_W, SWITCH_H), Sense::click());
    let before = *on;
    for _ in 0..activations(ui, &response) {
        *on = !*on;
    }
    if *on != before {
        response.mark_changed();
    }
    let (track, knob, knob_x) = if *on {
        (color::SIGNAL, color::KNOB_ON, rect.right() - KNOB_INSET - KNOB_D / 2.0)
    } else {
        (color::OFF, color::KNOB_OFF, rect.left() + KNOB_INSET + KNOB_D / 2.0)
    };
    let painter = ui.painter();
    painter.rect_filled(rect, SWITCH_H / 2.0, track);
    painter.circle_filled(Pos2::new(knob_x, rect.center().y), KNOB_D / 2.0, knob);
    focus_ring(painter, rect, SWITCH_H / 2.0, &response);
    response
}

/// 왼쪽에 이름과 보조 설명, 오른쪽에 스위치를 놓은 한 줄. 값이 바뀌면 true를 돌려준다.
pub fn switch_row(ui: &mut Ui, label: &str, hint: Option<&str>, on: &mut bool) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(label).size(13.0).color(color::TEXT));
            if let Some(hint) = hint {
                ui.label(RichText::new(hint).size(11.0).color(color::DIM));
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            changed = toggle_switch(ui, on).changed();
        });
    });
    changed
}

/// 값 여러 개 가운데 하나를 고르는 칸들. 지금 값(`current`)의 칸은 눌린 모양이다.
/// 지금 값이 아닌 칸을 누르면 그 값을 돌려준다. 가로 배치는 호출한 쪽이 잡는다.
pub fn choice_cells<T: Copy + PartialEq>(ui: &mut Ui, options: &[(T, &str)], current: T) -> Option<T> {
    let mut picked = None;
    for (value, text) in options {
        let selected = *value == current;
        if ui.selectable_label(selected, *text).clicked() && !selected {
            picked = Some(*value);
        }
    }
    picked
}

/// 주소창 알약 틀(반경 16, color::FIELD 배경, 높이 32)을 그리고 안에 `add_contents`를 세로 가운데 정렬로 배치한다.
/// `focused`가 true면 1px color::SIGNAL 테두리를 둔다.
pub fn omnibox_frame<R>(
    ui: &mut Ui,
    focused: bool,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<R> {
    let stroke = if focused {
        Stroke::new(1.0_f32, color::SIGNAL)
    } else {
        Stroke::NONE
    };
    Frame::none()
        .fill(color::FIELD)
        .rounding(OMNI_R)
        .stroke(stroke)
        .inner_margin(Margin {
            left: 4.0,
            right: 6.0,
            top: 0.0,
            bottom: 0.0,
        })
        .show(ui, |ui| {
            let width = ui.available_width();
            ui.allocate_ui_with_layout(
                Vec2::new(width, OMNI_H),
                Layout::left_to_right(Align::Center),
                add_contents,
            )
            .inner
        })
}

/// 주소를 표시용 호스트와 경로로 나눈다. 경로에는 쿼리와 프래그먼트도 들어간다.
/// 스킴(`https://` 등)과 호스트 앞의 `www.`은 뺀다.
pub fn host_path_text(url: &str) -> (String, String) {
    let trimmed = url.trim();
    let rest = match trimmed.find("://") {
        Some(i) if is_scheme(&trimmed[..i]) => &trimmed[i + 3..],
        _ => trimmed,
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(split);
    let host = match host.get(..4) {
        Some(prefix) if prefix.eq_ignore_ascii_case("www.") && host.len() > 4 => &host[4..],
        _ => host,
    };
    (host.to_string(), path.to_string())
}

/// 배율 배지. 100%이면 아무것도 그리지 않는다. 누르면 호출하는 쪽이 100%로 되돌린다.
pub fn zoom_badge(ui: &mut Ui, percent: u32) -> Response {
    let Some(text) = zoom_label(percent) else {
        // 자리를 차지하지 않도록 커서를 움직이지 않는 빈 영역을 돌려준다.
        let rect = Rect::from_min_size(ui.cursor().min, Vec2::ZERO);
        return ui.interact(rect, ui.id().with("zoom_badge_hidden"), Sense::hover());
    };
    let galley = ui
        .painter()
        .layout_no_wrap(text, FontId::proportional(12.0), color::TEXT);
    let size = Vec2::new(galley.size().x + ZOOM_PAD_X * 2.0, ZOOM_H);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let response = response.on_hover_text("배율 100%로 되돌리기");
    let painter = ui.painter();
    painter.rect_filled(rect, ZOOM_H / 2.0, color::LINE);
    painter.galley(rect.center() - galley.size() / 2.0, galley, color::TEXT);
    focus_ring(painter, rect, ZOOM_H / 2.0, &response);
    response
}

/// 직접 그린 오버레이를 `mark_overlay`로 등록한 기록. 값은 등록한 때의 패스 번호다.
#[derive(Clone, Default)]
struct OverlayMarks(HashMap<Id, u64>);

/// 등록만 보고 열린 것으로 판정한 프레임은 이 간격으로 다시 그린다. 닫힌 뒤 웹뷰를 다시 보이게 하려면 한 번 더 판정해야 한다.
const OVERLAY_RECHECK: Duration = Duration::from_millis(100);

fn overlay_marks_id() -> Id {
    Id::new("sni-overlay-marks")
}

/// 열린 오버레이가 있는지 판정한다. 팝업(콤보 드롭다운 포함)과 egui 컨텍스트 메뉴는 egui 상태를 바로 읽는다.
/// 그 밖의 오버레이(자체 패널 등)는 `mark_overlay`로 등록한 것을 본다. 등록한 패스와 바로 다음 패스 동안 열린 것으로 친다.
/// `menu_button`의 메뉴 상태는 `ui.id()`마다 따로 저장되어 전부 훑을 수 없다. 그 메뉴를 쓰는 쪽이 `mark_overlay`로 등록해야 한다.
pub fn any_overlay_open(ctx: &Context) -> bool {
    if ctx.memory(|m| m.any_popup_open()) || ctx.is_context_menu_open() {
        return true;
    }
    let now = ctx.cumulative_pass_nr();
    let marked = ctx
        .data(|d| d.get_temp::<OverlayMarks>(overlay_marks_id()))
        .is_some_and(|marks| marks.0.values().any(|&pass| pass + 1 >= now));
    if marked {
        ctx.request_repaint_after(OVERLAY_RECHECK);
    }
    marked
}

/// 열린 오버레이를 이번 프레임에 등록한다. 자체 패널이나 `menu_button`이 열려 있는 프레임마다 부른다.
pub fn mark_overlay(ctx: &Context, id: Id) {
    let pass = ctx.cumulative_pass_nr();
    ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<OverlayMarks>(overlay_marks_id())
            .0
            .insert(id, pass);
    });
}

/// 포커스가 있으면 1px color::SIGNAL 테두리를 그린다. 키보드 이동을 눈에 보이게 한다.
fn focus_ring(painter: &Painter, rect: Rect, rounding: f32, response: &Response) {
    if response.has_focus() {
        painter.rect_stroke(rect.shrink(0.5), rounding, Stroke::new(1.0_f32, color::SIGNAL));
    }
}

/// 이번 프레임에 일어난 뒤집기 요청 수.
/// egui의 `clicked()`는 프레임당 한 번만 참이라, 프레임 처리가 밀려 두 번 클릭이 한 프레임에 들어오면
/// 두 번째 클릭이 사라진다. 그래서 `clicked()`가 참인 프레임에서 사각형 안의 누름·뗌 쌍을 직접 센다.
/// 포커스 상태의 Space 또는 Enter는 한 번으로 친다.
fn activations(ui: &Ui, response: &Response) -> usize {
    let key = response.has_focus()
        && ui.input(|i| i.key_pressed(Key::Space) || i.key_pressed(Key::Enter));
    let clicks = if response.clicked() {
        click_pairs_in(ui, response.rect).max(1)
    } else {
        0
    };
    clicks + usize::from(key)
}

/// 이번 프레임에서 `rect` 안에서 누르고 `rect` 안에서 뗀 주 버튼 쌍의 수.
fn click_pairs_in(ui: &Ui, rect: Rect) -> usize {
    ui.input(|i| {
        let mut pressed_inside = false;
        let mut pairs = 0;
        for event in &i.events {
            if let Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                ..
            } = event
            {
                let inside = rect.contains(*pos);
                if *pressed {
                    pressed_inside = inside;
                } else if pressed_inside && inside {
                    pairs += 1;
                    pressed_inside = false;
                }
            }
        }
        pairs
    })
}

/// 우회 칩 깜박임 상태를 `Id`별로 기억한다. 실패가 새로 생긴 순간의 시각을 저장한다.
#[derive(Clone, Copy, Default)]
struct FlashMemo {
    failing: bool,
    started: Option<f64>,
}

/// 실패가 새로 생기면 깜박임을 시작하고, 현재 단계를 돌려준다. 깜박임이 끝났으면 None.
fn flash_lit(ui: &Ui, id: Id, failing: bool) -> Option<bool> {
    let now = ui.ctx().input(|i| i.time);
    let mut memo = ui
        .ctx()
        .data(|d| d.get_temp::<FlashMemo>(id))
        .unwrap_or_default();
    if failing && !memo.failing {
        memo.started = Some(now);
    }
    memo.failing = failing;
    ui.ctx().data_mut(|d| d.insert_temp(id, memo));

    let lit = memo.started.and_then(|started| flash_phase(now - started));
    if lit.is_some() {
        ui.ctx().request_repaint_after(Duration::from_millis(50));
    }
    lit
}

/// 깜박임 경과 시간에 따른 막대 상태. Some(true)는 경고색, Some(false)는 꺼진 색이다.
/// 0.6초가 지나거나 시작 전이면 None이다.
fn flash_phase(elapsed: f64) -> Option<bool> {
    if !(0.0..FLASH_SECS).contains(&elapsed) {
        return None;
    }
    Some(((elapsed / FLASH_STEP_SECS) as u32) % 2 == 0)
}

fn bypass_on_count(sni: bool, doh: bool, record: bool) -> usize {
    [sni, doh, record].iter().filter(|&&on| on).count()
}

fn chip_label(on_count: usize) -> String {
    if on_count >= BYPASS_TOTAL {
        "우회".to_string()
    } else {
        format!("우회 {}/{}", on_count, BYPASS_TOTAL)
    }
}

/// 배율 글자. 100%이면 None이라 배지를 그리지 않는다.
fn zoom_label(percent: u32) -> Option<String> {
    (percent != 100).then(|| format!("{}%", percent))
}

/// 스킴 후보인지 확인한다. 영문으로 시작하고 영숫자, `+`, `-`, `.`만 쓴다.
fn is_scheme(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(host: &str, path: &str) -> (String, String) {
        (host.to_string(), path.to_string())
    }

    #[test]
    fn host_path_strips_scheme_and_www() {
        assert_eq!(
            host_path_text("https://www.example.com/"),
            pair("example.com", "/")
        );
    }

    #[test]
    fn host_path_keeps_path_and_query() {
        assert_eq!(
            host_path_text("https://youtube.com/watch?v=abc"),
            pair("youtube.com", "/watch?v=abc")
        );
    }

    #[test]
    fn host_path_without_path_is_empty() {
        assert_eq!(host_path_text("http://example.com"), pair("example.com", ""));
    }

    #[test]
    fn host_path_without_scheme() {
        assert_eq!(host_path_text("example.com/docs"), pair("example.com", "/docs"));
    }

    #[test]
    fn host_path_trims_surrounding_space() {
        assert_eq!(host_path_text("  example.com/x \n"), pair("example.com", "/x"));
    }

    #[test]
    fn host_path_www_prefix_is_case_insensitive() {
        assert_eq!(host_path_text("WWW.Example.com"), pair("Example.com", ""));
    }

    #[test]
    fn host_path_keeps_names_that_only_start_with_www() {
        assert_eq!(
            host_path_text("https://wwwx.example.com/"),
            pair("wwwx.example.com", "/")
        );
    }

    #[test]
    fn host_path_bare_www_dot_is_kept() {
        assert_eq!(host_path_text("https://www./"), pair("www.", "/"));
    }

    #[test]
    fn host_path_query_without_slash_starts_path() {
        assert_eq!(
            host_path_text("https://example.com?q=1"),
            pair("example.com", "?q=1")
        );
    }

    #[test]
    fn host_path_fragment_without_slash_starts_path() {
        assert_eq!(
            host_path_text("https://example.com#top"),
            pair("example.com", "#top")
        );
    }

    #[test]
    fn host_path_keeps_port() {
        assert_eq!(
            host_path_text("https://localhost:8080/api"),
            pair("localhost:8080", "/api")
        );
    }

    #[test]
    fn host_path_scheme_is_case_insensitive() {
        assert_eq!(host_path_text("HTTPS://EXAMPLE.COM/"), pair("EXAMPLE.COM", "/"));
    }

    #[test]
    fn host_path_ignores_scheme_text_inside_path() {
        assert_eq!(
            host_path_text("example.com/redirect?u=https://x.com"),
            pair("example.com", "/redirect?u=https://x.com")
        );
    }

    #[test]
    fn host_path_empty_input() {
        assert_eq!(host_path_text(""), pair("", ""));
    }

    #[test]
    fn host_path_scheme_only() {
        assert_eq!(host_path_text("https://"), pair("", ""));
    }

    #[test]
    fn host_path_about_blank_has_no_path() {
        assert_eq!(host_path_text("about:blank"), pair("about:blank", ""));
    }

    #[test]
    fn host_path_non_ascii_does_not_panic() {
        assert_eq!(
            host_path_text("https://한국어.kr/검색"),
            pair("한국어.kr", "/검색")
        );
    }

    #[test]
    fn chip_label_all_on_is_plain() {
        assert_eq!(chip_label(3), "우회");
    }

    #[test]
    fn chip_label_partial_shows_count() {
        assert_eq!(chip_label(2), "우회 2/3");
    }

    #[test]
    fn chip_label_all_off_shows_zero() {
        assert_eq!(chip_label(0), "우회 0/3");
    }

    #[test]
    fn bypass_on_count_counts_true_flags() {
        assert_eq!(bypass_on_count(true, false, true), 2);
        assert_eq!(bypass_on_count(false, false, false), 0);
    }

    #[test]
    fn flash_phase_is_none_before_start() {
        assert_eq!(flash_phase(-0.1), None);
    }

    #[test]
    fn flash_phase_alternates_every_step() {
        assert_eq!(flash_phase(0.0), Some(true));
        assert_eq!(flash_phase(0.15), Some(false));
        assert_eq!(flash_phase(0.3), Some(true));
        assert_eq!(flash_phase(0.45), Some(false));
    }

    #[test]
    fn flash_phase_ends_at_0_6_seconds() {
        assert_eq!(flash_phase(0.599), Some(false));
        assert_eq!(flash_phase(0.6), None);
    }

    #[test]
    fn zoom_label_hidden_at_100_percent() {
        assert_eq!(zoom_label(100), None);
    }

    #[test]
    fn zoom_label_shows_other_levels() {
        assert_eq!(zoom_label(125), Some("125%".to_string()));
        assert_eq!(zoom_label(50), Some("50%".to_string()));
    }

    mod switch_click {
        use super::*;
        use egui::{Context, Modifiers, RawInput};

        /// 헤드리스 프레임 한 번을 주어진 시각과 입력으로 돌리고, 스위치 사각형을 돌려준다.
        fn run_frame(ctx: &Context, time: f64, events: Vec<Event>, on: &mut bool) -> Rect {
            let mut rect = Rect::NOTHING;
            let input = RawInput {
                time: Some(time),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(400.0, 300.0))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    rect = toggle_switch(ui, on).rect;
                });
            });
            rect
        }

        fn press(pos: Pos2, pressed: bool) -> Event {
            Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            }
        }

        /// 한 프레임에 누르고, 0.05초 뒤 다음 프레임에 뗀다.
        fn click_at(ctx: &Context, time: f64, pos: Pos2, on: &mut bool) {
            run_frame(ctx, time, vec![press(pos, true)], on);
            run_frame(ctx, time + 0.05, vec![press(pos, false)], on);
        }

        #[test]
        fn two_clicks_0_1s_apart_toggle_twice() {
            let ctx = Context::default();
            let mut on = false;
            let pos = run_frame(&ctx, 0.0, vec![], &mut on).center();
            run_frame(&ctx, 0.5, vec![Event::PointerMoved(pos)], &mut on);

            click_at(&ctx, 1.0, pos, &mut on);
            assert!(on, "첫 클릭에서 켜져야 한다");

            click_at(&ctx, 1.15, pos, &mut on);
            assert!(!on, "0.1초 뒤 두 번째 클릭에서 꺼져야 한다");
        }

        #[test]
        fn two_clicks_in_one_frame_toggle_twice() {
            let ctx = Context::default();
            let mut on = false;
            let pos = run_frame(&ctx, 0.0, vec![], &mut on).center();
            run_frame(&ctx, 0.5, vec![Event::PointerMoved(pos)], &mut on);

            // 프레임 처리가 밀려 두 번의 누름·뗌이 한 프레임에 같이 들어온 경우.
            run_frame(
                &ctx,
                1.0,
                vec![
                    press(pos, true),
                    press(pos, false),
                    press(pos, true),
                    press(pos, false),
                ],
                &mut on,
            );
            assert!(!on, "한 프레임에 들어온 두 번 클릭은 두 번 토글되어야 한다");
        }

        /// 앱 우회 패널과 같은 구조(Area → 팝업 틀 → ScrollArea → 가로 행)에 스위치를 놓는다.
        fn run_panel_frame(ctx: &Context, time: f64, events: Vec<Event>, on: &mut bool) -> Rect {
            let mut rect = Rect::NOTHING;
            let input = RawInput {
                time: Some(time),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(400.0, 300.0))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::Area::new(egui::Id::new("test_panel"))
                    .order(egui::Order::Foreground)
                    .fixed_pos(Pos2::new(10.0, 10.0))
                    .show(ctx, |ui| {
                        egui::Frame::popup(ui.style())
                            .inner_margin(egui::Margin::same(11.0))
                            .show(ui, |ui| {
                                ui.set_width(300.0);
                                egui::ScrollArea::vertical()
                                    .max_height(200.0)
                                    .auto_shrink([false, true])
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.vertical(|ui| {
                                                ui.label("암호화 DNS");
                                                ui.label(if *on { "켬" } else { "끔" });
                                            });
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| rect = toggle_switch(ui, on).rect,
                                            );
                                        });
                                    });
                            });
                    });
            });
            rect
        }

        #[test]
        fn two_clicks_inside_scroll_panel_toggle_twice() {
            let ctx = Context::default();
            let mut on = false;
            // 첫 프레임은 Area 크기가 아직 정해지지 않아 사각형이 한 번 움직이므로 두 번 그린 뒤 잡는다.
            run_panel_frame(&ctx, 0.0, vec![], &mut on);
            let pos = run_panel_frame(&ctx, 0.1, vec![], &mut on).center();
            run_panel_frame(&ctx, 0.5, vec![Event::PointerMoved(pos)], &mut on);

            run_panel_frame(&ctx, 1.0, vec![press(pos, true)], &mut on);
            run_panel_frame(&ctx, 1.05, vec![press(pos, false)], &mut on);
            assert!(on, "첫 클릭에서 켜져야 한다");

            run_panel_frame(&ctx, 1.15, vec![press(pos, true)], &mut on);
            run_panel_frame(&ctx, 1.2, vec![press(pos, false)], &mut on);
            assert!(!on, "패널 안에서 0.1초 뒤 두 번째 클릭에서 꺼져야 한다");
        }
    }

    mod overlay_state {
        use super::*;
        use egui::RawInput;

        #[test]
        fn fresh_context_has_no_overlay() {
            assert!(!any_overlay_open(&Context::default()));
        }

        #[test]
        fn open_popup_counts_as_overlay() {
            let ctx = Context::default();
            ctx.memory_mut(|m| m.open_popup(Id::new("combo-popup")));
            assert!(any_overlay_open(&ctx));
            ctx.memory_mut(|m| m.close_popup());
            assert!(!any_overlay_open(&ctx));
        }

        #[test]
        fn mark_counts_in_its_pass_and_the_next_one_only() {
            let ctx = Context::default();
            let id = Id::new("panel");
            let mut seen = Vec::new();
            for pass in 0..3 {
                let _ = ctx.run(RawInput::default(), |ctx| {
                    if pass == 0 {
                        mark_overlay(ctx, id);
                    }
                    seen.push(any_overlay_open(ctx));
                });
            }
            // 등록한 패스(0)와 다음 패스(1)에는 열려 있고, 그 뒤(2)에는 닫힌다.
            assert_eq!(seen, vec![true, true, false]);
        }
    }
}
