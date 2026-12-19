//! 우회 칩, 스위치, 주소창 알약 틀, 배율 배지 등 상단 메뉴용 위젯 (r15-widgets)

use std::time::Duration;

use crate::theme::color;
use egui::{
    Align, FontId, Frame, Id, Key, Layout, Margin, Painter, Pos2, Rect, Response, RichText, Sense,
    Stroke, Ui, Vec2,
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
/// `recent_failure`가 false에서 true로 바뀌는 순간부터 0.6초 동안 막대를 한 번 깜박인다.
pub fn bypass_chip(
    ui: &mut Ui,
    sni: bool,
    doh: bool,
    record: bool,
    recent_failure: bool,
) -> Response {
    let on_count = bypass_on_count(sni, doh, record);
    let text_color = if on_count == BYPASS_TOTAL { color::SIGNAL } else { color::ALERT };
    let galley = ui.painter().layout_no_wrap(
        chip_label(on_count),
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

/// 30×16 알약 스위치. 클릭하거나 포커스 상태에서 Space, Enter를 누르면 뒤집고 `changed()`가 true가 된다.
pub fn toggle_switch(ui: &mut Ui, on: &mut bool) -> Response {
    let (rect, mut response) =
        ui.allocate_exact_size(Vec2::new(SWITCH_W, SWITCH_H), Sense::click());
    if activated(ui, &response) {
        *on = !*on;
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

/// 포커스가 있으면 1px color::SIGNAL 테두리를 그린다. 키보드 이동을 눈에 보이게 한다.
fn focus_ring(painter: &Painter, rect: Rect, rounding: f32, response: &Response) {
    if response.has_focus() {
        painter.rect_stroke(rect.shrink(0.5), rounding, Stroke::new(1.0_f32, color::SIGNAL));
    }
}

/// 클릭했거나, 포커스 상태에서 Space 또는 Enter를 눌렀으면 true.
fn activated(ui: &Ui, response: &Response) -> bool {
    response.clicked()
        || (response.has_focus()
            && ui.input(|i| i.key_pressed(Key::Space) || i.key_pressed(Key::Enter)))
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
}
