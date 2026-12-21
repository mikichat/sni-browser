// VPN 출구 선택 정책을 맡는다. 사이트 고정, 새 사이트 경쟁, CDN 호스트 연결 단위 분산이다.
//! 네트워크를 쓰지 않는 순수 로직이다. 출구의 건강 상태, 왕복 시간, 바쁜 연결 수는 풀이 `ExitView`로 넘기고, 이 모듈은 사이트 고정 맵과 출구별 지연 이동 평균만 메모리에 둔다.
//! 새 사이트 경쟁과 CDN 호스트는 같은 점수(출구 품질 + 바쁜 연결 수 × `LOAD_PENALTY_MS`)로 출구를 고른다.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use crate::dns::registrable_domain;
use crate::vpn_api::{ExitId, ExitView, RouteDecision, Router};

/// 사이트 고정 맵의 최대 항목 수. 넘으면 가장 오래 안 쓴 사이트부터 지운다.
const MAX_PINS: usize = 1000;
/// 고정 출구가 이 횟수만큼 연속 실패하면 고정을 푼다.
const FAIL_LIMIT: u32 = 2;
/// 새 사이트 경쟁 폭의 기본값과 상한.
const DEFAULT_RACE_WIDTH: usize = 2;
const MAX_RACE_WIDTH: usize = 3;
/// 바쁜 연결 하나가 점수에 더하는 지연(ms). 같은 품질이면 바쁜 연결이 적은 출구가 앞서고,
/// 가까운 출구는 '품질 차이 ÷ 30ms'개보다 바쁜 연결이 더 많아져야 먼 출구에 자리를 내준다.
const LOAD_PENALTY_MS: f64 = 30.0;
/// 지연 이동 평균에서 새 측정값이 차지하는 비율.
const LATENCY_ALPHA: f64 = 0.3;
/// 상태 없는 CDN 호스트. 목록 항목과 같거나 그 하위 도메인이면 사이트 고정 없이 연결마다 나눈다.
const CDN_HOSTS: &[&str] = &[
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "gstatic.com",
    "akamaized.net",
    "cloudfront.net",
    "fbcdn.net",
    "twimg.com",
    "jsdelivr.net",
    "cdnjs.cloudflare.com",
];

/// 사이트 하나의 고정 정보.
struct Pin {
    exit: ExitId,
    /// 고정 출구의 연속 실패 횟수. 성공하면 0으로 돌아간다.
    fails: u32,
    /// 마지막으로 쓴 순번. 작을수록 오래 안 쓴 것이다.
    last_used: u64,
}

#[derive(Default)]
struct State {
    /// 등록 도메인 → 고정 정보.
    pins: HashMap<String, Pin>,
    /// 출구별 연결 수립 시간 이동 평균(ms).
    latency: HashMap<ExitId, f64>,
    /// 고정 맵 접근 순번.
    clock: u64,
}

/// 등록 도메인 기준으로 사이트를 출구에 고정하고 새 사이트는 상위 출구에 경쟁시키는 라우터.
pub struct SiteRouter {
    race_width: usize,
    state: Mutex<State>,
}

impl SiteRouter {
    pub fn new() -> Self {
        Self::with_race_width(DEFAULT_RACE_WIDTH)
    }

    /// 새 사이트 경쟁 폭을 정한다. 1 이상 3 이하로 자른다.
    pub fn with_race_width(width: usize) -> Self {
        Self {
            race_width: width.clamp(1, MAX_RACE_WIDTH),
            state: Mutex::new(State::default()),
        }
    }

    /// 출구의 연결 수립 시간 이동 평균(ms). 기록이 없으면 None.
    #[allow(dead_code)] // 테스트와 이후 UI에서 쓴다
    pub fn latency_of(&self, exit: ExitId) -> Option<f64> {
        self.lock().latency.get(&exit).copied()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Router for SiteRouter {
    fn route(&self, host: &str, exits: &[ExitView]) -> RouteDecision {
        let healthy: Vec<&ExitView> = exits.iter().filter(|e| e.healthy).collect();
        if healthy.is_empty() {
            return RouteDecision::NoExit("사용할 수 있는 VPN 출구가 없습니다".to_string());
        }
        let host = normalize(host);
        let mid = median_quality(&healthy);

        if is_cdn(&host) {
            // CDN은 고정 없이 연결마다 점수가 가장 낮은 출구 하나로 보낸다.
            return RouteDecision::Single(ranked(healthy, mid)[0].id);
        }

        let site = registrable_domain(&host);
        let mut st = self.lock();
        st.clock += 1;
        let now = st.clock;
        if let Some(pin) = st.pins.get(&site) {
            let pinned = pin.exit;
            if !exits.iter().any(|e| e.id == pinned) {
                // 이번 출구 묶음(기본 출구 또는 국가 출구)에 없는 고정은 다른 묶음의 것이다. 지우고 새로 경쟁시킨다.
                st.pins.remove(&site);
            } else if healthy.iter().any(|e| e.id == pinned) {
                if let Some(pin) = st.pins.get_mut(&site) {
                    pin.last_used = now;
                }
                return RouteDecision::Single(pinned);
            }
        }
        drop(st);

        // 고정이 없거나 고정 출구가 건강하지 않으면 새 사이트처럼 상위 출구에 경쟁시킨다.
        let ids: Vec<ExitId> = ranked(healthy, mid).iter().take(self.race_width).map(|e| e.id).collect();
        if ids.len() == 1 {
            RouteDecision::Single(ids[0])
        } else {
            RouteDecision::Race(ids)
        }
    }

    fn report_success(&self, host: &str, exit: ExitId, connect_ms: f64) {
        let mut st = self.lock();
        st.latency
            .entry(exit)
            .and_modify(|avg| *avg += (connect_ms - *avg) * LATENCY_ALPHA)
            .or_insert(connect_ms);

        let host = normalize(host);
        if is_cdn(&host) {
            return;
        }
        st.clock += 1;
        let now = st.clock;
        let site = registrable_domain(&host);
        if let Some(pin) = st.pins.get_mut(&site) {
            if pin.exit == exit {
                pin.fails = 0;
                pin.last_used = now;
            }
        } else {
            evict_if_full(&mut st.pins);
            st.pins.insert(site, Pin { exit, fails: 0, last_used: now });
        }
    }

    fn report_failure(&self, host: &str, exit: ExitId) {
        let host = normalize(host);
        if is_cdn(&host) {
            return;
        }
        let site = registrable_domain(&host);
        let mut st = self.lock();
        if let Some(pin) = st.pins.get_mut(&site) {
            if pin.exit == exit {
                pin.fails += 1;
                if pin.fails >= FAIL_LIMIT {
                    st.pins.remove(&site);
                }
            }
        }
    }

    fn forget_exit(&self, exit: ExitId) {
        let mut st = self.lock();
        st.pins.retain(|_, pin| pin.exit != exit);
        st.latency.remove(&exit);
    }

    fn pins(&self) -> Vec<(String, ExitId)> {
        let st = self.lock();
        let mut out: Vec<(String, ExitId)> = st.pins.iter().map(|(site, pin)| (site.clone(), pin.exit)).collect();
        out.sort();
        out
    }
}

/// 호스트를 비교용 형태로 바꾼다. 앞뒤 공백과 끝의 점을 떼고 소문자로 만든다.
fn normalize(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// CDN 목록 항목과 같거나 그 하위 도메인인지 본다. `notytimg.com`은 `ytimg.com`에 속하지 않는다.
fn is_cdn(host: &str) -> bool {
    CDN_HOSTS
        .iter()
        .any(|cdn| host.strip_suffix(cdn).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')))
}

/// 출구 품질(ms). 목적지 거리와 DNS 캐시가 섞이지 않은 출구 왕복 시간을 먼저 쓰고, 없으면 연결 수립 시간 이동 평균을 쓴다.
fn quality(exit: &ExitView) -> Option<f64> {
    exit.rtt_ms.or(exit.latency_ms)
}

/// 품질을 알 수 없는 출구는 건강한 출구들의 품질 중간값으로 본다. 알려진 품질이 없으면 0.
fn median_quality(healthy: &[&ExitView]) -> f64 {
    let mut known: Vec<f64> = healthy.iter().filter_map(|e| quality(e)).collect();
    if known.is_empty() {
        return 0.0;
    }
    known.sort_by(f64::total_cmp);
    let mid = known.len() / 2;
    if known.len() % 2 == 1 {
        known[mid]
    } else {
        (known[mid - 1] + known[mid]) / 2.0
    }
}

fn quality_or(exit: &ExitView, mid: f64) -> f64 {
    quality(exit).unwrap_or(mid)
}

/// 새 사이트 경쟁과 CDN 호스트의 점수. 낮을수록 좋다. 출구 품질에 바쁜 연결 수 부담을 더한다.
/// 유휴 keep-alive 연결은 바쁜 연결에 들지 않으므로 벌점을 받지 않는다.
fn score(exit: &ExitView, mid: f64) -> f64 {
    quality_or(exit, mid) + f64::from(exit.busy_streams) * LOAD_PENALTY_MS
}

/// 건강한 출구를 점수가 낮은 순으로, 점수가 같으면 id 순으로 늘어놓는다.
fn ranked(mut healthy: Vec<&ExitView>, mid: f64) -> Vec<&ExitView> {
    healthy.sort_by(|a, b| score(a, mid).total_cmp(&score(b, mid)).then(a.id.cmp(&b.id)));
    healthy
}

/// 고정 맵이 가득 찼으면 가장 오래 안 쓴 항목 하나를 지운다.
fn evict_if_full(pins: &mut HashMap<String, Pin>) {
    if pins.len() < MAX_PINS {
        return;
    }
    let oldest = pins
        .iter()
        .min_by_key(|(_, pin)| pin.last_used)
        .map(|(site, _)| site.clone());
    if let Some(site) = oldest {
        pins.remove(&site);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exit(id: ExitId, latency_ms: Option<f64>, open_streams: u32) -> ExitView {
        ExitView {
            id,
            country: "KR".to_string(),
            latency_ms,
            open_streams,
            healthy: true,
            rtt_ms: None,
            busy_streams: open_streams,
        }
    }

    fn sick(mut view: ExitView) -> ExitView {
        view.healthy = false;
        view
    }

    fn race_ids(decision: RouteDecision) -> Vec<ExitId> {
        match decision {
            RouteDecision::Race(ids) => ids,
            other => panic!("Race를 기대했다: {other:?}"),
        }
    }

    #[test]
    fn site_is_pinned_and_subdomains_share_the_pin() {
        let router = SiteRouter::new();
        let exits = [exit(1, Some(10.0), 0), exit(2, Some(90.0), 0), exit(3, Some(50.0), 0)];
        router.report_success("www.example.com", 2, 40.0);

        assert_eq!(router.route("a.example.com", &exits), RouteDecision::Single(2));
        assert_eq!(router.route("b.example.com", &exits), RouteDecision::Single(2));
        assert_eq!(router.route("WWW.Example.COM.", &exits), RouteDecision::Single(2));
        assert_eq!(router.pins(), vec![("example.com".to_string(), 2)]);
    }

    #[test]
    fn new_site_races_the_two_best_scoring_exits() {
        let router = SiteRouter::new();
        let exits = [exit(1, Some(100.0), 0), exit(2, Some(20.0), 0), exit(3, Some(50.0), 0)];

        assert_eq!(race_ids(router.route("new.example.org", &exits)), vec![2, 3]);
    }

    #[test]
    fn race_width_is_clamped_between_one_and_three() {
        let exits = [
            exit(1, Some(10.0), 0),
            exit(2, Some(20.0), 0),
            exit(3, Some(30.0), 0),
            exit(4, Some(40.0), 0),
        ];

        assert_eq!(race_ids(SiteRouter::with_race_width(5).route("a.example.org", &exits)), vec![1, 2, 3]);
        assert_eq!(SiteRouter::with_race_width(0).route("a.example.org", &exits), RouteDecision::Single(1));
    }

    #[test]
    fn single_healthy_exit_routes_single_without_race() {
        let router = SiteRouter::new();
        let exits = [exit(7, Some(30.0), 0), sick(exit(8, Some(5.0), 0))];

        assert_eq!(router.route("a.example.org", &exits), RouteDecision::Single(7));
    }

    #[test]
    fn score_penalizes_busy_streams_against_latency() {
        // 지연 10ms에 바쁜 연결 5개(점수 160)보다 지연 100ms에 빈 출구(점수 100)가 앞선다.
        let router = SiteRouter::with_race_width(1);
        let exits = [exit(1, Some(10.0), 5), exit(2, Some(100.0), 0)];

        assert_eq!(router.route("a.example.org", &exits), RouteDecision::Single(2));
    }

    #[test]
    fn missing_latency_sits_at_the_median_of_known_latencies() {
        // 알려진 지연 10, 100의 중간값 55가 None 출구의 점수가 된다. 맨 앞도 맨 뒤도 아니다.
        let router = SiteRouter::new();
        let exits = [exit(1, Some(10.0), 0), exit(2, None, 0), exit(3, Some(100.0), 0)];

        assert_eq!(race_ids(router.route("a.example.org", &exits)), vec![1, 2]);
    }

    #[test]
    fn unhealthy_exits_are_never_chosen() {
        let router = SiteRouter::new();
        let exits = [sick(exit(1, Some(1.0), 0)), exit(2, Some(50.0), 0), exit(3, Some(60.0), 0)];

        assert_eq!(race_ids(router.route("a.example.org", &exits)), vec![2, 3]);
    }

    #[test]
    fn no_healthy_exit_returns_no_exit_with_message() {
        let router = SiteRouter::new();
        let message = "사용할 수 있는 VPN 출구가 없습니다".to_string();

        assert_eq!(router.route("a.example.org", &[]), RouteDecision::NoExit(message.clone()));
        assert_eq!(
            router.route("a.example.org", &[sick(exit(1, Some(1.0), 0))]),
            RouteDecision::NoExit(message.clone())
        );
        assert_eq!(router.route("cdn.googlevideo.com", &[]), RouteDecision::NoExit(message));
    }

    #[test]
    fn pinned_but_unhealthy_exit_falls_back_to_race_and_keeps_pin() {
        let router = SiteRouter::new();
        router.report_success("example.com", 1, 10.0);
        let exits = [sick(exit(1, Some(10.0), 0)), exit(2, Some(20.0), 0), exit(3, Some(30.0), 0)];

        assert_eq!(race_ids(router.route("example.com", &exits)), vec![2, 3]);
        assert_eq!(router.pins(), vec![("example.com".to_string(), 1)]);
    }

    #[test]
    fn cdn_hosts_go_to_the_lowest_scoring_exit() {
        let router = SiteRouter::new();
        let exits = [
            exit(1, Some(10.0), 3),
            exit(2, Some(200.0), 1),
            exit(3, Some(50.0), 1),
        ];

        // R26 전에는 열린 연결 수를 먼저 비교했다. 이제는 race와 같은 점수(지연 + 바쁜 연결 × 30ms)를 쓴다.
        // 점수는 1번 100, 2번 230, 3번 80이라 3번을 고른다.
        assert_eq!(router.route("rr1.googlevideo.com", &exits), RouteDecision::Single(3));
        assert_eq!(router.route("googlevideo.com", &exits), RouteDecision::Single(3));
    }

    #[test]
    fn cdn_hosts_are_never_pinned() {
        let router = SiteRouter::new();
        router.report_success("rr1.googlevideo.com", 3, 20.0);
        router.report_failure("rr1.googlevideo.com", 3);
        router.report_failure("rr1.googlevideo.com", 3);

        assert!(router.pins().is_empty());
        assert_eq!(router.latency_of(3), Some(20.0));
    }

    #[test]
    fn cdn_match_requires_a_label_boundary() {
        assert!(is_cdn("ytimg.com"));
        assert!(is_cdn("i.ytimg.com"));
        assert!(is_cdn("cdnjs.cloudflare.com"));
        assert!(is_cdn("x.cdnjs.cloudflare.com"));
        assert!(!is_cdn("notytimg.com"));
        assert!(!is_cdn("cloudflare.com"));
        assert!(!is_cdn("example.com"));
    }

    #[test]
    fn report_success_pins_only_when_the_site_is_unpinned() {
        let router = SiteRouter::new();
        router.report_success("a.example.com", 1, 10.0);
        router.report_success("b.example.com", 2, 10.0);

        assert_eq!(router.pins(), vec![("example.com".to_string(), 1)]);
    }

    #[test]
    fn two_consecutive_failures_on_the_pinned_exit_unpin_the_site() {
        let router = SiteRouter::new();
        let exits = [exit(1, Some(10.0), 0), exit(2, Some(20.0), 0)];
        router.report_success("example.com", 1, 10.0);

        router.report_failure("example.com", 1);
        assert_eq!(router.route("example.com", &exits), RouteDecision::Single(1));

        router.report_failure("example.com", 1);
        assert!(router.pins().is_empty());
    }

    #[test]
    fn a_success_resets_the_failure_streak() {
        let router = SiteRouter::new();
        router.report_success("example.com", 1, 10.0);

        router.report_failure("example.com", 1);
        router.report_success("example.com", 1, 12.0);
        router.report_failure("example.com", 1);

        assert_eq!(router.pins(), vec![("example.com".to_string(), 1)]);
    }

    #[test]
    fn failures_on_other_exits_do_not_unpin() {
        let router = SiteRouter::new();
        router.report_success("example.com", 1, 10.0);

        router.report_failure("example.com", 2);
        router.report_failure("example.com", 2);

        assert_eq!(router.pins(), vec![("example.com".to_string(), 1)]);
    }

    #[test]
    fn forget_exit_releases_only_the_sites_pinned_to_it() {
        let router = SiteRouter::new();
        router.report_success("example.com", 1, 10.0);
        router.report_success("example.org", 2, 10.0);

        router.forget_exit(1);

        assert_eq!(router.pins(), vec![("example.org".to_string(), 2)]);
        assert_eq!(router.latency_of(1), None);
    }

    #[test]
    fn pin_map_is_capped_and_evicts_the_least_recently_used_site() {
        let router = SiteRouter::new();
        let exits = [exit(1, Some(10.0), 0)];
        for i in 0..MAX_PINS {
            router.report_success(&format!("s{i}.com"), 1, 10.0);
        }
        // s0을 한 번 쓰면 s1이 가장 오래 안 쓴 항목이 된다.
        assert_eq!(router.route("s0.com", &exits), RouteDecision::Single(1));

        router.report_success("new.com", 1, 10.0);

        let pins = router.pins();
        assert_eq!(pins.len(), MAX_PINS);
        assert!(pins.iter().any(|(site, _)| site == "s0.com"));
        assert!(!pins.iter().any(|(site, _)| site == "s1.com"));
        assert!(pins.iter().any(|(site, _)| site == "new.com"));
    }

    #[test]
    fn latency_is_a_moving_average_of_connect_times() {
        let router = SiteRouter::new();
        router.report_success("example.com", 7, 100.0);
        assert_eq!(router.latency_of(7), Some(100.0));

        router.report_success("example.com", 7, 200.0);
        let avg = router.latency_of(7).expect("기록이 있어야 한다");
        assert!((avg - 130.0).abs() < 1e-9, "100 → 200 이동 평균은 130, 실제 {avg}");
        assert_eq!(router.latency_of(8), None);
    }

    #[test]
    fn ip_literal_hosts_are_keyed_as_is() {
        let router = SiteRouter::new();
        let exits = [exit(4, Some(10.0), 0), exit(5, Some(20.0), 0)];
        router.report_success("192.168.1.10", 4, 10.0);
        router.report_success("[2001:db8::1]", 5, 10.0);

        assert_eq!(router.route("192.168.1.10", &exits), RouteDecision::Single(4));
        assert_eq!(router.route("[2001:db8::1]", &exits), RouteDecision::Single(5));
        assert_eq!(
            router.pins(),
            vec![("192.168.1.10".to_string(), 4), ("[2001:db8::1]".to_string(), 5)]
        );
        assert_eq!(race_ids(router.route("192.168.1.11", &exits)), vec![4, 5]);
    }

    #[test]
    fn pin_from_another_exit_set_is_raced_and_replaced_on_success() {
        let router = SiteRouter::new();
        let default_exits = [exit(1, Some(10.0), 0), exit(2, Some(20.0), 0)];
        router.report_success("example.com", 1, 10.0);
        let mut jp_a = exit(3, Some(30.0), 0);
        jp_a.country = "JP".to_string();
        let mut jp_b = exit(4, Some(40.0), 0);
        jp_b.country = "JP".to_string();
        assert_eq!(router.route("example.com", &default_exits), RouteDecision::Single(1));

        // 국가 출구 묶음에는 1번이 없으므로 고정을 버리고 그 묶음에서 경쟁한다.
        assert_eq!(race_ids(router.route("example.com", &[jp_a, jp_b])), vec![3, 4]);
        router.report_success("example.com", 3, 30.0);
        assert_eq!(router.pins(), vec![("example.com".to_string(), 3)]);
    }

    #[test]
    fn router_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SiteRouter>();
    }

    // ---- r26-route ----

    /// 왕복 시간, 연결 수립 지연, 열린 연결 수, 바쁜 연결 수를 따로 정한 출구.
    fn view(id: ExitId, rtt_ms: Option<f64>, latency_ms: Option<f64>, open_streams: u32, busy_streams: u32) -> ExitView {
        ExitView { rtt_ms, busy_streams, ..exit(id, latency_ms, open_streams) }
    }

    #[test]
    fn cdn_prefers_near_exit_unless_much_busier() {
        let router = SiteRouter::new();

        // 가까운 출구 40ms + 바쁜 연결 2개(100)가 먼 빈 출구 250ms보다 낫다.
        let exits = [exit(1, Some(40.0), 2), exit(2, Some(250.0), 0)];
        assert_eq!(router.route("rr1.googlevideo.com", &exits), RouteDecision::Single(1));

        // 바쁜 연결이 8개(280)가 되면 먼 출구로 넘긴다.
        let exits = [exit(1, Some(40.0), 8), exit(2, Some(250.0), 0)];
        assert_eq!(router.route("rr1.googlevideo.com", &exits), RouteDecision::Single(2));
    }

    #[test]
    fn rtt_beats_destination_polluted_latency() {
        // A는 출구 RTT 20ms지만 먼 목적지에 고정돼 연결 지연이 230ms로 올랐다. B는 RTT 120ms에 가까운 CDN만 써서 90ms다.
        let exits = [view(1, Some(20.0), Some(230.0), 0, 0), view(2, Some(120.0), Some(90.0), 0, 0)];

        assert_eq!(SiteRouter::with_race_width(1).route("a.example.org", &exits), RouteDecision::Single(1));
        assert_eq!(SiteRouter::new().route("i.ytimg.com", &exits), RouteDecision::Single(1));
    }

    #[test]
    fn missing_quality_sits_at_the_median_of_rtt_or_latency() {
        // 품질은 1번 RTT 10, 3번 지연 100이고, 3번의 RTT가 없어 지연을 쓴다. 2번은 둘 다 없어 중간값 55다.
        let exits = [
            view(1, Some(10.0), Some(500.0), 0, 0),
            view(2, None, None, 0, 0),
            view(3, None, Some(100.0), 0, 0),
        ];

        assert_eq!(race_ids(SiteRouter::new().route("a.example.org", &exits)), vec![1, 2]);
    }

    #[test]
    fn idle_open_streams_are_not_penalised() {
        // 1번은 유휴 keep-alive 터널 8개가 열려 있지만 바쁜 연결은 없다. 열린 연결 수로는 벌점을 받지 않는다.
        let exits = [view(1, Some(40.0), None, 8, 0), view(2, Some(120.0), None, 0, 0)];

        assert_eq!(SiteRouter::with_race_width(1).route("a.example.org", &exits), RouteDecision::Single(1));
        assert_eq!(SiteRouter::new().route("rr1.googlevideo.com", &exits), RouteDecision::Single(1));
    }
}
