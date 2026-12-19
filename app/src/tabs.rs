//! 탭 목록, 활성 탭, 닫은 탭 복구 스택을 다루는 순수 데이터 모델 (라운드 14에서 구현)
#![allow(dead_code)]

/// 탭 식별자. 한 번 붙인 번호는 다시 쓰지 않는다.
pub type TabId = u64;

/// 탭 목록 상한.
pub const MAX_TABS: usize = 50;
/// 닫은 탭 복구 스택 상한.
pub const MAX_CLOSED: usize = 10;

/// 탭 하나의 상태.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tab {
    pub id: TabId,
    pub url: String,
    pub title: String,
    pub loading: bool,
    pub pinned: bool,
}

/// 탭 목록. 활성 탭은 항상 하나 있고 번호로 기억한다. 탭을 옮기거나 다른 탭을 닫아도 활성 탭은 바뀌지 않는다.
#[derive(Debug, Clone)]
pub struct Tabs {
    tabs: Vec<Tab>,
    active: TabId,
    next_id: TabId,
    closed: Vec<Tab>,
}

impl Tabs {
    /// 첫 탭 하나를 활성 상태로 만든다.
    pub fn new(first_url: &str) -> Self {
        Tabs {
            tabs: vec![blank_tab(1, first_url)],
            active: 1,
            next_id: 2,
            closed: Vec::new(),
        }
    }

    /// 탭을 연다. `after_active`면 활성 탭 바로 뒤, 아니면 목록 끝에 둔다. `background`면 활성 탭을 바꾸지 않는다.
    /// 목록이 `MAX_TABS`개이면 열지 않고 현재 활성 탭 번호를 돌려준다.
    pub fn open(&mut self, url: &str, background: bool, after_active: bool) -> TabId {
        if self.tabs.len() >= MAX_TABS {
            return self.active;
        }
        let id = self.alloc_id();
        let at = if after_active {
            self.active_index() + 1
        } else {
            self.tabs.len()
        };
        self.tabs.insert(at, blank_tab(id, url));
        if !background {
            self.active = id;
        }
        id
    }

    /// 탭을 닫고 닫은 뒤의 활성 탭 번호를 돌려준다. 없는 번호이면 None이고 아무것도 바꾸지 않는다.
    /// 활성 탭을 닫으면 오른쪽 이웃, 없으면 왼쪽 이웃이 활성이 된다. 마지막 탭을 닫으면 빈 새 탭을 만든다.
    /// 닫은 탭은 복구 스택에 넣는다.
    pub fn close(&mut self, id: TabId) -> Option<TabId> {
        let i = self.index_of(id)?;
        let removed = self.tabs.remove(i);
        self.push_closed(removed);
        if self.tabs.is_empty() {
            let new_id = self.alloc_id();
            self.tabs.push(blank_tab(new_id, ""));
            self.active = new_id;
            return Some(new_id);
        }
        if id == self.active {
            let next = if i < self.tabs.len() { i } else { i - 1 };
            self.active = self.tabs[next].id;
        }
        Some(self.active)
    }

    /// 번호의 탭을 활성으로 바꾼다. 없는 번호이면 false를 돌려준다.
    pub fn activate(&mut self, id: TabId) -> bool {
        if self.index_of(id).is_none() {
            return false;
        }
        self.active = id;
        true
    }

    /// 다음 탭을 활성으로 한다. 마지막 다음은 첫 탭이다.
    pub fn next(&mut self) {
        let n = self.tabs.len();
        let i = (self.active_index() + 1) % n;
        self.active = self.tabs[i].id;
    }

    /// 이전 탭을 활성으로 한다. 첫 탭 앞은 마지막 탭이다.
    pub fn prev(&mut self) {
        let n = self.tabs.len();
        let i = (self.active_index() + n - 1) % n;
        self.active = self.tabs[i].id;
    }

    /// 탭을 `to_index` 자리로 옮긴다. 위치는 목록 끝을 넘지 않게 자른다. 활성 탭은 그대로다.
    /// 없는 번호이면 false를 돌려준다.
    pub fn move_tab(&mut self, id: TabId, to_index: usize) -> bool {
        let Some(from) = self.index_of(id) else {
            return false;
        };
        let tab = self.tabs.remove(from);
        let to = to_index.min(self.tabs.len());
        self.tabs.insert(to, tab);
        true
    }

    /// 가장 최근에 닫은 탭을 활성 탭 바로 뒤에 새 번호로 다시 열고 활성으로 한다.
    /// 복구 스택이 비었거나 목록이 `MAX_TABS`개이면 None이고 스택을 건드리지 않는다.
    pub fn reopen_closed(&mut self) -> Option<TabId> {
        if self.closed.is_empty() || self.tabs.len() >= MAX_TABS {
            return None;
        }
        let old = self.closed.pop()?;
        let id = self.alloc_id();
        let at = self.active_index() + 1;
        self.tabs.insert(
            at,
            Tab {
                id,
                loading: false,
                ..old
            },
        );
        self.active = id;
        Some(id)
    }

    /// 번호의 탭을 찾는다.
    pub fn get(&self, id: TabId) -> Option<&Tab> {
        self.tabs.iter().find(|t| t.id == id)
    }

    /// 번호의 탭을 고쳐 쓸 수 있게 찾는다.
    pub fn get_mut(&mut self, id: TabId) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    /// 활성 탭. 활성 탭은 항상 있다.
    pub fn active(&self) -> &Tab {
        &self.tabs[self.active_index()]
    }

    /// 활성 탭의 번호.
    pub fn active_id(&self) -> TabId {
        self.active
    }

    /// 목록 순서대로 탭을 돌려준다.
    pub fn iter(&self) -> std::slice::Iter<'_, Tab> {
        self.tabs.iter()
    }

    /// 탭 개수.
    pub fn len(&self) -> usize {
        self.tabs.len()
    }

    /// 번호의 탭이 목록에서 몇 번째 자리인지 돌려준다. 없으면 None이다.
    pub fn index_of(&self, id: TabId) -> Option<usize> {
        self.tabs.iter().position(|t| t.id == id)
    }

    /// 탭의 주소를 바꾼다. 없는 번호이면 false다.
    pub fn set_url(&mut self, id: TabId, url: &str) -> bool {
        self.edit(id, |t| t.url = url.to_string())
    }

    /// 탭의 제목을 바꾼다. 없는 번호이면 false다.
    pub fn set_title(&mut self, id: TabId, title: &str) -> bool {
        self.edit(id, |t| t.title = title.to_string())
    }

    /// 탭의 로딩 상태를 바꾼다. 없는 번호이면 false다.
    pub fn set_loading(&mut self, id: TabId, loading: bool) -> bool {
        self.edit(id, |t| t.loading = loading)
    }

    fn alloc_id(&mut self) -> TabId {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn active_index(&self) -> usize {
        self.index_of(self.active).expect("활성 탭은 항상 목록에 있다")
    }

    fn push_closed(&mut self, tab: Tab) {
        self.closed.push(tab);
        if self.closed.len() > MAX_CLOSED {
            self.closed.remove(0);
        }
    }

    fn edit(&mut self, id: TabId, f: impl FnOnce(&mut Tab)) -> bool {
        match self.get_mut(id) {
            Some(tab) => {
                f(tab);
                true
            }
            None => false,
        }
    }
}

/// 탭 표시 이름. 제목이 있으면 제목(공백을 한 칸으로 줄임), 없으면 호스트, 그것도 없으면 "새 탭"이다.
/// 글자 수 기준으로 `max_chars`를 넘으면 끝을 "…"으로 줄인다.
pub fn display_title(tab: &Tab, max_chars: usize) -> String {
    let title = tab.title.split_whitespace().collect::<Vec<_>>().join(" ");
    let base = if !title.is_empty() {
        title
    } else if let Some(host) = host_of(&tab.url) {
        host
    } else {
        "새 탭".to_string()
    };
    truncate_chars(&base, max_chars)
}

fn blank_tab(id: TabId, url: &str) -> Tab {
    Tab {
        id,
        url: url.to_string(),
        title: String::new(),
        loading: false,
        pinned: false,
    }
}

/// 주소에서 호스트만 꺼낸다. 스킴이 없거나 호스트가 비면 None이다.
/// 사용자 정보(`user@`)와 포트를 떼고, IPv6 호스트는 대괄호를 남긴다.
fn host_of(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        &hostport[..=end]
    } else {
        hostport.split(':').next()?
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// 문자 단위로 `max_chars`개까지 남기고, 줄였으면 끝에 "…"을 붙인다. 줄인 결과도 `max_chars`개 이하다.
fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let kept: String = s.chars().take(max_chars - 1).collect();
    format!("{kept}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(t: &Tabs) -> Vec<&str> {
        t.iter().map(|x| x.url.as_str()).collect()
    }

    fn tab_with(url: &str, title: &str) -> Tab {
        Tab {
            title: title.to_string(),
            ..blank_tab(1, url)
        }
    }

    #[test]
    fn new_makes_one_active_tab() {
        let t = Tabs::new("https://example.com/");
        assert_eq!(t.len(), 1);
        assert_eq!(t.active().url, "https://example.com/");
        assert_eq!(t.active_id(), t.active().id);
    }

    #[test]
    fn new_accepts_empty_url_for_blank_tab() {
        let t = Tabs::new("");
        assert_eq!(t.len(), 1);
        assert_eq!(t.active().url, "");
    }

    #[test]
    fn ids_start_at_one_and_increase() {
        let mut t = Tabs::new("a");
        assert_eq!(t.active_id(), 1);
        assert_eq!(t.open("b", true, false), 2);
        assert_eq!(t.open("c", true, false), 3);
    }

    #[test]
    fn ids_are_not_reused_after_close() {
        let mut t = Tabs::new("a");
        let b = t.open("b", true, false);
        t.close(b);
        let c = t.open("c", true, false);
        assert!(c > b);
    }

    #[test]
    fn open_foreground_activates_new_tab() {
        let mut t = Tabs::new("a");
        let b = t.open("b", false, false);
        assert_eq!(t.active_id(), b);
    }

    #[test]
    fn open_background_keeps_active_and_appends() {
        let mut t = Tabs::new("a");
        let first = t.active_id();
        let b = t.open("b", true, false);
        assert_eq!(t.active_id(), first);
        assert_eq!(urls(&t), vec!["a", "b"]);
        assert_eq!(t.index_of(b), Some(1));
    }

    #[test]
    fn open_after_active_inserts_right_of_active() {
        let mut t = Tabs::new("a");
        t.open("b", true, false);
        t.open("c", true, false);
        assert!(t.activate(t.get(t.iter().next().unwrap().id).unwrap().id));
        t.open("x", true, true);
        assert_eq!(urls(&t), vec!["a", "x", "b", "c"]);
        assert_eq!(t.active().url, "a");
    }

    #[test]
    fn open_after_active_when_active_is_last_appends() {
        let mut t = Tabs::new("a");
        t.open("b", false, false);
        let x = t.open("x", false, true);
        assert_eq!(urls(&t), vec!["a", "b", "x"]);
        assert_eq!(t.active_id(), x);
    }

    #[test]
    fn open_last_slot_below_limit_succeeds() {
        let mut t = Tabs::new("0");
        for i in 1..MAX_TABS - 1 {
            t.open(&i.to_string(), true, false);
        }
        assert_eq!(t.len(), MAX_TABS - 1);
        let last = t.open("last", true, false);
        assert_eq!(t.len(), MAX_TABS);
        assert!(t.get(last).is_some());
    }

    #[test]
    fn open_at_limit_returns_active_without_adding() {
        let mut t = Tabs::new("0");
        for i in 1..MAX_TABS {
            t.open(&i.to_string(), true, false);
        }
        let active = t.active_id();
        let r = t.open("overflow", false, false);
        assert_eq!(r, active);
        assert_eq!(t.len(), MAX_TABS);
        assert_eq!(t.active_id(), active);
    }

    #[test]
    fn close_only_tab_creates_blank_tab() {
        let mut t = Tabs::new("https://example.com/");
        let old = t.active_id();
        let new = t.close(old).unwrap();
        assert_ne!(new, old);
        assert_eq!(t.len(), 1);
        assert_eq!(t.active_id(), new);
        assert_eq!(t.active().url, "");
    }

    #[test]
    fn close_only_tab_keeps_closed_url_for_reopen() {
        let mut t = Tabs::new("https://example.com/");
        let old = t.active_id();
        t.close(old);
        t.reopen_closed();
        assert_eq!(t.len(), 2);
        assert_eq!(t.active().url, "https://example.com/");
    }

    #[test]
    fn close_active_middle_activates_right_neighbor() {
        let mut t = Tabs::new("a");
        let b = t.open("b", false, false);
        let c = t.open("c", true, false);
        assert_eq!(t.close(b), Some(c));
        assert_eq!(t.active_id(), c);
        assert_eq!(urls(&t), vec!["a", "c"]);
    }

    #[test]
    fn close_active_last_activates_left_neighbor() {
        let mut t = Tabs::new("a");
        let b = t.open("b", true, false);
        let c = t.open("c", false, false);
        assert_eq!(t.close(c), Some(b));
        assert_eq!(t.active_id(), b);
    }

    #[test]
    fn close_active_first_activates_right_neighbor() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        let b = t.open("b", true, false);
        assert_eq!(t.close(a), Some(b));
        assert_eq!(t.active_id(), b);
    }

    #[test]
    fn close_inactive_keeps_active_and_returns_active_id() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        let b = t.open("b", false, false);
        t.open("c", true, false);
        assert_eq!(t.close(a), Some(b));
        assert_eq!(t.active_id(), b);
        assert_eq!(urls(&t), vec!["b", "c"]);
    }

    #[test]
    fn close_inactive_after_active_keeps_active() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        let c = t.open("c", true, false);
        assert_eq!(t.close(c), Some(a));
        assert_eq!(t.active_id(), a);
    }

    #[test]
    fn close_unknown_id_changes_nothing() {
        let mut t = Tabs::new("a");
        let active = t.active_id();
        assert_eq!(t.close(999), None);
        assert_eq!(t.len(), 1);
        assert_eq!(t.active_id(), active);
        assert_eq!(t.reopen_closed(), None);
    }

    #[test]
    fn reopen_pops_most_recent_closed_first() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        let b = t.open("b", true, false);
        t.open("c", true, false);
        t.close(a);
        t.close(b);
        t.reopen_closed();
        assert_eq!(t.active().url, "b");
        t.reopen_closed();
        assert_eq!(t.active().url, "a");
    }

    #[test]
    fn closed_stack_keeps_only_last_ten() {
        let mut t = Tabs::new("t0");
        for i in 1..=11 {
            t.open(&format!("t{i}"), true, false);
        }
        let ids: Vec<TabId> = t.iter().map(|x| x.id).collect();
        for id in &ids[..11] {
            t.close(*id);
        }
        assert_eq!(t.len(), 1);
        for i in (1..=10).rev() {
            assert!(t.reopen_closed().is_some());
            assert_eq!(t.active().url, format!("t{i}"));
        }
        assert_eq!(t.reopen_closed(), None);
    }

    #[test]
    fn reopen_on_empty_stack_returns_none() {
        let mut t = Tabs::new("a");
        assert_eq!(t.reopen_closed(), None);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn reopen_places_tab_after_active_with_new_id() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        let b = t.open("b", true, false);
        t.open("c", true, false);
        t.close(b);
        t.activate(a);
        let new = t.reopen_closed().unwrap();
        assert_ne!(new, b);
        assert_eq!(urls(&t), vec!["a", "b", "c"]);
        assert_eq!(t.active_id(), new);
    }

    #[test]
    fn reopen_at_limit_returns_none_and_keeps_stack() {
        let mut t = Tabs::new("0");
        for i in 1..MAX_TABS {
            t.open(&i.to_string(), true, false);
        }
        let one = t.iter().nth(1).unwrap().id;
        t.close(one);
        t.open("x", true, false);
        assert_eq!(t.len(), MAX_TABS);
        assert_eq!(t.reopen_closed(), None);
        assert_eq!(t.len(), MAX_TABS);

        let zero = t.iter().next().unwrap().id;
        t.close(zero);
        assert_eq!(t.len(), MAX_TABS - 1);
        t.reopen_closed();
        assert_eq!(t.active().url, "0");
        assert_eq!(t.len(), MAX_TABS);
    }

    #[test]
    fn activate_changes_active_and_unknown_is_false() {
        let mut t = Tabs::new("a");
        let b = t.open("b", true, false);
        assert!(t.activate(b));
        assert_eq!(t.active_id(), b);
        assert!(!t.activate(999));
        assert_eq!(t.active_id(), b);
    }

    #[test]
    fn next_wraps_to_first_tab() {
        let mut t = Tabs::new("a");
        t.open("b", true, false);
        let c = t.open("c", true, false);
        t.activate(c);
        t.next();
        assert_eq!(t.active().url, "a");
    }

    #[test]
    fn prev_wraps_to_last_tab() {
        let mut t = Tabs::new("a");
        t.open("b", true, false);
        t.open("c", true, false);
        t.prev();
        assert_eq!(t.active().url, "c");
    }

    #[test]
    fn next_and_prev_on_single_tab_stay_put() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        t.next();
        assert_eq!(t.active_id(), a);
        t.prev();
        assert_eq!(t.active_id(), a);
    }

    #[test]
    fn full_cycle_of_next_returns_to_start() {
        let mut t = Tabs::new("a");
        t.open("b", true, false);
        t.open("c", true, false);
        let start = t.active_id();
        for _ in 0..3 {
            t.next();
        }
        assert_eq!(t.active_id(), start);
        for _ in 0..3 {
            t.prev();
        }
        assert_eq!(t.active_id(), start);
    }

    #[test]
    fn move_tab_to_front() {
        let mut t = Tabs::new("a");
        t.open("b", true, false);
        let c = t.open("c", true, false);
        assert!(t.move_tab(c, 0));
        assert_eq!(urls(&t), vec!["c", "a", "b"]);
        assert_eq!(t.index_of(c), Some(0));
    }

    #[test]
    fn move_tab_clamps_index_to_last() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        t.open("b", true, false);
        t.open("c", true, false);
        assert!(t.move_tab(a, 99));
        assert_eq!(urls(&t), vec!["b", "c", "a"]);
    }

    #[test]
    fn move_tab_keeps_active_by_id() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        let b = t.open("b", false, false);
        t.open("c", true, false);
        assert!(t.move_tab(a, 2));
        assert_eq!(t.active_id(), b);
        assert_eq!(urls(&t), vec!["b", "c", "a"]);
    }

    #[test]
    fn move_tab_unknown_is_false_and_no_change() {
        let mut t = Tabs::new("a");
        assert!(!t.move_tab(999, 0));
        assert_eq!(urls(&t), vec!["a"]);
    }

    #[test]
    fn move_tab_to_same_index_changes_nothing() {
        let mut t = Tabs::new("a");
        t.open("b", true, false);
        let c = t.open("c", true, false);
        let b = t.iter().nth(1).unwrap().id;
        assert!(t.move_tab(b, 1));
        assert_eq!(urls(&t), vec!["a", "b", "c"]);
        assert_eq!(t.index_of(c), Some(2));
    }

    #[test]
    fn set_url_title_loading_update_and_unknown_is_false() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        assert!(t.set_url(a, "https://example.com/x"));
        assert!(t.set_title(a, "제목"));
        assert!(t.set_loading(a, true));
        let tab = t.get(a).unwrap();
        assert_eq!(tab.url, "https://example.com/x");
        assert_eq!(tab.title, "제목");
        assert!(tab.loading);
        assert!(!t.set_url(999, "x"));
        assert!(!t.set_title(999, "x"));
        assert!(!t.set_loading(999, true));
    }

    #[test]
    fn get_mut_changes_pinned_flag() {
        let mut t = Tabs::new("a");
        let a = t.active_id();
        t.get_mut(a).unwrap().pinned = true;
        assert!(t.get(a).unwrap().pinned);
        assert!(t.get_mut(999).is_none());
    }

    #[test]
    fn index_of_matches_iter_position() {
        let mut t = Tabs::new("a");
        t.open("b", true, false);
        let c = t.open("c", true, false);
        assert_eq!(t.index_of(c), Some(2));
        assert_eq!(t.index_of(999), None);
        assert_eq!(t.iter().count(), t.len());
    }

    #[test]
    fn display_title_prefers_title() {
        let tab = tab_with("https://example.com/", "Example Page");
        assert_eq!(display_title(&tab, 40), "Example Page");
    }

    #[test]
    fn display_title_falls_back_to_host_without_port_or_path() {
        let tab = tab_with("https://example.com:8443/a/b?x=1#f", "");
        assert_eq!(display_title(&tab, 40), "example.com");
    }

    #[test]
    fn display_title_strips_userinfo() {
        let tab = tab_with("https://user:pw@example.com/", "");
        assert_eq!(display_title(&tab, 40), "example.com");
    }

    #[test]
    fn display_title_keeps_ipv6_brackets_and_drops_port() {
        let tab = tab_with("http://[::1]:8080/", "");
        assert_eq!(display_title(&tab, 40), "[::1]");
    }

    #[test]
    fn display_title_without_title_or_host_is_new_tab() {
        assert_eq!(display_title(&tab_with("about:blank", ""), 40), "새 탭");
        assert_eq!(display_title(&tab_with("", ""), 40), "새 탭");
        assert_eq!(display_title(&tab_with("https:///path", ""), 40), "새 탭");
    }

    #[test]
    fn display_title_whitespace_only_title_uses_host() {
        let tab = tab_with("https://example.com/", "   \n\t ");
        assert_eq!(display_title(&tab, 40), "example.com");
    }

    #[test]
    fn display_title_collapses_inner_whitespace() {
        let tab = tab_with("https://example.com/", "  A\n  B\t C ");
        assert_eq!(display_title(&tab, 40), "A B C");
    }

    #[test]
    fn display_title_truncates_korean_by_chars_with_ellipsis() {
        let tab = tab_with("https://example.com/", "가나다라마바사");
        assert_eq!(display_title(&tab, 4), "가나다…");
    }

    #[test]
    fn display_title_exact_length_is_unchanged() {
        let tab = tab_with("https://example.com/", "abcd");
        assert_eq!(display_title(&tab, 4), "abcd");
    }

    #[test]
    fn display_title_max_one_gives_ellipsis_only() {
        let tab = tab_with("https://example.com/", "abc");
        assert_eq!(display_title(&tab, 1), "…");
    }

    #[test]
    fn display_title_max_zero_gives_empty() {
        let tab = tab_with("https://example.com/", "abc");
        assert_eq!(display_title(&tab, 0), "");
    }

    #[test]
    fn display_title_truncates_host_fallback() {
        let tab = tab_with("https://example.com/", "");
        assert_eq!(display_title(&tab, 5), "exam…");
    }
}
