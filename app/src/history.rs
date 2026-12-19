//! 방문 기록 저장과 주소창 자동완성 후보 계산 (라운드 10에서 구현)
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::bookmarks::normalize_url;

/// 기록의 기본 상한 개수다. `prune`에 넘겨 쓴다.
pub const DEFAULT_MAX_ENTRIES: usize = 5000;

/// 주소 하나의 방문 기록이다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visit {
    pub url: String,
    pub title: String,
    pub visits: u32,
    pub last_unix: u64,
}

/// 방문 기록 목록과 저장 경로다. 파일은 줄 단위 TSV이며 한 줄이 `url\ttitle\tvisits\tlast_unix`다.
#[derive(Debug, Clone)]
pub struct History {
    path: PathBuf,
    entries: Vec<Visit>,
}

/// 현재 시각을 유닉스 초로 준다. 시계가 1970년 이전이면 0이다.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl History {
    /// `path`의 기록을 읽는다. 파일이 없거나 읽지 못하면 빈 기록을 준다.
    /// 손상된 줄은 건너뛰고, 비교 키(`normalize_url`)가 같은 줄은 하나로 합친다. 예전 파일에 `https://a.com/`과 `https://a.com`이 따로 있어도 한 항목이 된다.
    pub fn load(path: impl AsRef<Path>) -> History {
        let mut history = History {
            path: path.as_ref().to_path_buf(),
            entries: Vec::new(),
        };
        let bytes = match fs::read(&history.path) {
            Ok(bytes) => bytes,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    eprintln!("방문 기록을 읽지 못해 비워서 시작한다: {e}");
                }
                return history;
            }
        };
        // 잘못된 UTF-8 바이트가 있어도 나머지 줄은 살린다.
        let text = String::from_utf8_lossy(&bytes);
        let mut index: HashMap<String, usize> = HashMap::new();
        for line in text.lines() {
            let Some(visit) = parse_line(line) else {
                continue;
            };
            let key = normalize_url(&visit.url);
            match index.get(&key).copied() {
                Some(i) => merge_into(&mut history.entries[i], visit),
                None => {
                    index.insert(key, history.entries.len());
                    history.entries.push(visit);
                }
            }
        }
        history
    }

    /// 불러온 경로에 기록을 쓴다. 임시 파일에 쓴 뒤 바꿔 끼우므로 쓰는 도중 끊겨도 기존 파일이 깨지지 않는다.
    pub fn save(&self) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
            }
        }
        let mut out = String::new();
        for v in &self.entries {
            // 주소는 record가 제어 문자를 막고, 제목은 clean_title이 공백으로 바꾸므로 탭과 줄바꿈이 없다.
            let _ = writeln!(out, "{}\t{}\t{}\t{}", v.url, v.title, v.visits, v.last_unix);
        }
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        fs::write(&tmp, out)?;
        fs::rename(&tmp, &self.path)
    }

    /// 방문 한 번을 기록한다. 비교 키가 같은 주소면 방문 수를 올리고 최근 시각을 바꾼다.
    /// 주소 형태는 가장 최근에 연 것으로 바꾼다. 제목은 비어 있지 않을 때만 바꾼다. `about:`·`data:` 주소와 빈 주소는 기록하지 않는다.
    pub fn record(&mut self, url: &str, title: &str, now_unix: u64) {
        let url = url.trim();
        if !is_recordable(url) {
            return;
        }
        let title = clean_title(title);
        let key = normalize_url(url);
        match self.entries.iter().position(|v| normalize_url(&v.url) == key) {
            Some(i) => {
                let v = &mut self.entries[i];
                v.url = url.to_string();
                v.visits = v.visits.saturating_add(1);
                v.last_unix = now_unix;
                if !title.is_empty() {
                    v.title = title;
                }
            }
            None => self.entries.push(Visit {
                url: url.to_string(),
                title,
                visits: 1,
                last_unix: now_unix,
            }),
        }
    }

    /// 기록된 주소(비교 키 기준)의 제목을 바꾼다. 빈 제목이거나 기록에 없는 주소이면 아무것도 하지 않는다.
    pub fn set_title(&mut self, url: &str, title: &str) {
        let title = clean_title(title);
        if title.is_empty() {
            return;
        }
        let key = normalize_url(url);
        if let Some(v) = self.entries.iter_mut().find(|v| normalize_url(&v.url) == key) {
            v.title = title;
        }
    }

    /// 현재 시각을 기준으로 자동완성 후보를 고른다. 규칙은 `suggest_at`과 같다.
    pub fn suggest(&self, input: &str, limit: usize) -> Vec<&Visit> {
        self.suggest_at(input, limit, now_unix())
    }

    /// `now_unix`를 기준으로 자동완성 후보를 고른다.
    /// 스킴(`http://`, `https://`)을 뺀 입력이 호스트 앞부분(`www.`을 뺀 호스트도 포함)과 맞는 항목이 먼저 온다.
    /// 그다음은 제목이나 주소에 부분 일치하는 항목이다. 같은 등급 안에서는 점수 높은 순, 같으면 최근 방문 순이다.
    /// 비교 키가 같은 항목은 가장 앞선 하나만 남긴다.
    pub fn suggest_at(&self, input: &str, limit: usize, now_unix: u64) -> Vec<&Visit> {
        let needle = normalize_needle(input);
        if needle.is_empty() || limit == 0 {
            return Vec::new();
        }
        let mut hits: Vec<(u8, f64, &Visit)> = self
            .entries
            .iter()
            .filter_map(|v| match_rank(v, &needle).map(|rank| (rank, score(v, now_unix), v)))
            .collect();
        hits.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| b.1.total_cmp(&a.1))
                .then_with(|| b.2.last_unix.cmp(&a.2.last_unix))
                .then_with(|| a.2.url.cmp(&b.2.url))
        });
        let mut seen = HashSet::new();
        hits.into_iter()
            .filter(|(_, _, v)| seen.insert(normalize_url(&v.url)))
            .take(limit)
            .map(|(_, _, v)| v)
            .collect()
    }

    /// 기록을 모두 지운다. 파일은 `save`를 불러야 바뀐다.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 기록이 `max_entries`를 넘으면 점수가 낮은 항목부터 지운다. 점수가 낮은 것은 오래되고 적게 방문한 것이다.
    /// 최근성은 기록 가운데 가장 최근 방문을 기준으로 잰다.
    pub fn prune(&mut self, max_entries: usize) {
        if self.entries.len() <= max_entries {
            return;
        }
        let newest = self.entries.iter().map(|v| v.last_unix).max().unwrap_or(0);
        self.entries.sort_by(|a, b| {
            score(b, newest)
                .total_cmp(&score(a, newest))
                .then_with(|| b.last_unix.cmp(&a.last_unix))
                .then_with(|| a.url.cmp(&b.url))
        });
        self.entries.truncate(max_entries);
    }

    /// 저장된 방문 기록을 읽기 전용으로 준다.
    pub fn entries(&self) -> &[Visit] {
        &self.entries
    }
}

/// 두 주소가 같은 페이지를 가리키는지 본다. 비교 키(`normalize_url`)가 같으면 같다고 본다.
/// 끝 슬래시, 스킴·호스트 대소문자, `#` 프래그먼트, 기본 포트는 무시하고, 쿼리는 다르게 본다. 비교 키가 빈 주소끼리는 같다고 보지 않는다.
pub fn same_page(a: &str, b: &str) -> bool {
    let key = normalize_url(a);
    !key.is_empty() && key == normalize_url(b)
}

/// 기록할 수 있는 주소인지 본다. 빈 주소, 제어 문자가 있는 주소, `about:`·`data:` 주소, 비교 키가 빈 주소(`#only` 등)는 제외한다.
fn is_recordable(url: &str) -> bool {
    if url.is_empty() || url.chars().any(char::is_control) || normalize_url(url).is_empty() {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    !(lower.starts_with("about:") || lower.starts_with("data:"))
}

/// 제목의 제어 문자와 연속 공백을 공백 하나로 바꾼다. 앞뒤 공백은 없앤다.
fn clean_title(title: &str) -> String {
    title
        .split(|c: char| c.is_control() || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// 한 줄을 `Visit`으로 바꾼다. 필드 수가 맞지 않거나, 방문 수가 0이거나, 숫자가 아니거나, 기록 대상이 아니면 `None`이다.
fn parse_line(line: &str) -> Option<Visit> {
    let mut parts = line.split('\t');
    let url = parts.next()?.trim();
    let title = parts.next()?;
    let visits: u32 = parts.next()?.trim().parse().ok()?;
    let last_unix: u64 = parts.next()?.trim().parse().ok()?;
    if parts.next().is_some() || visits == 0 || !is_recordable(url) {
        return None;
    }
    Some(Visit {
        url: url.to_string(),
        title: clean_title(title),
        visits,
        last_unix,
    })
}

/// 같은 비교 키의 기록을 합친다. 방문 수는 더하고, 제목과 주소 형태는 더 최근 기록의 것을 쓴다(제목은 비어 있지 않을 때만).
fn merge_into(into: &mut Visit, other: Visit) {
    if !other.title.is_empty() && (other.last_unix >= into.last_unix || into.title.is_empty()) {
        into.title = other.title;
    }
    if other.last_unix >= into.last_unix {
        into.url = other.url;
    }
    into.visits = into.visits.saturating_add(other.visits);
    into.last_unix = into.last_unix.max(other.last_unix);
}

/// 입력을 비교용으로 바꾼다. 소문자로 만들고 앞뒤 공백과 스킴을 뺀다.
fn normalize_needle(input: &str) -> String {
    let lower = input.trim().to_lowercase();
    strip_scheme(&lower).trim().to_string()
}

/// `http://` 또는 `https://`를 앞에서 뺀다. 소문자 문자열에 쓴다.
fn strip_scheme(s: &str) -> &str {
    s.strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s)
}

/// 입력(정규화됨)과 맞는 등급을 준다. 0은 호스트 앞부분 일치, 1은 제목·주소 부분 일치, `None`은 불일치다.
fn match_rank(v: &Visit, needle: &str) -> Option<u8> {
    let url = v.url.to_lowercase();
    let bare = strip_scheme(&url);
    let host = bare.split(['/', '?', '#']).next().unwrap_or("");
    let host_without_www = host.strip_prefix("www.").unwrap_or(host);
    if host.starts_with(needle) || host_without_www.starts_with(needle) {
        return Some(0);
    }
    if bare.contains(needle) || v.title.to_lowercase().contains(needle) {
        return Some(1);
    }
    None
}

/// 방문 수와 최근성을 합친 점수다. 방문 수는 로그 값으로 눌러 많이 연 주소가 독점하지 않게 한다.
/// 최근성은 방금 방문하면 1이고 30일이 지나면 0.5가 된다.
fn score(v: &Visit, now_unix: u64) -> f64 {
    let age_days = now_unix.saturating_sub(v.last_unix) as f64 / 86_400.0;
    (1.0 + f64::from(v.visits)).ln() + 1.0 / (1.0 + age_days / 30.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    const NOW: u64 = 2_000_000_000;

    /// 테스트마다 따로 쓰는 임시 폴더 경로다. 이전 실행이 남긴 폴더는 먼저 지운다.
    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sni-history-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn visit(url: &str, title: &str, visits: u32, last_unix: u64) -> Visit {
        Visit {
            url: url.to_string(),
            title: title.to_string(),
            visits,
            last_unix,
        }
    }

    fn history_with(entries: Vec<Visit>) -> History {
        History {
            path: PathBuf::from("unused.tsv"),
            entries,
        }
    }

    fn empty_history(name: &str) -> History {
        History::load(temp_dir(name).join("history.tsv"))
    }

    #[test]
    fn record_counts_visits_and_keeps_title_when_new_title_empty() {
        let mut h = empty_history("record-count");
        h.record("https://a.example/x", "첫 제목", 100);
        h.record("https://a.example/x", "", 200);
        assert_eq!(h.entries().len(), 1);
        assert_eq!(h.entries()[0].visits, 2);
        assert_eq!(h.entries()[0].last_unix, 200);
        assert_eq!(h.entries()[0].title, "첫 제목");

        h.record("https://a.example/x", "새 제목", 300);
        assert_eq!(h.entries()[0].visits, 3);
        assert_eq!(h.entries()[0].title, "새 제목");
    }

    #[test]
    fn record_skips_about_data_empty_and_control_urls() {
        let mut h = empty_history("record-skip");
        h.record("about:blank", "x", 1);
        h.record("ABOUT:blank", "x", 1);
        h.record("data:text/html,hi", "x", 1);
        h.record("  Data:text/plain,a ", "x", 1);
        h.record("", "x", 1);
        h.record("   ", "x", 1);
        h.record("https://a.example/\tb", "x", 1);
        assert!(h.entries().is_empty());
    }

    #[test]
    fn record_allows_local_test_address() {
        let mut h = empty_history("record-local");
        h.record("http://127.0.0.1:8080/video.html", "테스트", 5);
        assert_eq!(h.entries().len(), 1);
        assert_eq!(h.entries()[0].url, "http://127.0.0.1:8080/video.html");
    }

    #[test]
    fn record_collapses_title_whitespace_and_trims_url() {
        let mut h = empty_history("record-title");
        h.record("  https://a.example/  ", "  여러\t줄\r\n제목  ", 1);
        assert_eq!(h.entries()[0].url, "https://a.example/");
        assert_eq!(h.entries()[0].title, "여러 줄 제목");
    }

    #[test]
    fn set_title_changes_only_known_url_and_ignores_empty_title() {
        let mut h = empty_history("set-title");
        h.record("https://a.example/", "old", 1);
        h.set_title("https://a.example/", "new");
        assert_eq!(h.entries()[0].title, "new");
        h.set_title("https://a.example/", "   ");
        assert_eq!(h.entries()[0].title, "new");
        h.set_title("https://unknown.example/", "x");
        assert_eq!(h.entries().len(), 1);
    }

    fn sample() -> History {
        history_with(vec![
            visit("https://www.youtube.com/watch?v=1", "Me at the zoo", 3, NOW),
            visit("https://example.com/", "youtube 소개 페이지", 50, NOW),
            visit("https://news.example.org/tube", "뉴스", 1, NOW - 10 * DAY),
        ])
    }

    fn urls<'a>(hits: &[&'a Visit]) -> Vec<&'a str> {
        hits.iter().map(|v| v.url.as_str()).collect()
    }

    #[test]
    fn suggest_puts_host_prefix_before_title_match_even_with_fewer_visits() {
        let h = sample();
        let hits = h.suggest_at("you", 10, NOW);
        assert_eq!(
            urls(&hits),
            ["https://www.youtube.com/watch?v=1", "https://example.com/"]
        );
    }

    #[test]
    fn suggest_matches_host_without_www_and_ignores_case_and_scheme() {
        let h = sample();
        let hits = h.suggest_at("youtube", 10, NOW);
        assert_eq!(hits[0].url, "https://www.youtube.com/watch?v=1");
        let hits = h.suggest_at("HTTPS://WWW.YOU", 10, NOW);
        assert_eq!(hits[0].url, "https://www.youtube.com/watch?v=1");
    }

    #[test]
    fn suggest_matches_title_and_url_substrings_by_score() {
        let h = sample();
        // 소개는 제목에만 있다.
        assert_eq!(urls(&h.suggest_at("소개", 10, NOW)), ["https://example.com/"]);
        // tube는 주소 부분 일치라 세 항목 모두 걸리고, 방문 수와 최근성 점수 순이다.
        assert_eq!(
            urls(&h.suggest_at("tube", 10, NOW)),
            [
                "https://example.com/",
                "https://www.youtube.com/watch?v=1",
                "https://news.example.org/tube",
            ]
        );
    }

    #[test]
    fn suggest_prefers_recent_when_visits_are_equal() {
        let h = history_with(vec![
            visit("https://a.example.old/", "", 1, NOW - 60 * DAY),
            visit("https://a.example/", "", 1, NOW),
        ]);
        let hits = h.suggest_at("a.example", 10, NOW);
        assert_eq!(urls(&hits), ["https://a.example/", "https://a.example.old/"]);
    }

    #[test]
    fn suggest_empty_input_zero_limit_and_limit_boundary() {
        let h = sample();
        assert!(h.suggest_at("", 10, NOW).is_empty());
        assert!(h.suggest_at("   ", 10, NOW).is_empty());
        assert!(h.suggest_at("https://", 10, NOW).is_empty());
        assert!(h.suggest_at("tube", 0, NOW).is_empty());
        assert!(h.suggest_at("없는말", 10, NOW).is_empty());
        assert_eq!(h.suggest_at("tube", 1, NOW).len(), 1);
        assert_eq!(h.suggest_at("tube", 3, NOW).len(), 3);
        assert_eq!(h.suggest_at("tube", 99, NOW).len(), 3);
    }

    #[test]
    fn suggest_uses_current_time_and_returns_recorded_entry() {
        let mut h = empty_history("suggest-now");
        h.record("https://x.example/", "", now_unix());
        assert_eq!(h.suggest("x.example", 5).len(), 1);
    }

    #[test]
    fn suggest_does_not_panic_when_last_visit_is_in_future() {
        let h = history_with(vec![visit("https://a.example/", "", u32::MAX, 500)]);
        assert_eq!(h.suggest_at("a.example", 10, 0).len(), 1);
    }

    #[test]
    fn visit_count_saturates_at_u32_max() {
        let mut h = history_with(vec![visit("https://a.example/", "", u32::MAX, 500)]);
        h.record("https://a.example/", "", 600);
        assert_eq!(h.entries()[0].visits, u32::MAX);
        assert_eq!(h.entries()[0].last_unix, 600);
    }

    #[test]
    fn clear_removes_everything() {
        let mut h = empty_history("clear");
        h.record("https://a.example/", "t", 1);
        h.clear();
        assert!(h.entries().is_empty());
        assert!(h.suggest_at("a.example", 10, 1).is_empty());
    }

    #[test]
    fn prune_drops_old_rare_entries_first() {
        let mut h = history_with(vec![
            visit("https://keep-frequent-old.example/", "", 40, NOW - 90 * DAY),
            visit("https://keep-recent.example/", "", 1, NOW),
            visit("https://drop-old-rare.example/", "", 1, NOW - 200 * DAY),
            visit("https://drop-older-rare.example/", "", 1, NOW - 300 * DAY),
        ]);
        h.prune(2);
        let mut kept: Vec<&str> = h.entries().iter().map(|v| v.url.as_str()).collect();
        kept.sort();
        assert_eq!(
            kept,
            ["https://keep-frequent-old.example/", "https://keep-recent.example/"]
        );
    }

    #[test]
    fn prune_boundaries() {
        let make = || {
            history_with(vec![
                visit("https://a.example/", "", 1, NOW),
                visit("https://b.example/", "", 1, NOW),
                visit("https://c.example/", "", 1, NOW),
            ])
        };
        let mut h = make();
        h.prune(3);
        assert_eq!(h.entries().len(), 3);
        h.prune(1);
        assert_eq!(h.entries().len(), 1);
        h.prune(0);
        assert!(h.entries().is_empty());
    }

    #[test]
    fn save_then_load_restores_entries_in_order() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("nested").join("history.tsv");
        let mut h = History::load(&path);
        h.record("https://a.example/one", "첫째\t줄", 1000);
        h.record("https://a.example/one", "첫째 제목", 1100);
        h.record("http://127.0.0.1:9/two", "", 900);
        h.save().unwrap();

        let back = History::load(&path);
        assert_eq!(back.entries(), h.entries());
        assert!(!dir.join("nested").join("history.tsv.tmp").exists());
    }

    #[test]
    fn load_missing_file_gives_empty_history() {
        let h = History::load(temp_dir("missing").join("none.tsv"));
        assert!(h.entries().is_empty());
    }

    #[test]
    fn load_skips_corrupt_lines_and_keeps_valid_ones() {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.tsv");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"https://ok.example/\tgood\t2\t500\n");
        bytes.extend_from_slice(b"no-tabs-here\n");
        bytes.extend_from_slice(b"https://a.example/\tt\tabc\t1\n");
        bytes.extend_from_slice(b"https://b.example/\tt\t0\t1\n");
        bytes.extend_from_slice(b"https://c.example/\tt\t1\t-5\n");
        bytes.extend_from_slice(b"https://d.example/\tt\t1\t2\textra\n");
        bytes.extend_from_slice(b"about:blank\tt\t1\t2\n");
        bytes.extend_from_slice(b"\xff\xfe broken \xc3\n");
        bytes.extend_from_slice(b"https://e.example/\t\t1\t7\r\n");
        fs::write(&path, bytes).unwrap();

        let h = History::load(&path);
        let urls: Vec<&str> = h.entries().iter().map(|v| v.url.as_str()).collect();
        assert_eq!(urls, ["https://ok.example/", "https://e.example/"]);
        assert_eq!(h.entries()[0].visits, 2);
        assert_eq!(h.entries()[1].title, "");
    }

    #[test]
    fn load_merges_duplicate_urls() {
        let dir = temp_dir("duplicates");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.tsv");
        fs::write(
            &path,
            "https://dup.example/\t\t2\t100\n\
             https://dup.example/\t새 제목\t3\t300\n\
             https://dup.example/\t옛 제목\t1\t50\n",
        )
        .unwrap();

        let h = History::load(&path);
        assert_eq!(h.entries().len(), 1);
        assert_eq!(h.entries()[0].visits, 6);
        assert_eq!(h.entries()[0].last_unix, 300);
        assert_eq!(h.entries()[0].title, "새 제목");
        assert_eq!(h.suggest_at("dup", 10, 300).len(), 1);
    }

    #[test]
    fn record_merges_same_key_and_keeps_latest_form() {
        let mut h = empty_history("record-key");
        h.record("https://example.com/", "첫", 100);
        h.record("https://example.com", "", 200);
        h.record("HTTPS://Example.COM:443/#a", "", 300);
        assert_eq!(h.entries().len(), 1);
        assert_eq!(h.entries()[0].visits, 3);
        assert_eq!(h.entries()[0].last_unix, 300);
        assert_eq!(h.entries()[0].url, "HTTPS://Example.COM:443/#a");
        assert_eq!(h.entries()[0].title, "첫");
    }

    #[test]
    fn record_keeps_query_and_scheme_apart_and_skips_key_less_urls() {
        let mut h = empty_history("record-query");
        h.record("https://example.com/", "", 1);
        h.record("https://example.com/?a=1", "", 2);
        h.record("https://example.com/?a=2", "", 3);
        h.record("http://example.com:443/", "", 4);
        h.record("#only", "", 5);
        assert_eq!(h.entries().len(), 4);
    }

    #[test]
    fn set_title_matches_same_key_url() {
        let mut h = empty_history("set-title-key");
        h.record("https://example.com", "old", 1);
        h.set_title("https://example.com/#x", "new");
        assert_eq!(h.entries()[0].title, "new");
    }

    #[test]
    fn suggest_drops_same_key_entries_keeping_the_first() {
        let h = history_with(vec![
            visit("https://example.com/", "첫째", 5, NOW),
            visit("https://example.com", "둘째", 1, NOW),
            visit("https://example.com/?a=1", "", 1, NOW),
        ]);
        let hits = h.suggest_at("example", 10, NOW);
        assert_eq!(
            urls(&hits),
            ["https://example.com/", "https://example.com/?a=1"]
        );
    }

    #[test]
    fn load_merges_lines_with_same_key() {
        let dir = temp_dir("load-key");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.tsv");
        fs::write(
            &path,
            "https://example.com/\t예전\t2\t100\n\
             https://example.com:443\t\t1\t300\n",
        )
        .unwrap();

        let h = History::load(&path);
        assert_eq!(h.entries().len(), 1);
        assert_eq!(h.entries()[0].visits, 3);
        assert_eq!(h.entries()[0].title, "예전");
        assert_eq!(h.entries()[0].url, "https://example.com:443");
        assert_eq!(h.entries()[0].last_unix, 300);
    }

    #[test]
    fn same_page_follows_normalized_key() {
        assert!(same_page("example.com/", "example.com"));
        assert!(same_page("https://example.com/", "https://example.com"));
        assert!(same_page("https://Example.com", "HTTPS://EXAMPLE.COM/"));
        assert!(same_page("https://example.com/#a", "https://example.com/"));
        assert!(same_page("https://example.com:443/", "https://example.com"));
        assert!(!same_page("https://example.com/?a=1", "https://example.com/"));
        assert!(!same_page("https://example.com/?a=1", "https://example.com/?a=2"));
        assert!(!same_page("http://example.com:443/", "http://example.com/"));
        assert!(!same_page("https://example.com/a", "https://example.com/A"));
        assert!(!same_page("#a", "#b"));
    }
}
