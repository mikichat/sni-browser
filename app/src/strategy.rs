//! 호스트별 우회 전략 기억과 실패 시 다음 전략 선택 (라운드 10에서 구현)
#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 호스트에 적용하는 우회 전략. `Plain`은 분할 없이 보낸다.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Strategy {
    Plain,
    TcpSplit,
    RecordSplit,
    Both,
}

impl Strategy {
    /// 화면과 로그에 쓰는 한국어 이름.
    pub fn label(self) -> &'static str {
        match self {
            Strategy::Plain => "분할 없음",
            Strategy::TcpSplit => "SNI 쪼개기",
            Strategy::RecordSplit => "TLS 레코드 분할",
            Strategy::Both => "SNI 쪼개기 + TLS 레코드 분할",
        }
    }

    /// 저장 파일에 쓰는 키. 화면 이름을 바꿔도 저장 파일이 깨지지 않게 따로 둔다.
    fn key(self) -> &'static str {
        match self {
            Strategy::Plain => "plain",
            Strategy::TcpSplit => "tcp",
            Strategy::RecordSplit => "record",
            Strategy::Both => "both",
        }
    }

    fn from_key(key: &str) -> Option<Strategy> {
        match key {
            "plain" => Some(Strategy::Plain),
            "tcp" => Some(Strategy::TcpSplit),
            "record" => Some(Strategy::RecordSplit),
            "both" => Some(Strategy::Both),
            _ => None,
        }
    }
}

/// 실패한 전략 다음에 시도할 전략. 더 시도할 것이 없으면 `None`.
///
/// 한 번에 기법 하나씩 뺀다. 라운드 5 실측에서 TCP 조각만 쓴 연결은 차단 호스트에서
/// 리셋됐고 TLS 레코드 분할은 통과했으므로, 두 기법을 같이 쓰다 실패하면 TCP 조각을
/// 먼저 뺀다(`Both` → `RecordSplit`). 레코드 분할을 서버가 거부하면 TCP 조각만
/// 남긴다(`RecordSplit` → `TcpSplit`). TCP 조각은 커널이 다시 합치므로 서버는 온전한
/// 레코드를 받는다. 둘 다 실패하면 분할 자체가 원인이 아닐 수 있으므로 분할 없이
/// 한 번 더 본다(`TcpSplit` → `Plain`). 그래도 실패하면 호스트 문제로 보고 멈춘다.
pub fn next_after_failure(s: Strategy) -> Option<Strategy> {
    match s {
        Strategy::Both => Some(Strategy::RecordSplit),
        Strategy::RecordSplit => Some(Strategy::TcpSplit),
        Strategy::TcpSplit => Some(Strategy::Plain),
        Strategy::Plain => None,
    }
}

/// 기억할 호스트 수의 상한. 넘으면 가장 오래 보고되지 않은 호스트부터 버린다.
const MAX_HOSTS: usize = 2000;

/// 호스트 하나의 기억.
struct Entry {
    /// 마지막으로 성공한 전략과 그 시각(유닉스 밀리초). 성공한 적이 없으면 `None`.
    ok: Option<(Strategy, u64)>,
    /// 마지막 성공 뒤 쌓인 실패 횟수. 성공하면 0으로 돌아간다.
    failures: u32,
    /// 마지막 보고 순서. 값이 작을수록 오래된 것이다.
    seq: u64,
}

#[derive(Default)]
struct State {
    hosts: HashMap<String, Entry>,
    next_seq: u64,
}

impl State {
    /// 호스트를 최근 보고 순서로 표시한다. 새 호스트이고 상한이면 가장 오래된 것을 먼저 버린다.
    fn touch(&mut self, host: &str) -> &mut Entry {
        if !self.hosts.contains_key(host) && self.hosts.len() >= MAX_HOSTS {
            let oldest = self
                .hosts
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.hosts.remove(&k);
            }
        }
        self.next_seq += 1;
        let seq = self.next_seq;
        let e = self.hosts.entry(host.to_string()).or_insert(Entry {
            ok: None,
            failures: 0,
            seq,
        });
        e.seq = seq;
        e
    }
}

/// 호스트별 마지막 성공 전략을 기억한다. 내부 Mutex로 여러 스레드에서 함께 쓸 수 있다.
pub struct StrategyMemory {
    ttl: Duration,
    state: Mutex<State>,
}

impl StrategyMemory {
    /// `ttl`이 지난 기억은 쓰지 않는다. 0이면 기억을 쓰지 않는다.
    pub fn new(ttl: Duration) -> Self {
        StrategyMemory {
            ttl,
            state: Mutex::new(State::default()),
        }
    }

    /// 호스트에 기억한 전략을 돌려준다. 기억이 없거나 만료되었으면 `default`.
    pub fn pick(&self, host: &str, default: Strategy) -> Strategy {
        self.pick_at(host, default, now_ms())
    }

    /// 호스트의 마지막 성공 전략을 기록한다. 성공이면 전략을 기억하고 실패 횟수를 0으로 되돌린다.
    /// 실패이면 기억한 전략은 그대로 두고 실패 횟수만 늘린다.
    pub fn report(&self, host: &str, s: Strategy, ok: bool) {
        self.report_at(host, s, ok, now_ms());
    }

    /// 마지막 성공 뒤 쌓인 실패 횟수. 기억이 없으면 0.
    pub fn failures(&self, host: &str) -> u32 {
        let Some(key) = norm_host(host) else {
            return 0;
        };
        self.lock().hosts.get(&key).map_or(0, |e| e.failures)
    }

    /// 파일에서 기억을 읽어 현재 상태를 바꾼다. 읽은 호스트 수를 돌려준다.
    /// 파일이 없거나 한 줄이라도 형식이 틀리면 빈 상태로 두고 0을 돌려준다.
    pub fn load(&self, path: &Path) -> usize {
        let mut st = self.lock();
        *st = State::default();
        let Ok(text) = fs::read_to_string(path) else {
            return 0;
        };
        let mut rows = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_row(line) {
                Some(row) => rows.push(row),
                None => return 0,
            }
        }
        // 파일은 최근 보고 순서로 저장되므로 읽는 순서대로 넣으면 오래된 것부터 버려진다.
        for (host, s, at) in rows {
            st.touch(&host).ok = Some((s, at));
        }
        st.hosts.len()
    }

    /// 마지막 성공 기록이 있는 호스트를 파일에 쓴다. 임시 파일에 먼저 쓰고 이름을 바꿔 덮어쓴다.
    /// 실패 횟수는 저장하지 않는다.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let text = {
            let st = self.lock();
            let mut rows: Vec<(&String, &Entry)> = st
                .hosts
                .iter()
                .filter(|(_, e)| e.ok.is_some())
                .collect();
            rows.sort_by_key(|(_, e)| e.seq);
            let mut out = String::from("# 호스트\t전략\t마지막 성공(ms)\n");
            for (host, e) in rows {
                let Some((s, at)) = e.ok else {
                    continue;
                };
                out.push_str(&format!("{host}\t{}\t{at}\n", s.key()));
            }
            out
        };
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
            }
        }
        let tmp: PathBuf = path.with_extension("tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, path)
    }

    fn pick_at(&self, host: &str, default: Strategy, now: u64) -> Strategy {
        let Some(key) = norm_host(host) else {
            return default;
        };
        let ttl_ms = self.ttl_ms();
        match self.lock().hosts.get(&key).and_then(|e| e.ok) {
            Some((s, at)) if is_fresh(at, now, ttl_ms) => s,
            _ => default,
        }
    }

    fn report_at(&self, host: &str, s: Strategy, ok: bool, now: u64) {
        let Some(key) = norm_host(host) else {
            return;
        };
        let mut st = self.lock();
        let e = st.touch(&key);
        if ok {
            e.ok = Some((s, now));
            e.failures = 0;
        } else {
            e.failures = e.failures.saturating_add(1);
        }
    }

    fn ttl_ms(&self) -> u64 {
        u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // 다른 스레드가 패닉해도 기억은 계속 쓴다.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 조회 키를 만든다. 앞뒤 공백과 뒤 점을 떼고 소문자로 바꾼다.
/// 빈 값이거나 가운데 공백·제어 문자가 있으면 `None`이다.
fn norm_host(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
        None
    } else {
        Some(h)
    }
}

/// 성공 시각 `at`이 `now`에서 ttl 안에 있으면 참. 미래 시각은 시계가 뒤로 간 것으로 보고 믿지 않는다.
fn is_fresh(at: u64, now: u64, ttl_ms: u64) -> bool {
    at <= now && now - at < ttl_ms
}

/// 파일 한 줄(`호스트\t전략키\t마지막 성공 ms`)을 읽는다. 형식이 틀리면 `None`.
fn parse_row(line: &str) -> Option<(String, Strategy, u64)> {
    let mut parts = line.split('\t');
    let host = norm_host(parts.next()?)?;
    let s = Strategy::from_key(parts.next()?)?;
    let at: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((host, s, at))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem(ttl_ms: u64) -> StrategyMemory {
        StrategyMemory::new(Duration::from_millis(ttl_ms))
    }

    /// 테스트마다 따로 쓰는 임시 폴더. 같은 이름이면 먼저 지운다.
    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sni-strategy-test-{}-{}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn next_after_failure_chain() {
        assert_eq!(next_after_failure(Strategy::Both), Some(Strategy::RecordSplit));
        assert_eq!(next_after_failure(Strategy::RecordSplit), Some(Strategy::TcpSplit));
        assert_eq!(next_after_failure(Strategy::TcpSplit), Some(Strategy::Plain));
        assert_eq!(next_after_failure(Strategy::Plain), None);
    }

    #[test]
    fn labels_are_distinct() {
        let all = [
            Strategy::Plain,
            Strategy::TcpSplit,
            Strategy::RecordSplit,
            Strategy::Both,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a.label(), b.label());
                assert_ne!(a.key(), b.key());
            }
        }
    }

    #[test]
    fn pick_returns_default_when_empty() {
        let m = mem(60_000);
        assert_eq!(m.pick("a.example", Strategy::Both), Strategy::Both);
        assert_eq!(m.pick_at("a.example", Strategy::Plain, 1000), Strategy::Plain);
    }

    #[test]
    fn success_is_remembered() {
        let m = mem(60_000);
        m.report_at("a.example", Strategy::RecordSplit, true, 1000);
        assert_eq!(m.pick_at("a.example", Strategy::Both, 2000), Strategy::RecordSplit);
        assert_eq!(m.pick_at("other.example", Strategy::Both, 2000), Strategy::Both);
    }

    #[test]
    fn failure_keeps_memory_and_counts() {
        let m = mem(60_000);
        m.report_at("a.example", Strategy::TcpSplit, true, 1000);
        m.report_at("a.example", Strategy::Plain, false, 2000);
        m.report_at("a.example", Strategy::Plain, false, 3000);
        assert_eq!(m.failures("a.example"), 2);
        assert_eq!(m.pick_at("a.example", Strategy::Both, 3500), Strategy::TcpSplit);
    }

    #[test]
    fn success_resets_failures() {
        let m = mem(60_000);
        m.report_at("a.example", Strategy::Both, false, 1000);
        m.report_at("a.example", Strategy::Both, false, 1100);
        assert_eq!(m.failures("a.example"), 2);
        m.report_at("a.example", Strategy::RecordSplit, true, 1200);
        assert_eq!(m.failures("a.example"), 0);
        assert_eq!(m.pick_at("a.example", Strategy::Both, 1300), Strategy::RecordSplit);
    }

    #[test]
    fn failure_only_host_uses_default() {
        let m = mem(60_000);
        m.report_at("a.example", Strategy::Both, false, 1000);
        assert_eq!(m.pick_at("a.example", Strategy::Plain, 1100), Strategy::Plain);
        assert_eq!(m.failures("a.example"), 1);
    }

    #[test]
    fn ttl_boundary_is_exclusive() {
        let m = mem(1000);
        m.report_at("a.example", Strategy::RecordSplit, true, 5000);
        assert_eq!(m.pick_at("a.example", Strategy::Plain, 5999), Strategy::RecordSplit);
        assert_eq!(m.pick_at("a.example", Strategy::Plain, 6000), Strategy::Plain);
    }

    #[test]
    fn zero_ttl_never_remembers() {
        let m = mem(0);
        m.report_at("a.example", Strategy::RecordSplit, true, 1000);
        assert_eq!(m.pick_at("a.example", Strategy::Plain, 1000), Strategy::Plain);
    }

    #[test]
    fn future_timestamp_is_not_trusted() {
        let m = mem(60_000);
        m.report_at("a.example", Strategy::RecordSplit, true, 10_000);
        assert_eq!(m.pick_at("a.example", Strategy::Plain, 9_000), Strategy::Plain);
    }

    #[test]
    fn host_is_normalized_and_invalid_ignored() {
        let m = mem(60_000);
        m.report_at("Example.COM.", Strategy::TcpSplit, true, 1000);
        assert_eq!(m.pick_at("example.com", Strategy::Plain, 1100), Strategy::TcpSplit);
        assert_eq!(m.pick_at(" EXAMPLE.com ", Strategy::Plain, 1100), Strategy::TcpSplit);

        m.report_at("", Strategy::Both, true, 1000);
        m.report_at(".", Strategy::Both, true, 1000);
        m.report_at("a b.example", Strategy::Both, true, 1000);
        m.report_at("a\tb.example", Strategy::Both, false, 1000);
        assert_eq!(m.pick_at("", Strategy::Plain, 1000), Strategy::Plain);
        assert_eq!(m.pick_at("a b.example", Strategy::Plain, 1000), Strategy::Plain);
        assert_eq!(m.failures("a b.example"), 0);
        assert_eq!(m.lock().hosts.len(), 1);
    }

    #[test]
    fn cap_evicts_oldest_host() {
        let m = mem(60_000);
        for i in 0..=MAX_HOSTS {
            m.report_at(&format!("h{i}.example"), Strategy::TcpSplit, true, 1000);
        }
        let st = m.lock();
        assert_eq!(st.hosts.len(), MAX_HOSTS);
        assert!(!st.hosts.contains_key("h0.example"));
        assert!(st.hosts.contains_key(&format!("h{MAX_HOSTS}.example")));
    }

    #[test]
    fn recent_report_protects_host_from_eviction() {
        let m = mem(60_000);
        for i in 0..MAX_HOSTS {
            m.report_at(&format!("h{i}.example"), Strategy::TcpSplit, true, 1000);
        }
        // h0을 다시 보고하면 가장 최근이 되어, 다음에 버려지는 것은 h1이다.
        m.report_at("h0.example", Strategy::Both, true, 2000);
        m.report_at("new.example", Strategy::Both, true, 2000);
        let st = m.lock();
        assert_eq!(st.hosts.len(), MAX_HOSTS);
        assert!(st.hosts.contains_key("h0.example"));
        assert!(!st.hosts.contains_key("h1.example"));
    }

    #[test]
    fn save_load_roundtrip_skips_failure_only() {
        let dir = test_dir("roundtrip");
        let path = dir.join("strategy.txt");
        let a = mem(3_600_000);
        a.report("Video.Example.", Strategy::Both, true);
        a.report("plain.example", Strategy::Plain, true);
        a.report("fail.example", Strategy::TcpSplit, false);
        a.save(&path).unwrap();
        assert!(!path.with_extension("tmp").exists());

        let b = mem(3_600_000);
        assert_eq!(b.load(&path), 2);
        assert_eq!(b.pick("video.example", Strategy::Plain), Strategy::Both);
        assert_eq!(b.pick("plain.example", Strategy::Both), Strategy::Plain);
        assert_eq!(b.pick("fail.example", Strategy::Plain), Strategy::Plain);
        assert_eq!(b.failures("fail.example"), 0);
        assert_eq!(
            a.lock().hosts["video.example"].ok,
            b.lock().hosts["video.example"].ok
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_creates_dir_and_overwrites() {
        let dir = test_dir("overwrite");
        let path = dir.join("sub").join("strategy.txt");
        let m = mem(3_600_000);
        m.report("a.example", Strategy::TcpSplit, true);
        m.save(&path).unwrap();
        m.report("a.example", Strategy::Both, true);
        m.save(&path).unwrap();

        let b = mem(3_600_000);
        assert_eq!(b.load(&path), 1);
        assert_eq!(b.pick("a.example", Strategy::Plain), Strategy::Both);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_missing_file_is_empty() {
        let dir = test_dir("missing");
        let m = mem(3_600_000);
        m.report("a.example", Strategy::TcpSplit, true);
        assert_eq!(m.load(&dir.join("none.txt")), 0);
        assert_eq!(m.pick("a.example", Strategy::Plain), Strategy::Plain);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_corrupt_file_clears_state() {
        let dir = test_dir("corrupt");
        let path = dir.join("strategy.txt");
        let cases: [&[u8]; 8] = [
            b"garbage without tabs\n",
            b"a.example\tunknown\t1000\n",
            b"a.example\ttcp\n",
            b"a.example\ttcp\t1000\textra\n",
            b"a.example\ttcp\t-5\n",
            b"a.example\ttcp\tabc\n",
            b"ok.example\ttcp\t1000\nbroken line\n",
            b"\xff\xfe\x00\x01 binary",
        ];
        for case in cases {
            fs::write(&path, case).unwrap();
            let m = mem(3_600_000);
            m.report("keep.example", Strategy::Both, true);
            assert_eq!(m.load(&path), 0, "case {:?}", String::from_utf8_lossy(case));
            assert_eq!(m.pick("keep.example", Strategy::Plain), Strategy::Plain);
            assert_eq!(m.pick("ok.example", Strategy::Plain), Strategy::Plain);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_skips_comments_blank_and_crlf() {
        let dir = test_dir("comments");
        let path = dir.join("strategy.txt");
        // 기억이 만료되지 않도록 지금 시각으로 쓴다.
        let now = now_ms();
        fs::write(
            &path,
            format!("# 헤더\r\n\r\na.example\tboth\t{now}\r\n   \nb.example\trecord\t{now}\n"),
        )
        .unwrap();
        let m = mem(3_600_000);
        assert_eq!(m.load(&path), 2);
        assert_eq!(m.pick("b.example", Strategy::Plain), Strategy::RecordSplit);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_caps_at_max_hosts() {
        let dir = test_dir("cap-load");
        let path = dir.join("strategy.txt");
        let mut text = String::new();
        for i in 0..=MAX_HOSTS {
            text.push_str(&format!("h{i}.example\ttcp\t{}\n", 1000 + i));
        }
        fs::write(&path, text).unwrap();
        let m = mem(u64::MAX / 4);
        assert_eq!(m.load(&path), MAX_HOSTS);
        assert_eq!(m.pick("h0.example", Strategy::Plain), Strategy::Plain);
        assert_eq!(
            m.pick_at(&format!("h{MAX_HOSTS}.example"), Strategy::Plain, 1_000_000),
            Strategy::TcpSplit
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_reports_are_safe() {
        let m = std::sync::Arc::new(mem(60_000));
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let m = m.clone();
                std::thread::spawn(move || {
                    for i in 0..600 {
                        m.report(&format!("t{t}-{i}.example"), Strategy::Both, true);
                        m.pick("t0-0.example", Strategy::Plain);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(m.lock().hosts.len(), MAX_HOSTS);
    }
}
