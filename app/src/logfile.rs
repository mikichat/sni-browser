//! 패킷 처리 기록 파일 저장과 회전, 패닉 기록 (라운드 10에서 구현)
#![allow(dead_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// 기록 파일 하나의 최대 크기(바이트). 이 크기를 넘기 전에 회전한다.
pub const MAX_BYTES: u64 = 2 * 1024 * 1024;
/// 회전해 남길 이전 기록 파일 수(`.1` ~ `.KEEP`).
pub const KEEP: usize = 3;
/// 현재 기록 파일 이름.
const LOG_NAME: &str = "sni-browser.log";

/// 기록 파일 하나를 여러 스레드가 함께 쓰는 핸들이다.
pub struct LogFile {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    inner: Mutex<Inner>,
}

/// Mutex 안에서 보호하는 열린 파일과 현재 크기다.
struct Inner {
    /// 열린 기록 파일. 회전 전에 닫으려고, 쓰기가 실패했을 때 다시 열려고 `None`이 될 수 있다.
    file: Option<File>,
    /// 현재 파일 크기(바이트).
    size: u64,
}

impl LogFile {
    /// `dir/sni-browser.log`를 덧붙이기 모드로 연다. 폴더가 없으면 만든다.
    pub fn open(dir: &Path, max_bytes: u64, keep: usize) -> io::Result<LogFile> {
        fs::create_dir_all(dir)?;
        let path = dir.join(LOG_NAME);
        let (file, size) = open_append(&path)?;
        Ok(LogFile {
            path,
            max_bytes,
            keep,
            inner: Mutex::new(Inner {
                file: Some(file),
                size,
            }),
        })
    }

    /// 현재 기록 파일 경로.
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }

    /// 로컬 시각 "YYYY-MM-DD HH:MM:SS"을 앞에 붙여 한 줄을 쓴다. 실패는 무시하고 패닉하지 않는다.
    pub fn write_line(&self, line: &str) {
        let mut text = String::with_capacity(line.len() + 22);
        text.push_str(&now_stamp());
        text.push(' ');
        text.push_str(line);
        text.push('\n');
        let bytes = text.as_bytes();
        let len = bytes.len() as u64;

        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let inner = &mut *guard;
        if inner.file.is_none() {
            self.reopen(inner);
        }
        if inner.size > 0 && inner.size + len > self.max_bytes {
            self.rotate(inner);
        }
        let Some(file) = inner.file.as_mut() else {
            return;
        };
        match file.write_all(bytes) {
            Ok(()) => inner.size += len,
            Err(_) => inner.file = None,
        }
    }

    /// 파일을 닫고 `.1`부터 `.keep`까지 한 칸씩 밀어 넣은 뒤 새 파일을 연다. `keep`이 0이면 지운다.
    fn rotate(&self, inner: &mut Inner) {
        inner.file = None;
        if self.keep == 0 {
            let _ = fs::remove_file(&self.path);
        } else {
            let _ = fs::remove_file(self.numbered(self.keep));
            for i in (1..self.keep).rev() {
                let _ = fs::rename(self.numbered(i), self.numbered(i + 1));
            }
            let _ = fs::rename(&self.path, self.numbered(1));
        }
        self.reopen(inner);
    }

    /// 기록 파일을 다시 연고 크기를 디스크에서 읽는다. 실패하면 다음 쓰기 때 다시 시도한다.
    fn reopen(&self, inner: &mut Inner) {
        match open_append(&self.path) {
            Ok((file, size)) => {
                inner.file = Some(file);
                inner.size = size;
            }
            Err(_) => {
                inner.file = None;
                inner.size = 0;
            }
        }
    }

    /// 회전 파일 경로 `sni-browser.log.N`.
    fn numbered(&self, n: usize) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".{n}"));
        PathBuf::from(name)
    }
}

/// 덧붙이기 모드로 파일을 열고 현재 크기를 함께 돌려준다.
fn open_append(path: &Path) -> io::Result<(File, u64)> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

/// 패닉이 나면 메시지·위치·백트레이스를 `dir/crash-<unix>.txt`에 쓰고, 기존 훅도 부른다.
pub fn install_panic_hook(dir: &Path) {
    let dir = dir.to_path_buf();
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info: &std::panic::PanicHookInfo<'_>| {
        let text = crash_text(info);
        let _ = write_crash_file(&dir, unix_secs(), &text);
        previous(info);
    }));
}

/// 패닉 정보를 기록 본문으로 만든다.
fn crash_text(info: &std::panic::PanicHookInfo<'_>) -> String {
    let payload = info.payload();
    let msg = if let Some(s) = payload.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "알 수 없는 패닉 메시지".to_string()
    };
    let location = match info.location() {
        Some(l) => format!("{}:{}:{}", l.file(), l.line(), l.column()),
        None => "알 수 없음".to_string(),
    };
    let thread = std::thread::current()
        .name()
        .unwrap_or("이름 없음")
        .to_string();
    let backtrace = std::backtrace::Backtrace::force_capture();
    format_crash(&now_stamp(), &thread, &msg, &location, &backtrace.to_string())
}

/// 패닉 기록 본문 형식.
fn format_crash(stamp: &str, thread: &str, msg: &str, location: &str, backtrace: &str) -> String {
    format!(
        "패닉 기록\n시각: {stamp}\n스레드: {thread}\n메시지: {msg}\n위치: {location}\n백트레이스:\n{backtrace}\n"
    )
}

/// 패닉 기록 파일을 새로 만든다. 같은 초에 여러 번 패닉하면 `crash-<unix>-2.txt`처럼 번호를 붙인다.
fn write_crash_file(dir: &Path, unix: u64, text: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    for n in 1..=100u32 {
        let name = if n == 1 {
            format!("crash-{unix}.txt")
        } else {
            format!("crash-{unix}-{n}.txt")
        };
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(text.as_bytes())?;
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "패닉 기록 파일 이름을 모두 사용 중이다",
    ))
}

/// 현재 시각 "YYYY-MM-DD HH:MM:SS". Windows에서는 로컬 시각, 그 밖에는 UTC다.
fn now_stamp() -> String {
    let (y, mo, d, h, mi, s) = now_parts();
    format_stamp(y, mo, d, h, mi, s)
}

fn format_stamp(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> String {
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Windows의 `SYSTEMTIME` 구조체와 같은 배치다.
#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
struct WinSystemTime {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

// GetLocalTime은 kernel32에 있어 MSVC 타깃이 기본으로 링크한다.
// windows 크레이트의 SystemInformation 기능은 Cargo.toml을 고치지 않으려고 켜지 않고 직접 선언한다.
#[cfg(windows)]
#[allow(non_snake_case)]
extern "system" {
    fn GetLocalTime(lp_system_time: *mut WinSystemTime);
}

/// Windows 로컬 시각 (년, 월, 일, 시, 분, 초). `GetLocalTime`을 쓴다.
#[cfg(windows)]
fn now_parts() -> (i64, i64, i64, i64, i64, i64) {
    let mut st = WinSystemTime::default();
    // SAFETY: st는 SYSTEMTIME과 같은 배치의 쓰기 가능한 값이고, 호출 동안 살아 있다.
    unsafe { GetLocalTime(&mut st) };
    (
        st.w_year.into(),
        st.w_month.into(),
        st.w_day.into(),
        st.w_hour.into(),
        st.w_minute.into(),
        st.w_second.into(),
    )
}

/// Windows가 아닌 곳의 UTC 시각 (년, 월, 일, 시, 분, 초).
#[cfg(not(windows))]
fn now_parts() -> (i64, i64, i64, i64, i64, i64) {
    civil_from_unix(unix_secs() as i64)
}

/// 유닉스 초를 UTC 날짜와 시각으로 나눈다.
fn civil_from_unix(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    (y, mo, d, sod / 3600, sod % 3600 / 60, sod % 60)
}

/// 1970-01-01부터 지난 날수를 (년, 월, 일)로 바꾼다. Howard Hinnant의 알고리즘이다.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// 테스트마다 다른 임시 폴더를 만든다. 실제 %APPDATA%는 쓰지 않는다.
    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sni-logfile-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// "YYYY-MM-DD HH:MM:SS " 형식(20바이트, 뒤 공백 포함)인지 확인한다.
    fn has_stamp_prefix(line: &str) -> bool {
        let b = line.as_bytes();
        b.len() >= 20
            && b[0..4].iter().all(u8::is_ascii_digit)
            && b[4] == b'-'
            && b[5..7].iter().all(u8::is_ascii_digit)
            && b[7] == b'-'
            && b[8..10].iter().all(u8::is_ascii_digit)
            && b[10] == b' '
            && b[11..13].iter().all(u8::is_ascii_digit)
            && b[13] == b':'
            && b[14..16].iter().all(u8::is_ascii_digit)
            && b[16] == b':'
            && b[17..19].iter().all(u8::is_ascii_digit)
            && b[19] == b' '
    }

    #[test]
    fn civil_from_days_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn civil_from_unix_splits_time_of_day() {
        assert_eq!(civil_from_unix(1_735_689_599), (2024, 12, 31, 23, 59, 59));
        assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0));
    }

    #[test]
    fn format_stamp_pads_fields() {
        assert_eq!(format_stamp(2026, 12, 19, 9, 5, 3), "2026-12-19 09:05:03");
    }

    #[test]
    fn write_line_prefixes_timestamp() {
        let dir = temp_dir("stamp");
        let log = LogFile::open(&dir, MAX_BYTES, KEEP).unwrap();
        log.write_line("테스트 줄");
        let text = fs::read_to_string(log.path()).unwrap();
        let line = text.strip_suffix('\n').unwrap();
        assert!(has_stamp_prefix(line), "시각 형식이 아니다: {line}");
        assert_eq!(&line[20..], "테스트 줄");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_line_is_written_as_stamp_only() {
        let dir = temp_dir("empty");
        let log = LogFile::open(&dir, MAX_BYTES, KEEP).unwrap();
        log.write_line("");
        let text = fs::read_to_string(log.path()).unwrap();
        let line = text.strip_suffix('\n').unwrap();
        assert!(has_stamp_prefix(line));
        assert_eq!(line.len(), 20);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn open_creates_missing_directory() {
        let root = temp_dir("mkdir");
        let dir = root.join("중첩").join("폴더");
        let log = LogFile::open(&dir, MAX_BYTES, KEEP).unwrap();
        assert_eq!(log.path(), dir.join("sni-browser.log"));
        assert!(dir.is_dir());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn open_fails_when_log_path_is_directory() {
        let dir = temp_dir("isdir");
        fs::create_dir_all(dir.join("sni-browser.log")).unwrap();
        assert!(LogFile::open(&dir, MAX_BYTES, KEEP).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rotates_when_next_line_would_exceed_max() {
        // 한 줄은 "YYYY-MM-DD HH:MM:SS " 20바이트 + 본문 30바이트 + 개행 1바이트 = 51바이트다.
        let dir = temp_dir("rotate");
        let log = LogFile::open(&dir, 120, 2).unwrap();
        for i in 1..=7 {
            log.write_line(&format!("{:x<30}", format!("n{i}")));
        }
        let base = dir.join("sni-browser.log");
        let current = fs::read_to_string(&base).unwrap();
        let one = fs::read_to_string(format!("{}.1", base.display())).unwrap();
        let two = fs::read_to_string(format!("{}.2", base.display())).unwrap();
        assert!(current.contains("n7x"));
        assert!(!current.contains("n6x"));
        assert!(one.contains("n5x") && one.contains("n6x"));
        assert!(two.contains("n3x") && two.contains("n4x"));
        assert!(!two.contains("n2x"), "keep 2를 넘는 오래된 줄이 남았다");
        assert!(!PathBuf::from(format!("{}.3", base.display())).exists());
        assert!(fs::metadata(&base).unwrap().len() <= 120);
        assert!(fs::metadata(format!("{}.1", base.display())).unwrap().len() <= 120);
        assert!(fs::metadata(format!("{}.2", base.display())).unwrap().len() <= 120);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keep_zero_discards_rotated_data() {
        let dir = temp_dir("keep0");
        let log = LogFile::open(&dir, 60, 0).unwrap();
        for i in 1..=4 {
            log.write_line(&format!("k{i}{:x<20}", ""));
        }
        let base = dir.join("sni-browser.log");
        assert!(!std::path::Path::new(&format!("{}.1", base.display())).exists());
        let current = fs::read_to_string(&base).unwrap();
        assert!(current.contains("k4"));
        assert!(!current.contains("k1"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn damaged_existing_log_is_rotated_on_first_write() {
        let dir = temp_dir("damaged");
        let base = dir.join("sni-browser.log");
        let garbage = vec![0xFFu8, 0xFE, 0x00, 0x80]
            .into_iter()
            .cycle()
            .take(200)
            .collect::<Vec<u8>>();
        fs::write(&base, &garbage).unwrap();
        let log = LogFile::open(&dir, 100, 3).unwrap();
        log.write_line("새 줄");
        let rotated = fs::read(format!("{}.1", base.display())).unwrap();
        assert_eq!(rotated, garbage, "손상된 기존 내용은 .1로 옮겨야 한다");
        let current = fs::read_to_string(&base).unwrap();
        assert!(current.ends_with("새 줄\n"));
        assert!(has_stamp_prefix(current.trim_end()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn zero_max_bytes_does_not_panic() {
        let dir = temp_dir("zero");
        let log = LogFile::open(&dir, 0, 1).unwrap();
        log.write_line("a");
        log.write_line("b");
        log.write_line("c");
        let current = fs::read_to_string(log.path()).unwrap();
        assert!(current.contains('c'));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_writes_keep_each_line_whole() {
        let dir = temp_dir("threads");
        let log = Arc::new(LogFile::open(&dir, MAX_BYTES, KEEP).unwrap());
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    for i in 0..50 {
                        log.write_line(&format!("t{t}-{i:02}-{}", "y".repeat(20)));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let text = fs::read_to_string(log.path()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 400);
        for line in &lines {
            assert!(has_stamp_prefix(line), "줄이 섞였다: {line}");
            assert!(line.ends_with(&"y".repeat(20)), "줄 끝이 잘렸다: {line}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn crash_file_names_do_not_overwrite() {
        let dir = temp_dir("crash-names");
        let first = write_crash_file(&dir, 1_700_000_000, "첫째").unwrap();
        let second = write_crash_file(&dir, 1_700_000_000, "둘째").unwrap();
        assert_eq!(first.file_name().unwrap(), "crash-1700000000.txt");
        assert_eq!(second.file_name().unwrap(), "crash-1700000000-2.txt");
        assert_eq!(fs::read_to_string(&first).unwrap(), "첫째");
        assert_eq!(fs::read_to_string(&second).unwrap(), "둘째");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn format_crash_contains_all_fields() {
        let text = format_crash("2026-12-19 09:05:03", "main", "메시지", "a.rs:1:2", "bt");
        assert!(text.contains("시각: 2026-12-19 09:05:03"));
        assert!(text.contains("스레드: main"));
        assert!(text.contains("메시지: 메시지"));
        assert!(text.contains("위치: a.rs:1:2"));
        assert!(text.ends_with("bt\n"));
    }

    static PREVIOUS_HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn panic_hook_writes_crash_file_and_calls_previous_hook() {
        let dir = temp_dir("panic");
        // 전역 패닉 훅을 바꾸므로 끝나면 원래 훅으로 되돌린다. 되돌리지 않으면 이 테스트가 도는 동안
        // 다른 테스트의 패닉 메시지가 출력되지 않는다.
        let saved = std::panic::take_hook();
        // 기존 훅을 먼저 바꿔 두면 install_panic_hook이 그것을 이어서 부르는지 확인할 수 있다.
        std::panic::set_hook(Box::new(|_| {
            PREVIOUS_HOOK_CALLS.fetch_add(1, Ordering::SeqCst);
        }));
        install_panic_hook(&dir);
        let result = std::panic::catch_unwind(|| {
            panic!("r10-패닉-표식");
        });
        std::panic::set_hook(saved);
        assert!(result.is_err());
        assert!(PREVIOUS_HOOK_CALLS.load(Ordering::SeqCst) >= 1);
        let mut found = false;
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if name.starts_with("crash-") && name.ends_with(".txt") {
                let text = fs::read_to_string(&path).unwrap();
                if text.contains("r10-패닉-표식") && text.contains("logfile.rs") {
                    found = true;
                }
            }
        }
        assert!(found, "패닉 메시지와 위치가 든 crash 파일이 없다");
        fs::remove_dir_all(&dir).unwrap();
    }
}
