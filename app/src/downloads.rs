//! 다운로드 목록과 진행 상태 관리 (라운드 10에서 구현)
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// 목록에 남기는 최대 항목 수. 넘으면 가장 오래된 항목부터 버린다.
pub const MAX_ITEMS: usize = 50;

/// 다운로드 한 건의 진행 상태.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DlState {
    /// 받는 중.
    Started,
    /// 정상 완료.
    Completed,
    /// 실패 또는 취소.
    Failed,
}

/// 다운로드 한 건의 기록.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlItem {
    /// 목록 안에서 겹치지 않는 번호(1부터 증가).
    pub id: u64,
    pub url: String,
    /// 저장 경로. 완료 때 최종 경로로 바뀔 수 있다.
    pub path: PathBuf,
    pub state: DlState,
    pub started_unix: u64,
    pub finished_unix: Option<u64>,
}

/// 최근 다운로드 목록. 항목은 시작한 순서(오래된 것부터)로 보관한다.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadList {
    items: Vec<DlItem>,
    next_id: u64,
}

impl DownloadList {
    pub fn new() -> Self {
        Self::default()
    }

    /// 새 다운로드를 `Started`로 기록하고 번호를 돌려준다. 최대 개수를 넘으면 가장 오래된 항목을 버린다.
    pub fn start(&mut self, url: &str, path: &Path, now: u64) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.items.push(DlItem {
            id,
            url: url.to_string(),
            path: path.to_path_buf(),
            state: DlState::Started,
            started_unix: now,
            finished_unix: None,
        });
        if self.items.len() > MAX_ITEMS {
            let overflow = self.items.len() - MAX_ITEMS;
            self.items.drain(..overflow);
        }
        id
    }

    /// 같은 주소의 가장 최근 `Started` 항목을 끝낸다. 성공이면 `Completed`, 아니면 `Failed`다.
    /// `path`가 있으면 최종 저장 경로로 바꾼다. 찾은 항목의 번호를 돌려주고, 없으면 None이다.
    pub fn finish(
        &mut self,
        url: &str,
        path: Option<&Path>,
        success: bool,
        now: u64,
    ) -> Option<u64> {
        let item = self
            .items
            .iter_mut()
            .rev()
            .find(|item| item.state == DlState::Started && item.url == url)?;
        item.state = if success {
            DlState::Completed
        } else {
            DlState::Failed
        };
        item.finished_unix = Some(now);
        if let Some(path) = path {
            item.path = path.to_path_buf();
        }
        Some(item.id)
    }

    /// 항목을 시작한 순서(오래된 것부터)로 돌려준다.
    pub fn items(&self) -> &[DlItem] {
        &self.items
    }

    /// 끝난(완료·실패) 항목을 모두 지운다. 받는 중인 항목은 남긴다.
    pub fn clear_finished(&mut self) {
        self.items.retain(|item| item.state == DlState::Started);
    }
}

/// 저장 경로에서 파일 이름만 꺼낸다. 파일 이름이 없으면 경로 전체를 보여 준다.
pub fn display_name(path: &Path) -> String {
    match path.file_name() {
        Some(name) => name.to_string_lossy().into_owned(),
        None => path.display().to_string(),
    }
}

/// 바이트 수를 1024 단위로 바꾼다. 1024바이트 미만은 정수 B, 그 밖은 소수 한 자리다. 예: 1572864 → "1.5 MB".
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 1;
    // 소수 한 자리로 반올림하면 1024.0이 되는 값은 다음 단위로 올린다.
    while value >= 1023.95 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// 탐색기에서 파일을 선택한 상태로 여는 명령(프로그램, 인자)을 만든다.
pub fn open_folder_command(path: &Path) -> (String, Vec<String>) {
    (
        "explorer".to_string(),
        vec![format!("/select,{}", path.display())],
    )
}

/// 상태 기록에 남길 한 줄을 만든다. 완료 줄의 크기는 저장 파일에서 읽고, 파일이 없으면 모른다고 적는다.
pub fn log_line(item: &DlItem) -> String {
    let name = display_name(&item.path);
    match item.state {
        DlState::Started => format!("다운로드 시작: {name}"),
        DlState::Completed => {
            let size = std::fs::metadata(&item.path)
                .ok()
                .filter(|meta| meta.is_file())
                .map(|meta| human_size(meta.len()))
                .unwrap_or_else(|| "크기 알 수 없음".to_string());
            format!("다운로드 완료: {name} ({size})")
        }
        DlState::Failed => format!("다운로드 실패: {name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 테스트용 임시 폴더. 끝나면 지운다.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir()
                .join(format!("sni-dl-test-{tag}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample(state: DlState, path: PathBuf) -> DlItem {
        DlItem {
            id: 1,
            url: "https://a.test/f".to_string(),
            path,
            state,
            started_unix: 0,
            finished_unix: None,
        }
    }

    #[test]
    fn start_assigns_increasing_ids_and_records_started_state() {
        let mut list = DownloadList::new();
        let a = list.start("https://a.test/x.zip", Path::new("C:/dl/x.zip"), 100);
        let b = list.start("https://a.test/y.zip", Path::new("C:/dl/y.zip"), 101);
        assert_eq!((a, b), (1, 2));
        let first = &list.items()[0];
        assert_eq!(first.state, DlState::Started);
        assert_eq!(first.started_unix, 100);
        assert_eq!(first.finished_unix, None);
        assert_eq!(first.path, PathBuf::from("C:/dl/x.zip"));
    }

    #[test]
    fn list_keeps_all_items_at_exact_capacity() {
        let mut list = DownloadList::new();
        for n in 1..=MAX_ITEMS as u64 {
            list.start(&format!("https://a.test/{n}"), Path::new("f"), n);
        }
        assert_eq!(list.items().len(), MAX_ITEMS);
        assert_eq!(list.items()[0].id, 1);
    }

    #[test]
    fn list_drops_oldest_items_beyond_capacity() {
        let mut list = DownloadList::new();
        for n in 1..=MAX_ITEMS as u64 + 5 {
            list.start(&format!("https://a.test/{n}"), Path::new("f"), n);
        }
        let items = list.items();
        assert_eq!(items.len(), MAX_ITEMS);
        assert_eq!(items[0].id, 6);
        assert_eq!(items[MAX_ITEMS - 1].id, 55);
    }

    #[test]
    fn finish_success_completes_latest_started_with_same_url() {
        let mut list = DownloadList::new();
        let first = list.start("https://a.test/x", Path::new("C:/dl/x.zip"), 1);
        let second = list.start("https://a.test/x", Path::new("C:/dl/x (1).zip"), 2);
        assert_eq!(list.finish("https://a.test/x", None, true, 9), Some(second));
        let items = list.items();
        assert_eq!(items[0].id, first);
        assert_eq!(items[0].state, DlState::Started);
        assert_eq!(items[1].state, DlState::Completed);
        assert_eq!(items[1].finished_unix, Some(9));
        assert_eq!(items[1].path, PathBuf::from("C:/dl/x (1).zip"));
    }

    #[test]
    fn finish_failure_marks_failed_and_sets_finish_time() {
        let mut list = DownloadList::new();
        let id = list.start("https://a.test/x", Path::new("C:/dl/x.zip"), 1);
        assert_eq!(list.finish("https://a.test/x", None, false, 7), Some(id));
        assert_eq!(list.items()[0].state, DlState::Failed);
        assert_eq!(list.items()[0].finished_unix, Some(7));
    }

    #[test]
    fn finish_replaces_path_only_when_given() {
        let mut list = DownloadList::new();
        list.start("https://a.test/a", Path::new("C:/dl/a.zip"), 1);
        list.start("https://a.test/b", Path::new("C:/dl/b.zip"), 1);
        list.finish(
            "https://a.test/a",
            Some(Path::new("C:/dl/a (1).zip")),
            true,
            2,
        );
        list.finish("https://a.test/b", None, true, 2);
        assert_eq!(list.items()[0].path, PathBuf::from("C:/dl/a (1).zip"));
        assert_eq!(list.items()[1].path, PathBuf::from("C:/dl/b.zip"));
    }

    #[test]
    fn finish_returns_none_for_unknown_or_already_finished_url() {
        let mut list = DownloadList::new();
        assert_eq!(list.finish("https://a.test/x", None, true, 1), None);
        list.start("https://a.test/x", Path::new("C:/dl/x.zip"), 1);
        assert!(list.finish("https://a.test/x", None, true, 2).is_some());
        assert_eq!(list.finish("https://a.test/x", None, true, 3), None);
        assert_eq!(list.finish("https://a.test/other", None, false, 3), None);
        assert_eq!(list.items()[0].finished_unix, Some(2));
    }

    #[test]
    fn clear_finished_keeps_only_running_items() {
        let mut list = DownloadList::new();
        list.start("https://a.test/1", Path::new("1"), 1);
        list.start("https://a.test/2", Path::new("2"), 1);
        list.start("https://a.test/3", Path::new("3"), 1);
        list.finish("https://a.test/1", None, true, 2);
        list.finish("https://a.test/2", None, false, 2);
        list.clear_finished();
        assert_eq!(list.items().len(), 1);
        assert_eq!(list.items()[0].id, 3);
        assert_eq!(list.items()[0].state, DlState::Started);
    }

    #[test]
    fn clear_finished_on_empty_list_does_nothing() {
        let mut list = DownloadList::new();
        list.clear_finished();
        assert!(list.items().is_empty());
    }

    #[test]
    fn display_name_uses_file_name_only() {
        assert_eq!(
            display_name(Path::new("C:/dl/문서 (1).pdf")),
            "문서 (1).pdf"
        );
        assert_eq!(display_name(Path::new("")), "");
        assert_eq!(display_name(Path::new("C:/")), "C:/");
    }

    #[test]
    fn human_size_switches_units_at_boundaries() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1024), "1.0 KB");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(1048524), "1023.9 KB");
        assert_eq!(human_size(1048575), "1.0 MB");
        assert_eq!(human_size(1572864), "1.5 MB");
        assert_eq!(human_size(1073741824), "1.0 GB");
        assert!(human_size(u64::MAX).ends_with(" TB"));
    }

    #[test]
    fn open_folder_command_selects_file_in_explorer() {
        let (program, args) = open_folder_command(Path::new(r"C:\dl\a b.zip"));
        assert_eq!(program, "explorer");
        assert_eq!(args, vec![r"/select,C:\dl\a b.zip".to_string()]);
    }

    #[test]
    fn log_line_started_and_failed_show_name_only() {
        let path = PathBuf::from(r"C:\dl\data.bin");
        assert_eq!(
            log_line(&sample(DlState::Started, path.clone())),
            "다운로드 시작: data.bin"
        );
        assert_eq!(
            log_line(&sample(DlState::Failed, path)),
            "다운로드 실패: data.bin"
        );
    }

    #[test]
    fn log_line_completed_adds_size_read_from_file() {
        let dir = TempDir::new("size");
        let file = dir.0.join("data.bin");
        std::fs::write(&file, vec![0u8; 1536]).unwrap();
        assert_eq!(
            log_line(&sample(DlState::Completed, file)),
            "다운로드 완료: data.bin (1.5 KB)"
        );
    }

    #[test]
    fn log_line_completed_reports_unknown_size_when_not_a_file() {
        let dir = TempDir::new("missing");
        let missing = dir.0.join("gone.bin");
        assert_eq!(
            log_line(&sample(DlState::Completed, missing)),
            "다운로드 완료: gone.bin (크기 알 수 없음)"
        );
        let as_dir = log_line(&sample(DlState::Completed, dir.0.clone()));
        assert!(as_dir.starts_with("다운로드 완료: "));
        assert!(as_dir.ends_with(" (크기 알 수 없음)"));
    }
}
