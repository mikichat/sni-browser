// 릴리스 exe의 메인 창에 입력을 보내고, SNI_INPUT_TRACE=1이 남기는 "입력: <종류> x,y" 줄로 입력 수신을 확인하는 회귀 검사 예제.
//
// 사용법: cargo run --example input_check [-- <exe 경로>]
//   exe 경로를 주지 않으면 <target>/release/unicorn-https-browser.exe를 쓴다. verify.ps1은 경로를 직접 준다.
//   앱은 임시 APPDATA와 임시 WEBVIEW2_USER_DATA_FOLDER로 띄운다. 실제 설정과 설치된 앱은 건드리지 않는다.
//   입력 순서: 왼쪽 클릭, 같은 픽셀 재클릭, 탭 위 오른쪽 클릭, 빈 탭 줄 가운데 클릭, 더블클릭, 휠, 드래그.
//   입력마다 기대하는 종류의 새 기록 줄이 기대 좌표 범위 안에 생겨야 통과다. 좌표는 앱이 남기는 논리 좌표(egui 포인트)다.
//   탭 오른쪽 클릭은 거기에 더해 '오버레이: 열림 탭 메뉴' 줄이 생기고 0.5초 안에 '오버레이: 닫힘 탭 메뉴' 줄이 없어야 통과다.
//   결과 줄은 INPUT_CHECK_OK 또는 INPUT_CHECK_FAIL이다. 실패하면 실패한 입력 이름을 함께 낸다. 통과는 종료 코드 0, 실패는 1이다.
// 기록 줄 형식 "입력: <종류> x,y"의 종류는 left-down, left-up, right-down, right-up, middle-down, middle-up, wheel, move다.
// 입력은 이 예제가 띄운 프로세스의 메인 창(제목 "SNI Browser")에만 PostMessage로 보낸다. 다른 창에는 아무것도 보내지 않는다.

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

type Hwnd = *mut c_void;

/// 메인 창 제목. 앱의 APP_NAME과 같다.
const APP_TITLE: &str = "SNI Browser";
const EXE_NAME: &str = "unicorn-https-browser.exe";
/// 기록 줄에서 입력 내용을 알려 주는 머리말
const TRACE_HEAD: &str = "입력: ";
/// 기록 줄의 <종류> 이름. 앱의 input_trace_lines가 남기는 이름과 같아야 한다.
const KIND_LEFT_DOWN: &str = "left-down";
const KIND_LEFT_UP: &str = "left-up";
const KIND_RIGHT_DOWN: &str = "right-down";
const KIND_RIGHT_UP: &str = "right-up";
const KIND_MIDDLE_DOWN: &str = "middle-down";
const KIND_MIDDLE_UP: &str = "middle-up";
const KIND_WHEEL: &str = "wheel";
const KIND_MOVE: &str = "move";
/// 오버레이 기록 줄 머리말과 탭 우클릭 메뉴 열림·닫힘 줄
const OVERLAY_TAB_MENU_OPEN: &str = "오버레이: 열림 탭 메뉴";
const OVERLAY_TAB_MENU_CLOSE_HEAD: &str = "오버레이: 닫힘 탭 메뉴";
/// 탭 메뉴가 열린 뒤 이 시간 안에 닫힘 줄이 나오면 회귀로 본다
const MENU_STAY: Duration = Duration::from_millis(500);

/// 창이 뜰 때까지 기다리는 최대 시간
const WINDOW_WAIT: Duration = Duration::from_secs(30);
/// 창이 뜬 뒤 첫 화면이 자리 잡을 때까지 기다리는 시간
const SETTLE: Duration = Duration::from_millis(3000);
/// 입력 하나를 보낸 뒤 기록 줄을 기다리는 최대 시간
const TRACE_WAIT: Duration = Duration::from_millis(2000);
/// 기록 파일을 다시 읽는 간격
const POLL: Duration = Duration::from_millis(50);
/// 누름과 뗌 사이 간격
const HOLD: Duration = Duration::from_millis(80);
/// 입력 사이 간격. 더블클릭 판정 시간(보통 500ms)보다 길어야 두 번째 클릭이 더블클릭으로 묶이지 않는다.
const GAP: Duration = Duration::from_millis(700);
/// 드래그의 걸음 수, 걸음 사이 간격, 전체 거리(논리 좌표, 음수면 왼쪽)
const DRAG_STEPS: i32 = 6;
const DRAG_STEP_WAIT: Duration = Duration::from_millis(15);
const DRAG_DX: f32 = -60.0;
/// 기록 좌표를 기대 범위와 맞출 때 허용하는 오차
const TOL: f32 = 2.0;
/// 탭 위의 점(논리 좌표). 왼쪽 클릭과 탭 오른쪽 클릭에 쓴다.
const TAB_POINT: (f32, f32) = (60.0, 18.0);
/// 탭이 없는 빈 탭 줄의 점(논리 좌표). 가운데 클릭은 탭 위에서 탭을 닫으므로 여기서 보낸다.
const EMPTY_POINT: (f32, f32) = (700.0, 18.0);

const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MOUSEWHEEL: u32 = 0x020A;
const MK_LBUTTON: usize = 0x0001;
const MK_RBUTTON: usize = 0x0002;
const MK_MBUTTON: usize = 0x0010;
/// 위로 한 칸 휠의 양(WHEEL_DELTA)
const WHEEL_UP: usize = 120;

/// 검사하는 입력 하나
#[derive(Clone, Copy)]
enum Input {
    Left,
    LeftAgain,
    TabRight,
    Middle,
    Double,
    Wheel,
    Drag,
}

impl Input {
    const ALL: [Input; 7] = [
        Input::Left,
        Input::LeftAgain,
        Input::TabRight,
        Input::Middle,
        Input::Double,
        Input::Wheel,
        Input::Drag,
    ];

    /// 결과 줄에 쓰는 입력 이름
    fn name(self) -> &'static str {
        match self {
            Input::Left => "왼쪽 클릭",
            Input::LeftAgain => "같은 픽셀 재클릭",
            Input::TabRight => "탭 오른쪽 클릭",
            Input::Middle => "가운데 클릭",
            Input::Double => "더블클릭",
            Input::Wheel => "휠",
            Input::Drag => "드래그",
        }
    }

    /// 기록 줄에 나와야 하는 <종류> 이름들. 모두 기대 좌표 범위 안에 한 번 이상 나와야 통과다.
    /// 더블클릭(WM_LBUTTONDBLCLK)은 winit이 별도 포인터 이벤트로 옮기지 않으므로 첫 클릭의 left-down·left-up만 본다.
    /// 드래그는 끌며 지나간 move와 누른 자리의 left-down, 놓은 자리의 left-up을 본다.
    fn kinds(self) -> &'static [&'static str] {
        match self {
            Input::Left | Input::LeftAgain | Input::Double => &[KIND_LEFT_DOWN, KIND_LEFT_UP],
            Input::TabRight => &[KIND_RIGHT_DOWN, KIND_RIGHT_UP],
            Input::Middle => &[KIND_MIDDLE_DOWN, KIND_MIDDLE_UP],
            Input::Wheel => &[KIND_WHEEL],
            Input::Drag => &[KIND_MOVE, KIND_LEFT_DOWN, KIND_LEFT_UP],
        }
    }
}

/// 보낸 점들이 차지하는 물리 픽셀 범위. 기록 좌표가 이 범위(오차 포함) 안이면 맞는 것으로 본다.
#[derive(Clone, Copy)]
struct Bounds {
    lo: (f32, f32),
    hi: (f32, f32),
}

impl Bounds {
    fn of(points: &[(i32, i32)]) -> Option<Bounds> {
        let &(x, y) = points.first()?;
        let mut b = Bounds { lo: (x as f32, y as f32), hi: (x as f32, y as f32) };
        for &(x, y) in points {
            b.lo = (b.lo.0.min(x as f32), b.lo.1.min(y as f32));
            b.hi = (b.hi.0.max(x as f32), b.hi.1.max(y as f32));
        }
        Some(b)
    }

    /// 기록 좌표가 물리 픽셀 범위나 논리 좌표 범위 안에 있으면 참이다.
    fn accepts(&self, p: (f32, f32), ppp: f32) -> bool {
        let phys = within(p, self.lo, self.hi);
        let logical = within(p, (self.lo.0 / ppp, self.lo.1 / ppp), (self.hi.0 / ppp, self.hi.1 / ppp));
        phys || logical
    }
}

fn within(p: (f32, f32), lo: (f32, f32), hi: (f32, f32)) -> bool {
    p.0 >= lo.0 - TOL && p.0 <= hi.0 + TOL && p.1 >= lo.1 - TOL && p.1 <= hi.1 + TOL
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

struct Finder {
    pid: u32,
    hwnd: Hwnd,
}

#[allow(non_snake_case)]
#[link(name = "user32")]
extern "system" {
    fn EnumWindows(callback: unsafe extern "system" fn(Hwnd, isize) -> i32, param: isize) -> i32;
    fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
    fn IsWindowVisible(hwnd: Hwnd) -> i32;
    fn GetWindowTextW(hwnd: Hwnd, buf: *mut u16, max: i32) -> i32;
    fn ClientToScreen(hwnd: Hwnd, point: *mut Point) -> i32;
    fn GetDpiForWindow(hwnd: Hwnd) -> u32;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32;
}

/// EnumWindows 콜백. 이 프로세스의 보이는 창 가운데 제목이 APP_TITLE인 것을 찾으면 멈춘다.
unsafe extern "system" fn find_main(hwnd: Hwnd, param: isize) -> i32 {
    let found = &mut *(param as *mut Finder);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != found.pid || IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let mut buf = [0u16; 256];
    let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len > 0 && String::from_utf16_lossy(&buf[..len as usize]) == APP_TITLE {
        found.hwnd = hwnd;
        return 0;
    }
    1
}

/// 자식 프로세스의 메인 창이 뜰 때까지 기다린다. 창이 뜨기 전에 앱이 끝나면 오류다.
fn wait_window(child: &mut Child) -> Result<Hwnd, String> {
    let deadline = Instant::now() + WINDOW_WAIT;
    loop {
        let mut finder = Finder { pid: child.id(), hwnd: std::ptr::null_mut() };
        // SAFETY: find_main은 EnumWindows 호출 동안에만 쓰이고, finder는 그 동안 살아 있다.
        unsafe {
            EnumWindows(find_main, &mut finder as *mut Finder as isize);
        }
        if !finder.hwnd.is_null() {
            return Ok(finder.hwnd);
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("창이 뜨기 전에 앱이 끝났다 ({status})"));
        }
        if Instant::now() >= deadline {
            return Err(format!("{}초 안에 '{APP_TITLE}' 창이 뜨지 않았다", WINDOW_WAIT.as_secs()));
        }
        std::thread::sleep(POLL);
    }
}

/// 마우스 메시지 lParam: 하위 16비트가 x, 상위 16비트가 y다.
fn pack(x: i32, y: i32) -> isize {
    (((y as i16 as u16) as isize) << 16) | ((x as i16 as u16) as isize)
}

/// 메시지를 창에 게시한다. 실패하면 false다.
fn post_raw(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> bool {
    // SAFETY: hwnd는 이 예제가 띄운 앱의 창 핸들이고, PostMessageW는 메시지를 큐에 넣기만 한다.
    unsafe { PostMessageW(hwnd, msg, wparam, lparam) != 0 }
}

/// 클라이언트 좌표(물리 픽셀)를 lParam으로 담아 메시지를 게시한다.
fn post(hwnd: Hwnd, msg: u32, wparam: usize, at: (i32, i32)) -> bool {
    post_raw(hwnd, msg, wparam, pack(at.0, at.1))
}

/// 논리 좌표를 클라이언트 물리 픽셀로 바꾼다.
fn to_phys(p: (f32, f32), ppp: f32) -> (i32, i32) {
    ((p.0 * ppp).round() as i32, (p.1 * ppp).round() as i32)
}

/// 클라이언트 좌표를 화면 좌표로 바꾼다. WM_MOUSEWHEEL의 lParam은 화면 좌표다.
fn to_screen(hwnd: Hwnd, at: (i32, i32)) -> (i32, i32) {
    let mut point = Point { x: at.0, y: at.1 };
    // SAFETY: point는 ClientToScreen 호출 동안 살아 있는 Point 하나다.
    unsafe {
        ClientToScreen(hwnd, &mut point);
    }
    (point.x, point.y)
}

/// 같은 자리에서 이동, 누름, 뗌을 이어 보낸다(deskcrew가 쓰는 순서와 같다).
/// 실제 커서가 창 밖에 있으면 winit이 같은 좌표의 이동을 거르고 WM_MOUSELEAVE로 포인터 위치를 지우므로,
/// 한 픽셀 옆에서 돌아오는 이동으로 포인터 위치를 세운 뒤 누름·뗌을 한 묶음으로 보낸다.
fn press(hwnd: Hwnd, at: (i32, i32), down: u32, up: u32, button: usize) -> bool {
    let mut ok = post(hwnd, WM_MOUSEMOVE, 0, (at.0 + 1, at.1));
    ok &= post(hwnd, WM_MOUSEMOVE, 0, at);
    ok &= post(hwnd, down, button, at);
    ok &= post(hwnd, up, 0, at);
    ok
}

/// 더블클릭 순서: 누름, 뗌, 더블클릭 메시지, 뗌.
fn double_click(hwnd: Hwnd, at: (i32, i32)) -> bool {
    let mut ok = post(hwnd, WM_MOUSEMOVE, 0, (at.0 + 1, at.1));
    ok &= post(hwnd, WM_MOUSEMOVE, 0, at);
    ok &= post(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, at);
    ok &= post(hwnd, WM_LBUTTONUP, 0, at);
    std::thread::sleep(HOLD);
    ok &= post(hwnd, WM_LBUTTONDBLCLK, MK_LBUTTON, at);
    std::thread::sleep(HOLD);
    ok &= post(hwnd, WM_LBUTTONUP, 0, at);
    ok
}

/// 빈 탭 줄에서 왼쪽 버튼을 누른 채 DRAG_DX만큼 가로로 끌고 놓는다. 보낸 점들을 돌려준다.
fn drag(hwnd: Hwnd, ppp: f32) -> (bool, Vec<(i32, i32)>) {
    let start = to_phys(EMPTY_POINT, ppp);
    // 한 픽셀 옆에서 돌아오는 이동으로 포인터 위치를 먼저 세운 뒤 누른다.
    let jiggle = (start.0 + 1, start.1);
    let mut points = vec![jiggle, start];
    let mut ok = post(hwnd, WM_MOUSEMOVE, 0, jiggle);
    ok &= post(hwnd, WM_MOUSEMOVE, 0, start);
    ok &= post(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, start);
    let mut end = start;
    for step in 1..=DRAG_STEPS {
        let dx = DRAG_DX * step as f32 / DRAG_STEPS as f32;
        end = to_phys((EMPTY_POINT.0 + dx, EMPTY_POINT.1), ppp);
        ok &= post(hwnd, WM_MOUSEMOVE, MK_LBUTTON, end);
        points.push(end);
        // 마지막 이동 뒤에는 쉬지 않고 바로 놓아, 창 밖 커서 때문에 생기는 WM_MOUSELEAVE보다 먼저 뗌이 처리되게 한다.
        if step < DRAG_STEPS {
            std::thread::sleep(DRAG_STEP_WAIT);
        }
    }
    ok &= post(hwnd, WM_LBUTTONUP, 0, end);
    (ok, points)
}

/// 입력 하나를 메인 창에 보낸다. 보낸 점들의 범위를 돌려주고, 게시에 실패하면 None이다.
fn send(input: Input, hwnd: Hwnd, ppp: f32) -> Option<Bounds> {
    let tab = to_phys(TAB_POINT, ppp);
    let empty = to_phys(EMPTY_POINT, ppp);
    let (ok, points) = match input {
        Input::Left | Input::LeftAgain => {
            (press(hwnd, tab, WM_LBUTTONDOWN, WM_LBUTTONUP, MK_LBUTTON), vec![tab])
        }
        Input::TabRight => (press(hwnd, tab, WM_RBUTTONDOWN, WM_RBUTTONUP, MK_RBUTTON), vec![tab]),
        Input::Middle => (press(hwnd, empty, WM_MBUTTONDOWN, WM_MBUTTONUP, MK_MBUTTON), vec![empty]),
        Input::Double => (double_click(hwnd, empty), vec![empty]),
        Input::Wheel => {
            // 같은 좌표의 이동 메시지는 winit이 버려서 앱의 포인터 위치가 비므로, 한 픽셀 옮겼다가 되돌아온다.
            let mut ok = post(hwnd, WM_MOUSEMOVE, 0, (empty.0 + 1, empty.1));
            ok &= post(hwnd, WM_MOUSEMOVE, 0, empty);
            let screen = to_screen(hwnd, empty);
            // wParam 상위 16비트가 휠 양이고, lParam은 화면 좌표다.
            ok &= post_raw(hwnd, WM_MOUSEWHEEL, WHEEL_UP << 16, pack(screen.0, screen.1));
            (ok, vec![empty])
        }
        Input::Drag => drag(hwnd, ppp),
    };
    if ok {
        Bounds::of(&points)
    } else {
        None
    }
}

/// "입력: <종류> x,y" 줄에서 종류와 좌표를 꺼낸다. 형식이 다르면 None이다. 타임스탬프 머리는 무시한다.
fn parse_trace(line: &str) -> Option<(&str, (f32, f32))> {
    let rest = &line[line.find(TRACE_HEAD)? + TRACE_HEAD.len()..];
    let mut parts = rest.split_whitespace();
    let kind = parts.next()?;
    let (x, y) = parts.next()?.split_once(',')?;
    Some((kind, (x.parse().ok()?, y.parse().ok()?)))
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// 기록 파일에서 `from` 바이트 이후의 글을 읽는다. 파일이 줄었으면(회전) 처음부터 읽는다.
fn read_after(path: &Path, from: u64) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = if len < from { 0 } else { from };
    let mut buf = Vec::new();
    if file.seek(SeekFrom::Start(start)).is_err() || file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// 입력 뒤에 기대한 종류의 기록 줄이 모두 범위 안 좌표로 생겼는지 기다린다.
fn wait_trace(log: &Path, from: u64, kinds: &[&str], bounds: &Bounds, ppp: f32) -> bool {
    let deadline = Instant::now() + TRACE_WAIT;
    loop {
        let text = read_after(log, from);
        let all = kinds.iter().all(|kind| {
            text.lines().any(|line| {
                matches!(parse_trace(line), Some((k, p)) if k == *kind && bounds.accepts(p, ppp))
            })
        });
        if all {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL);
    }
}

/// 탭 우클릭 뒤 '오버레이: 열림 탭 메뉴' 줄이 생기고, 정해진 시간 안에 닫힘 줄이 나오지 않는지 본다.
fn menu_stays_open(log: &Path, from: u64) -> bool {
    let deadline = Instant::now() + TRACE_WAIT;
    let opened = loop {
        if read_after(log, from).lines().any(|line| line.contains(OVERLAY_TAB_MENU_OPEN)) {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(POLL);
    };
    if !opened {
        return false;
    }
    std::thread::sleep(MENU_STAY);
    !read_after(log, from).lines().any(|line| line.contains(OVERLAY_TAB_MENU_CLOSE_HEAD))
}

/// 창이 뜬 뒤 입력을 차례로 보내고 기록을 확인한다. 실패한 입력 이름 목록을 돌려준다.
fn check(child: &mut Child, log: &Path) -> Result<Vec<&'static str>, String> {
    let hwnd = wait_window(child)?;
    std::thread::sleep(SETTLE);
    // SAFETY: hwnd는 방금 찾은 창 핸들이다. GetDpiForWindow는 값만 돌려준다.
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    let ppp = if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 };
    println!("창 찾음 · 배율 {ppp:.2} · 기록 {}", log.display());
    let total = Input::ALL.len();
    let mut failed = Vec::new();
    for (i, input) in Input::ALL.into_iter().enumerate() {
        let from = file_len(log);
        let ok = match send(input, hwnd, ppp) {
            Some(bounds) => {
                let traced = wait_trace(log, from, input.kinds(), &bounds, ppp);
                // 탭 우클릭은 입력이 도착했는지뿐 아니라 메뉴가 열린 채 남아 있는지도 본다.
                traced && (!matches!(input, Input::TabRight) || menu_stays_open(log, from))
            }
            None => false,
        };
        println!("[{}/{total}] {}: {}", i + 1, input.name(), if ok { "OK" } else { "FAIL" });
        if !ok {
            failed.push(input.name());
        }
        std::thread::sleep(GAP);
    }
    if !failed.is_empty() && !read_after(log, 0).contains(TRACE_HEAD) {
        println!("입력 기록 줄이 하나도 없다. 이 빌드에 SNI_INPUT_TRACE 기록이 없을 수 있다.");
    }
    Ok(failed)
}

/// 앱과 웹뷰 자식 프로세스까지 끈다(verify.ps1의 Stop-Tree와 같은 방법).
fn stop_tree(child: &mut Child) {
    let _ = Command::new("taskkill")
        .args(["/PID", &child.id().to_string(), "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.wait();
}

/// 인자가 없을 때 쓰는 exe 경로. <target>/debug/examples/input_check.exe에서 target까지 올라가 release를 붙인다.
fn default_exe() -> Result<PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let target = me.ancestors().nth(3).ok_or("target 경로를 찾지 못했다")?;
    Ok(target.join("release").join(EXE_NAME))
}

fn run() -> Result<bool, String> {
    let exe = match std::env::args().nth(1) {
        Some(path) => PathBuf::from(path),
        None => default_exe()?,
    };
    if !exe.is_file() {
        return Err(format!("exe 없음: {}", exe.display()));
    }
    let base = std::env::temp_dir().join(format!("sni-input-check-{}", std::process::id()));
    let appdata = base.join("appdata");
    let webview = base.join("webview2");
    let work = base.join("work");
    for dir in [&appdata, &webview, &work] {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    // 앱은 %APPDATA%\SNI Browser\logs\sni-browser.log에 기록한다
    let log = appdata.join("SNI Browser").join("logs").join("sni-browser.log");
    let mut child = Command::new(&exe)
        .current_dir(&work)
        .env("APPDATA", &appdata)
        .env("WEBVIEW2_USER_DATA_FOLDER", &webview)
        .env("SNI_INPUT_TRACE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("exe 실행 실패: {e}"))?;
    let outcome = check(&mut child, &log);
    stop_tree(&mut child);
    let failed = outcome?;
    if failed.is_empty() {
        println!("INPUT_CHECK_OK 입력 {} 건 모두 기록됨", Input::ALL.len());
        let _ = fs::remove_dir_all(&base);
        Ok(true)
    } else {
        println!("INPUT_CHECK_FAIL 실패 {} 건: {}", failed.len(), failed.join(", "));
        println!("로그 폴더: {}", base.display());
        Ok(false)
    }
}

fn main() {
    match run() {
        Ok(true) => std::process::exit(0),
        Ok(false) => std::process::exit(1),
        Err(e) => {
            println!("INPUT_CHECK_FAIL {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_trace_reads_kind_and_point_after_timestamp() {
        let line = "2026-12-19 21:06:01.123 입력: right-down 60,18";
        assert_eq!(parse_trace(line), Some(("right-down", (60.0, 18.0))));
    }

    #[test]
    fn parse_trace_rejects_other_lines() {
        assert_eq!(parse_trace("설정 불러옴: 창 1120×760"), None);
        assert_eq!(parse_trace("입력: wheel abc"), None);
        // 오버레이 줄은 입력 줄로 읽지 않는다(머리말이 다르다).
        assert_eq!(parse_trace("오버레이: 열림 탭 메뉴"), None);
    }

    #[test]
    fn tab_right_click_expects_right_button_and_kinds_cover_every_input() {
        assert_eq!(Input::TabRight.kinds(), &["right-down", "right-up"]);
        // 모든 입력이 기대하는 종류는 앱이 남기는 여덟 종류 안에 있다.
        let known = ["left-down", "left-up", "right-down", "right-up", "middle-down", "middle-up", "wheel", "move"];
        for input in Input::ALL {
            assert!(!input.kinds().is_empty());
            for kind in input.kinds() {
                assert!(known.contains(kind), "알 수 없는 종류: {kind}");
            }
        }
    }

    #[test]
    fn bounds_accept_physical_or_logical_points() {
        // ppp=1.5이면 물리 (90,27)은 논리 (60,18)과 같다
        let b = Bounds::of(&[(90, 27)]).unwrap();
        assert!(b.accepts((90.0, 27.0), 1.5));
        assert!(b.accepts((60.0, 18.0), 1.5));
        assert!(!b.accepts((200.0, 200.0), 1.5));
    }

    #[test]
    fn pack_puts_x_low_and_y_high() {
        assert_eq!(pack(300, 70), (70 << 16) | 300);
    }
}
