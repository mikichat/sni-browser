# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 프로젝트 개요

Windows용 Rust 데스크톱 브라우저다. 본문은 WebView2 자식 웹뷰(wry 0.58)가 그리고, 웹뷰는 앱 안의 로컬 HTTP 프록시(127.0.0.1, `src/proxy.rs`)만 쓴다. 프록시는 CONNECT 요청의 첫 TLS 레코드(ClientHello)를 SNI 근처에서 나눠 보내고, 이름은 DoH(1.1.1.1 → 1.0.0.1 → 8.8.8.8 순서 대체)로 해석한다. UI는 eframe 0.29 (glow) + egui 0.29, TLS는 rustls 0.23 (ring, webpki-roots)을 쓴다.

원본 `UnicornHTTPS-core.dll`의 동작에 대한 기준은 `MECHANICS.md`다. 원본에서 확인한 내용과 추정한 내용의 구분도 거기 있다. `mechanics.json`은 값 목록이고 코드는 읽지 않는다.

이 앱은 git 저장소 안에 있다. 저장소 루트는 상위 폴더이고, Rust 앱은 `app/`에 있다.

## 명령어

모든 명령은 `app/`에서 실행한다. 아래 `scripts/`와 `installer/` 명령만 루트에서 실행한다.

- 빌드: `cargo build` (산출물 `target/debug/unicorn-https-browser.exe`). 경고는 0건이다.
- 릴리스 빌드: `cargo build --release` (LTO thin, 심볼 제거). 산출물 `target/release/unicorn-https-browser.exe`.
- 배포 zip: 루트에서 `powershell -ExecutionPolicy Bypass -File scripts/package.ps1`. 릴리스 빌드 뒤 `dist/sni-browser-<버전>-win-x64.zip`을 만든다. 버전은 `Cargo.toml`에서 읽는다.
- 설치 프로그램: 루트에서 `powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1`. Inno Setup 6이 필요하고, 스크립트는 `installer/sni-browser.iss`로 `dist/sni-browser-<버전>-setup.exe`를 만든다.
- 실행(GUI): `cargo run`. WebView2 런타임이 필요하다. 시작 주소는 `cargo run -- <http(s) 주소>`로 준다. 첫 번째 위치 인자가 `http://`나 `https://`로 시작해야 쓰고, 없으면 `https://www.youtube.com/`을 연다.
- 스크린샷 모드: `cargo run -- --screenshot <저장경로.png>`. 120프레임 뒤 캡처하고 종료한다. `<저장경로.png>.log`에 로그를 쓴다.
- 자가 테스트(창 없음, 실제 네트워크): `cargo run -- --selftest <호스트 또는 URL>`. 진단용 `fetch` 경로로 한 번 불러오고 결과를 출력한다. 현재 폴더에 `selftest.log`를 쓴다.
- 프록시만 실행: `cargo run -- --proxy-only <포트>`. 창 없이 프록시를 띄우고 로그를 표준 출력에 쓴다. 끝나지 않으므로 확인 뒤 종료한다. 확인은 `curl -x http://127.0.0.1:<포트> https://www.youtube.com/`로 하며 200을 받아야 한다.
- 재생 판정: `cargo run --example play_check -- <url>... [--proxy] [--no-split] [--no-doh] [--compare] [--seek] [--play-secs N] [--timeout-secs N] [--urls-file 파일] [--handshake-only]`.
  - 옵션: `--proxy`는 앱 프록시를 거친다. `--no-split`과 `--no-doh`는 `--proxy`와 함께 쓴다. `--compare`는 분할 켬, 분할 끔, 프록시 없음을 차례로 돌리고 표를 낸다(`--proxy` 무시). `--seek`는 재생 확인 뒤 길이의 절반으로 옮겨 `SEEK_OK`/`SEEK_FAIL`을 본다. `--play-secs`는 재생 판정 기준 초(기본 5)다.
  - `--handshake-only`: 웹뷰를 띄우지 않고 TLS 핸드셰이크 성공 여부와 HTTP 상태 코드만 본다. 페이지 내용은 열지 않는다. 차단 확인처럼 재생이 필요 없는 점검에 쓴다.
  - `--click`: 재생 버튼을 눌러 재생을 시작한 뒤 판정한다. 버튼이 iframe 안에 있어도 누른다.
  - `--popup-policy <정책>`: 웹뷰 팝업 정책을 `fake_open`, `block`, `same_view` 중 하나로 정한다. 생략하면 `fake_open`이다.
  - iframe 판정: `video`가 iframe 안에 있으면 그 프레임의 `currentTime`과 `paused`로 판정한다. 최상위 프레임만 보지 않는다.
- 팝업 판정: `cargo run --example popup_check`. 로컬 HTML 페이지로 확인하며, 통과하면 `POPUP_CHECK_OK`를 낸다. 실패하면 `POPUP_CHECK_FAIL: <실패 항목>`을 낸다. 정책마다 시나리오를 돌린다(`block`, `same_view`는 기존 검사, `fake_open`은 창 객체 반환·최상위 주소 유지·차단 목록 기록). 외부 사이트를 쓰지 않는다.
- 전략 실험: `cargo run --example dpi_probe -- <인자>`. 인자 형식은 `examples/dpi_probe.rs` 머리 주석을 본다.
- 회귀 검증: 루트에서 `powershell -ExecutionPolicy Bypass -File scripts/verify.ps1 [-Quick] [-BlockedHost <호스트>]`. `-BlockedHost`를 주면 그 호스트의 TLS 핸드셰이크와 HTTP 상태 코드를 추가로 확인한다.
  - 출력: 주소와 모드마다 `[요약] ... | PLAY_OK 또는 PLAY_FAIL | ...` 줄을 낸다. 마지막 줄은 `RESULT_JSON`이다. 모든 실행이 통과하면 종료 코드 0이다.
- 테스트: `cargo test`는 102개를 통과하고 4개를 무시한다. 무시되는 4개는 실제 네트워크가 필요하며 `cargo test -- --ignored`로 실행한다(2026-12-18에 4개 모두 통과).

## 코드 구조

- `src/main.rs`: CLI 인자와 egui `App`. 상단 툴바(◀ ▶ ⟳ ■, 주소창, "이동", "SNI 쪼개기", "암호화 DNS (DoH)", "TLS 레코드 분할", "팝업 차단" 체크박스와 "차단된 팝업 N" 버튼), 본문 영역의 `BrowserView`, 하단 "패킷 처리 기록"(최근 400줄, "지우기"·"접기"·"펼치기")이 있다. 영상 상태 줄(재생 시작·재생 중·일시정지)도 이 기록에 남긴다. 단축키는 `egui_shortcut`(egui에 포커스가 있을 때)과 웹뷰의 `UiEvent::Shortcut`(웹뷰에 포커스가 있을 때)이 같은 `apply_shortcut`으로 처리한다. 전체 화면이면 툴바와 기록 패널을 숨긴다. 시작할 때 `proxy::start(0, ...)`로 프록시를 띄우고 그 포트를 웹뷰 인자로 넘긴다. 텍스트 경로 `fetch()`는 `--selftest`에서만 쓴다.
- `src/webview.rs`: `BrowserView`. wry 자식 웹뷰를 eframe 창 안에 붙이고 탐색, 이벤트, 다운로드를 감싼다. `stop`, `focus`, `focus_parent`, `url`을 쓴다. 초기화 스크립트(`init_script`)는 Ctrl+L, F6, Alt+←/→, F5, Ctrl+R, Esc를 잡아 IPC로 보내고(Esc 외에는 페이지 동작을 막는다), 포커스·마우스 누름·`fullscreenchange`를 알린다. SPA 주소 변경과 제목 변화도 IPC로 보낸다. 새 창 요청(window.open, target=_blank)은 `PopupPolicy`가 정한다. `FakeOpen`(기본)은 실제 창 없이 열린 것처럼 보이는 창 객체를 돌려주고 주소를 차단 목록에 남긴다. `Block`은 새 창을 만들지 않고 `null`을 돌려주며 주소를 차단 목록에 남기고, `SameView`는 같은 웹뷰에서 연다. `set_popup_policy`로 바꾸고 새로고침 뒤 적용된다. `poll_blocked_popups`가 차단 목록을 가져온다. `poll_video_status`는 모든 프레임의 `VideoStatus`(프레임 주소, `current_time`, `paused`)를 가져온다. 정책은 설정 키 `popup_policy`로 정하며, 키가 없으면 예전 `popup_block`을 읽는다(`true`는 `Block`, `false`는 `SameView`). 웹뷰 인자는 `browser_args`가 만든다(`--disable-quic`, `--autoplay-policy=no-user-gesture-required`, `--proxy-server`). 사용자 데이터 폴더는 `%LOCALAPPDATA%\UnicornHttpsBrowser\WebView2`다. `examples/webview_demo.rs`와 `play_check.rs`가 `#[path]`로 직접 불러 쓴다.
- `src/proxy.rs`: 127.0.0.1의 HTTP 프록시다. `block_ads`(기본 끔)가 켜져 있으면 광고 도메인 요청에 `403 Forbidden`을 보낸다. 차단 목록은 내장 목록과 `%APPDATA%\SNI Browser\blocklist.txt`를 합친다. CONNECT는 업스트림에 먼저 연결하고 200을 보낸 뒤, 클라이언트의 첫 TLS 레코드를 `split_plan` 구간대로 나눠 쓰고 양방향으로 중계한다. 평문 `http://` 요청은 origin-form으로 바꿔 전달하며 나누지 않는다. 다중 IP는 주소마다 5초 제한으로 순서대로 시도한다. 첫 레코드는 200 뒤 30초 안에 받아야 한다.
- `src/dns.rs`: `resolve_all`은 IPv4 리터럴 → DoH(`tls::doh_query`) → 시스템 DNS 순서다. `resolve_all_cached`는 (소문자 호스트, DoH 여부)를 키로 캐시한다. 성공은 DoH 응답의 최소 A 레코드 TTL을 30초~5분으로 잘라 저장하고(TTL을 모르면 5분), 실패는 30초 부정 캐시한다. 같은 키의 동시 질의는 한 번만 보내고 결과를 나눈다. 캐시는 프록시만 쓰고, `--selftest`의 `fetch`는 캐시 없는 `resolve`를 쓴다.
- `src/tls.rs`: `split_plan`(조각 구간을 계산하는 순수 함수), `send_first_flight`(ClientHello를 조각으로 쓰고 조각 사이 2ms를 쉰다), `connect_tls`, `http_over_tls`, `doh_query`(`DOH_SERVERS` 순서로 시도한다). DoH 연결은 쉬는 연결을 풀 전체에 최대 4개(`DOH_POOL_MAX`)까지 두고, keep-alive 응답이면 같은 서버 IP로 가는 다음 질의에 재사용한다. 재사용 연결이 실패하면 새 연결로 한 번 다시 한다. `dechunk`는 진단 경로(`fetch`)와 테스트에서 쓴다.
- `src/hello.rs`: `find_sni()`가 ClientHello에서 SNI 호스트명의 오프셋과 길이를 찾는다. 찾지 못하면 분할하지 않는다.
- `src/doh.rs`: DNS 질의 생성(`build_query`)과 A 레코드 파싱(`parse_answers`)을 맡는다.
- `src/html.rs`: 진단용 제목과 본문 추출, charset 판별(`charset_from`, encoding_rs)을 맡는다. 웹뷰 경로에서는 쓰지 않는다.
- `build.rs`: Windows 타깃일 때만 exe에 `assets/app.ico`와 버전 정보(ProductName, FileDescription "SNI Browser")를 넣는다.
- `assets/`: `app.ico`(exe 아이콘)와 아이콘 생성 스크립트 `make_icon.py`.
- `examples/play_check.rs`: 유튜브 재생 판정 하네스다(`PLAY_OK`, `SEEK_OK`, `--compare` 표). 창 이벤트 루프는 프로세스당 한 번만 만들 수 있어서 URL과 모드마다 자식 프로세스를 띄운다.
- `examples/popup_check.rs`: 팝업 정책 판정 하네스다(`POPUP_CHECK_OK`). 로컬 HTML로 확인한다.
- `examples/webview_demo.rs`: 웹뷰 래퍼를 단독으로 띄우는 데모다.
- `examples/dpi_probe.rs`: 분할 전략을 바꿔 가며 차단 여부를 보는 실험 도구다. 제품 코드가 아니다.

## 워커 격리 규칙

같은 PC에서 여러 워커가 빌드하고 실행할 때 다음을 지킨다.

- `CARGO_TARGET_DIR`를 워커마다 따로 둔다(`%TEMP%\sni-targets\<이름>`). 공유하면 워크트리마다 `unicorn-https-browser.exe`를 덮어써서 실행 검증이 섞인다. target 폴더는 그 워커 전용이므로 `cargo clean`을 하지 않는다.
- GUI를 띄울 때 `WEBVIEW2_USER_DATA_FOLDER`를 워커마다 다른 폴더로 지정한다(`%TEMP%\sni-wv2-<이름>`). 같은 사용자 데이터 폴더를 여러 프로세스가 쓰면 WebView2 시작에 실패한다. 환경 변수로 지정한 폴더에 `EBWebView`가 생기는 것을 확인했다.
- 실행 파일은 `app/`이 아닌 임시 폴더를 현재 디렉터리로 해서 실행한다. `selftest.log`와 스크린샷 로그가 그 폴더에 생기기 때문이다.
- GUI 검증이 끝나면 자기 프로세스를 반드시 종료한다.
- 사용자가 쓰는 다른 창에는 키 입력을 보내지 않는다. 키 조작은 워커가 띄운 창에만 한다.

## 제약

프로젝트 조사 브리프(`investigation.cany/`)에서 온 제약이다. 이 폴더는 `.gitignore`로 제외되어 워크트리에 없다.

- 커널 드라이버나 WinDivert 설치 없이 동작해야 한다.
- 결과물은 `app/` 안에만 쓴다. 배포 산출물(`dist/`)은 루트에 생기며 `.gitignore`에 있다.
- 디컴파일한 코드나 원본 브랜드를 복사하지 않는다.

## 알려진 한계와 주의점

- 사실상 Windows 전용이다. 폰트 경로 `C:\Windows\Fonts\malgun.ttf`가 하드코딩되어 있다. 파일이 없으면 `install_fonts`가 조용히 넘어가서 기본 글꼴로 나오고 한글이 깨질 수 있다.
- 창은 일반 실행에서 보통 창이다. `with_active(false)`와 `AlwaysOnBottom`은 `--screenshot` 모드에서만 켠다(`main.rs`). 스크린샷이 다른 창에 가려지지 않게 하려는 설정이다.
- 분할 크기(첫 조각 1바이트, 나머지 64바이트 조각, 2ms 간격)는 원본에서 확인한 값이 아니라 이 프로젝트가 정한 값이다(`tls.rs`와 `proxy.rs`의 주석, `MECHANICS.md`의 estimated 항목).
- 분할은 연결마다 한 번만 시도한다. 재시도 카운터나 순환 규칙은 구현하지 않았다.
- 체크박스 값은 `ProxyConfig`의 원자값으로 프록시와 공유한다. 바꾸면 이후 새로 여는 연결부터 적용된다.
- 팝업 정책 값은 프록시와 무관하며 `ProxyConfig`를 거치지 않는다. `set_popup_policy`로 웹뷰에 전달하고, 바꾸면 새로고침 후 적용된다.
- 팝업 정책은 새 창 요청만 다룬다. 같은 화면의 페이지 이동(스크립트 주소 변경, 리다이렉트)은 막지 않는다. `FakeOpen`과 `Block`은 새 창을 만들지 않으므로 팝업 안의 동작은 볼 수 없고, 창 객체에 기대는 스크립트에만 효과가 있다.
- `block_ads`는 `ProxyConfig`의 원자값이다. 바꾸면 이후 새로 여는 연결부터 적용된다.
- IPv6 이름 해석은 없다. AAAA 질의를 하지 않는다. IPv6 리터럴 CONNECT 대상은 연결할 수 있다.
- QUIC은 `--disable-quic`으로 끈다.
- Esc는 로드를 멈추지 않는다. 주소창 입력을 취소하고 페이지로 포커스를 준다. 로드를 멈추는 것은 ■ 버튼(`window.stop()`)이다.
- 전체 화면은 페이지가 켠 `fullscreenchange`를 따른다. 앱이 f 키를 직접 받지는 않는다.
- 재생 시작 시간은 실행마다 크게 달랐다(같은 짧은 영상이 1.24초, 2.16초였고, 분할 끔 실행은 1.14초와 10.76초였다). 한 번의 측정으로 분할 효과를 말하지 않는다.
- `--selftest`, `fetch`, `html.rs`는 진단용이다. 리다이렉트는 최대 5회까지 따라가고, 압축을 요청하지 않으며, HTTPS 응답은 8MiB에서 읽기를 멈춘다.
- `probe_*.rs`는 `app/` 바로 아래에 있는 조사용 파일이다. `Cargo.toml`에 `[[bin]]`이 없고 `src/bin`도 없으므로 빌드되지 않는다.
- `app/target/`은 빌드 산출물이라 파일이 수천 개다. 검색할 때 제외한다.
- `app/shots/now.png`는 텍스트 브라우저 시절 화면이다. 새 스크린샷으로 바꾸기 전까지 현재 UI로 보지 않는다.
- 재생 실측 중 `오류 · 첫 TLS 레코드 읽기 실패 ... os error 10053` 줄이 보였다. 클라이언트가 첫 레코드 전에 연결을 끊은 경우이며, 원인을 더 따지지 않았다.
