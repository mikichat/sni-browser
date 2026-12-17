# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 프로젝트 개요

Windows용 Rust 데스크톱 브라우저다. 본문은 WebView2 자식 웹뷰(wry 0.58)가 그리고, 웹뷰는 앱 안의 로컬 HTTP 프록시(127.0.0.1, `src/proxy.rs`)만 쓴다. 프록시는 CONNECT 요청의 첫 TLS 레코드(ClientHello)를 SNI 근처에서 나눠 보내고, 이름은 DoH(1.1.1.1 → 1.0.0.1 → 8.8.8.8 순서 대체)로 해석한다. UI는 eframe 0.29 (glow) + egui 0.29, TLS는 rustls 0.23 (ring, webpki-roots)을 쓴다.

원본 `UnicornHTTPS-core.dll`의 동작에 대한 기준은 `MECHANICS.md`다. 원본에서 확인한 내용과 추정한 내용의 구분도 거기 있다. `mechanics.json`은 값 목록이고 코드는 읽지 않는다.

이 앱은 git 저장소 안에 있다. 저장소 루트는 상위 폴더이고, Rust 앱은 `app/`에 있다.

## 명령어

모든 명령은 `app/`에서 실행한다.

- 빌드: `cargo build` (산출물 `target/debug/unicorn-https-browser.exe`). 경고 1건이 나온다. `webview.rs`의 `stop`, `focus`, `url`, `set_visible`이 아직 쓰이지 않는다.
- 실행(GUI): `cargo run`. WebView2 런타임이 필요하다.
- 스크린샷 모드: `cargo run -- --screenshot <저장경로.png>`. 120프레임 뒤 캡처하고 종료한다. `<저장경로.png>.log`에 로그를 쓴다.
- 자가 테스트(창 없음, 실제 네트워크): `cargo run -- --selftest <호스트 또는 URL>`. 진단용 `fetch` 경로로 한 번 불러오고 결과를 출력한다. 현재 폴더에 `selftest.log`를 쓴다.
- 프록시만 실행: `cargo run -- --proxy-only <포트>`. 창 없이 프록시를 띄우고 로그를 표준 출력에 쓴다. 끝나지 않으므로 확인 뒤 종료한다. 확인은 `curl -x http://127.0.0.1:<포트> https://www.youtube.com/`로 하며 200을 받아야 한다.
- 재생 판정: `cargo run --example play_check -- <url> --proxy [--timeout-secs N] [--no-split] [--no-doh]`. 마지막 줄이 `PLAY_OK t=<값>`이고 종료 코드가 0이면 통과다.
- 테스트: `cargo test`는 68개를 통과하고 2개를 무시한다. 무시되는 두 테스트는 실제 네트워크가 필요하며 `cargo test -- --ignored`로 실행한다.

## 코드 구조

- `src/main.rs`: CLI 인자와 egui `App`. 상단 툴바(◀ ▶ ⟳ ■, 주소창, "이동", "SNI 쪼개기"와 "암호화 DNS (DoH)" 체크박스), 본문 영역의 `BrowserView`, 하단 "패킷 처리 기록"(최근 400줄)이 있다. 시작할 때 `proxy::start(0, ...)`로 프록시를 띄우고 그 포트를 웹뷰 인자로 넘긴다. 텍스트 경로 `fetch()`는 `--selftest`에서만 쓴다.
- `src/proxy.rs` (새 모듈): 127.0.0.1의 HTTP 프록시다. CONNECT는 업스트림에 먼저 연결하고 200을 보낸 뒤, 클라이언트의 첫 TLS 레코드를 `split_plan` 구간대로 나눠 쓰고 양방향으로 중계한다. 평문 `http://` 요청은 origin-form으로 바꿔 전달하며 나누지 않는다. 다중 IP는 주소마다 5초 제한으로 순서대로 시도한다. 첫 레코드는 200 뒤 30초 안에 받아야 한다.
- `src/dns.rs` (새 모듈): `resolve_all`은 IPv4 리터럴 → DoH(`tls::doh_query`) → 시스템 DNS 순서다. `resolve_all_cached`는 (소문자 호스트, DoH 여부)를 키로 5분 캐시한다. 캐시는 프록시만 쓰고, `--selftest`의 `fetch`는 캐시 없는 `resolve`를 쓴다.
- `src/webview.rs` (새 모듈): `BrowserView`. wry 자식 웹뷰를 eframe 창 안에 붙이고 탐색, 이벤트, 다운로드를 감싼다. 웹뷰 인자는 `browser_args`가 만든다(`--disable-quic`, `--autoplay-policy=no-user-gesture-required`, `--proxy-server`). 사용자 데이터 폴더는 `%LOCALAPPDATA%\UnicornHttpsBrowser\WebView2`다. `examples/webview_demo.rs`와 `play_check.rs`가 `#[path]`로 직접 불러 쓴다.
- `src/tls.rs`: `split_plan`(조각 구간을 계산하는 순수 함수), `send_first_flight`(ClientHello를 조각으로 쓰고 조각 사이 2ms를 쉰다), `connect_tls`, `http_over_tls`, `doh_query`(`DOH_SERVERS` 순서로 시도, 질의마다 새 연결), `dechunk`(pub이지만 지금은 테스트에서만 쓴다).
- `src/hello.rs`: `find_sni()`가 ClientHello에서 SNI 호스트명의 오프셋과 길이를 찾는다. 찾지 못하면 분할하지 않는다.
- `src/doh.rs`: DNS 질의 생성(`build_query`)과 A 레코드 파싱(`parse_answers`)을 맡는다.
- `src/html.rs`: 진단용 제목과 본문 추출, charset 판별(`charset_from`, encoding_rs)을 맡는다. 웹뷰 경로에서는 쓰지 않는다.
- `examples/play_check.rs`: 유튜브 재생 자동 판정 하네스다(PLAY_OK / PLAY_FAIL).
- `examples/webview_demo.rs`: 웹뷰 래퍼를 단독으로 띄우는 데모다.

## 워커 격리 규칙

같은 PC에서 여러 워커가 빌드하고 실행할 때 다음을 지킨다.

- `CARGO_TARGET_DIR`를 워커마다 따로 둔다(`%TEMP%\sni-targets\<이름>`). 공유하면 워크트리마다 `unicorn-https-browser.exe`를 덮어써서 실행 검증이 섞인다.
- GUI를 띄울 때 `WEBVIEW2_USER_DATA_FOLDER`를 워커마다 다른 폴더로 지정한다(`%TEMP%\sni-wv2-<이름>`). 같은 사용자 데이터 폴더를 여러 프로세스가 쓰면 WebView2 시작에 실패한다. 환경 변수로 지정한 폴더에 `EBWebView`가 생기는 것을 확인했다.
- 실행 파일은 `app/`이 아닌 임시 폴더를 현재 디렉터리로 해서 실행한다. `selftest.log`와 스크린샷 로그가 그 폴더에 생기기 때문이다.
- GUI 검증이 끝나면 자기 프로세스를 반드시 종료한다.

## 제약

프로젝트 조사 브리프(`investigation.cany/`)에서 온 제약이다. 이 폴더는 `.gitignore`로 제외되어 워크트리에 없다.

- 커널 드라이버나 WinDivert 설치 없이 동작해야 한다.
- 결과물은 `app/` 안에만 쓴다.
- 디컴파일한 코드나 원본 브랜드를 복사하지 않는다.

## 알려진 한계와 주의점

- 사실상 Windows 전용이다. 폰트 경로 `C:\Windows\Fonts\malgun.ttf`가 하드코딩되어 있다. 파일이 없으면 `install_fonts`가 조용히 넘어가서 기본 글꼴로 나오고 한글이 깨질 수 있다.
- 창은 일반 실행에서 보통 창이다. `with_active(false)`와 `AlwaysOnBottom`은 `--screenshot` 모드에서만 켠다(`main.rs`). 스크린샷이 다른 창에 가려지지 않게 하려는 설정이다.
- 분할 크기(첫 조각 1바이트, 나머지 64바이트 조각, 2ms 간격)는 원본에서 확인한 값이 아니라 이 프로젝트가 정한 값이다(`tls.rs`와 `proxy.rs`의 주석, `MECHANICS.md`의 estimated 항목).
- 분할은 연결마다 한 번만 시도한다. 재시도 카운터나 순환 규칙은 구현하지 않았다.
- 체크박스 값은 `ProxyConfig`의 원자값으로 프록시와 공유한다. 바꾸면 이후 새로 여는 연결부터 적용된다.
- IPv6 이름 해석은 없다. AAAA 질의를 하지 않는다. IPv6 리터럴 CONNECT 대상은 연결할 수 있다.
- QUIC은 `--disable-quic`으로 끈다.
- `--selftest`, `fetch`, `html.rs`는 진단용이다. 리다이렉트는 최대 5회까지 따라가고, 압축을 요청하지 않으며, HTTPS 응답은 8MiB에서 읽기를 멈춘다.
- `probe_*.rs`는 `app/` 바로 아래에 있는 조사용 파일이다. `Cargo.toml`에 `[[bin]]`이 없고 `src/bin`도 없으므로 빌드되지 않는다.
- `app/target/`은 빌드 산출물이라 파일이 수천 개다. 검색할 때 제외한다.
- `app/shots/now.png`는 텍스트 브라우저 시절 화면이다. 새 스크린샷으로 바꾸기 전까지 현재 UI로 보지 않는다.
- 재생 실측 중 `오류 · 첫 TLS 레코드 읽기 실패 ... os error 10053` 줄이 보였다. 클라이언트가 첫 레코드 전에 연결을 끊은 경우이며, 원인을 더 따지지 않았다.
