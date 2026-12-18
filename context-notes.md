# 작업 결정 기록

## 2026-12-18 WebView2 + 로컬 프록시 방식 채택

- **결정**: 텍스트 렌더러를 키우는 대신 WebView2(Chromium)를 egui 창에 자식 웹뷰로 넣고, SNI 분할과 DoH는 앱 내부 HTTP 프록시가 맡는다.
- **이유**: 사용자가 유튜브 영상 재생을 원한다. JS와 미디어 재생은 자체 구현이 불가능하다. 프록시 방식이면 브라우저가 TLS를 직접 하므로 프록시는 첫 TLS 레코드(ClientHello)만 나눠 쓰고 나머지는 그대로 중계하면 된다.
- **DNS**: HTTP 프록시를 쓰면 Chromium은 CONNECT에 호스트 이름을 넣어 보내므로, 이름 해석은 프록시(DoH)가 한다.
- **QUIC**: 프록시를 우회하지 않도록 `--disable-quic`을 준다.
- **호환성**: eframe 0.29와 wry 0.58은 둘 다 raw-window-handle 0.6을 쓴다. WebView2 런타임 159.0.4402.55가 설치되어 있다.
- **반복 기준**: 사용자 지시로 유튜브 재생 완료 기준을 통과할 때까지 반복하고, 최대 10라운드에서 멈춘다.

## 2026-12-18 워커 격리 방식

- 폴더가 git 저장소가 되었으므로 워커는 `--worktree new-child`로 각자 브랜치에서 작업하고, 지휘자가 병합한다.
- 빌드 시간을 줄이려고 모든 워커가 `CARGO_TARGET_DIR`를 메인 `app/target`으로 공유한다.
- 라운드 1은 파일 소유를 나눠 병합 충돌을 줄인다. `Cargo.toml` 의존성 추가 충돌은 지휘자가 병합 때 해결한다.

## 2026-12-18 라운드 1 결과와 라운드 2 운영

- 라운드 1 브랜치 5개를 병합했다. 테스트 47개가 통과했고 빌드 경고는 0건이다(`main.rs`의 임시 `#![allow(deprecated)]` 포함).
- 공유 `CARGO_TARGET_DIR`는 워크트리마다 `target/debug/unicorn-https-browser.exe`를 덮어써 실행 검증이 섞인다. 그래서 라운드 2부터는 워커마다 `%TEMP%/sni-targets/<이름>`에 target을 복사해 따로 쓴다.
- WebView2는 같은 사용자 데이터 폴더를 브라우저 인자가 다른 여러 프로세스가 함께 쓰면 시작에 실패한다. 워커는 `WEBVIEW2_USER_DATA_FOLDER`를 따로 준다.
- 재생 판정은 `examples/play_check.rs` 하네스가 맡는다. `video.currentTime`이 5초 이상 늘어나면 성공(PLAY_OK)이다.

## 2026-12-18 라운드 3 결과와 라운드 4 결정

- 완료 기준을 통과했다. 앱 본체에서 유튜브 영상(Big Buck Bunny)이 재생되는 것을 deskcrew로 확인했다.
- deskcrew 백그라운드 입력(게시된 마우스·키 메시지)은 Win32 키 포커스를 옮기지 못한다. egui 주소창을 클릭해도 키가 WebView2로 간다. 웹페이지에서 Ctrl+L을 누르는 경로는 동작한다. `--real`은 사용자 포커스를 빼앗으므로 쓰기 전에 사용자에게 묻는다.
- 사용자 지시: 설치 프로그램은 Inno Setup으로 만들고 한국어/영어 선택을 넣는다(Inno Setup 6이 사용자 범위에 이미 설치되어 있다). 설치 프로그램을 만들면 바로 설치해 테스트하고, PC 제어 테스트는 항상 deskcrew로 한다.
- 설치 경로의 exe 이름은 `sni-browser.exe`, 앱 표시 이름은 `SNI Browser`다. 웹뷰 데이터 폴더 `%LOCALAPPDATA%\UnicornHttpsBrowser`는 호환을 위해 그대로 둔다.

## 2026-12-18 라운드 4 결과

- 설치 프로그램은 Inno Setup 6으로 만든다(`installer/sni-browser.iss`, `scripts/build-installer.ps1`). 설치를 시작하면 한국어(기본)와 English 중 언어를 고른다.
- deskcrew로 대화형 설치, 덮어쓰기 설치, 설치본 클릭 테스트를 모두 통과했다. egui 주소창에 글자를 넣는 테스트만 `--real`이 필요했고, 사용자 승인을 받아 진행했다.
- 간헐 실패의 원인은 전역 통계 공유가 아니었다. Windows `connect_timeout` 소켓의 종료 문제와, 테스트 포트가 동적 포트 범위와 겹치는 문제였다. 연결을 보조 스레드에서 처리하도록 바꾸고 테스트 포트를 동적 범위 아래에서 골라 해결했다.
- 반복 개선은 4라운드에서 마쳤다(완료 기준은 라운드 3에서 통과).

## 2026-12-18 라운드 5 — TLS 레코드 분할

- TCP 조각을 아무리 잘게 나눠도(이름 1바이트씩 포함) 차단 호스트는 리셋됐다. 이 회선의 DPI는 TCP 조각을 다시 합쳐 SNI를 읽는다.
- ClientHello를 여러 TLS 레코드로 나누어 호스트 이름 중간에 레코드 헤더가 끼게 하면 통과한다. 기본값은 'TLS 레코드 분할' 켬 + TCP 분할 켬이다.
- 차단 호스트 이름은 저장소 파일에 적지 않는다. 검증은 `verify.ps1 -BlockedHost <host>`로 실행 시에만 넘기고, 출력에는 `blocked-host`로 표기한다.
- verify.ps1의 프록시 curl 검사는 2xx와 3xx를 통과로 본다(차단 호스트가 302로 응답).

## 2026-12-18 라운드 6 — 팝업 차단

- 새 창 요청(window.open, target=_blank)은 기본적으로 차단(Block)한다. 설정 파일 `popup_block` 키가 없으면 켬으로 읽는다. 끄면 기존처럼 같은 화면에서 연다(SameView).
- 차단 목록의 '(빈 주소)'는 about:blank처럼 실제 주소가 없어 표시용으로 남긴 라벨이다. 툴바 '차단된 팝업' 메뉴에서는 클릭할 수 없게 보여 주고, 실제 주소만 `open_in_view`로 연다.
- 최상위 페이지 탐색 자체를 막는 클릭재킹 방지는 wry/WebView2 핸들러 한계로 구현하지 않았다. 팝업 차단은 새 창 요청만 다룬다.
- M1 리뷰에서 `tls.rs` `fragment_hello_records_with_cuts`가 호출자 제공 SNI `at + len`을 검사 없이 더해 오버플로 패닉이 나는 것을 발견해 `checked_add`로 고치고 테스트를 추가했다(`b557ec1`). `proxy.rs` `connect_with_timeout`은 타임아웃 시 소켓은 닫히지만 보조 스레드가 OS connect 종료까지 남으며, 2^14를 넘는 레코드 입력은 실경로가 없어 손대지 않았다.

## 2026-12-18 라운드 7 — 가짜 팝업과 광고 도메인 차단

- 가짜 열기(FakeOpen)를 기본 팝업 정책으로 정한다. 실제 창 없이 `closed`·`opener`·`location`·`document` 등을 흉내 내는 Proxy 창 객체를 `window.open` 결과로 돌려주어 광고 스크립트가 다음 동작으로 넘어가게 한다. 차단 목록에는 `가짜 열기: <주소>`로 남기고, 툴바 메뉴에서는 접두사를 떼어 같은 웹뷰에서 연다.
- 설정 키 `popup_policy` 값은 `fake`(기본)/`block`/`same`이다. 예전 `popup_block`(bool)은 `true`→`fake`, `false`→`same`으로 읽기만 호환한다. 툴바에는 체크박스 대신 "팝업:" 콤보박스("가짜 열기(권장)"·"차단"·"같은 화면")를 둔다.
- 정책 전파 설계: 생성 시 정책을 모든 프레임 초기화 스크립트에 박아 첫 페이지부터 적용하고, 최상위 프레임의 `window.__sniSetPopupPolicy`가 `postMessage`로 `window.frames`에 재귀 전파하며, 하위 프레임은 초기화 때 `window.top`에 정책을 질의한다. `poll_events`가 `LoadStarted`/`LoadFinished`를 보면 현재 정책을 다시 심으므로 런타임 변경은 새 창 핸들러에 바로, 각 프레임 `window.open` 래퍼에는 다음 최상위 페이지 로드부터 적용된다. 예제 호환을 위해 `BrowserView::new` 기본값은 Block으로 둔다.
- 영상 상태는 모든 프레임의 `video` 이벤트(재생/일시정지 즉시, `timeupdate` 2초 제한)를 IPC로 받아 호스트 기준으로 `영상 재생 시작: <호스트>`, 10초 간격 `영상 재생 중: <호스트> t=N.N초`, `영상 일시정지`를 남긴다.
- 광고 도메인 차단은 기본 끔(`block_ads: false`)이다. 내장 목록 33개(`DEFAULT_AD_DOMAINS`)와 `%APPDATA%\SNI Browser\blocklist.txt`를 합치며, `#` 주석·앞뒤 점 제거·소문자·공백 줄 무시·하위 도메인 일치 규칙을 쓴다. 60초마다 수정 시각이 바뀐 경우에만 다시 읽고, CONNECT와 평문 HTTP 모두 업스트림 연결·이름 해석 없이 403을 보낸다. `--proxy-only`에는 켜는 옵션이 없어 꺼진 상태로 시작하며, UI 체크박스가 `ProxyConfig.block_ads`를 직접 바꾸는 것은 코드와 단위 테스트로 확인한다.
- wry 0.58.2는 `file:///C:/...` 출처 IPC를 `http::Uri` 파싱 실패로 버린다. 그래서 로컬 파일 페이지에서는 팝업 차단 목록 기록과 영상 상태 보고가 동작하지 않으며, `popup_check`는 검증 페이지를 127.0.0.1 로컬 HTTP 서버로 제공해 엄격 모드에서 `POPUP_CHECK_OK`를 확인한다.

## 2026-12-19 라운드 8 — 뒤에서 열기

- 기본 팝업 정책을 Background(뒤에서 열기)로 바꾼다. 설정 키 `popup_policy`는 `background`(기본)/`fake`/`block`/`same`이고, 값이 없거나 모르는 값이면 예전 `popup_block`만 있어도 `background`다. 콤보는 "뒤에서 열기(권장)"가 맨 앞이고 "가짜 열기"에서 권장 표시를 뗐다.
- 뒤에서 열기는 wry 0.58의 `NewWindowResponse::Create { webview }`를 쓴다. 페이지의 `window.open`에 opener 관계가 있는 실제 창을 돌려주고, Background에서는 모든 프레임의 `window.open` 덮어쓰기를 하지 않는다. 숨긴 웹뷰는 부모와 같은 WebView2 환경(프로필·프록시 인자)을 쓰는 보이지 않는 1×1 자식 웹뷰이며, 동시 최대 2개(초과 시 가장 오래된 것 교체), 15초 자동 닫힘, 소리 끄기 스크립트, 안쪽 팝업 Deny를 적용한다. 로그는 `뒤에서 연 팝업: <주소> (15초 후 닫음)`, `뒤에서 연 팝업 닫음: <호스트>`다.
- 사용자 차단 도메인은 '광고 도메인 차단' 체크박스와 상관없이 항상 차단한다. `AdBlocklist`는 내장 규칙(`default_rules`)과 사용자 규칙(`user_rules`)을 나눠 `is_blocked_with(host, now, builtin)`로 판정하고, 프록시는 사용자 규칙을 항상, 내장 규칙은 `block_ads`가 켜졌을 때만 본다. '이 도메인 차단'은 `dns::registrable_domain(호스트)`로 등록 도메인을 만들어 `blocklist.txt`에 한 줄 추가하고 활성 목록을 즉시 다시 읽는다.
- 프레임 영상 감시 누락의 원인은 iframe 초기화 스크립트가 첫 `about:blank` 문서(readyState complete) 시점에 실행되면 MutationObserver와 DOMContentLoaded 리스너가 실제 문서가 아닌 이전 문서에 붙는 것이었다. 스크립트가 지금 `document`를 0.5초마다 다시 보고 문서가 바뀌면 관찰자를 다시 붙이며, `load`/`pageshow`에서도 다시 훑고, 이미 재생 중인 video는 붙이자마자 보고하며 `playing`/`ended` 사건도 받도록 고쳤다. 로컬 iframe 영상 페이지로 play_check 10회 반복 모두 PLAY_OK였다.
- 검증: popup_check 엄격 모드 POPUP_CHECK_OK(쿠키 시나리오에서 Background 최상위·iframe만 재생 표시, FakeOpen·Block 없음, 숨긴 팝업 최대 2), verify.ps1 전 단계 PASS(경고 0, 테스트 141/0/4, selftest YouTube, 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.25초, popup_check POPUP_CHECK_OK). 설치 프로그램은 `installer/dist/sni-browser-0.5.0-setup.exe`(4,656,787바이트)다.
