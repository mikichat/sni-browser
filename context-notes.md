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
