# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 프로젝트 개요

Windows용 Rust 데스크톱 브라우저다. 본문은 WebView2 자식 웹뷰(wry 0.58)가 그리고, 웹뷰는 앱 안의 로컬 HTTP 프록시(127.0.0.1, `src/proxy.rs`)만 쓴다. 프록시는 CONNECT 요청의 첫 TLS 레코드(ClientHello)를 SNI 근처에서 나눠 보내고, 이름은 DoH(1.1.1.1, 1.0.0.1, 8.8.8.8에 질의 경쟁)로 해석한다. UI는 eframe 0.29 (glow) + egui 0.29, TLS는 rustls 0.23 (ring, webpki-roots)을 쓴다.

원본 `UnicornHTTPS-core.dll`의 동작에 대한 기준은 `MECHANICS.md`다. 원본에서 확인한 내용과 추정한 내용의 구분도 거기 있다. `mechanics.json`은 값 목록이고 코드는 읽지 않는다.

이 앱은 git 저장소 안에 있다. 저장소 루트는 상위 폴더이고, Rust 앱은 `app/`에 있다.

## 명령어

모든 명령은 `app/`에서 실행한다. 아래 `scripts/`와 `installer/` 명령만 루트에서 실행한다.

- 빌드: `cargo build` (산출물 `target/debug/unicorn-https-browser.exe`). 경고는 0건이다.
- 릴리스 빌드: `cargo build --release` (LTO thin, 심볼 제거). 산출물 `target/release/unicorn-https-browser.exe`.
- 배포 zip: 루트에서 `powershell -ExecutionPolicy Bypass -File scripts/package.ps1`. 릴리스 빌드 뒤 `dist/sni-browser-<버전>-win-x64.zip`을 만든다. 버전은 `Cargo.toml`에서 읽는다.
- 설치 프로그램: 루트에서 `powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1`. Inno Setup 6이 필요하고, 스크립트는 `installer/sni-browser.iss`로 `installer/dist/sni-browser-<버전>-setup.exe`를 만든다.
- 실행(GUI): `cargo run`. WebView2 런타임이 필요하다. 시작 주소는 `cargo run -- <http(s) 주소>`로 준다. 첫 번째 위치 인자가 `http://`나 `https://`로 시작해야 쓰고, 없으면 `https://www.youtube.com/`을 연다.
- 스크린샷 모드: `cargo run -- --screenshot <저장경로.png>`. 120프레임 뒤 캡처하고 종료한다. `<저장경로.png>.log`에 로그를 쓴다. 이 모드에서만 `SNI_TEST_PANEL=bypass|more|bookmarks`(해당 상단 오버레이를 열어 둠)와 `SNI_TEST_SIZE=<폭>x<높이>`(첫 창 크기, 200~10000) 환경변수를 읽는다.
- 자가 테스트(창 없음, 실제 네트워크): `cargo run -- --selftest <호스트 또는 URL>`. 진단용 `fetch` 경로로 한 번 불러오고 결과를 출력한다. 현재 폴더에 `selftest.log`를 쓴다.
- 프록시만 실행: `cargo run -- --proxy-only <포트>`. 창 없이 프록시를 띄우고 로그를 표준 출력에 쓴다. 끝나지 않으므로 확인 뒤 종료한다. 확인은 `curl -x http://127.0.0.1:<포트> https://www.youtube.com/`로 하며 200을 받아야 한다.
- 재생 판정: `cargo run --example play_check -- <url>... [--urls-file 파일] [--proxy] [--no-split] [--no-doh] [--no-tlsrec] [--compare] [--seek] [--play-secs N] [--timeout-secs N] [--popup-policy background|fake|block|same] [--click 선택자 [--click-count N] [--click-interval-ms M] [--click-until-play | --first-click]]`, 또는 `cargo run --example play_check -- --handshake-only <호스트>`.
  - 옵션: `--proxy`는 앱 프록시를 거친다. `--no-split`, `--no-doh`, `--no-tlsrec`은 `--proxy`와 함께 쓴다. `--compare`는 분할 켬+레코드 켬, 분할 켬+레코드 끔, 분할 끔, 프록시 없음 순서로 돌리고 표를 낸다(`--proxy`와 `--no-*` 무시). `--seek`는 재생 확인 뒤 길이의 절반으로 옮겨 `SEEK_OK`/`SEEK_FAIL`을 본다. `--play-secs`는 재생 판정 기준 초(기본 5)다. `--timeout-secs`는 재생 확인 제한 시간(기본 60초)이다.
  - `--handshake-only <호스트>`: 웹뷰를 띄우지 않고 프로세스 안의 프록시에 CONNECT해 TLS 핸드셰이크 성공 여부와 설정 조합별 OK/FAIL만 본다. 페이지 내용은 열지 않는다. URL과 함께 쓸 수 없다.
  - `--popup-policy <정책>`: 웹뷰 팝업 정책을 `background`, `fake`, `block`, `same` 중 하나로 정한다. 생략하면 `background`다. 결과에 차단 목록 수를 싣는다.
  - `--click <선택자>`: 로드가 끝나면 최상위 문서에서 그 선택자 요소를 `element.click()`으로 누른다. `--click-count`(기본 1)와 `--click-interval-ms`(기본 1000ms)를 함께 준다. 클릭 전후 최상위 주소가 바뀌면 `NAV_CHANGED`를 낸다.
  - `--click-until-play`: `--click`을 재생이 시작될 때까지 되풀이한다. 클릭 간격은 `--click-interval-ms`, 클릭 상한은 `--click-count`다. 최상위와 모든 프레임의 영상 상태로 재생 시작을 보고, 시작까지 보낸 클릭 수를 `PLAY_AFTER_CLICKS=<N>`으로 낸다(시작하지 못하면 `PLAY_AFTER_CLICKS=none`). 이 모드에서는 판정기가 멈춘 최상위 영상을 직접 재생하지 않는다.
  - `--first-click`: `--click`을 한 번만 누르고, 그 한 번의 클릭으로 재생이 시작되는지 본다. 재생이 시작되면 `PLAY_AFTER_CLICKS=1`, 아니면 `PLAY_AFTER_CLICKS=none`을 낸다. 가림막이 첫 클릭을 가로채면 재생이 시작되지 않아 `PLAY_FAIL`이 된다. `--click-until-play`와 함께 쓰지 않는다.
  - iframe 판정: `video`가 iframe 안에 있으면 그 프레임이 보고한 `currentTime`과 `paused`로 판정한다. 최상위 프레임만 보지 않는다.
- 팝업 판정: `cargo run --example popup_check [-- --allow-pending]`. 검증 페이지를 임시 폴더에 쓰고 127.0.0.1 임시 포트의 로컬 HTTP 서버로 제공한다(wry가 `file://` 페이지의 IPC를 버리기 때문). 정책 시나리오(`block`은 주소 유지와 차단 목록 4항목, `same`은 `https://example.com/` 이동)와 재생 시나리오 8건(정책 4 × 최상위/iframe)을 돌린다: `background`와 `fake`는 재생 표시(`PLAY_STARTED`/`FRAME_PLAY_STARTED`)가 서고 최상위 주소 `play.html` 유지다(`fake`는 차단 목록 1건), `block`은 재생 표시 없이 같은 주소·차단 목록 1건, `same`은 `example.com/ad`로 이동한다. 쿠키 시나리오 6건(정책 `background`·`fake`·`block` × 최상위/iframe)은 `/ad` 응답이 `Set-Cookie`로 심은 `cap=1`을 다음 클릭이 `/cap`으로 확인하는지 본다: `background`만 재생 표시가 서고 세 정책 모두 최상위 주소는 `cap.html` 유지다. 외부 사이트를 쓰지 않는다. 기본은 엄격 모드로 통과하면 `POPUP_CHECK_OK`, 어긋나면 `POPUP_CHECK_FAIL: <실패 항목>`과 `FAILED_SCENARIOS: <이름 목록>`, 종료 코드 1이다. `--allow-pending`은 `fake` 재생 시나리오와 `background` 쿠키 시나리오의 기대 미달을 `FAKEOPEN_PENDING`·`BACKGROUND_PENDING` 보류로 남기고 종료 코드 0을 낸다(`POPUP_CHECK_OK`는 나오지 않는다).
- 가림막 판정: `cargo run --example overlay_check`. 검증 페이지를 임시 폴더에 쓰고 127.0.0.1 임시 포트의 로컬 HTTP 서버로 제공한다. 페이지에는 투명 전체 화면 가림막(`<a target="_blank" href="#">`, `position: fixed`, 내용 없음)과 고정 위치 레이어 광고(`srcdoc` iframe을 품은 `position: fixed` 요소)를 만든다. `set_remove_overlays(true)`이면 둘 다 지워지고, 재생 버튼 위치의 `elementFromPoint`가 가림막이 아닌 요소를 돌려줘야 한다. `false`이면 둘 다 남는다. 가림막은 관찰자와 선제 검사로만 지우고 pointerdown을 가로채거나 합성 click을 보내지 않는다. 통과하면 `OVERLAY_CHECK_OK`, 어긋나면 `OVERLAY_CHECK_FAIL: <실패 항목>`과 종료 코드 1이다. 외부 사이트를 쓰지 않는다.
- 전략 실험: `cargo run --example dpi_probe -- <인자>`. 인자 형식은 `examples/dpi_probe.rs` 머리 주석을 본다.
- 회귀 검증: 루트에서 `powershell -ExecutionPolicy Bypass -File scripts/verify.ps1 [-Quick] [-BlockedHost <호스트>]`. `-BlockedHost`를 주면 그 호스트의 TLS 핸드셰이크와 HTTP 상태 코드를 추가로 확인한다.
  - 출력: 주소와 모드마다 `[요약] ... | PLAY_OK 또는 PLAY_FAIL | ...` 줄을 낸다. 마지막 줄은 `RESULT_JSON`이다. 모든 실행이 통과하면 종료 코드 0이다.
- 테스트: `cargo test`는 845개를 통과하고 14개를 무시한다(VPN 모드 통합 뒤, 2026-12-20, 경고 0). 무시되는 14개는 실제 네트워크가 필요하거나 시간이 오래 걸리는 수동 실행 테스트이며 `cargo test -- --ignored`로 실행한다. VPN 실측은 `vpngate::tests::live_system_curl_fetches_vpngate_list`, `proxy::tests::live_vpngate_list_through_proxy_direct_path`, `vpn::pool::tests::live_three_exits_get_example_com`이다. 2026-12-19에 업데이트 확인 실측 `tests::live_update_check_via_proxy_reads_latest_release` 통과: 최신 v0.8.0, 현재 0.11.0보다 낮아 알림 없음.

## 코드 구조

- `src/main.rs`: CLI 인자와 egui `App`. 상단 메뉴(탭 줄 36px과 탐색 줄 44px: 뒤로·앞으로·새로고침/정지 아이콘 버튼, 알약 주소창의 우회 칩·호스트/경로 색 분리·배율 배지·별, 다운로드 배지·북마크 목록·⋯ 메뉴, 우회 칩 패널, 찾기 줄), 본문 영역의 `BrowserView`, 하단 "패킷 처리 기록"(기본 접힘, 최근 400줄, "지우기"·"접기"·"펼치기")이 있다. 우회 칩 패널에는 SNI 쪼개기·암호화 DNS·TLS 레코드 분할 스위치와 상태 설명, 가림막·광고 도메인 차단 스위치, 팝업 정책 드롭다운(순서: 뒤에서 열기(권장)·새 탭·가짜 열기·차단·같은 화면), 차단된 팝업 인라인 목록("열기"·"이 도메인 차단", 호스트에서 등록 도메인(`dns::registrable_domain`)을 만들어 `blocklist.txt`에 한 줄 추가하고 결과를 기록에 남김), "이 사이트에만 적용"·"자동재생 차단"·"이 사이트 설정 지우기"가 있다. ⋯ 메뉴는 새 탭, 닫은 탭 다시 열기, 방문 기록, 다운로드, 페이지에서 찾기, 확대·축소(인라인), 검색 엔진, 패킷 처리 기록 보기, 기록 폴더 열기, 업데이트 확인(누르면 바로 GitHub 최신 릴리스를 조회하고 오른쪽에 현재 버전·결과를 보인다) 순서다. 펼침 상태는 `settings.json`의 `log_panel_open`에 저장한다. 설정 파일 `settings.json`의 `popup_policy`는 `background`/`fake`/`block`/`same`/`tab`이고 기본은 `background`며, 예전 `popup_block`(bool) 키는 더 이상 읽지 않는다(키가 없거나 모르는 값이면 예전 키만 있어도 `background`). 뒤에서 열기는 `뒤에서 연 팝업: <주소> (15초 후 닫음)`와 `뒤에서 연 팝업 닫음: <호스트>` 줄을 남긴다. `block_ads`는 기본 `false`이며 우회 칩 패널의 "광고 도메인 차단" 스위치가 `ProxyConfig.block_ads` 원자값을 바꾼다. 이 값은 내장 목록에만 적용되고 사용자 규칙에는 영향을 주지 않는다. 정책을 바꾸면 `set_popup_policy`를 부르고 "다음 페이지 로드부터 적용됩니다" 로그를 남긴다. 영상 상태 줄은 `영상 재생 시작: <호스트>`, 10초 간격 `영상 재생 중: <호스트> t=<초>초`, `영상 일시정지`를 이 기록에 남긴다. 단축키는 `egui_shortcut`(egui에 포커스가 있을 때)과 웹뷰의 `UiEvent::Shortcut`(웹뷰에 포커스가 있을 때)이 같은 `apply_shortcut`으로 처리한다. 전체 화면이면 상단 메뉴와 기록 패널을 숨긴다. 시작할 때 `proxy::start(0, ...)`로 프록시를 띄우고 그 포트를 웹뷰 인자로 넘긴다. 0.7.0에서 툴바에 ☆/★ 북마크 버튼, 자동완성 목록(↑/↓·Enter), 찾기 입력줄(Ctrl+F), 배율 표시, "검색:" 콤보박스, "북마크 N"·"기록 N"·"이 사이트"·"다운로드 N" 메뉴와 하단 패널 머리말 프록시 통계가 더해졌다. `App::drain_engine_events`가 `EngineEvent`를 순서대로 처리하며 LoadStarted·UrlChanged에서 페이지별 상태(차단 팝업 수·영상·가림막 묶음·찾기 결과)를 비우고, UrlChanged·LoadStarted에서 사이트별 설정(`sites.json`)을 웹뷰에 적용한다. 방문 기록(`history.json`)은 LoadFinished에서 기록하고 TitleChanged에서 제목을 갱신하며, 북마크(`bookmarks.json`)·방문 기록·사이트별 설정은 각각 임시 파일 쓰기 뒤 이름 바꾸기로 저장한다. `push_log`가 하단 패널과 `logs\sni-browser.log`에 같은 줄을 남기고, `main()`에서 패닉 훅을 심는다. 0.9.0: 탭 줄(+ 버튼, 탭 목록, 가운데 클릭 닫기, 끌어 순서 바꾸기, 로딩 원호)과 탭 단축키(Ctrl+T·W·Tab·Shift+Tab·Shift+T·1~9)를 더했다. 탭별로 웹뷰를 지연 생성하고(`ensure_active_view`), 비활성 탭 웹뷰는 `set_visible(false)`로 숨기며, 열린 웹뷰가 15개(`MAX_TAB_VIEWS`)를 넘으면 가장 오래 안 쓴 백그라운드 탭 웹뷰를 해제한다. 마지막 탭을 닫으면 빈 새 탭을 열고, 닫은 탭은 `tabs::MAX_CLOSED`(10개)까지 기억한다. 열린 탭은 `session.json`에 30초마다와 종료 시 저장하고 다음 실행 때 복원한다(`initial_tabs`, 스크린샷 모드에서는 저장하지 않는다). 명령줄 주소는 복원한 탭 뒤 새 활성 탭으로 연다. 설정 `restore_session`(기본 `true`)으로 끈다. 0.10.0: 상단 메뉴를 탭 줄·탐색 줄 두 줄로 재설계하고 `theme.rs`(색 토큰·`apply`·선 아이콘·아이콘 버튼), `widgets.rs`(주소창 알약 틀·우회 칩·배율 배지·스위치), `tabstrip.rs`(탭 줄 위젯)를 더했다. 우회 칩 패널과 ⋯ 메뉴로 설정·도구를 옮겼고, 오버레이(탭 우클릭 메뉴·⋯ 메뉴·우회 패널·북마크 목록·팝업 드롭다운·자동완성)가 열린 동안 웹뷰를 숨긴다. 판정은 `widgets::any_overlay_open(ctx)` 하나로 하며 자체 패널·자동완성은 그린 프레임마다 `widgets::mark_overlay(ctx, id)`로 등록한다. 오버레이가 열린 동안 페이지 영역을 누르면 바깥 클릭으로 오버레이를 닫고, 웹뷰가 포커스를 얻는 `UiEvent::PageFocused`·`PagePressed`가 오면 `close_all_overlays`로 자체 오버레이·egui 팝업·컨텍스트 메뉴를 모두 닫는다. `configure_egui`가 `theme::apply(ctx)`를 부른다. 텍스트 경로 `fetch()`는 `--selftest`에서만 쓴다. VPN 모드 스위치(우회 칩 패널 맨 위), ⋯ 메뉴의 "VPN 출구" 항목과 설정 키(`vpn_mode`, `vpn_exits`, `vpn_countries`, `vpn_notice_seen`)는 `start_vpn`·`stop_vpn`이 다룬다. `make_vpn_dialer`가 `ExitPool`과 `SiteRouter`를 만들고, `apply_vpn_to_proxy`가 그 풀을 프록시의 `ProxyConfig`에 건다. 시작할 때 `vpn_mode`가 `true`였으면 VPN을 다시 켠다.
- `src/theme.rs`: 색 토큰(`color`), egui `Visuals` 적용(`apply`), 선 아이콘(`Icon`, `paint_icon`, `icon_button`). 아이콘은 글리프 대신 `Painter` 선으로 그린다.
- `src/widgets.rs`: 주소창 알약 틀(`omnibox_frame`), 우회 칩(`bypass_chip`), 배율 배지(`zoom_badge`), 스위치(`switch_row`), 호스트/경로 분리(`host_path_text`).
- `src/tabstrip.rs`: 탭 줄 위젯(`tab_strip`, `TabView`, `TabAction`). 탭 그리기, ✕·가운데 클릭 닫기, 끌어 순서 바꾸기, 가로 스크롤, 로딩 원호를 맡는다.
- `src/webview.rs`: `BrowserView`. wry 자식 웹뷰를 eframe 창 안에 붙이고 탐색, 이벤트, 다운로드를 감싼다. `stop`, `focus`, `focus_parent`, `url`을 쓴다. 초기화 스크립트(`init_script`)는 Ctrl+L, F6, Alt+←/→, F5, Ctrl+R, Esc, Ctrl+D, Ctrl+F, Ctrl+=, Ctrl+-, Ctrl+0, Ctrl+T, Ctrl+W, Ctrl+Tab, Ctrl+Shift+Tab, Ctrl+Shift+T, Ctrl+1~9를 잡아 IPC로 보내고(Esc 외에는 페이지 동작을 막는다), 포커스·마우스 누름·`fullscreenchange`를 알린다. SPA 주소 변경과 제목 변화, 모든 프레임의 `video` 재생 상태(`play`·`playing`·`pause`·`ended`, `timeupdate` 2초 간격, 이미 재생 중인 video는 붙이자마자 즉시)를 IPC로 보낸다. iframe에서 초기화 스크립트가 첫 `about:blank` 문서 시점에 실행되는 경우가 있어, 지금 `document`를 0.5초마다 다시 훑어 새 문서에 MutationObserver와 리스너를 다시 붙이고 늦게 추가된 video도 감시한다. 새 창 요청(`window.open`, `target="_blank"`)은 `PopupPolicy`가 정한다. `Background`(뒤에서 열기)는 `NewWindowResponse::Create`로 숨긴 웹뷰를 실제 창으로 넘겨주고(페이지의 `window.open`은 opener 관계가 있는 실제 창을 받는다), 팝업 주소를 화면에 보이지 않는 1×1 웹뷰에서 15초 동안 실제로 로드한 뒤 닫는다. 같은 환경(프로필·프록시 인자)을 쓰고, 동시에 최대 2개(초과 시 가장 오래된 것 교체)이며 소리를 끄고, 숨긴 웹뷰 안의 추가 팝업은 막는다. `FakeOpen`은 실제 창 없이 열린 것처럼 보이는 Proxy 창 객체를 돌려주고 `가짜 열기: <주소>`를 차단 목록에 남긴다. `Block`은 새 창을 만들지 않고 `null`을 돌려주며 주소를 차단 목록에 남기고, `SameView`는 같은 웹뷰에서 연다. `Tab`은 새 창 요청을 `EngineEvent::NewTab`으로 앱에 넘겨 백그라운드 새 탭으로 연다. 앱의 기본 정책은 `Background`이며 `new_with_policy`로 만들어 첫 페이지와 모든 프레임에 초기 정책을 박는다. 예제 호환을 위해 `BrowserView::new`의 기본값은 `Block`이다. 초기화 정책을 모든 프레임 스크립트에 박고, 최상위 프레임의 `window.__sniSetPopupPolicy`가 `postMessage`로 하위 프레임에 전파한다. `poll_engine_events`가 모든 사건을 발생 순서대로 한 채널(`EngineEvent`)로 내고 `LoadStarted`/`LoadFinished`를 보면 현재 정책·가림막 제거·사이트 자동재생 값을 다시 심으므로 `set_popup_policy` 변경은 새 창 핸들러에 바로, 각 프레임 `window.open` 래퍼에는 다음 최상위 페이지 로드부터 적용된다. 차단 목록·모든 프레임의 `VideoStatus`(프레임 주소, `current_time`, `paused`)·가림막 제거 보고·찾기 보고(`Find`)·다운로드 시작과 완료 사건도 `EngineEvent`로 받는다. `set_zoom`·`eval`·`set_site_autoplay`가 있고, 기존 `poll_events`·`poll_ui_events`·`poll_blocked_popups` 등은 예제 호환을 위해 남긴다. 웹뷰 인자는 `browser_args`가 만든다(`--disable-quic`, `--autoplay-policy=no-user-gesture-required`, `--proxy-server`). 사용자 데이터 폴더는 `%LOCALAPPDATA%\UnicornHttpsBrowser\WebView2`다. 가림막 제거는 DOM 준비 시점 선제 검사와 MutationObserver로만 하고 pointerdown 가로채기·합성 click을 하지 않는다(가림막은 배경 알파 0·backdrop-filter 없음·a[href] 범위·z-index 1000 이상, 레이어는 blank iframe에 광고 토큰 또는 iframe 밖 글자 20자 미만). 사이트별 자동재생은 `window.__sniSetSiteAutoplay(0=전역, 1=허용, 2=차단)`로 모든 프레임에 전파한다. `examples/webview_demo.rs`, `play_check.rs`, `popup_check.rs`, `overlay_check.rs`, `overlay_fp_check.rs`가 `#[path]`로 직접 불러 쓴다.
- `src/proxy.rs`: 127.0.0.1의 HTTP 프록시다. 전역 통계(`ProxyStats`, `proxy::stats()`)를 원자 카운터로 집계하고 양방향 120초 유휴면 연결을 닫는다. CONNECT 터널은 `StrategyMemory`(`strategy.json`, TTL 7일)로 호스트별 성공 전략부터 시도하고 실패하면 `next_after_failure`로 다음 전략을 시도한다(`전략 전환: ...` 로그). 업스트림 연결 실패는 `ConnectFailure`로 분류하고 502 본문에 사유를 담는다. 사용자 규칙(`blocklist.txt`)은 `block_ads`와 상관없이 항상 막고, 내장 목록은 `block_ads`(기본 끔)가 켜져 있을 때만 막는다. 차단 대상 CONNECT와 평문 HTTP 요청에는 업스트림 연결·이름 해석 없이 `403 Forbidden`(본문 `광고 도메인 차단`)을 보내고 `광고 도메인 차단: <호스트>` 로그를 남긴다. `add_user_block_domain`은 메뉴의 "이 도메인 차단"이 부르며 입력을 정규화해 `blocklist.txt`에 도메인 한 줄을 더하고 활성 목록을 즉시 다시 읽는다(다음 연결부터 적용, 이미 있으면 파일을 바꾸지 않고 성공). 규칙은 내장 33개(`dns.rs`의 `DEFAULT_AD_DOMAINS`)와 사용자 목록으로 나뉘며 `AdBlocklist::is_blocked_with(host, now, builtin)`로 판정한다. 사용자 목록은 한 줄에 도메인 하나, `#` 뒤 주석, 앞뒤 `.` 제거, 소문자, 공백 포함 줄 무시, 도메인과 하위 도메인 일치이며 60초마다 수정 시각을 확인해 바뀐 경우에만 다시 읽는다. 시작 로그는 `광고 차단 목록 기본 33개, 사용자 N개`다. CONNECT는 업스트림에 먼저 연결하고 200을 보낸 뒤, 클라이언트의 첫 TLS 레코드를 `split_plan` 구간대로 나눠 쓰고 양방향으로 중계한다. 중계 중 양방향 모두 120초 동안 데이터가 오가지 않으면 연결을 끊는다. 평문 `http://` 요청은 origin-form으로 바꿔 전달하며 나누지 않는다. 다중 IP는 간이 happy-eyeballs로 시도한다(IPv4 먼저, 250ms 뒤 반대 계열을 병렬로 추가, 앞선 시도가 실패하면 바로 다음 주소, 주소마다 5초 제한). 첫 레코드는 200 뒤 30초 안에 받아야 한다. VPN 모드가 켜져 있으면 `Route::Vpn`으로 CONNECT와 평문 HTTP를 출구 풀(`VpnDialer`)에 넘긴다(`tunnel_vpn`). 이 경로는 이름 풀이·SNI 분할·전략 기억을 건너뛴다. CONNECT에서는 광고 도메인 차단 판정이 VPN 경로보다 먼저이고, 출구가 없거나 연결에 실패하면 직접 연결하지 않고 502로 끝낸다. VPN 목록 받기는 `X-Sni-Direct` 표시 헤더를 붙여 VPN 경로를 건너뛰는 직접 경로(`vpn_list_fetcher`)로 보낸다.
- `src/tabs.rs`: 탭 목록(`Tabs`, `Tab`, `TabId`)과 표시 제목(`display_title`), 닫은 탭 기록을 맡는다(최대 탭 `MAX_TABS`=50, 닫은 탭 `MAX_CLOSED`=10).
- `src/session.rs`: 탭 세션(`session.json`) 저장·불러오기를 맡는다. `about:`·`data:`·빈 주소는 복원하지 않는다.
- `src/dns.rs`: `resolve_all`은 IPv4 리터럴 → DoH 질의 경쟁(`tls::doh_query`, `1.1.1.1`·`1.0.0.1`·`8.8.8.8`에 질의해 먼저 받은 성공 응답을 쓴다) → 시스템 DNS 순서다. `resolve_all_cached`는 (소문자 호스트, DoH 여부)를 키로 캐시한다. 성공은 DoH 응답의 최소 A 레코드 TTL을 30초~5분으로 잘라 저장하고(TTL을 모르면 5분), 실패는 30초 부정 캐시한다. 같은 키의 동시 질의는 한 번만 보내고 결과를 나눈다. 캐시는 프록시만 쓰고, `--selftest`의 `fetch`는 캐시 없는 `resolve`를 쓴다. 0.9.0의 IPv6 해석은 `resolve_addrs_cached`가 맡고 프록시 경로가 이 함수를 쓴다. A와 AAAA를 동시에 묻고 IPv4 주소 뒤에 IPv6 주소를 둔다.
- `src/tls.rs`: `split_plan`(조각 구간을 계산하는 순수 함수), `send_first_flight`(ClientHello를 조각으로 쓰고 조각 사이 2ms를 쉰다), `connect_tls`, `http_over_tls`, `doh_query`(`DOH_SERVERS` 순서로 시도한다). DoH 연결은 쉬는 연결을 풀 전체에 최대 4개(`DOH_POOL_MAX`)까지 두고, keep-alive 응답이면 같은 서버 IP로 가는 다음 질의에 재사용한다. 재사용 연결이 실패하면 새 연결로 한 번 다시 한다. `dechunk`는 진단 경로(`fetch`)와 테스트에서 쓴다.
- `src/hello.rs`: `find_sni()`가 ClientHello에서 SNI 호스트명의 오프셋과 길이를 찾는다. 찾지 못하면 분할하지 않는다.
- `src/doh.rs`: DNS 질의 생성(`build_query`)과 A 레코드 파싱(`parse_answers`)을 맡는다.
- `src/html.rs`: 진단용 제목과 본문 추출, charset 판별(`charset_from`, encoding_rs)을 맡는다. 웹뷰 경로에서는 쓰지 않는다.
- `build.rs`: Windows 타깃일 때만 exe에 `assets/app.ico`와 버전 정보(ProductName, FileDescription "SNI Browser")를 넣는다.
- `assets/`: `app.ico`(exe·설치 프로그램 아이콘), `app_icon.png`(창 제목 표시줄·작업 표시줄 아이콘, `main.rs`가 `with_icon`으로 넣는다)와 둘을 만드는 생성 스크립트 `make_icon.py`(툴바 색의 갈라진 지구).
- `examples/play_check.rs`: 유튜브 재생 판정 하네스다(`PLAY_OK`, `SEEK_OK`, `--compare` 표, `--popup-policy`, `--click`, `--click-until-play`/`PLAY_AFTER_CLICKS=<N>`, `--handshake-only`, iframe `VideoStatus` 판정). 창 이벤트 루프는 프로세스당 한 번만 만들 수 있어서 URL과 모드마다 자식 프로세스를 띄운다.
- `examples/popup_check.rs`: 팝업 정책·재생 시나리오 판정 하네스다(`POPUP_CHECK_OK`/`POPUP_CHECK_FAIL`/`FAKEOPEN_PENDING`). 페이지를 127.0.0.1 로컬 HTTP 서버로 제공해 확인한다.
- `examples/overlay_check.rs`: 가림막·레이어 광고 제거 판정 하네스다(`OVERLAY_CHECK_OK`/`OVERLAY_CHECK_FAIL`). 로컬 HTTP 페이지만 쓴다.
- `examples/webview_demo.rs`: 웹뷰 래퍼를 단독으로 띄우는 데모다.
- `examples/dpi_probe.rs`: 분할 전략을 바꿔 가며 차단 여부를 보는 실험 도구다. 제품 코드가 아니다.
- `examples/ovpn_probe.rs`: VPN Gate OpenVPN 서버에 차례로 접속해 터널 IP와 PUSH_REPLY를 보고, 터널 안으로 DNS 질의(1.1.1.1:53, example.com A)를 보내 응답을 확인한다. 사용법은 `ovpn_probe <list.csv 경로> [개수]`다. `list.csv`와 같은 폴더의 `ranking.csv`에서 `protocol=tcp`, `success=3`인 행을 순위대로 고른다.
- `examples/vpn_bench.rs`: VPN 출구 풀 측정 도구다. 기본은 출구 1개·3개 풀의 시작 시간과 동시 6개 평문 다운로드, `--grid`는 출구 수 × 동시 연결 격자 처리량, `--country <약자>`는 나라 출구, `--tail <N>`은 일반 사이트 N번 dial의 연결 시간 꼬리(p50/p90/p99, 제한 `--dial-timeout` 기본 10초)를 잰다. `--router rr|site`로 측정용 라운드로빈과 제품 `SiteRouter`를 고른다. 사용법은 파일 머리 주석에 있다. 목록은 파일에서 읽는다.
- `src/bookmarks.rs`: 북마크 저장과 불러오기다(`%APPDATA%\SNI Browser\` 아래, 경로는 함수 인자로 받는다).
- `src/history.rs`: 방문 기록 저장과 조회다.
- `src/omnibox.rs`: 주소창 입력을 주소와 검색어로 나누고 방문 기록에서 자동완성 후보를 낸다. 검색 엔진은 `settings.json`의 `search_engine`(`google`·`duckduckgo`·`bing`·`naver`, 기본 `google`)이다.
- `src/site_settings.rs`: 사이트(등록 도메인)별 설정을 `sites.json`에 저장한다(가림막·팝업 정책(다섯 값, `tab` 포함)·자동재생).
- `src/logfile.rs`: 패킷 처리 기록 파일(`logs\sni-browser.log`, 2MB를 넘기기 전 회전하고 `.1`~`.3` 보관)과 패닉 기록(`logs\crash-*.txt`)을 맡는다.
- `src/page_tools.rs`: 확대·축소와 페이지 내 찾기를 맡는다.
- `src/downloads.rs`: 다운로드 목록을 맡는다.
- `src/strategy.rs`: 호스트별 우회 전략 기억(`strategy.json`)과 실패 시 다음 전략 선택을 맡는다.
- `src/vpn_api.rs`: VPN 모드 모듈 사이의 계약이다. `VpnStream`(출구를 지나는 연결 하나), `ExitId`, `ExitView`(라우터가 보는 출구 상태), `RouteDecision`(`Single`·`Race`·`NoExit`), `Router`(출구 선택 정책), `ExitStatus`·`VpnStatus`(UI 표시용), `VpnDialer`(프록시가 여는 입구)를 정의한다. 프록시·출구 풀·라우터·UI는 이 타입만 보고 서로를 모른 채 만들어진다. 계약을 바꾸면 이 타입을 쓰는 `proxy.rs`, `vpn/pool.rs`, `vpn/router.rs`, `main.rs`를 함께 확인한다.
- `src/vpn/mod.rs`: VPN 모드 하위 모듈(`pool`, `router`, `stream`, `tunnel`)을 선언한다.
- `src/vpn/router.rs`: `SiteRouter`(`Router` 구현)다. 등록 도메인별로 출구를 고정하고, 고정이 없는 사이트는 점수가 좋은 상위 `race_width`(기본 2, 최대 3)곳에 경쟁시킨다. 점수는 출구 품질(`rtt_ms`, 없으면 `latency_ms`, 모르면 중앙값)에 `busy_streams` × 30ms를 더한 값이다. `CDN_HOSTS`에 든 호스트는 고정하지 않고 점수가 가장 좋은 출구로 보낸다. 네트워크를 쓰지 않는 순수 로직이다.
- `src/vpn/pool.rs`: `ExitPool`(`VpnDialer` 구현)이다. 목록 받기(`acquire_servers`, 캐시 우선), TCP 후보 측정과 순위(`vpngate::probe_all`·`rank`), 출구 채우기(뒤에서 비동기, 남는 서버는 큐 앞으로, 후보가 바닥나면 큐 재구성)와 5초마다 상태 점검(출구별 15초 DNS 탐침, 2회 무응답이면 제외, dial 실패 3회는 탐침으로 확인), `dial`(라우터 결정에 따른 헤지 다이얼: 늦거나 실패하면 다른 출구를 겹쳐 띄움, 같은 사이트 첫 경쟁 묶기)과 출구 안 DNS 질의(1초 뒤 한 번 재질의, 이름 풀이 캐시 60초)를 맡는다. 상태는 `status()`가 `VpnStatus`로 돌려준다.
- `src/vpn/tunnel.rs`: OpenVPN 세션(`ovpn::session::Session`)을 `netstack::PacketTunnel`로 감싼다. 세션 실패 사유는 공유 칸에 처음 것만 남기고, 풀이 출구를 뺄 때 그 사유를 쓴다.
- `src/vpn/stream.rs`: `NetTcpStream`을 `VpnStream` 계약으로 노출하는 구현과 테스트다.
- `src/vpngate.rs`: VPN Gate 목록 받기 인터페이스(`fetch_list`, 시스템 curl 경로 `http_get_system_curl`), CSV 해석(`parse_list`)과 OpenVPN 설정 해석(`parse_ovpn_config`), 캐시(`vpngate.csv`, `CACHE_MAX_AGE` 1시간), TCP 병렬 측정(`probe_all`, 최대 32 스레드)과 순위(`rank`), 국가 필터(`filter_country`)를 맡는다. 실제 목록 받기는 프록시 경로가 실패한 뒤 시스템 curl이 맡는다(`main.rs`의 `make_vpn_dialer`).
- `src/ovpn/`: 내장 OpenVPN TCP 클라이언트다(R21). `session.rs`의 `Session::connect`(하드 리셋, TLS 핸드셰이크, key-method 2, PUSH_REQUEST·PUSH_REPLY)와 `send_ip`·`recv_ip`(데이터 채널 IP 패킷)가 진입점이다. `tls.rs`는 제어 채널을 rustls로 돌리며 서버 인증서를 `<ca>` 체인으로만 검증한다. `keys.rs`(key-method 2와 PRF), `packet.rs`(TCP 프레이밍과 패킷 형식), `reliable.rs`(제어 채널 재전송과 ACK), `data.rs`(데이터 채널 AES-128-CBC와 HMAC-SHA1, 재생 방지 창)가 나머지다. TAP나 드라이버를 쓰지 않는다.
- `src/netstack.rs`: smoltcp 위의 사용자 공간 TCP·UDP 스택이다. `PacketTunnel`(IP 패킷 송수신 트레이트)을 받아 `NetStack::connect`(TCP 연결, `NetTcpStream` 반환)와 `udp_query`(출구 안 DNS 질의)를 제공한다. `NetTcpStream`은 블로킹 `Read + Write` 스트림이고, `try_clone`으로 읽기와 쓰기를 두 스레드에 나눈다.

## 워커 격리 규칙

같은 PC에서 여러 워커가 빌드하고 실행할 때 다음을 지킨다.

- `CARGO_TARGET_DIR`를 워커마다 따로 둔다(`%TEMP%\sni-targets\<이름>`). 공유하면 워크트리마다 `unicorn-https-browser.exe`를 덮어써서 실행 검증이 섞인다. target 폴더는 그 워커 전용이므로 `cargo clean`을 하지 않는다.
- GUI를 띄울 때 `WEBVIEW2_USER_DATA_FOLDER`를 워커마다 다른 폴더로 지정한다(`%TEMP%\sni-wv2-<이름>`). 같은 사용자 데이터 폴더를 여러 프로세스가 쓰면 WebView2 시작에 실패한다. 환경 변수로 지정한 폴더에 `EBWebView`가 생기는 것을 확인했다.
- 실행 파일은 `app/`이 아닌 임시 폴더를 현재 디렉터리로 해서 실행한다. `selftest.log`와 스크린샷 로그가 그 폴더에 생기기 때문이다.
- GUI 검증이 끝나면 자기 프로세스를 반드시 종료한다.
- 실행 테스트의 PC 제어(클릭·키 입력·화면 확인)는 `%LOCALAPPDATA%\deskcrew\bin\deskcrew.exe`만 쓴다. 다른 PC 제어 프로그램과 도구(MCode `computer_*`, Chrome DevTools MCP/CDP, 브라우저 자동화, Orca Computer Use, PowerShell `SendKeys`·UI Automation)는 비활성화하며 쓰지 않는다. `--real`은 사용자 승인 뒤에만 쓴다.
- 사용자가 쓰는 다른 창에는 키 입력을 보내지 않는다. 키 조작은 워커가 띄운 창에만 한다.

## 제약

프로젝트 조사 브리프(`investigation.cany/`)에서 온 제약이다. 이 폴더는 `.gitignore`로 제외되어 워크트리에 없다.

- 커널 드라이버나 WinDivert 설치 없이 동작해야 한다.
- 결과물은 `app/` 안에만 쓴다. 배포 산출물(`dist/`)은 루트에 생기며 `.gitignore`에 있다.
- 디컴파일한 코드나 원본 브랜드를 복사하지 않는다.
- 외부 요청은 DoH 질의와 업데이트 확인(`check_updates`, 기본 켜짐)뿐이다. 업데이트 확인은 GitHub 최신 릴리스를 하루 1회 조회하고, 보내는 정보는 User-Agent뿐이다. VPN 모드(기본 꺼짐)가 켜지면 여기에 VPN Gate 목록 요청(`https://www.vpngate.net/api/iphone/`, 캐시 1시간)과 VPN Gate 서버로의 OpenVPN TCP 연결(출구 수만큼)이 더해지고, 웹뷰의 연결은 출구를 거친다.

## 알려진 한계와 주의점

- 사실상 Windows 전용이다. 폰트 경로 `C:\Windows\Fonts\malgun.ttf`가 하드코딩되어 있다. 파일이 없으면 `install_fonts`가 조용히 넘어가서 기본 글꼴로 나오고 한글이 깨질 수 있다.
- 창은 일반 실행에서 보통 창이다. `with_active(false)`와 `AlwaysOnBottom`은 `--screenshot` 모드에서만 켠다(`main.rs`). 스크린샷이 다른 창에 가려지지 않게 하려는 설정이다.
- 분할 크기(첫 조각 1바이트, 나머지 64바이트 조각, 2ms 간격)는 원본에서 확인한 값이 아니라 이 프로젝트가 정한 값이다(`tls.rs`와 `proxy.rs`의 주석, `MECHANICS.md`의 estimated 항목).
- 같은 호스트의 연결이 실패하면 다음 우회 전략으로 다시 시도한다. 성공한 전략은 호스트별로 `%APPDATA%\SNI Browser\strategy.json`에 기억한다(`src/strategy.rs`).
- 우회 칩 패널의 스위치 값(SNI 쪼개기, DoH, TLS 레코드 분할, 광고 도메인 차단)은 `ProxyConfig`의 원자값으로 프록시와 공유하는 전역 설정이다(사이트별로 저장하지 않는다). 바꾸면 이후 새로 여는 연결부터 적용된다. 광고 도메인 차단은 기본값이 꺼짐이다.
- 팝업 정책 값은 프록시와 무관하며 `ProxyConfig`를 거치지 않는다. 우회 칩 패널의 "팝업" 드롭다운이 `popup_policy`(`background`/`fake`/`block`/`same`/`tab`, 기본 `background`)로 저장하고 `set_popup_policy`로 웹뷰에 전달한다. 사이트 규칙이 있으면 `sites.json`의 규칙 값을 바꾼다. 바꾸면 새 창 핸들러에는 바로, 각 프레임의 `window.open` 래퍼에는 다음 최상위 페이지 로드부터 적용된다. 앱 시작 시에는 저장된 정책이 첫 페이지와 모든 프레임에 바로 적용된다.
- 팝업 정책은 새 창 요청만 다룬다. 같은 화면의 페이지 이동(스크립트 주소 변경, 리다이렉트)은 막지 않는다. `FakeOpen`과 `Block`은 새 창을 만들지 않으므로 팝업 안의 동작은 볼 수 없고, 창 객체에 기대는 스크립트에만 효과가 있다. `Background`는 화면에 없는 숨김 웹뷰에서 팝업 주소를 실제로 로드하므로 트래픽과 추적 쿠키가 생긴다. 가짜 창은 흔한 속성·메서드만 흉내 내는 Proxy 객체라 특수 API는 동작하지 않을 수 있다.
- `block_ads`는 `ProxyConfig`의 원자값이다. 바꾸면 이후 새로 여는 연결부터 적용된다. 내장 목록 33개에만 적용되고 사용자 규칙(`blocklist.txt`)은 값과 상관없이 항상 막힌다. 어느 목록에도 없는 도메인은 막지 않는다. "이 도메인 차단"으로 추가한 도메인은 즉시, 파일을 직접 고치면 60초 안에 적용된다.
- wry는 `file:///C:/...` 출처의 IPC를 URI 파싱 단계에서 버리므로 로컬 파일 페이지에서는 팝업 차단 목록 기록과 영상 상태 보고가 동작하지 않는다. http(s) 페이지는 정상이다.
- IPv6: 0.9.0 명세에 따라 이름은 A와 AAAA를 해석하고, 연결은 IPv4 주소를 먼저, IPv6 주소를 뒤에 시도한다. IPv6 리터럴 CONNECT 대상(`[::1]`)은 해석 없이 연결한다.
- 0.11.0: 파비콘은 `favicons/` 디스크 캐시를 쓰고, 탭 우클릭 메뉴(새로고침·복제·고정·다른 탭 닫기·오른쪽 탭 닫기·닫기)와 고정 탭(`session.json`의 `pinned`)이 있다. 업데이트 확인은 시작 30초 뒤와 하루 1회 백그라운드에서 GitHub 최신 릴리스를 조회하고 ⋯ 버튼의 점과 메뉴 맨 위 "업데이트 0.x.y 받기" 항목으로만 알린다(자동 설치 없음, 실패는 기록 파일에만 남김). 0.11.1부터 파비콘 스크립트가 head의 link 변화(MutationObserver)와 pushState·replaceState·popstate 뒤 300ms마다 아이콘을 다시 골라 href가 바뀐 때만 보고하고, `fetch`는 상대 경로 Location도 현재 주소 기준으로 풀어 최대 3회 따라간다. 파비콘 디코드는 PNG와 32비트·8비트·4비트 BMP(또는 내장 PNG) ICO를 지원하고(4·8비트는 팔레트와 AND 마스크), 24비트 BMP ICO 등 나머지는 제목 첫 글자 원으로 남는다. 페이지가 아이콘을 다른 호스트(CDN)에서 주면 그 주소로 받아 페이지 호스트 이름으로 캐시한다.
- 0.11.1: 배경 클릭처럼 실제 커서가 창 밖에 있는 합성 마우스 클릭은 winit이 같은 좌표의 `WM_MOUSEMOVE`를 거르고 `WM_MOUSELEAVE`(`CursorLeft`)가 egui-winit의 포인터 위치를 지워 egui가 `PointerButton`을 버린다. `win32_window::install_mouse_capture`가 메인 창에 `SetWindowSubclass`로 붙은 `mouse_clicks` 기록(클라이언트 물리 픽셀 좌표와 버튼·눌림)을 `raw_input_hook`에서 egui 이벤트와 맞춰, 버려진 클릭은 `PointerMoved`+`PointerButton`으로 보충하고 낡은 위치로 들어온 클릭은 실제 위치로 바로잡는다. 위치가 같은 정상 마우스 클릭은 그대로 둔다.
- QUIC은 `--disable-quic`으로 끈다.
- Esc는 로드를 멈추지 않는다. 찾기 입력줄이 열려 있으면 닫고, 우회 패널·⋯ 메뉴·북마크 목록이 열려 있으면 닫고, 주소창 입력 중이면 입력을 취소하고 페이지로 포커스를 준다. 로드를 멈추는 것은 탐색 줄의 정지 버튼(`window.stop()`)이다.
- 전체 화면은 페이지가 켠 `fullscreenchange`를 따른다. 앱이 f 키를 직접 받지는 않는다.
- 재생 시작 시간은 실행마다 크게 달랐다(같은 짧은 영상이 1.24초, 2.16초였고, 분할 끔 실행은 1.14초와 10.76초였다). 한 번의 측정으로 분할 효과를 말하지 않는다.
- `--selftest`, `fetch`, `html.rs`는 진단용이다. 리다이렉트는 최대 5회까지 따라가고, 압축을 요청하지 않으며, HTTPS 응답은 8MiB에서 읽기를 멈춘다.
- `probe_*.rs`는 `app/` 바로 아래에 있는 조사용 파일이다. `Cargo.toml`에 `[[bin]]`이 없고 `src/bin`도 없으므로 빌드되지 않는다.
- `app/target/`은 빌드 산출물이라 파일이 수천 개다. 검색할 때 제외한다.
- `app/shots/now.png`는 텍스트 브라우저 시절 화면이다. 새 스크린샷으로 바꾸기 전까지 현재 UI로 보지 않는다.
- 재생 실측 중 `오류 · 첫 TLS 레코드 읽기 실패 ... os error 10053` 줄이 보였다. 클라이언트가 첫 레코드 전에 연결을 끊은 경우이며, 원인을 더 따지지 않았다.
- VPN 모드(R22, 기본 꺼짐): 출구가 준비되기 전에 들어온 연결은 직접 연결 없이 502로 끝난다(2026-12-20 실측 시작 직후 9건). VPN 경로에서는 SNI 쪼개기·암호화 DNS·TLS 레코드 분할을 쓰지 않는다. 목록 서버는 TLS 1.2 CBC만 받아 rustls 경로가 실패하므로 실제 받기는 시스템 curl이 맡는다. AUTH_FAILED 서버를 기억해 건너뛰는 일은 아직 없고, 실서버에서 출구가 교체되는지도 아직 확인하지 않았다.
