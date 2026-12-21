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

## 2026-12-19 라운드 9 — 가림막·레이어 광고 제거

- 가림막(catcher) 판정: `position: fixed` 또는 `absolute`, 뷰포트와 겹치는 면적이 뷰포트의 90% 이상, 계산된 `z-index`가 숫자로 1000 이상, 텍스트가 없고 `img`·`video`·`iframe`·`svg`·`canvas`도 없음, 배경색 알파 0(투명)이거나 `opacity < 0.1`, `pointer-events`가 `none`이 아님. `display`/`visibility`로 보이지 않는 요소와 `html`·`body`·`head`는 제외한다. 처리 후 DOM에서 제거하고 `{t:'overlay', kind:'catcher', frame_url}`을 보낸다.
- 레이어 광고(layer) 판정: `position: fixed`, 겹치는 면적이 뷰포트의 60% 미만, (`srcdoc` 또는 `about:blank`/빈 `src` iframe 포함) 또는 `id`/`class`가 `ad`·`ads`·`advert`·`banner`·`popup`·`promo`·`msg-im` 토큰과 비영숫자 경계로 일치. 플레이어 `video`·텍스트 입력/`textarea`/`contenteditable`·`dialog`/`role=dialog`를 품은 정상 요소는 제외한다. `display: none !important`로 숨긴 뒤 DOM에서도 제거해 화면과 DOM에 남지 않게 하고 `kind:'layer'`로 보고한다.
- 트리거는 모든 프레임 초기화 스크립트의 `DOMContentLoaded`, `MutationObserver`(childList·subtree·attributes), 캡처 단계 `pointerdown`(window)이다. iframe 첫 `about:blank` 문서에서 실행되는 문제를 피하려고 기존 영상 감시와 같은 0.5초 주기에서 문서가 바뀌면 관찰자·DOMContentLoaded 리스너를 다시 붙이고, DOM이 준비되면 전체 검사를 돌린다. `pointerdown` 대상이 가림막이면 즉시 `display:none`/`pointer-events:none` 후 제거하고 `preventDefault`·`stopImmediatePropagation`으로 원래 이벤트를 버린 뒤, `elementFromPoint`로 겹친 가림막을 최대 5겹까지 걷어내고 실제 요소에 `MouseEvent('click')`을 한 번 보낸다. 1차 기준은 관찰자 선제 제거라 실제 사용에서는 첫 클릭이 바로 플레이어에 닿는다.
- 오탐 방지: `header`·`download`·`admin` 같은 단어가 `ad` 토큰으로 걸리지 않게 비영숫자 경계 정규식을 쓰고, `sticky` 헤더·텍스트 있는 쿠키 배너·반투명(알파 0.5) 전체 화면 백드롭·`svg`/텍스트 있는 로딩 스피너·`pointer-events:none` 드래그 오버레이·`video` 전체 화면·일반 `src` iframe을 쓴 고정 채팅 위젯은 지우지 않는다. `overlay_fp_check`로 세 페이지 모두 `FP_CHECK_OK`(제거 보고 0)를 확인했다.
- 기본값과 토글: 설정 키 `remove_overlays`는 기본 `true`이고 `settings.json`에 저장·로드하며, 툴바 "가림막·레이어 광고 제거" 체크박스로 바꾼다. `BrowserView::new`/`new_with_policy`는 기본 켬으로 시작해 `play_check --first-click`이 별도 호출 없이 동작하게 하고, 앱은 설정 값을 `new_with_options`로 넘긴다. `set_remove_overlays(bool)`는 `AtomicBool`을 바꾸고 최상위 `window.__sniSetRemoveOverlays`를 호출하며 이 함수가 `postMessage`로 모든 하위 프레임에 전파하고 켜질 때 전체 재검사를 돌린다. `poll_events`가 로드 시작·완료 이벤트를 보면 다시 심고, 하위 프레임은 초기화 때 `overlays-query`로 최상위 값에 맞춘다. 같은 출처 페이지 이동에서 토글 값이 어긋나지 않도록 `sessionStorage`의 `__sniRemoveOverlays`에 저장하며, 다른 출처로 이동한 뒤의 런타임 변경은 로드 이벤트 재적용에 의존한다(페이지가 아주 빠르면 그 전에 한 번 제거될 수 있는 작은 틈은 남는다).
- 로그는 "가림막 제거: <프레임 호스트>", "레이어 광고 제거: <프레임 호스트>"이고 `OverlayLog`가 페이지마다 (종류, 호스트) 첫 보고만 남겨 반복을 묶는다. 최상위 주소가 바뀌면 묶음 상태를 지운다.
- 검증: 경고 0, 테스트 146 통과·0 실패·4 무시. `overlay_check` 엄격 `OVERLAY_CHECK_OK`(A: 첫 클릭 재생·팝업 0·가림막 2·레이어 1 제거·헤더/모달 유지, B: 재생 없음·팝업 2·가림막 2·레이어 1 유지·제거 보고 0). `overlay_fp_check` `FP_CHECK_OK`. 엄격 `popup_check` `POPUP_CHECK_OK`. 로컬 `play_check --click '#play' --first-click` `PLAY_OK`·`PLAY_AFTER_CLICKS=1`. 앱 스크린샷 모드 기본 켬에서 로그 두 줄, `remove_overlays: false` 설정에서 두 줄 없음과 종료 시 저장 확인. verify.ps1 전 단계 PASS(play_check PLAY_OK 재생 시작 1.02초, popup_check 84초, overlay_check 14.6초). 설치 프로그램 `installer/dist/sni-browser-0.6.0-setup.exe`(4.45MB, 4,666,425바이트).

## 2026-12-19 라운드 10 — 브라우저 사용성 개선과 배포

- 라운드 10 워커 브랜치 13개(r10-docs·tests·logfile·history·downloads·strategy·bookmarks·omnibox·pagetools·proxy·sitesettings·dns·installer)를 main에 `--no-ff`로 모두 병합했다. 새 모듈은 `bookmarks.rs`(`bookmarks.json`), `history.rs`(`history.json`), `omnibox.rs`, `site_settings.rs`(`sites.json`), `logfile.rs`(`logs\sni-browser.log`·`logs\crash-*.txt`), `page_tools.rs`, `downloads.rs`, `strategy.rs`(`strategy.json`)다.
- 이벤트 순서: `webview.rs`가 모든 사건을 `EngineEvent` 순서 채널에 같은 순서로 보내고 기존 채널에도 사본을 남긴다. 앱 본체는 `poll_engine_events()`만 쓰고 기존 채널은 비운다. `LoadStarted`와 `UrlChanged`에서 페이지별 상태(차단 팝업 수·영상·가림막 묶음·찾기 결과)를 비워 같은 주소를 다시 불러올 때 이전 페이지의 보고가 남지 않게 했다.
- 사이트별 설정: `sites.json`의 등록 도메인 규칙(`remove_overlays`/`popup_policy`/`autoplay`)이 전역 설정보다 우선한다. 툴바 "이 사이트" 메뉴가 `SiteSettings::set`/`remove`를 부르고, 호스트가 바뀌거나 `LoadStarted`일 때 `set_remove_overlays`·`set_popup_policy`·`set_site_autoplay`(JS `__sniSetSiteAutoplay`, 0=전역 1=허용 2=차단)로 웹뷰에 반영한다. 사이트 규칙이 적용되면 기록에 한 줄을 남긴다.
- 주소창은 `omnibox::interpret`로 주소/검색어를 판정한다(스킴이 없으면 localhost·IP는 `http://`, 점이 있는 도메인은 `https://`, 나머지는 검색). 자동완성은 `history::suggest`와 `bookmarks::search`를 합쳐 만들고 ↑/↓로 고르고 Enter로 이동하며, 고르지 않았으면 입력 그대로 이동·검색한다. 방문 기록은 `LoadFinished`에서 기록하고 `TitleChanged`에서 제목을 갱신하며 "기록" 메뉴에서 지울 수 있다. 검색 엔진은 툴바 "검색:" 콤보와 `settings.json`의 `search_engine`으로 고른다.
- 북마크는 ☆/★ 버튼과 Ctrl+D로 넣고 빼며 "북마크" 메뉴에서 목록·이동·삭제를 한다. 확대·찾기는 `page_tools`를 연결해 툴바 배율 표시와 기록의 `페이지 배율: <배율>` 줄, Ctrl+F 찾기 입력줄(입력 즉시 찾기, Enter/Shift+Enter, ▲▼, 일치 수, Esc로 닫고 선택 해제)로 동작한다. 다운로드는 시작·완료 사건을 `downloads::DownloadList`에 쌓고 "다운로드" 메뉴에서 상태·폴더 열기·완료 항목 지우기를 제공한다.
- 기록 파일: `push_log`가 하단 패널과 `logs\sni-browser.log`에 같은 줄을 남기고 `main()`에서 패닉 훅을 심는다. 2MB를 넘기기 전에 회전하며 `.1`~`.3`을 보관한다. 하단 패널 머리말에 `proxy::stats()`(연결·활성·↑↓·차단·실패)를 보여 준다.
- r10-review 지적 반영: (1·2·5·6) 가림막 판정에서 `opacity`를 빼고 배경 알파 0·`backdrop-filter` 없음·`a[href]` 또는 단일 `a[href]` 자식만으로 좁혔으며, opacity/visibility 전환이 걸린 요소는 1초 뒤 재판정한다. pointerdown 가로채기와 합성 click 재전송을 삭제해 가림막은 관찰자·선제 검사로만 지운다. 레이어는 blank iframe을 필수로 하고 (광고형 토큰 또는 iframe 밖 보이는 글자 20자 미만)일 때만 지워 쿠키 배너·메뉴·안내 띠 같은 정상 고정 요소를 남긴다. (3·11) `LoadStarted`에서도 상태를 비우고 이벤트를 순서 채널로 처리. (4·10) `blocklist.txt` 읽기와 재작성에 `dns::decode_text`(UTF-8 BOM·UTF-16 LE/BE BOM)와 UTF-8(BOM 없음) 임시 파일+rename을 쓴다. (7) 유휴 120초는 양방향 모두 데이터가 없을 때만 닫고 수락 루프를 이름 있는 스레드로 띄운다. (8) `finish_handshake`의 8회 제한을 없앴다. (9) README·CLAUDE를 실제 구현에 맞췄다. (12) 사이트별 설정·방문 기록·북마크·전략·settings.json 저장에 tmp+rename을 쓴다. (13) 팝업 정책 적용 시점을 문서에 맞췄다. (14) `fifty_concurrent_connects`는 전략 재시도로 502 본문에 사유가 담기고, cargo test를 5회 연속 405개 통과로 확인했다.
- `doh_query` 공개 함수를 삭제하고 ignored 연결 재사용 테스트는 `doh_query_at` 단일 서버로 대체했다. `hello.rs` `find_sni`가 `5 + name_len <= elen`을 검사해 이름이 확장부보다 긴 결함을 막고, 해당 ignored 테스트를 활성화했다.
- 검증: cargo build·cargo build --examples 경고 0, cargo test 405 통과·0 실패·4 무시(5회 연속). overlay_check `OVERLAY_CHECK_OK`(가림막 2·레이어 1 제거, 첫 클릭 재생, B 켬/끔 대조), overlay_fp_check `FP_CHECK_OK`(11/11 유지·제거 보고 0), popup_check `POPUP_CHECK_OK`, verify.ps1 전 단계 PASS(테스트 405/0/4, selftest YouTube, 프록시 HTTP 200, play_check PLAY_OK 재생 시작 0.99초, popup_check 83.1초, overlay_check 14.4초). 앱 스크린샷 `app/shots/r10-main.png`에서 새 툴바(☆·배율 100%·검색 Google·북마크 0·기록 0·이 사이트·다운로드 0)와 하단 통계(연결 7·활성 6·↑20.0 KB ↓2.6 MB·차단 0·실패 0)를 확인했고, 임시 APPDATA에 `logs\sni-browser.log`와 `strategy.json`이 생성됐다. 설치 프로그램은 `installer/dist/sni-browser-0.7.0-setup.exe`(4.55MB, 4,775,711바이트)로 빌드했다. 설치 실행 금지 지침에 따라 설치 실행은 하지 않았다.

## 2026-12-19 M9 — 0.7.0 실측 UI 버그와 0.7.1

- egui 0.29의 `ui.menu_button`은 메뉴가 열려 있는 동안 반환값 `inner`가 `None`이고 닫히는 프레임에만 `Some`이다(내부 `MenuRoot::show`가 `(Stay, None)`을 돌려준다). 그래서 열림 판정은 `menu_button` 호출 직후 `egui::menu::BarState::load(ctx, ui.id()).is_some()`으로 한다. 콤보·팝업은 `ctx.memory(|m| m.any_popup_open())`, 주소창 자동완성은 `addr_focused && !suggestions.is_empty()`를 쓴다. 세 조건을 `webview_cover_reason(fullscreen, menu_open, any_popup_open, suggestions_visible)`로 합쳐 `None`이 아니면 기록 이유(`메뉴`/`팝업·콤보`/`주소창 자동완성`)를 남기고 `BrowserView::set_visible(false)`로 숨긴다. 닫히면 `set_visible(true)`와 `웹뷰 표시` 로그를 남긴다. 전체 화면은 툴바가 없으므로 항상 보인다.
- 숨김 동안 `CentralPanel`에 `visuals.panel_fill` 빈 배경을 그린다. 실제 앱에서 임시 APPDATA·LOCALAPPDATA·WEBVIEW2_USER_DATA_FOLDER로 띄워 `WRY_WEBVIEW` 자식 창의 `IsWindowVisible`이 메뉴·콤보·자동완성 동안 false, 닫으면 true가 되는 것과 `logs\sni-browser.log`의 `웹뷰 숨김: ...`/`웹뷰 표시` 줄을 확인했다.
- 글꼴 점검: 앱은 `malgun.ttf`를 맨 앞에, 이어 egui 기본 글꼴(Ubuntu-Light, NotoEmoji-Regular, emoji-icon-font)을 쓴다. `main.rs` 기호 중 `✕`(U+2715)는 어느 글꼴에도 글리프가 없어 북마크 삭제 버튼이 빈 네모로 나왔다. `삭제` 텍스트로 바꿨다. 나머지 기호는 모두 글리프가 있다(`⟳`은 emoji-icon-font, 나머지는 malgun 등).
- 재생 확인: 임시 하네스에서 로컬 WAV를 `<video>`로 재생하며 `set_visible(false)` 2.2초 동안 시간을 쟀다. 소리 있는 영상은 숨김 중에도 재생이 이어졌고(`paused=false`, `currentTime` 1.444→3.708초), 음소거 영상은 `document.visibilityState=hidden`이 되며 Chromium이 일시정지했지만 표시하면 자동 재개됐다. 숨김/표시 뒤에도 Ctrl+L 주소창 단축키가 동작했다.
- 버전 0.7.1(`Cargo.toml`, `Cargo.lock` 앱 항목, `sni-browser.iss`의 `AppVersion`). 검증: cargo build·examples 경고 0, cargo test 407 통과·0 실패·4 무시, verify.ps1 -Quick PASS. 첫 verify에서 기존 `refused_port_is_reported_as_refused`가 간헐 실패했으나 재실행에서 통과했다. 설치 프로그램 `installer/dist/sni-browser-0.7.1-setup.exe`(4.56MB, 4,776,320바이트, 0.7.1). 설치 실행은 하지 않았다.

## 2026-12-19 M10 — 0.7.1 실측 버그 셋과 0.7.2

- (A) egui 0.29.1은 `Options::zoom_with_keyboard`가 기본 `true`이고 `Context::end_pass`에서 `gui_zoom::zoom_with_keyboard`가 Cmd/Ctrl+Plus·Equals·Minus·Num0을 `consume_shortcut`으로 소비해 UI 배율(`zoom_factor`)을 바꾼다. `main()`의 앱 생성 클로저에서 `configure_egui(&cc.egui_ctx)`가 글꼴 등록 뒤 `ctx.options_mut(|o| o.zoom_with_keyboard = false)`로 끈다. 이 소비는 end_pass에서만 일어나므로 꺼 두면 `update` 초입의 `ctx.input(egui_shortcut)`이 Ctrl+=/-/0 이벤트를 그대로 받고, 웹뷰에 포커스가 있을 때는 기존 JS keydown 경로가 `BrowserView::set_zoom`으로 페이지 배율만 바꾼다.
- (B) 주소창 자동완성 중복의 원인은 `update_suggestions`의 `seen` 집합이 원문 주소 문자열을 비교한 것이었다. 이제 기록·북마크 후보를 `(url, title)`로 모아 `merge_suggestions`가 `bookmarks::normalize_url` 키로 합친다. 겹치면 기록 순서의 그 자리에서 북마크 주소와 `★ 제목 — 주소` 라벨로 바꾸고, 기록에 없는 북마크는 뒤에 붙인 뒤 8개로 자른다. 제목이 없는 북마크도 `★ 주소`로 표시한다.
- (C) 별 상태는 주소창 편집값 `addr`이 아니라 현재 페이지 주소 `current_url`만 본다. `star_is_on`이 `bookmarkable_url`(빈 주소·about: 제외)을 거쳐 `history::same_page`로 비교한다. r11-star 조사에서 나온 경로도 함께 막았다. (1) `current_url` 초기값을 `start_url`이 아닌 빈 문자열로 둔다. (2) `LoadStarted`에서 `view.url()`로 `current_url`을 덮어쓰고 사이트별 설정을 적용하던 것을 없애고, `current_url` 갱신과 `apply_site_for_url`을 `UrlChanged` 한 곳에서만 한다. `url_from_web_event`는 UrlChanged만 주소로 인정한다. (3) `bookmarks::normalize_url`이 빈 쿼리 `?`를 지우고, 끝 슬래시는 경로 끝에서만 지우며 쿼리 안 `/`는 보존한다. 쿼리 값이 다르면 다른 페이지로 본다.
- r11-normalize(`a94c9ae`)와 r11-docs(`7694d64`)를 `--no-ff`로 병합했다. 0.7.2 버전은 `app/Cargo.toml`, `app/Cargo.lock` 앱 항목, `installer/sni-browser.iss`의 `AppVersion`에 반영됐다.
- 검증: cargo build·examples·release 경고 0, cargo test 425 통과·0 실패·4 무시(첫 실행에서 기존 간헐 실패 `refused_port_is_reported_as_refused` 1건, 재실행·verify 통과), verify.ps1 -Quick PASS, 설치 프로그램 `installer/dist/sni-browser-0.7.2-setup.exe`(4.56MB, 4,779,509바이트, 0.7.2). 설치 실행은 하지 않았다.

## 2026-12-19 라운드 12 — 0.8.0 공개 릴리스 준비

- 라운드 12 워커 브랜치 r12-version(`83b2353`)과 r12-changelog(`0ba6ff3`, `7119dea`)를 main에 `--no-ff`로 병합했다(`f22711a`, `1c627da`). 버전은 `app/Cargo.toml`, `app/Cargo.lock`, `installer/sni-browser.iss`, README에서 0.8.0이다.
- 라이선스: 사용자가 MIT를 골라 루트 `LICENSE`(Copyright (c) 2026 mikichat)를 추가했다. `app/Cargo.toml`에 `license = "MIT"`를 넣고 README 끝에 라이선스 절을 더했으며, 설치 프로그램은 `LicenseFile=..\LICENSE`로 한국어·영어 모두 같은 라이선스 페이지를 보여 주고 [Files]로 `LICENSE`와 `THIRD_PARTY_NOTICES.md`를 설치 폴더에 넣는다.
- 서드파티 고지: `THIRD_PARTY_NOTICES.md`에 egui 기본 글꼴(`epaint_default_fonts` 0.29.1)의 SIL OFL 1.1, Ubuntu Font Licence 1.0, Hack(MIT/Bitstream Vera), emoji-icon-font(MIT) 고지 전문과 `cargo metadata --locked` 기준 Rust 의존성 409개의 라이선스 표기별 수를 적었다. MPL-2.0 5개(cssparser, cssparser-macros, dtoa-short, option-ext, selectors)와 `r-efi`의 LGPL 선택지도 적었다. `scripts/package.ps1`의 배포 zip에도 README·LICENSE·THIRD_PARTY_NOTICES를 넣는다.
- 공개 메타데이터: `installer/sni-browser.iss`에 공개 저장소 주소를 넣었다. Inno Setup 6.7.3은 `AppURL` 지시어를 인식하지 못해 `AppPublisherURL`·`AppSupportURL`·`AppUpdatesURL`로 넣었다. `app/Cargo.toml`에 `description`·`repository`, `app/build.rs` 버전 리소스에 `LegalCopyright`를 넣었다.
- 저장소 정리: 추적되던 로컬 실행 산출물 `app/shots/r10-main.png.log`(사용자 경로 포함), `app/out.txt`, `app/selftest.log`와 옛 화면 `app/shots/now.png`를 `git rm`했다. 지휘자가 전달한 사용자 결정에 따라 `capture/`, `app/MECHANICS.md`, `app/mechanics.json`, `craft.json`, `app/probe_*.rs` 23개는 `git rm --cached`로 추적에서만 빼고 로컬 파일은 남겼다. `.gitignore`에 이 파일들과 `*.png.log`, `app/out.txt`, `app/selftest.log`를 추가했다. 히스토리 재작성과 git config 변경은 하지 않았고, 작업 기록 파일(CLAUDE.md, checklist.md, context-notes.md 등)은 그대로 두었다.
- H4 브랜드 정리: 진단 요청의 User-Agent를 `SNIBrowser/<버전>`(`env!("CARGO_PKG_VERSION")`)으로 바꿨다. 데이터 폴더 이름 `UnicornHttpsBrowser`는 기존 사용자 호환을 위해 유지했고, `app/src/main.rs`와 `app/src/tls.rs` 주석의 원본 DLL 이름을 지웠다.
- README 제거 절을 구현에 맞췄다. 데이터 삭제를 고르면 `%APPDATA%\SNI Browser`와 `%LOCALAPPDATA%\UnicornHttpsBrowser` 두 폴더를 모두 지우고, 아니요를 고르면 둘 다 남긴다. `installer/RELEASE_NOTES.md`의 제거 절도 두 폴더를 모두 지운다고 명시했다. `CHANGELOG.md`의 0.8.0 절(2026-12-19)에 라운드 12 변경을 채웠고, `installer/RELEASE_NOTES.md`의 SHA256 자리에 빌드한 설치 파일의 해시를 적었다.
- 검증: `cargo build`·`cargo build --examples` 경고 0, `cargo test` 425 통과·0 실패·4 무시, `scripts/verify.ps1 -Quick` PASS(cargo build 경고 0, examples 경고 0, 테스트 425/0/4, selftest PASS, 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK). 릴리스 exe 버전 정보는 제품 이름 SNI Browser, 파일 버전 0.8.0, LegalCopyright `Copyright (c) 2026 mikichat`이다.
- 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.8.0-setup.exe`(4.56MB, 4,785,824바이트, 파일 버전 0.8.0)를 만들고 `installer/dist/sni-browser-0.8.0-setup.exe.sha256`에 `db27d6ee4d9fedd6e233fe6a4260165e99ee41b16c37a86d3b3d06a98c439a59  sni-browser-0.8.0-setup.exe`를 적었다. 설치 실행, push, 태그, 릴리스 생성은 하지 않았다.

## 2026-12-19 라운드 13 — 시작 창 최소화 방어 복원과 0.8.1

- 워커 브랜치 r13-docs(`234e7bc`, 병합 `36908ed`)와 r13-launchcheck(`5bb189e`, 병합 `de5a945`)를 main에 `--no-ff`로 병합했다. 0.8.1 버전은 `app/Cargo.toml`, `app/Cargo.lock`, `installer/sni-browser.iss`에 반영됐다. 설치 프로그램 `installer/dist/sni-browser-0.8.1-setup.exe`(4,789,724바이트, 4.57MB, 파일 버전 0.8.1)와 `.sha256`을 만들고, SHA256 `d871cb0aeec962a3236b4ca3bc0b66e43f1c87eb7ea6b5daa3354cd40c7d24d9`을 `.sha256` 파일과 `installer/RELEASE_NOTES.md` 자리에 넣었다. push·태그·릴리스 생성·설치 실행은 하지 않았다.
- 원인 조사(읽기 전용 워커): eframe 0.29.1은 창을 `.with_visible(false)`로 만들고 첫 프레임을 그린 뒤 `post_rendering`에서 `window.set_visible(true)`를 부른다. winit 0.30.13은 그때 `SW_SHOW`를 명시해 부른다. STARTUPINFO.wShowWindow가 첫 표시에 반영된다는 가설은 r13-winit 실험에서 기각됐다(Start-Process Minimized 3/3 정상, Git Bash nohup 3/3 정상, 같은 방법의 cmd 콘솔만 iconic=True). r13-paths는 앱 코드에 메인 창을 최소화하거나 화면 밖으로 옮기는 경로가 없다고 확인했다. 원인은 아직 미확정이라 방어 복원과 진단 기록으로 다음 재현을 잡는다.
- 복원 로직: `App::update` 초반 `watch_window_state`가 일반 실행(스크린샷 모드 제외)에서 첫 90프레임(약 1.5초) 동안 매 프레임 `ctx.request_repaint()`로 창 상태를 지켜본다. 프레임 0은 eframe이 첫 그림 전까지 창을 숨겨 둔 때라 건너뛰고, 프레임 1부터 `startup_restore_reason(frame, minimized, visible, restored)`가 최소화(`Some(true)`)면 "최소화됨", 보이지 않으면(`Some(false)`) "보이지 않음"을 돌려주면 `startup_restored`를 켜고 `ViewportCommand::Visible(true)`·`Minimized(false)`·`Focus`를 보내고 Win32 `ShowWindow(SW_RESTORE 또는 SW_SHOW)`·`SetForegroundWindow`도 함께 보낸다. 복원은 한 번만 하고 관찰 기간이 지나면 상태를 보지 않으므로 사용자가 나중에 최소화한 창은 건드리지 않는다.
- 진단 기록: `window_state_changes(prev, now)`가 최소화 진입 `창 상태: 최소화`, 해제 `창 상태: 복원`, `창 상태: 포커스 얻음`/`포커스 잃음`, `창 상태: 보임`/`숨겨짐`, `창 상태: 전체 화면`/`전체 화면 해제`, `창 상태: 크기 WxH`/`없음`을 만들고 `window_state_detail`이 `(시작 후 N.NN초, 최소화 켬/끔, 포커스 …, 보임 …, 전체 화면 …, 크기 WxH)`를 붙여 `push_log`(하단 패널과 `%APPDATA%\SNI Browser\logs\sni-browser.log`)에 남긴다. 복원 줄은 `시작 창 복원: <이유> (시작 후 N.NN초)`다.
- egui 0.29 `ViewportInfo`에는 visible이 없어 Win32 `IsIconic`·`IsWindowVisible`로 읽는다(`win32_window` 모듈, user32 직접 링크). 같은 프로세스의 최상위 창에는 NVIDIA `NVOpenGLPbuffer`(숨김), `Winit Thread Event Target`, IME 창이 섞여 있어 "첫 최상위 창"을 쓰면 항상 숨김으로 오판하고 매 실행마다 복원이 걸린다. 제목이 `SNI Browser`인 최상위 창을 골라 캐시하고 `IsWindow`로 유효성을 본다. 첫 구현에서 이 함정을 실제로 밟아 정상 실행에 `창 상태: 숨겨짐`/`시작 창 복원: 보이지 않음`이 남았고, 제목 선택으로 고친 뒤 정상 실행은 상태 줄을 남기지 않는다.
- 실측(임시 스크립트, 저장소 밖): 시작 0.25초에 메인 창에 `SW_MINIMIZE`를 보내면 `창 상태: 최소화` → `시작 창 복원: 최소화됨` → 0.34초 `창 상태: 복원`·`포커스 얻음`·`크기 1120x760`, 1.5초 뒤 `IsIconic=False`였다. 관찰 기간이 지난 3.39초에 다시 최소화하면 `창 상태: 최소화`만 남고 1.2초 뒤에도 `IsIconic=True`로 유지됐다. 정상 실행은 상태 줄과 복원이 없었다. `scripts/launch-check.ps1`을 release 빌드에 돌린 결과 Start-Process Normal/Minimized/Hidden, CreateProcess SW_SHOWMINNOACTIVE, cmd start /min 다섯 방식 모두 1·3·6초에 `IsIconic=False`, `IsWindowVisible=True`였다.
- 문서: 지휘자 지시에 따라 CHANGELOG 0.8.1·RELEASE_NOTES·README에서 "원인 미확정, 시작 직후 최소화 상태를 감지하면 복원하고 진단 기록을 남긴다"로 문구를 고쳤다.
- 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo build --release` 경고 0, `cargo test` 427 통과·0 실패·4 무시(첫 회차에 기존 간헐 실패 `proxy::tests::refused_port_is_reported_as_refused` 1건, 재실행 PASS). `scripts/verify.ps1 -Quick` PASS(cargo build 경고 0, examples 경고 0, 테스트 427/0/4, selftest PASS YouTube, 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK; play_check·popup_check는 -Quick으로 생략). 추가 테스트 2개: `startup_restore_reason_restores_minimized_or_hidden_window_once`, `window_state_changes_log_minimize_restore_focus_visibility_size_and_fullscreen`.

## 2026-12-19 라운드 14 — 탭 지원·세션 복원·프록시 IPv6 연결·0.9.0

- 다섯 Haiku 워커 브랜치를 main에 `--no-ff`로 병합했다: r14-tabs(`8535252`, `130bc2c`, 병합 `e39400b`), r14-session(`075c93a`, 병합 `7157a57`), r14-ipv6(`53f1f7f`, 병합 `25b77e6`), r14-docs(`545f5ab`, `1090d7d`, 병합 `7de8a8d`), r14-flaky(`6df35e1`, 병합 `da4ff8a`). MCode 구현은 `6d5821b`, 후속 보강은 `52a93b4`다.
- 탭 UI(main.rs, webview.rs): 툴바 아래 36px 탭 줄(높이 30, 폭 120~220, 반경 8, design/toolbar-spec 토큰: SURFACE #2A3039, chrome #20252D, dim #8A95A3, line #363D48, TEXT #DCE3EA)에 탭 목록·× 닫기·+ 버튼(홈 주소)·로딩 `◌` 표시·끌어 순서 바꾸기·가운데 클릭 닫기를 넣었다. 단축키 Ctrl+T·W·Tab·Shift+Tab·Shift+T·1~9는 egui와 웹뷰 `init_script`의 `UiEvent::Shortcut` 양쪽에서 같은 `apply_shortcut`으로 처리한다. Ctrl+n이 탭 수보다 크면 아무것도 하지 않고, Ctrl+Shift+T는 최근 닫은 탭 10개(`tabs::MAX_CLOSED`)까지 다시 연다. 마지막 탭을 닫으면 빈 새 탭(`about:blank`)을 연다.
- 지연 웹뷰: 탭마다 `BrowserView`를 처음 활성화할 때 `new_with_shared_environment`로 만들고(기존 웹뷰의 WebView2 환경 공유), 비활성 탭은 `set_visible(false)`로 숨긴다. 열린 웹뷰가 `MAX_TAB_VIEWS`(15)를 넘으면 가장 오래 안 쓴 백그라운드 탭 웹뷰를 해제하고(탭 항목 유지, 다시 활성화하면 새로 생성) 기록에 `탭 웹뷰 해제(메모리): <제목>`을 남긴다. 백그라운드 탭의 차단 팝업·배경 팝업·영상·가림막 로그는 `[탭 <제목>]` 접두사를 붙인다.
- 세션 복원: `session.json`(임시 파일 쓰기 뒤 이름 바꾸기)에 탭 목록과 활성 번호를 저장하고 `restore_session`(기본 true)이 켜져 있으면 다음 실행 때 `initial_tabs`가 복원한다. 저장은 30초 주기 조용한 저장과 종료 시(스크린샷 모드 제외)다. 명령줄 주소가 있으면 복원한 탭 뒤에 새 활성 탭으로 열고, 복원할 세션이 없으면 명령줄 주소(없으면 홈)로 첫 탭을 연다. 시작 로그는 `세션 복원: 탭 N개 ...` 또는 `세션 복원 없음: ...`이다.
- 팝업 정책 `tab`: `PopupPolicy::Tab`을 추가하고 `new_window_req_handler`에서 `EngineEvent::NewTab`을 보내 백그라운드 새 탭으로 연다(`window.open`과 `target="_blank"` 모두, 빈 주소는 `about:blank`). 툴바 팝업 콤보·사이트 메뉴(`이 사이트`)에 "새 탭"을 넣었다. `play_check --popup-policy tab`을 받고 `popup_check`는 컴파일용 match 분기만 더했다(popup_check 시나리오에는 tab을 넣지 않았다).
- IPv6 DoH 지연: `dns.rs` `resolve_with`가 `want_v6`일 때 AAAA를 `std::thread::scope`로 별도 스레드에서 A와 동시에 질의한다(기존에는 A 뒤에 AAAA를 순서대로 물어 새 호스트마다 DoH 왕복이 한 번 더 들었다). 실측은 `--selftest` 4개 호스트 × 4회: 구버전 중앙값 544ms·평균 549ms, 신버전 중앙값 534ms·평균 481ms로 네트워크 변동이 더 컸다. `doh_asks_a_and_aaaa_concurrently` 테스트가 동시 질의를 확인한다.
- flaky 정리: `refused_port_is_reported_as_refused`는 `serial()` 가드를 잡고 아무도 바인드하지 않는 127.0.0.2의 닫힌 포트로 연결 거부를 확인한다(127.0.0.1 낮은 포트는 다른 리스너·TIME_WAIT와 겹쳐 연결 성공이나 5초 시간 초과가 났다). `connect_forwards_client_hello_split_after_one_sni_byte`는 루프백 TCP에서 두 조각이 합쳐질 수 있어 첫 읽기 크기 단언을 빼고, 대신 `write_pieces_writes_each_split_range_separately`가 기록용 Writer로 구간별 따로 쓰기(첫 조각 `at + SNI_HEAD_BYTES`, 레코드 분할 시 첫 조각 `at`)를 확인한다. `logfile.rs` 패닉 훅 테스트가 전역 훅을 바꿔 다른 테스트 패닉 메시지를 가리던 문제도 끝나면 원래 훅으로 되돌리게 고쳤다. 전체 `cargo test` 20회 연속 통과.
- 실측(디버그 exe, 임시 APPDATA·WEBVIEW2_USER_DATA_FOLDER): 스크린샷 모드에서 세션 없음 로그와 탭 줄 렌더를 확인했고, 3탭 세션+명령줄 주소로 `세션 복원: 탭 3개 ...`와 새 활성 탭을 확인했다. 라이브 실행에서 `새 탭: www.youtube.com`, `탭 전환: ...`, `탭 닫음: ...`, `닫은 탭 다시 열기: YouTube`, `세션 저장: 탭 1개` 로그와 종료 뒤 `session.json`·`settings.json`(`restore_session: true`)을 확인했다(Alt+F4 종료 코드 0).
- 문서: README·app/CLAUDE.md·CHANGELOG·RELEASE_NOTES를 구현에 맞춰 갱신했다(탭 동작 세부, 세션 저장 시점, tab 정책의 window.open, `--popup-policy tab`, 프록시 happy-eyeballs, DoH A/AAAA 동시 질의, tabs.rs·session.rs 구조, 테스트 523개, 0.9.0 SHA256). 대조 목록 23항목은 checklist 라운드 14 절에 정리했다.
- 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 523 통과·0 실패·4 무시. `scripts/verify.ps1 -TimeoutSec 600` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 523/0/4, selftest PASS YouTube, curl 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.01초, popup_check POPUP_CHECK_OK 엄격, overlay_check OVERLAY_CHECK_OK).
- 설치 프로그램: `installer/dist/sni-browser-0.9.0-setup.exe`(4.6MB, 4,820,988바이트, 파일 버전 0.9.0), SHA256 `a556ec30071ef7466556490c3371465eb28cc208999678b50adc73166405a52f`. `.sha256` 파일과 RELEASE_NOTES에 같은 값을 적었다. push·태그·릴리스·설치 실행은 하지 않았다.

## 2026-12-19 라운드 15 — 상단 메뉴 재설계와 0.10.0

- 다섯 Haiku 워커 브랜치를 main에 `--no-ff`로 병합했다: r15-theme(`05fc042`), r15-widgets(`8c052b5`), r15-tabstrip(`9d736ed`), r15-gallery(`9605995`), r15-designdocs(`c5fd200`).
- 상단 메뉴(main.rs·theme.rs·widgets.rs·tabstrip.rs): `docs/design/toolbar.md`와 지휘자 결정에 따라 탭 줄(36px)·탐색 줄(44px) 두 줄로 재설계했다. 체크박스 줄과 팝업/검색 콤보, "이 사이트" 버튼을 없앴다. 모든 아이콘은 `theme::paint_icon` 선으로 그리고(글리프 없음), 색은 `theme::color` 토큰으로 모았다. `configure_egui`가 시작 시 `theme::apply(ctx)`를 부른다. r15 모듈의 임시 `#![allow(dead_code)]`는 모두 걷어냈다.
- 탐색 줄: 뒤로·앞으로·새로고침/정지(한 버튼, 로딩 중 정지 아이콘) 아이콘 버튼 3개, 알약 주소창(왼쪽 우회 칩과 차단 수 dim 배지, 비포커스 시 호스트 text·경로 dim, 배율 배지 100% 아닐 때만, 별 26×26, 클릭 시 편집칸·자동완성 ↑↓/Enter), 오른쪽에 다운로드(항목 있을 때만+개수 배지, 누르면 ⋯ 메뉴의 다운로드 하위 목록 열림)·북마크 목록·⋯ 버튼. 아이콘 버튼 툴팁은 한국어와 단축키("뒤로 (Alt+←)", "새로고침 (F5)", "탭 닫기 (Ctrl+W)", "새 탭 (Ctrl+T)" 등).
- 우회 칩 패널: 머리(호스트, 규칙 있으면 "이 사이트 설정", 클릭 가능한 "연결 N · 실패 N"→기록 패널 토글), SNI/DoH/TLS 스위치와 상태 설명, 가림막·광고 도메인 차단 스위치, 팝업 드롭다운(뒤에서 열기(권장)·새 탭·가짜 열기·차단·같은 화면), 차단된 팝업 N 인라인 목록(항목 열기·이 도메인 차단), "이 사이트에만 적용" 스위치, 들여 쓴 "자동재생 차단", "이 사이트 설정 지우기". "이 사이트에만 적용"은 켤 때 현재 가림막·팝업·자동재생 값을 `sites.json`에 저장하고 끌 때 규칙을 지운다. SNI/DoH/TLS와 광고 도메인 차단은 `ProxyConfig` 전역이라 사이트별로 저장하지 않는다(명세 본문과 다른 점, README 화면 구성 절에 명시).
- ⋯ 메뉴: 새 탭, 닫은 탭 다시 열기, 방문 기록(개수, 최근 10개 하위 목록·기록 지우기), 다운로드(개수, 하위 목록·완료 항목 지우기·폴더 열기), 페이지에서 찾기, 확대·축소(− 100% + 인라인), 검색 엔진(현재 값, 하위 선택), 패킷 처리 기록 보기, 기록 폴더 열기. 북마크 버튼은 별도 북마크 목록 패널을 연다. 하위 목록과 차단된 팝업 목록은 별도 팝업 대신 인라인으로 펼쳐진다.
- 찾기 줄: 탐색 줄 아래 별도 줄(높이 36, 찾는 동안만)에 "페이지에서 찾기" 라벨, 입력칸, "이전"·"다음"·"닫기" 버튼, 일치 상태("일치 N건", "일치 없음"). Esc는 찾기→오버레이→주소창 순서로 닫는다.
- 하단 기록 패널: 기본 접힘. `Settings.log_panel_open`(기본 false)을 `settings.json`에 저장한다. `toggle_log_panel`이 상태를 바꾸고 "패킷 처리 기록 패널: 펼침/접힘"을 기록한 뒤 설정을 저장한다. ⋯ 메뉴, 패널 머리의 "연결 N · 실패 N", 패널의 "접기/펼치기" 모두 같은 함수를 쓴다.
- 오버레이와 웹뷰: 우회 패널·⋯ 메뉴·북마크 목록·자동완성을 `Area(Foreground)` 팝업으로 그리고 `overlay_open()`을 기존 웹뷰 숨김 판정에 합쳤다. 바깥 클릭, Esc, 전체 화면 전환, 항목 선택 시 닫는다. 시작 창 방어 복원과 단축키(찾기·오버레이·주소창 Esc 순서 포함)는 유지한다. 최근 연결 실패가 새로 생기면 우회 칩 막대를 0.6초 깜박인다.
- 레이아웃: 창 최소 폭 720px에서도 탐색 줄이 넘치지 않는다(오른쪽 버튼 폭을 빼고 주소창이 남은 폭 차지, 최소 120px). 팝업 패널은 전역 `PopupPolicy` 5값을 그대로 쓰고 `site_settings::is_valid_popup_policy`가 `tab`을 받도록 고쳤다.
- 실측 스크린샷(디버그 exe, 임시 APPDATA·WEBVIEW2_USER_DATA_FOLDER, `--screenshot ... https://example.com/`): `C:/Users/cmy/AppData/Local/Temp/r15-shots/default.png`(1120×760), `bypass-panel.png`(1120×760, `SNI_TEST_PANEL=bypass`), `min-720.png`(720×480, `SNI_TEST_SIZE=720x480`). ⋯ 메뉴는 `more-menu.png`로 따로 확인했다. `SNI_TEST_PANEL`·`SNI_TEST_SIZE`는 스크린샷 모드에서만 읽는다.
- 문서: README의 화면 구성 절을 실제 구현에 맞춰 다시 쓰고, 본문의 옛 툴바 서술(체크박스·콤보·"이동"·■·차단된 팝업 버튼·▲▼ 등)을 우회 칩 패널·⋯ 메뉴·북마크 목록·찾기 줄 기준으로 고쳤다. app/CLAUDE.md, CHANGELOG 0.10.0, RELEASE_NOTES 0.10.0, 버전 0.10.0(Cargo.toml·Cargo.lock·iss) 갱신.
- 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 570 통과·0 실패·4 무시(추가 테스트: `log_panel_open_defaults_to_closed_and_round_trips`, `shot_size_parses_wxh_inside_range`, `overlay_x_stays_inside_minimum_window_width`). `scripts/verify.ps1 -TimeoutSec 600` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 570/0/4, selftest PASS YouTube, curl 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.05초, popup_check 엄격 POPUP_CHECK_OK, overlay_check OVERLAY_CHECK_OK).
- 설치 프로그램: `installer/dist/sni-browser-0.10.0-setup.exe`(4.61MB, 4,836,162바이트, 파일 버전 0.10.0), SHA256 `c494bd0e91eb58fc722a5409300082d423e15fd98ddb062c1ae5d7422490051e`. `.sha256`와 RELEASE_NOTES에 같은 값을 적었다. push·태그·릴리스·설치 실행은 하지 않았다.

## 2026-12-19 라운드 16 — 파비콘, 탭 우클릭 메뉴·고정 탭, 업데이트 확인, 0.11.0

- 병합: r16-update(abae114, 병합 3499f45), r16-tabmenu(61a74c6·f41104e, 병합 2b585e6), r16-docs(7a4c045, 병합 5e79bc3), r16-clickbug(4fd08af, 병합 67d29d3), r16-favicon(b4d21ce, 병합 c75fa81)을 모두 `--no-ff`로 병합했다. 통합 커밋은 bbd1bce(탭 메뉴·업데이트 연결)와 02a80fb(파비콘 연결·CDN 처리·디바운스·문서 대조)다.
- 파비콘 연결: `webview.rs` IPC 핸들러가 `{"type":"favicon","href":...}` 보고를 `EngineEvent::FaviconReport(String)`로 순서 채널에 넘기고, `main.rs`가 `favicon::parse_report`로 검증해 `request_favicon`으로 넘긴다. `favicon_script()`는 로드가 끝났을 때(LoadFinished)와 주소가 바뀔 때마다(UrlChanged) 각 탭 웹뷰에 `eval`로 실행한다. 백그라운드 스레드가 `favicon::fetch`(로컬 프록시 경유, http/https, 리다이렉트 3회, 5초·64KB 제한) → `decode_to_rgba`(16×16) → `FaviconCache::put` → 채널로 결과를 보내면 UI 스레드가 `ctx.load_texture`로 올려 `TabView.favicon`에 넘긴다. 받는 동안 `favicon_pending`, 받은 뒤 `favicon_hosts`에 탭별 페이지 호스트를 둔다. 로딩 중에는 tabstrip이 기존 회전 원호를 그린다.
- CDN 아이콘 결정: 처음에는 보고 주소의 호스트가 탭 페이지 호스트와 같을 때만 받았는데, 페이지가 아이콘을 다른 호스트(CDN)에서 주는 경우를 그대로 버려 파비콘이 안 떴다. 그래서 `request_favicon`은 보고 주소가 http(s)인지만 보고 받으며, 캐시 키와 `favicon_hosts`/`favicon_pending`은 탭의 페이지 호스트로 쓴다. 늦게 도착한 결과는 poll 때 탭의 현재 페이지 호스트와 비교해 버린다.
- 파비콘 한계: `decode_to_rgba`는 PNG와 32비트 BMP(또는 내장 PNG) ICO만 지원한다(워커 명세). 4·8비트 BMP ICO만 제공하는 사이트는 디코드에 실패해 제목 첫 글자 원으로 남는다(실측 중 한 공개 사이트에서 확인). 페이지가 나중에 넣는 link 태그와 상대 경로 리다이렉트도 다루지 않는다. 실패는 `파비콘 받기 실패: <호스트>: <사유>`로 기록 파일에만 남긴다. 복원한 탭은 첫 프레임에 `favicons/` 디스크 캐시에서 호스트별로 읽어 바로 보인다.
- 탭 메뉴: `TabAction::{Reload, Duplicate, Pin, Unpin, CloseOthers, CloseToRight}`를 `reload_tab`, `duplicate_tab`, `set_tab_pinned`, `close_other_tabs`, `close_tabs_to_right`로 처리한다. 다른 탭 닫기·오른쪽 탭 닫기는 고정 탭을 남기며 `tabs::close_others`/`close_to_right`→`close_by_ids`가 닫은 순서대로 복구 스택에 쌓는다. 닫은 탭들의 웹뷰·상태·파비콘 텍스처를 지우고 활성 탭이 바뀌면 `load_active_tab`·`touch_tab`으로 새 활성 상태를 불러온다.
- 고정 탭: `tabs::pin`/`unpin`이 고정 묶음을 유지한다. 고정/해제 때 `session.json`을 바로 저장하고(`save_session_now(true)`), 세션의 `pinned`는 기존 `tabs_from_session`/`session_from_tabs`가 그대로 저장·복원한다. Ctrl+W(`close_tab`)는 고정 탭도 닫는다. 고정 탭의 ✕는 tabstrip이 숨긴다.
- 업데이트 확인: `Settings`에 `check_updates`(기본 true)와 `last_update_check`(유닉스 초, 기본 0)를 더했다. `update()`가 매 프레임 `poll_update_check`와 `maybe_start_update_check`를 부른다. 시작 30초(`UPDATE_CHECK_DELAY_SECS`) 뒤, `check_updates`가 켜져 있고, `update::should_check(last, now)`가 참이면(하루 1회) 백그라운드 스레드에서 `update::fetch_latest(proxy_port)`→`parse_latest`를 돌고 결과를 채널로 보낸다. 시작할 때 `last_update_check`를 지금으로 두고 설정을 저장한다. 새 버전이면 ⋯ 버튼 오른쪽 위에 `color::SIGNAL` 점을 찍고 ⋯ 메뉴 맨 위에 `update_menu_label`("업데이트 0.x.y 받기")을 두며, 누르면 `html_url`을 새 탭으로 연다. 자동 다운로드·설치는 없다. 최신이거나 실패하면 아무것도 띄우지 않고, 실패는 `logfile_only`로 기록 파일에만 남긴다. 우회 칩 패널에 "업데이트 확인" 스위치를 두었다.
- 업데이트 실측: `#[ignore]` 테스트 `tests::live_update_check_via_proxy_reads_latest_release`로 실제 GitHub API를 프록시 경유로 한 번 조회했다. 결과 `tag=v0.8.0 version=(0, 8, 0)`, 현재 0.11.0보다 낮아 `is_newer`가 false여서 점·메뉴 항목이 뜨지 않는다.
- 스위치 연속 클릭·설정 저장: r16-clickbug가 `toggle_switch`의 한 프레임 두 클릭 합침을 고쳤다. 이어서 지휘자가 전한 남은 후보(설정 저장이 UI 스레드를 막음)를 반영해 `save_current_settings`가 300ms(`SETTINGS_SAVE_DELAY_MS`) 뒤로 저장을 예약하고 `update()`가 때가 되면 `flush_settings`로 한 번 저장하게 했다. 종료할 때는 `on_exit`가 지금 값을 바로 저장한다.
- `favicon.rs`·`update.rs`의 임시 `#![allow(dead_code)]`를 제거하고 경고 0을 확인했다.
- 스크린샷: 임시 APPDATA·WEBVIEW2_USER_DATA_FOLDER와 `SNI_TEST_SHOT_DELAY_MS=10000`으로 디버그 exe를 띄워 `C:/Users/cmy/AppData/Local/Temp/r16-shots/favicon-tab.png`(1120×760)를 저장했다. 일반 공개 사이트(코드 호스팅) 탭에 16×16 파비콘이 보이고 `%APPDATA%/SNI Browser/favicons/<해시>.png`(936바이트)가 만들어졌다. 이 대기 환경변수는 스크린샷 모드에서만 읽는다.
- 문서 대조: README의 업데이트 항목 이름을 구현("업데이트 0.x.y 받기", 누르면 새 탭)에 맞추고, 우클릭 메뉴 6항목(닫기 포함, 다른 탭 닫기·오른쪽 탭 닫기는 고정 탭 제외), 고정 탭 폭 36·툴팁·✕ 없음·Ctrl+W 닫힘·고정 묶음 이동, 업데이트 확인 주기(30초 뒤·하루 1회)·`last_update_check`·실패 기록·패널 스위치, 파비콘 캐시 규칙·한계를 적었다. README 화면 구성 절과 CHANGELOG·RELEASE_NOTES 문구도 맞췄다.
- 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 666 통과·0 실패·7 무시. `scripts/verify.ps1 -TimeoutSec 600` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 666/0/7, selftest PASS YouTube, curl 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.24초, popup_check 엄격 POPUP_CHECK_OK, overlay_check OVERLAY_CHECK_OK).
- 설치 프로그램: `installer/dist/sni-browser-0.11.0-setup.exe`(4.7MB, 4,923,279바이트, 파일 버전 0.11.0), SHA256 `5454022fdafeda2e2945507bfbb9de7d21f6d66f60945782a2ef62191a9cfb16`. `.sha256`와 RELEASE_NOTES에 같은 값을 적었다. push·태그·릴리스·설치 실행은 하지 않았다.

## 2026-12-19 라운드 17 — 0.11.0 실측 버그 수정과 0.11.1

- 병합: r17-docs(b0a9643·0c91dd4, 병합 4c27bdf), r17-popuphide(c74809f, 병합 2465f48), r17-favspa(e4c9ba4, 병합 5a24c14)를 모두 `--no-ff`로 병합했다. 통합 커밋은 563deba다.
- 웹뷰 숨김 통일: `main.rs`의 `webview_cover_reason`을 `(fullscreen: bool, overlay_open: bool)`로 줄이고, `update()`가 `let overlay_open = widgets::any_overlay_open(ctx);`만 보고 숨김 이유를 `"오버레이"`로 남긴다. `draw_overlays`가 우회 패널(`bypass_panel`), ⋯ 메뉴(`more_menu`), 북마크 목록(`bookmarks_panel`), 주소창 자동완성(`address_suggestions`)을 그린 프레임마다 `widgets::mark_overlay(ctx, Id::new(...))`로 등록한다. 팝업 드롭다운(ComboBox)과 탭 우클릭 메뉴는 `any_overlay_open`이 egui 상태(`any_popup_open`, `is_context_menu_open`)와 tabstrip의 `mark_overlay`로 잡는다. `any_overlay_open`은 등록한 패스를 포함해 그 다음 패스까지도 열린 것으로 보므로(닫힌 뒤 한 번 더 판정해야 함) 패널이 닫히면 웹뷰가 약 100ms 뒤 다시 보인다.
- 오버레이 닫기: 오버레이가 열린 동안에는 웹뷰가 숨겨져 페이지 영역 클릭이 egui로 들어온다. `update()`의 바깥 클릭 판정에서 오버레이 사각형·열기 버튼 바깥을 누르면 `close_all_overlays(ctx)`를 부른다(자체 오버레이 + `memory_mut(|m| m.close_popup())` + `close_egui_context_menu`). `handle_ui_event`는 `UiEvent::PageFocused`와 `PagePressed`에서 주소창 포커스를 풀고 `close_all_overlays`를 부른다. `apply_shortcut`의 Esc도 오버레이·팝업·컨텍스트 메뉴가 있으면 모두 닫는다. egui 0.29의 컨텍스트 메뉴는 memory 팝업이 아니라 `BarState`를 `Id::new("__egui::context_menu")` 자리에 두므로, `close_egui_context_menu`가 `egui::menu::BarState::default().store(...)`로 닫는다(헤드리스 테스트 `close_egui_context_menu_clears_open_menu_state`).
- 같은 픽셀 반복 클릭: 원인은 앱 위젯이 아니라 winit/egui-winit의 포인터 추적이었다. winit 0.30.13(`platform_impl/windows/event_loop.rs` WM_MOUSEMOVE)은 `last_position`과 같은 좌표이면 `CursorMoved`를 내지 않고, `WM_MOUSELEAVE`→`CursorLeft`가 오면 egui-winit 0.29.1(`on_mouse_button_input`)은 `pointer_pos_in_points = None`이라 `PointerButton`을 아예 넣지 않는다. 실제 커서가 창 밖에 있는 배경 클릭은 첫 클릭 뒤 `CursorLeft`로 위치가 지워지고, 같은 픽셀을 다시 누르면 새 `CursorMoved`가 없어 클릭이 버려진다. 2~4px 옆을 누르면 좌표가 달라 `CursorMoved`가 나와 동작한다. 수정: `win32_window::install_mouse_capture`가 메인 창에 `SetWindowSubclass`(comctl32)로 `mouse_subclass`를 붙여 `WM_LBUTTONDOWN/UP`·`WM_RBUTTONDOWN/UP`·`WM_MBUTTONDOWN/UP`의 클라이언트 물리 좌표를 정적 큐(`mouse_clicks::CLICKS`)에 기록한다. `raw_input_hook`의 `inject_missing_clicks`가 큐와 이번 프레임 `raw_input.events`를 순서대로 맞춰, 이벤트에 없는 기록은 `PointerMoved`+`PointerButton`으로 보충하고, 이벤트가 낡은 위치(0.75pt 넘게 다름)를 쓰면 `PointerMoved`를 넣고 위치를 바로잡는다. 정상 마우스 클릭은 위치가 같아 그대로 지나간다. 단위 테스트는 `mouse_clicks::tests` 4개다.
- 같은 픽셀 실측: 임시 APPDATA·WEBVIEW2_USER_DATA_FOLDER와 `https://example.com/`로 디버그 exe를 띄워, 창을 찾아 칩 클릭으로 우회 패널을 연 뒤 첫 스위치(클라이언트 386,141)를 PostMessage로 클릭했다. 기준 0.11.0(`bc6c6fa`에서 export한 빌드)은 실제 마우스로 칩을 연 뒤에도 스위치 배경 클릭 4번(이동+클릭, 같은 픽셀 이동 없이 2번, 같은 좌표 이동+클릭)이 모두 무반응이었다. 수정 빌드는 같은 순서에서 `SNI 쪼개기: 끔`→`켬`→`끔`→`켬`으로 4번 모두 토글됐다. 이 실측 스크립트는 `C:/Users/cmy/AppData/Local/Temp/r17-m16-click2.ps1`·`click4.ps1`에 있다.
- 파비콘 문서: r17-favspa가 4·8비트 팔레트 ICO와 상대 경로 Location(최대 3회)을 처리하고, 스크립트가 head link MutationObserver와 pushState·replaceState·popstate 뒤 300ms 재확인으로 href가 바뀐 때만 보고한다(24비트 BMP ICO는 계속 미지원). README·app/CLAUDE.md·CHANGELOG·RELEASE_NOTES의 "8비트"·"미지원" 문구를 4·8비트와 SPA 링크 변화·상대 경로 리다이렉트에 맞게 고쳤다.
- 문서: README 테스트 수 687/7, CHANGELOG·RELEASE_NOTES의 스위치 문제 설명, app/CLAUDE.md의 0.11.1 오버레이·배경 클릭 절을 추가했다.
- 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 687 통과·0 실패·7 무시. `scripts/verify.ps1 -Quick -TimeoutSec 300` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 687/0/7, selftest PASS YouTube, curl 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK, play_check·popup_check는 -Quick으로 생략).
- 설치 프로그램: `installer/dist/sni-browser-0.11.1-setup.exe`(4.7MB, 4,930,171바이트), SHA256 `6501583b7af6cb02eb0e3d190024d3cf045715d97143b6d079f293428bb53156`. `.sha256`와 RELEASE_NOTES에 같은 값을 적었다. push·태그·릴리스·설치 실행은 하지 않았다.
- 남은 것: r17-samepixel 읽기 전용 조사 결과 보고는 마지막 확인(20:58)까지 전달되지 않아 M16이 직접 원인을 확인해 고쳤다. 위젯의 오른쪽 가장자리(스크롤바 띠 근처)나 0 지연 누름 같은 별도 각도가 보고되면 후속으로 대조한다. 배경 클릭 보충은 메인 창의 마우스 버튼 메시지만 다루며 터치·펜 입력은 그대로 egui-winit 경로를 쓴다.

## 2026-12-19 실행 테스트 PC 제어 규칙

- **사용자 지시**: 실행 테스트 때 PC 제어는 deskcrew만 사용하고 다른 제어 프로그램은 비활성화한다.
- **경로**: deskcrew는 PATH에 없고 `%LOCALAPPDATA%\deskcrew\bin\deskcrew.exe`에 있다.
- **비활성화 대상**: MCode `computer_*`(Computer Use), Chrome DevTools MCP/CDP 제어, 브라우저 자동화 도구(인앱 브라우저·browser-use), Orca Computer Use, PowerShell `SendKeys`·UI Automation 제어 스크립트.
- **반영 위치**: 루트 `CLAUDE.md`의 "실행 테스트 PC 제어 규칙 (필수)" 절, `app/CLAUDE.md`의 "워커 격리 규칙", `.claude/settings.json`의 `permissions.deny`(Chrome DevTools MCP와 computer-use·브라우저 자동화 스킬 차단)에 적었다.
- **주의**: deskcrew `--real`은 사용자 포커스를 빼앗으므로 쓰기 전에 사용자에게 확인받는다.

## 2026-12-19 라운드 18 — 0.11.1 우클릭 회귀 수정과 0.11.2

- 병합: r18-docs(c2dc073, 병합 1167de6), r18-inputcheck(f41b63a·371f5ca, 병합 f01c039)를 `--no-ff`로 병합했다. 코드 수정·정합 커밋은 a1c893c(우클릭 회귀 수정·입력 보충 우회 제거·스크롤바 숨김·SNI_INPUT_TRACE)와 f62c660(오버레이 열림·닫힘 진단과 input_check 정합)이다. 지휘자 커밋 87448ba(실행 테스트 PC 제어 규칙)도 main에 들어와 있다.
- 원인 확정: r17-samepixel 보고로 같은 자리 스위치 클릭이 무시되던 실제 원인은 우회 패널 `ScrollArea` 오른쪽 가장자리의 스크롤바 띠가 클릭을 가로채던 것임을 확인했다(0.11.1의 `SetWindowSubclass` 클릭 보충은 잘못된 우회로). r18-subclassreview 보고로 0.11.1 탭 우클릭 메뉴가 열리지 않던 회귀의 실제 원인은 r17이 더한 "바깥 클릭으로 오버레이 닫기" 블록이 같은 프레임에 들어온 누름·뗌(`pointer.any_pressed()`)에서 방금 연 메뉴까지 닫던 것임을 확인했다.
- 수정(a1c893c): `mouse_clicks` 모듈, `SetWindowSubclass`(`install_mouse_capture`), `inject_missing_clicks`, `merge_clicks` 테스트 4개를 제거했다. `update()`가 시작할 때 `overlay_was_open = self.overlay_open() || widgets::any_overlay_open(ctx)`를 잡고, 프레임 시작에 열려 있지 않았거나 `context_menu_rect(ctx)`(egui `BarState`의 `__egui::context_menu` 메뉴 사각형) 안을 누르면 바깥 클릭 닫기를 건너뛴다. `overlay_scroll_area(max_height)`가 우회 패널·⋯ 메뉴·북마크 목록·주소창 자동완성의 `ScrollArea`에 `scroll_bar_visibility(AlwaysHidden)`를 적용한다(하단 기록 패널 `ScrollArea`는 그대로). 휠 스크롤과 오른쪽 가장자리 클릭을 확인하는 헤드리스 테스트 `overlay_scroll_regression::right_edge_switch_clicks_twice_and_wheel_still_scrolls`, `context_menu_rect_reports_open_menu_area`, `input_trace_lines_name_each_pointer_event`를 추가했다.
- 진단 기록: `SNI_INPUT_TRACE=1`일 때 `raw_input_hook`이 `input_trace_lines`로 `입력: <left-down|left-up|right-down|right-up|middle-down|middle-up|wheel|move> x,y`를 기록 파일에 남긴다(좌표는 논리 egui 포인트를 반올림한 정수, wheel은 마지막 포인터 위치). `update()` 끝의 `trace_overlay_changes`가 `오버레이: 열림 <이름>`/`오버레이: 닫힘 <이름> <이유>`를 남긴다. 이름은 탭 메뉴·더보기 메뉴·우회 패널·북마크 목록·주소창 자동완성·팝업이고, 이유는 웹뷰 포커스·웹뷰 누름·Escape·전체 화면·바깥 클릭·닫기 등이다. 환경변수가 없으면 아무 줄도 남기지 않는다.
- input_check 정합(f62c660): `app/examples/input_check.rs`의 입력 종류를 실제 기록(`left-down` 등)에 맞추고 좌표를 논리 포인트로 비교한다. 누름·뗌은 Rust에서 `PostMessage`를 연달아 보내고 1px 흔들기 이동을 섞는다(실제 커서가 창 밖이면 `WM_MOUSELEAVE`→`CursorLeft`로 위치가 지워져 뗌이 버려지기 때문이며, 같은 프레임 우클릭 경로도 함께 검사한다). 탭 우클릭 뒤 0.5초 동안 메뉴 닫힘 줄이 없어야 통과한다. 단위 테스트 5개(새 `tab_right_click_expects_right_button_and_kinds_cover_every_input` 포함).
- 문서 문구: CHANGELOG 0.11.2와 RELEASE_NOTES를 실제 원인과 수정(같은 프레임 닫기 블록, 패널 오른쪽 스크롤바 띠, 창 메시지 가로채기·빠진 클릭 보충 제거, `SNI_INPUT_TRACE`·오버레이 진단, `input_check`)에 맞게 고치고 SHA256을 채웠다.
- 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 686 통과·0 실패·7 무시, `cargo test --example input_check` 5 통과. `input_check.exe <release exe>` 6회 연속 `INPUT_CHECK_OK 입력 7 건 모두 기록됨`(종료 코드 0). `scripts/verify.ps1 -Quick -TimeoutSec 300` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 686/0/7, selftest PASS YouTube, curl 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK, input_check PASS `INPUT_CHECK_OK 입력 7 건 모두 기록됨`, play_check·popup_check는 -Quick으로 생략).
- 설치 프로그램: `installer/dist/sni-browser-0.11.2-setup.exe`(4.7MB, 4,931,702바이트, 파일 버전 0.11.2), SHA256 `86f7c8e96b59e7c106d707ee7aa81950081743bca18d60d8bf25bf184e81762e`. `.sha256`와 RELEASE_NOTES에 같은 값을 적었다. push·태그·릴리스·설치 실행은 하지 않았다.
- 참고: 가운데 클릭 탭 닫기·드래그 순서 바꾸기는 PowerShell PostMessage 실측에서 `WM_MOUSELEAVE`가 뗌 메시지를 버리는 경합으로 로그 확인을 못 했고, 탭 줄 단위 테스트와 `input_check`의 middle-down/up·move·wheel·drag 전달 기록으로 확인했다.

## 라운드 20 — 자동 업데이트 결정

- 기대 해시는 GitHub releases API 자산의 `digest`(`sha256:...`)를 쓴다. 별도 `.sha256` 자산을 받는 것보다 요청이 하나 적고, API 응답은 이미 TLS로 검증된다. 해시가 없으면 자동 설치하지 않고 릴리스 페이지 열기로 돌아간다.
- 완전 무인 자동 설치 대신 "자동 다운로드 + 사용자가 누르면 설치하고 다시 시작"으로 했다. 사용 중인 탭을 갑자기 닫지 않기 위해서다.
- 다운로드 호스트는 github.com과 GitHub 자산 호스트로 제한하고, 로컬 프록시 경유라도 rustls 인증서 검증은 그대로 둔다.
- 실제 흐름 검증은 `SNI_UPDATE_TEST_CURRENT=0.1.0`으로 현재 버전을 낮춰 공개된 최신 릴리스로 업데이트되는지 본다.
- 실행 확인(2026-12-20): 0.12.0을 `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /RELAUNCH=1`로 설치하면 실행 중인 앱은 Restart Manager(`CloseApplications=yes`)가 닫고, 설치 뒤 `[Run]`의 `ShouldRelaunch` 항목으로 다시 실행되며 세션이 복원된다. `SNI_UPDATE_TEST_CURRENT=0.1.0`으로 띄우면 v0.11.2를 내려받아 "준비됨 (SHA256 확인)"을 남기고, 메뉴 "업데이트 0.11.2 설치하고 다시 시작"을 누르면 세션 저장 → 설치 프로그램 실행 → 창 닫기 → 0.11.2 설치까지 이어졌다(0.11.2 설치 프로그램에는 재실행 항목이 없어 다시 뜨지 않는 것이 정상).
- Git Bash에서 설치 프로그램에 `/VERYSILENT` 같은 인자를 넘기면 경로로 바뀌어 무시된다. `MSYS_NO_PATHCONV=1`을 붙여야 한다.

## 2026-12-20 라운드 21 — 브라우저 + 병렬 VPN 방향 결정

- 참고 자료: `C:\Users\cmy\freevpn\collector`는 VPN Gate `api/iphone` 목록을 받아 서버마다 TCP 연결 3회로 응답시간을 재고 `ranking.csv`를 만든다(연결 기능 없음). 95개 중 72개 응답, 일본 37·한국 29 위주, 한국 8~11 ms.
- OpenVPN 설정 95개가 모두 같은 형식이다(인라인 ca/cert/key, 공용 클라이언트 인증서, `AES-128-CBC`/`SHA1`, tls-auth·사용자 인증 없음). 형식이 하나라 내장 클라이언트가 현실적이다.
- 엔진은 Rust 내장 OpenVPN + smoltcp로 정했다. 외부 openvpn.exe + TAP 방식은 관리자 권한·어댑터 여러 개·배포 문제가 있고, PC의 OpenVPN은 2.4.12(2022) 구버전이다.
- VPN 출구는 `proxy.rs`의 `Connector` 지점에 끼운다(R22에서 TcpStream 대신 스트림 트레이트로 일반화).
- 속도 개선은 동시 연결을 출구 여러 개로 나누고 가장 빨리 연결된 출구를 고르는 데서 나온다. 단일 TCP 스트림은 나눌 수 없고, Range 분할 다운로드는 2단계로 미룬다.
- 분산 기본값은 사이트(등록 도메인)별 출구 고정이다. 로그인·쿠키 세션이 출구 IP 변경으로 끊기는 것을 막고, 분산을 계정 차단 우회 용도로 쓰지 않기 위해서다.
- OpenVPN 서버 인증서는 설정 `<ca>`로 체인만 검증한다(OpenVPN 기본 동작). 검증을 끄지 않는다.

## 2026-12-20 라운드 21 — ovpn 워커 이어받기 결정

- 클라이언트 인증서 제출: VPN Gate 공용 `<cert>`는 X.509 v1이라 rustls `with_client_auth_cert`가 `UnsupportedCertVersion`으로 거부한다. `tls.rs`는 키를 제공자로 읽고 `CertifiedKey::new`로 직접 만든 뒤 `with_client_cert_resolver`로 제출한다. 우리 쪽 인증서 검증은 하지 않는다(서버가 검증한다). 서버 인증서는 여전히 `<ca>` 체인 검증이며 꺼지지 않았다.
- 데이터 채널 헤더: P_DATA_V2는 4바이트(opcode<<3 | key_id, peer-id 24비트)로 고쳤다. 앞선 코드는 3바이트로 잘못 썼다. 실제 연결은 P_DATA_V1만 쓴다.
- 제어 opcode 판정: `is_control_opcode`가 P_DATA_V1(6)을 제어로 봤다. 데이터 프레임이 제어 디코드 실패로 세션을 끊을 수 있어 1..=5, 7, 8로 좁혔다.
- X.509 이름: `name_to_string`은 Name의 내용(SEQUENCE 헤더 벗김)을 받는다. 앞선 코드는 헤더 포함 DER을 기대해 빈 문자열이 나왔다.
- 실측(2026-12-20, `ovpn_probe list.csv 5`): 상위 TCP 5곳 전부 핸드셰이크 성공(43~100 ms), PUSH_REPLY의 `ifconfig`는 net30 형식(`10.211.1.33 10.211.1.34`, 두 번째 값이 원격 피어), `route-gateway`·`dhcp-option DNS`·`ping 3`·`ping-restart 10`을 받았다. 터널 안 DNS 질의(1.1.1.1:53, example.com A)에 5곳 모두 A 응답. ARP·DHCP 없이 L3로 동작하므로 R22 netstack에서 ARP·DHCP는 필요 없다. 복호화 실패 0건.
- 주의: 서버 두 곳(211.51.70.253, 222.117.16.150)이 같은 터널 IP `10.211.1.89`를 받았다. 출구가 서로 다른 세션이라 문제 없지만 같은 풀에 섞을 때 IP로 세션을 구분하지 않는다.
- git: 이 브랜치(`mikichat/r21-ovpn`)에는 upstream이 없어 `git pull`을 할 수 없었다. 지휘자 지시에 따라 push하지 않았다.
- R21 결과: VPN Gate 클라이언트 인증서가 X.509 v1이라 rustls `with_client_auth_cert`가 거부해 `CertifiedKey`를 직접 만들어 제출한다(서버 쪽 검증이라 우리 보안과 무관). 서버 인증서는 `<ca>` 체인·유효기간·TLS 서명을 검증한다. PUSH_REPLY는 `ifconfig 10.211.x.y 10.211.x.(y+1)`, `dhcp-option DNS 10.211.254.254`, `ping 3`, `ping-restart 10`이고 ARP·DHCP가 필요 없다.
- R21 결과: rustls로 www.vpngate.net 직접 GET은 os error 10054(RST), curl(Schannel)은 200. R22에서 프록시(SNI 분할) 경유로 받는다.
- R22 계약: `app/src/vpn_api.rs`(VpnStream, Router, VpnDialer, VpnStatus). VPN 모드에서 출구 연결이 실패하면 직접 연결로 새지 않고 502를 낸다.
- R22 통합 원인 확인: www.vpngate.net은 TLS 1.2 CBC 암호(ECDHE-RSA-AES256-SHA384)만 받는다(openssl `-tls1_3`은 10054, `-tls1_2`는 성공). rustls는 AEAD만 지원해 연결할 수 없으므로 목록은 System32 `curl.exe`(Schannel, `--proto =https`, 8 MiB, 30초, 창 없음)로 받는다. 국내 http 주소는 응답이 없다.
- R22 실측: 출구 3개 연결 뒤 api.ipify.org가 출구 IP를 보이고 YouTube 홈이 출구 1·2·3에 나뉘어 로드됨. 출구 준비 전 들어온 연결은 직접 연결로 새지 않고 502로 끝난다(시작 직후 9건).
- R23 시작 대기: dial은 건강한 출구가 없고 시작 단계(`booting`)가 도는 중이면 Condvar로 `timeout`(프록시는 10초)까지 기다린다. 기다림은 라우팅 전에 한다. 시작이 끝났는데 출구가 없으면 기다리지 않고 기존 `NoExit` 오류(502)로 끝난다. 직접 연결로 새는 경로는 없다. 기다린 시간은 연결 수립 지연 기록에 넣지 않는다.
- R23 빠른 시작 순서: VPN Gate 점수(score) 내림차순, 같으면 핑(ping) 오름차순이다. 공식 설명이 없어 점수가 높을수록 좋다고 본다. 목표 수 + 2개를 동시에 시도한다. 여분으로 붙은 연결은 목표 수에 찼으면 닫는다. 교체(헬스 점검)는 여분 없이 목표 수만 채운다.
- R23 측정: 전체 TCP 측정은 목록을 받은 뒤 백그라운드에서 한다. 결과는 `vpngate-probe.csv`(`ip:port`,평균 ms,측정 unix 초)에 1시간 캐시하고, 캐시에 있는 서버는 다시 재지 않는다. 측정 결과는 아직 시도하지 않은 후보의 순서에만 쓴다(교체 순위). 빠른 시작 순서를 바꾸지 않는다.
- R23 실패 기억: 연결 단계 실패(AUTH_FAILED, 핸드셰이크 실패, TCP 시간 초과, 연결 거부)를 모두 같은 규칙으로 `ip:port`에 30분 기억한다. 거부까지 넣은 것은 시간 초과만 기억하면 거부하는 서버가 매번 다시 나오기 때문이다. 기억은 메모리에만 두고 풀이 끝나면 사라진다.
- R23 헬스 점검 주기를 15초에서 5초로 줄였다. 끊긴 출구를 15초 안에 찾아 교체하라는 요구를 맞추려고 한다. 점검은 잠금과 목록 순회뿐이고 새 연결은 빈 자리가 있을 때만 연다.
- R23 실서버 교체: `NetExit`가 서버 TCP 소켓의 복제 핸들을 든다. 테스트(`cut_tcp`, `#[cfg(test)]`)가 그 핸들을 `shutdown(Both)`하면 세션이 `데이터 단계: 서버가 TCP 연결을 닫았습니다`로 실패하고, 헬스 점검이 출구를 빼고 고정을 푼 뒤 다음 후보를 붙인다. 실측 4.2초.
- R23 실측(2026-12-20, `vpn_bench`, 목록 `list.csv`): 새 목록 출구 1개 첫 출구 0.9초, 새 목록 3개 첫 출구 1.2초·목표 8.3초(KR 서버가 마지막에 붙음), 캐시 3개 첫 출구 1.1초·목표 1.4초. 6개 동시 다운로드는 출구 3개 새 목록 0.94 MB/s, 캐시 0.45 MB/s였고, 출구 1개는 한 건이 읽기 시간 초과로 끝났다(원인은 보지 않음).
- R23 git: 이 브랜치(`mikichat/r23-pool`)에는 upstream이 없어 `git pull`이 실패했다. 지휘자 지시에 따라 push하지 않았다.

## 2026-12-21 라운드 24 — 사이트별 VPN 자동 선택

- VPN 범위를 `auto`와 `all`로 나눴다. `auto`는 VPN 모드가 켜져 있어도 일반 사이트를 직접 보내므로 0.13.0의 "VPN 모드면 직접으로 새지 않음"과 의미가 다르다. 그래서 0.13.0에서 VPN 모드를 켜 둔 설정(`vpn_scope` 키 없음 + `vpn_mode` 켬)은 `all`로 옮겨 기존 동작을 지킨다.
- 자동 전환은 같은 CONNECT 안에서 한다. 직접 경로의 모든 전략이 실패하면 이미 받은 첫 TLS 레코드를 VPN 출구로 다시 보낸다. 브라우저는 재시도 없이 그 연결을 그대로 쓴다.

## 2026-12-21 라운드 24 — 사이트별 VPN 경로 UI·설정 워커 결정

- 범위 값의 원천은 `RouteTable`이다. `Settings.vpn_scope`와 App은 따로 들지 않고 `routes.scope()`에서 읽어 저장한다. 표와 설정이 어긋나지 않게 하려는 것이다.
- `vpn_scope` 마이그레이션: 키가 없거나 모르는 값이면 `vpn_mode`를 본다(켜져 있었으면 all, 아니면 auto). 모르는 값을 키 없음과 같이 다룬 것은 다른 설정 키의 잘못된 값 처리와 맞추기 위해서다.
- `SiteRule.route`는 명세대로 `Option<String>`이다. `direct`·`vpn`만 통과하고 `auto`는 `None`으로 둔다. 변환은 `SiteRoute::parse`로 한다.
- 경로만 있는 규칙은 사이트 설정이 아니다(`has_site_settings`). 우회 패널의 "이 사이트에만 적용"과 "이 사이트 설정 지우기"가 이 값으로 판단하므로, 경로를 고른 것만으로 스위치가 켜지지 않는다.
- "이 사이트에만 적용"을 끄거나 "이 사이트 설정 지우기"를 누르면 `clear_site_settings`로 가림막·팝업·자동재생만 지우고 경로는 남긴다. 경로는 VPN 영역에서 따로 고르는 값이어서 함께 지우면 사용자가 고른 경로가 사라진다.
- 칩 글자: 명세의 VPN·자동 외에 `Direct`를 "직접"으로 보인다. 명세의 "정도"에 맞춘 최소 확장이다. `bypass_chip`의 `vpn_on: bool`을 `vpn_label: Option<&str>`로 바꿨다. 라벨 결정을 칩 밖에서 하려고 widgets.rs의 기존 함수 시그니처를 한 군데 고쳤다.
- 학습 목록은 빈 `Vec`과 `// R24 통합` 자리로 둔다. `routes.learned()`가 생기면 그 Vec을 채우고, "해제"의 `routes.forget`을 연결한다.
- App의 `routes`는 아직 `ProxyConfig`와 다른 Arc다. 생성식은 이 Task 범위 밖이라 건드리지 않았고, 통합 때 `// R24 통합` 주석 자리에서 묶는다.
- git: 이 브랜치(`mikichat/r24-ui`)에는 upstream이 없어 `git pull`을 할 수 없었다. 지휘자 지시에 따라 push하지 않았다.

## 2026-12-21 라운드 25 — 출구 풀 국가별 출구와 UDP 후보 워커 결정

- 국가 출구는 기본 출구(`State.exits`)와 따로 `CountryPool` 맵에 둔다. 목록 전체(`State.servers`)를 bootstrap에서 저장해 두고 국가 출구는 `vpn_countries` 필터와 무관하게 그 나라 서버만 고른다.
- `dial_in(.., Some(code))`는 그 나라 건강한 출구가 없으면 후보 수만큼(최대 2, 전체 상한 10 안) 워커를 띄우고 Condvar로 첫 출구를 기다린다. 후보가 없거나 모두 실패하면 기다리지 않고 `io::Error(NotConnected, "<국가> 출구를 붙이지 못했습니다: <사유>")`로 끝낸다. 다리 연결 실패 재시도(fallback)도 같은 나라 출구 안에서만 한다.
- 국가 출구 유휴 정리 기준 시각은 주입 가능한 `Core.clock`을 쓴다. `last_used`는 dial_in·시도 중·열린 연결이 있을 때 갱신하고, 10분 동안 활동이 없으면 health_check가 출구를 닫고 router.forget_exit를 부른다.
- UDP 지연 측정: TCP connect 측정으로는 UDP 서버를 잴 수 없어 VPN Gate 목록의 `ping_ms`를 대신 쓴다(OpenVPN 하드 리셋 왕복 측정은 이번 범위에서 하지 않음). 기본 출구 순서는 UDP에 `UDP_LATENCY_MARGIN_MS=25`를 더해 TCP 40 ms와 UDP ping 5 ms일 때만 UDP가 앞선다(동률이면 TCP 먼저). 국가 출구는 TCP 후보(가까운 순)를 먼저 두고 UDP 후보를 뒤에 두어, TCP가 2개 미만이거나 실패했을 때만 UDP가 뽑힌다.
- `Session::connect_udp`는 이 브랜치(a3946fe)에서 아직 미지원 오류를 돌려주므로 UDP 후보는 시도하면 실패로 기억된다. r25-udp 병합 뒤 그대로 동작한다.
- `SiteRouter`는 고정 출구 id가 이번 route 호출의 출구 목록에 없으면(다른 묶음의 출구) 그 고정을 지우고 새 묶음에서 경쟁한다. 같은 사이트가 기본 출구에 고정된 뒤 국가 출구로 바뀌어도 다시 고정된다.
- 실측 `vpn_bench --country JP`: JP 출구 1(vpn615046637) 1.01초 연결, example.com:80 200 OK, speed.cloudflare.com 2MB 0.61초 3.26 MB/s. 기본 출구 후보는 `countries: ["__none__"]`로 비워 국가 경로만 쓴다.

## 2026-12-21 라운드 26 — 병렬 VPN 경로 개선 (지휘자 결정)

- 사용자 요청 "병렬 vpn 부분 좀더 개선". 세션에 ultracode가 켜져 있어 Orca 워커 대신 Workflow 에이전트로 분석·구현·검토를 돌린다. 구현 에이전트는 지휘자가 만든 워크트리(`orca/workspaces/unicornhttps/r26-*`)에서 커밋만 하고, 병합·푸시는 지휘자가 한다.
- 디스크가 97%(남은 37 GB)라 새 target 폴더를 만들지 않고 끝난 워커의 `%TEMP%\sni-targets\mikichat-r2x-*`를 재사용한다(의존성 빌드가 이미 있다).
- 분석에서 나온 항목 중 대역폭 기반 느린 출구 교체는 넣지 않는다. bytes_in 증분은 수요와 용량을 나누기 어려워 추정이 되고, 실측(vpn_bench) 없이 교체 규칙을 정하면 멀쩡한 출구를 버릴 수 있다.
- SOFT_RESET 재협상은 사용자 기록 1.1 MB에 0건이라 미룬다.
- 997(ERROR_IO_PENDING): MSDN상 SO_RCVTIMEO 시간 초과 뒤 소켓 상태는 정의되지 않는다고 되어 있지만, 실제로는 읽을 데이터가 아직 없다는 뜻으로 돌아온 것이라 시간 초과로 보고 다음 읽기를 계속한다. 이 값 때문에 출구가 진짜로 죽었다면 ping-restart와 새 탐침이 잡는다.
- `ExitView`에 필드를 더하는 방식으로 계약을 바꿨다. `open_streams`는 UI·기존 의미 그대로 두고, 라우터 부하 계산만 `busy_streams`로 옮긴다.
- 사용자 요청으로 실행 중이던 워크플로를 멈추고 남은 검토·수정을 MiniMax(`minimax-code`) Orca 워커 4개로 넘겼다. 기존 워크트리에서 이어 하므로 `--worktree path:<경로>`를 썼고, 이때 `--name`은 새 워크트리 전용 옵션이라 빼야 한다.
- 병합 순서 route → busy → dial → probe → fill. fill이 `fill()`을 비동기(워커 핸들 반환)로 바꿔, 다른 브랜치가 더한 테스트의 `core.fill(0)`을 `fill_wait`로 바꿨다.
- probe 워커가 거절한 지적(health_check가 `failure_reason` 대신 `removal_reason(now)`을 씀)은 의도다. dial 실패만으로는 빼지 않고 탐침으로 확인하는 규칙이 그 함수에 있다.
- 처리량 측정은 출구가 모두 건강할 때라 헤지 효과가 드러나지 않는다. 멈춘 출구를 실서버로 만드는 도구는 없어서(끊기 훅은 cfg(test)) 이번에는 만들지 않았다.
