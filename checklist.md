# 체크리스트 — WebView2 브라우저 전환과 반복 개선

## 계획

egui 창 안에 WebView2(wry 자식 웹뷰)를 넣고, 앱 내부 로컬 HTTP 프록시(127.0.0.1)가 CONNECT 요청을 받아 DoH로 이름을 해석하고 ClientHello를 분할해 보낸다.
웹뷰는 `--proxy-server`로 이 프록시만 쓰고 QUIC은 끈다.
기존 텍스트 파이프라인(`fetch`, `--selftest`)은 진단용으로 남기고 알려진 버그를 고친다.

**완료 기준**: 앱에서 유튜브 영상 페이지를 열어 영상이 재생된다(`video.currentTime`이 증가). 프록시 로그에 해당 연결의 ClientHello 분할이 남는다.

## 라운드 1 — 모듈 작성과 버그 수정 (워커 5개, 파일 소유 분리)

- [x] W1 `html.rs` 버그: 이중 엔티티 해석, 이름·16진 엔티티, 따옴표 charset, 닫히지 않은 script/style, 블록 태그 줄바꿈, EUC-KR 정식 해독(encoding_rs)
- [x] W2 `proxy.rs`, `dns.rs` 신규: CONNECT/평문 HTTP 프록시, ClientHello 분할, DoH 해석
- [x] W3 `webview.rs` 신규: wry 자식 웹뷰 래퍼(프록시 설정, QUIC 끔, 탐색·경계 조정)
- [x] W4 `main.rs` 버그: 오류 페이지 표시, chunked 헤더 판별, 중지 취소, 기록 인덱스, 죽은 코드·경고
- [x] W5 `tls.rs`/`doh.rs`/`hello.rs`: 단위 테스트, DoH chunked 응답 처리, DoH 대체 서버

## 라운드 2 — 통합

- [x] W1 main.rs 통합: 프록시 시작, 웹뷰 본문, 툴바·이벤트 연동, `--proxy-only`, 텍스트 GUI 제거, dns::resolve 사용
- [x] W2 webview.rs: SPA 주소 감지(IPC), 자동재생 정책, stop/focus/url, 다운로드
- [x] W3 tls.rs/doh.rs: deprecated 근본 수정, parse_answers 엄격화, 공용 dechunk, 연결 제한 시간
- [x] W4 proxy.rs/dns.rs: split_plan 사용, 다중 IP·연결 제한 시간, 중계 종료 처리, 통계, 부하 테스트
- [x] W5 examples/play_check.rs: 유튜브 재생 자동 판정 하네스(프로세스 내 프록시)

## 라운드 2 결과

- [x] 하네스 실측: 프록시를 거쳐 유튜브 재생 성공(`PLAY_OK t=6.59`), googlevideo 연결도 SNI 1바이트 분할
- [ ] 앱 본체 GUI 재생 확인: WebView2가 포커스를 가지면 주소창에 키 입력이 안 되는 버그로 막힘

## 라운드 3 — 사용성과 품질 (워커 5개)

- [x] W1 main.rs/webview.rs: 포커스 전환, 단축키, 전체 화면, 시작 URL 인자, stop/url 사용, dechunk 중복 제거, 로그 패널 토글
- [x] W2 README.md/app/CLAUDE.md 갱신
- [x] W3 play_check: 다중 URL, 품질 지표, 탐색(seek), 비교 모드
- [x] W4 tls.rs/dns.rs: DoH keep-alive 재사용, 부정 캐시, 진행 중 질의 합치기, TTL
- [x] W5 릴리스 프로필, 아이콘·버전 정보, scripts/package.ps1

## 라운드 3 결과

- [x] 앱 본체 GUI에서 유튜브 재생 확인(deskcrew 실측: Ctrl+L로 Big Buck Bunny 이동, 영상 장면 진행, googlevideo 연결 SNI 1바이트 분할) — **완료 기준 통과**
- [x] deskcrew 백그라운드 클릭으로는 egui 주소창이 키 포커스를 못 가져옴 — 원인은 창이 전경이 아니면 egui가 텍스트 포커스를 주지 않는 것. 실제 입력(--real)에서는 동작 확인

## 라운드 4 — 설치 프로그램과 마무리 (워커 5개)

- [x] W1 installer/sni-browser.iss + scripts/build-installer.ps1 (한국어/영어 선택, 바로가기, WebView2 확인)
- [x] W2 릴리스 콘솔 창 숨김, 이름 'SNI Browser', 포커스 견고화, iframe 단축키, ■ 검증
- [x] W3 proxy 간헐 실패 테스트 근본 수정 (원인: Windows connect_timeout 소켓 종료 문제와 테스트 포트가 동적 범위와 충돌. 수정 후 30회 연속 통과)
- [x] W4 README/app/CLAUDE.md 확정
- [x] W5 scripts/verify.ps1 회귀 검증
- [x] 지휘자: setup.exe 대화형 설치를 deskcrew로 실행(언어 선택 포함), 설치된 앱의 메뉴·버튼 클릭 테스트
  - 설치: 설치 모드(현재 사용자), 언어 선택(한국어 기본, English 있음), 대상 위치, 바탕화면 바로가기, 설치, 지금 실행 — 모두 정상. 바로가기 'SNI 브라우저', 시작 메뉴 제거 바로가기 생성
  - 앱: 썸네일 클릭 이동, ◀ ▶ ⟳ ■, SNI/DoH 체크박스(끄면 '분할 설정이 꺼져 있음 · 1조각'), 지우기, 접기/펼치기, 유튜브 전체 화면(f) 진입·해제, 영상 재생, 주소창 입력(--real) — 모두 정상

## 라운드 4 최종 검증

- [x] scripts/verify.ps1 전 단계 통과(경고 0, 테스트 80/0/4, selftest, 프록시 200, PLAY_OK 재생 시작 0.91초)
- [x] 설치 프로그램 재빌드(4.38MB) 후 deskcrew로 덮어쓰기 설치, 설치본에서 Big Buck Bunny 재생(2초→30초) 확인

## 남은 과제 (다음 작업 후보)

- [ ] 덮어쓰기 설치 때 '바탕 화면에 바로가기 만들기'가 꺼진 상태로 표시됨(첫 설치는 켜짐)
- [ ] 앱 프록시 bind(0) 포트가 동적 포트 범위와 겹칠 가능성(테스트에서 확인된 충돌 유형)
- [ ] proxy 테스트 connect_forwards의 첫 읽기 크기 검사가 타이밍에 의존
- [ ] tls.rs build_config의 deprecated 허용(근본 해결은 aws_lc_rs 전환)

## 라운드 5 — TLS 레코드 분할 (워커 5개)

배경: SNI 기반 차단 사이트 하나가 현재 TCP 분할로는 연결 리셋(10054)이 난다. 같은 IP에 다른 SNI는 통과한다.
완료 기준: 차단 호스트에 앱 프록시로 TLS 핸드셰이크와 HTTP 응답 성공, 유튜브 재생 회귀 없음.

- [x] W1 tls.rs/hello.rs/proxy.rs: fragment_hello_records 구현, 프록시·selftest 적용
- [x] W2 examples/dpi_probe.rs: 전략별 실측 도구
- [x] W3 main.rs/webview.rs: 'TLS 레코드 분할' 체크박스, settings.json 저장
- [x] W4 play_check --no-tlsrec/--handshake-only, verify.ps1 -BlockedHost
- [x] W5 README/app/CLAUDE.md, 버전 0.2.0

## 라운드 5 결과

- [x] dpi_probe 실측: TCP 조각만 쓴 전략(a~c)은 차단 호스트에서 3/3 리셋, TLS 레코드 분할 전략(d~h)은 3/3 성공
- [x] verify.ps1 -BlockedHost 전 단계 통과(테스트 94/0/4, 유튜브 PLAY_OK, 차단 호스트 selftest OK, 프록시 HTTP 302)
- [x] 설치 프로그램 0.2.0을 deskcrew로 덮어쓰기 설치, 설치본으로 차단 호스트 접속 성공(로그: TLS 레코드 3개, TCP 조각 29~30개) — **완료 기준 통과**

## 라운드 6 — 팝업 차단 (Haiku 워커 5개 + MCode)

배경: 동영상 플레이어 iframe의 재생 버튼이 광고 팝업(window.open)을 열고, 앱이 새 창 요청을 같은 화면에서 열어 영상 페이지가 광고로 바뀐다.
완료 기준: 새 창 요청 기본 차단, 영상 페이지 유지, 차단 팝업 다시 열기 가능, 설치본 테스트.

- [x] W1 webview.rs: PopupPolicy 구현, 클릭재킹 탐색 검토, popup_check 예제
- [x] W2 main.rs: '팝업 차단' 체크박스, 차단된 팝업 메뉴, settings.json popup_block
- [x] W3 installer: 덮어쓰기 설치 때 바탕화면 바로가기 체크 유지
- [x] W4 verify.ps1: popup_check 단계
- [x] W5 README/app/CLAUDE.md, 버전 0.3.0
- [x] MCode M1: 라운드 5·6 코드 리뷰(읽기 전용)
- [x] MCode M2: 라운드 6 브랜치 병합·빌드·verify·설치 프로그램 빌드
- [ ] 지휘자: deskcrew 설치 테스트, 동영상 페이지 재생 버튼 동작 확인

### 라운드 6 통합 결과 (MCode M1·M2)

- M1: r6-popup(`fb50248`)·r6-installer(`8baa0f6`)을 main에 --no-ff 병합, 경고 0·테스트 99/0/4, popup_check `POPUP_CHECK_OK`. 리뷰에서 tls.rs `fragment_hello_records_with_cuts`의 SNI 위치·길이 덧셈 넘침 패닉을 찾아 재현 테스트와 함께 수정(`b557ec1`).
- M2: r6-ui(`0a553cb`)·r6-tests(`9209071`)을 main에 --no-ff 병합, 차단된 팝업 메뉴가 '(빈 주소)' 표시용 라벨을 열지 않고 클릭 불가로 보여 주며 차단 주소는 `open_in_view`로 열도록 수정(`f8c7112`).
- M2 verify.ps1 전 단계 PASS: 경고 0, 테스트 102/0/4, selftest YouTube, 프록시 HTTP 200, PLAY_OK 재생 시작 1.18초, POPUP_CHECK_OK.
- M2 설치 프로그램 빌드: `installer/dist/sni-browser-0.3.0-setup.exe` (4.4MB, 4,613,487바이트). 설치 실행과 설치본 테스트는 지휘자 몫으로 남음.

## 라운드 7 — 가짜 팝업 (Haiku 워커 4개 + MCode)

배경: 동영상 사이트의 플레이어 iframe이 재생 버튼을 누를 때마다 광고 팝업(window.open)을 열고, 광고가 열렸다고 기대하는 스크립트가 다음 클릭을 막는 문제가 있었다.
완료 기준: 가짜 열기 기본 정책, 모든 프레임 영상 상태 로그, 광고 도메인 차단(기본 끔), 문서·예제·검증·설치 프로그램 0.4.0.

- [x] H1 r7-adblock: `proxy.rs`/`dns.rs` 광고 도메인 차단(403, 내장 33개 + `blocklist.txt`, 하위 도메인 일치, 60초 mtime 재로드)
- [x] H2 r7-docs: README·app/CLAUDE.md 라운드 7 초안과 버전 0.4.0(`Cargo.toml`, `Cargo.lock`, iss)
- [x] H3 r7-playcheck: `play_check` iframe 영상 판정, `--click <선택자>`·`--click-count`·`--click-interval-ms`, `--popup-policy fake|block|same`
- [x] H4 r7-popupcheck: `popup_check` 재생 시나리오 6건(정책 3 × 최상위/iframe)과 `--allow-pending`, `verify.ps1` 실패 줄 탐색 수정
- [x] MCode M3: `webview.rs` FakeOpen 창·정책 전파·모든 프레임 `VideoStatus`, `main.rs` 팝업 콤보·광고 도메인 차단 체크박스·영상 상태 로그 (`f7b5a83`, `4b99c86`)
- [x] MCode M4: r7 브랜치 네 개 `--no-ff` 병합(`6473d56`, `062b664`, `5bd4fcc`, `10f2961`), 문서 정합성 수정, `popup_check` 로컬 HTTP 서버 수정, verify 전 단계 PASS, 설치 프로그램 0.4.0 빌드

### 라운드 7 통합 결과 (MCode M4)

- H1~H4 병합 뒤 문서가 구현 전 추정으로 쓰인 부분(설정 값 `fake_open`/`same_view`, 예전 `popup_block` 호환, 팝업 UI 체크박스, 영상 로그 문구, 광고 목록·`blocklist.txt` 규칙, `play_check`/`popup_check` 옵션, 설치 경로)을 실제 구현에 맞게 고쳤다.
- 엄격 `popup_check`가 FakeOpen 차단 목록 0건으로 실패한 원인은 wry가 `file:///C:/...` 출처 IPC를 URI 파싱 단계에서 버리는 것이었다. `popup_check`가 검증 페이지를 127.0.0.1 로컬 HTTP 서버로 제공하도록 고쳐 `POPUP_CHECK_OK`를 확인했다.
- M4 verify.ps1 전 단계 PASS: 경고 0, 테스트 118/0/4, selftest YouTube, 프록시 HTTP 200, PLAY_OK 재생 시작 0.98초, POPUP_CHECK_OK.
- 광고 도메인 차단 연결 확인: 툴바 체크박스가 `self.settings.block_ads`(=`ProxyConfig.block_ads`)를 바꾸고 `on_setting_changed`로 저장되며, `--proxy-only`는 `block_ads=false`로 고정 시작한다. 프록시 단위 테스트가 켬/끔 403 동작을 검증한다.
- M4 설치 프로그램 빌드: `installer/dist/sni-browser-0.4.0-setup.exe` (4.42MB, 4,638,947바이트). 설치 실행과 설치본 테스트는 지휘자 몫으로 남음.

## 라운드 8 — 뒤에서 열기 (Haiku 워커 4개 + MCode)

배경: 광고 팝업이 실제 페이지로 로드되어 노출 기록(쿠키 등)이 남아야 다음 클릭이 플레이어로 넘어가는 사이트가 있다. 가짜 열기로는 다음 클릭도 팝업이 반복됐다.
완료 기준: 보이지 않는 실제 팝업(뒤에서 열기) 기본, 사용자 차단 도메인 항상 적용, 프레임 영상 감시 누락 수정, 문서 정합성, 검증·설치 프로그램 0.5.0.

- [x] H1 r8-blocklist: `proxy.rs` `add_user_block_domain` 구현, `dns.rs` `registrable_domain`(`aaf57b5`)
- [x] H2 r8-docs: README·app/CLAUDE.md 라운드 8 초안과 버전 0.5.0(`3b3ba44`, `7b2eb31`)
- [x] H3 r8-popupcheck: `popup_check` 쿠키 시나리오 6건·`RESULT_JSON`, `verify.ps1` 팝업 실패 시나리오 이름 표시(`7e8300e`, `bc74411`)
- [x] H4 r8-playcheck: `play_check` `--popup-policy background`·`--click-until-play`(`7ebec58`)
- [x] MCode M5: `webview.rs` Background 숨긴 웹뷰(`NewWindowResponse::Create`, 최대 2개, 15초, 소리 끄기, 안쪽 팝업 Deny, `hidden_popup_count`), `main.rs` 뒤에서 열기 기본·콤보·로그·차단 메뉴 항목·이 도메인 차단 버튼·테스트 (`3aefca9`, `85153a0`)
- [x] MCode M6: r8 브랜치 네 개 `--no-ff` 병합(`72cb839`, `96e09a4`, `28d8983`, `5b3760b`), 사용자 차단 도메인 항상 적용(`7c0e1b0`), 프레임 영상 감시 수정(`e3eb72f`), 문서 정합성(`0c6bc43`), verify 전 단계 PASS, 설치 프로그램 0.5.0 빌드

### 라운드 8 통합 결과 (MCode M6)

- H1~H4 브랜치는 파일 범위가 겹치지 않아 충돌 없이 `--no-ff` 병합했다.
- 사용자 차단 도메인은 '광고 도메인 차단' 설정과 상관없이 항상 막는다. `AdBlocklist`를 내장/사용자 규칙으로 나눠 `is_blocked_with(host, now, builtin)`로 판정하고, '이 도메인 차단'은 `dns::registrable_domain`으로 등록 도메인을 만들어 `add_user_block_domain`을 부르며 활성 목록을 즉시 다시 읽는다. README의 잘못된 설명(예전 `popup_block` 호환, Background가 가짜 창을 돌려준다는 설명, 닫힘 로그 주소, `PLAY_AFTER_CLICKS` 표기, `block_ads`가 사용자 목록에도 적용된다는 설명)을 실제 구현에 맞게 고쳤다.
- 프레임 영상 감시 누락의 원인은 iframe 초기화 스크립트가 첫 `about:blank` 문서(readyState complete) 시점에 실행되면 MutationObserver와 DOMContentLoaded 리스너가 실제 문서가 아닌 이전 문서에 붙는 것이었다. 0.5초마다 지금 `document`를 다시 보고 문서가 바뀌면 관찰자를 다시 붙이며, `load`/`pageshow`에서도 다시 훑고, 이미 재생 중인 video는 즉시 보고하며 `playing`/`ended`를 받도록 고쳤다. 로컬 iframe 영상 페이지로 `play_check` 10회 반복에서 10/10 `PLAY_OK`(수정 전에는 5회 중 3회 실패)를 확인했다.
- 엄격 `popup_check` `POPUP_CHECK_OK`: 쿠키 시나리오 6건에서 Background 최상위·iframe만 재생 표시, FakeOpen·Block은 표시 없음, 숨긴 팝업 최대 2.
- M6 verify.ps1 전 단계 PASS: 경고 0, 테스트 141/0/4, selftest YouTube, 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.25초·현재 5.41초, popup_check POPUP_CHECK_OK(86.4초).
- M6 설치 프로그램 빌드: `installer/dist/sni-browser-0.5.0-setup.exe` (4.44MB, 4,656,787바이트). 설치 실행 금지 지침에 따라 설치 실행은 하지 않았다.

## 라운드 9 — 가림막·레이어 광고 제거 (Haiku 워커 4개 + MCode)

배경: 동영상 페이지가 최상위 문서에 투명한 전체 화면 클릭 가림막을 깔고 고정 위치 레이어 광고를 띄워, 첫 클릭이 플레이어에 닿지 않고 재생 버튼을 여러 번 눌러야 했다.
완료 기준: 첫 클릭에 바로 재생, 레이어 광고가 화면에 안 보임, 제거 기본 켬, 검증 예제·문서·설치 프로그램 0.6.0.

- [x] H1 r9-docs: README·app/CLAUDE.md 라운드 9 문서와 버전 0.6.0(`f8f4f74`, `af285c6`, `bab5d8b`)
- [x] H2 r9-overlaycheck: `overlay_check` 예제 — 실제 마우스 메시지로 제거 켬/끔 대조 검증(`2ad64c0`)
- [x] H3 r9-verify: `play_check --first-click`, `verify.ps1` overlay_check 단계(`6aac0a0`, `a8319cb`)
- [x] H4 r9-fpcheck: `overlay_fp_check` 예제 — 정상 고정 요소 오탐 검사(`fe9028e`)
- [x] MCode M7: `webview.rs` 모든 프레임 제거기·IPC 보고·`set_remove_overlays`·`poll_overlay_removals`, `main.rs` `remove_overlays` 설정·체크박스·페이지별 묶음 로그(`23b4344`, `1617c18`)
- [x] MCode M7: r9 브랜치 네 개 `--no-ff` 병합(`228fd33`, `10150f5`, `4ad4e86`, `0fc565c`), 문서 정합성, verify 전 단계 PASS, 설치 프로그램 0.6.0 빌드

### 라운드 9 통합 결과 (MCode M7)

- **가림막(catcher) 판정**: `position: fixed|absolute`, 뷰포트와 겹치는 면적이 뷰포트의 90% 이상, 계산된 `z-index`가 숫자로 1000 이상, 텍스트가 없고 `img·video·iframe·svg·canvas`가 없음, 배경색 알파가 0이거나 `opacity < 0.1`, `pointer-events`가 `none`이 아님, `display·visibility`로 보이는 요소. DOM에서 제거하고 `kind: "catcher"`로 보고한다.
- **레이어 광고(layer) 판정**: `position: fixed`, 뷰포트와 겹치는 면적이 60% 미만, (`srcdoc` 또는 `about:blank`/빈 `src` iframe을 품음) 또는 `id`/`class`가 광고형 토큰(`ad`, `ads`, `advert`, `banner`, `popup`, `promo`, `msg-im`)과 비영숫자 경계로 일치. `video`를 품었거나 텍스트 입력(`input` 텍스트 계열·`textarea`·`contenteditable`)이나 `dialog`/`role=dialog`를 품은 요소는 제외. `display: none !important`로 숨긴 뒤 DOM에서도 지워 `kind: "layer"`로 보고한다.
- **검사 시점**: 모든 프레임 초기화 스크립트에서 `DOMContentLoaded`, `MutationObserver`(자식·속성 변화), 캡처 단계 `pointerdown`으로 검사한다. iframe의 첫 `about:blank` 문서 문제를 피하려고 0.5초 주기 감시에서 문서가 바뀌면 관찰자를 다시 붙인다. `pointerdown` 대상이 가림막이면 그 자리에서 무력화하고 `preventDefault`·`stopImmediatePropagation`으로 버린 뒤 `elementFromPoint`로 겹친 가림막을 걷어내고 실제 요소에 `click` 한 번을 보낸다. 1차 기준은 관찰자 선제 제거라 첫 클릭이 실제 플레이어에 닿는다.
- **설정·토글**: `settings.json` 키 `remove_overlays`(기본 `true`), 툴바 체크박스 "가림막·레이어 광고 제거". `BrowserView::new_with_options`가 생성 시 값을 초기화 스크립트에 박고, `set_remove_overlays(bool)`는 `AtomicBool`과 최상위 `window.__sniSetRemoveOverlays`(하위 프레임 postMessage 전파·즉시 재검사)를 갱신하며 로드 이벤트마다 다시 심는다. 같은 출처 이동은 `sessionStorage`의 `__sniRemoveOverlays`로 유지한다.
- **로그**: "가림막 제거: <프레임 호스트>", "레이어 광고 제거: <프레임 호스트>". `OverlayLog`가 페이지마다 (종류, 호스트)별로 첫 줄만 남겨 반복 보고를 묶고, 최상위 주소가 바뀌면 초기화한다.
- **검증**: `cargo build`·`cargo build --examples` 경고 0, `cargo test` 146 통과·0 실패·4 무시. `overlay_check` 엄격 `OVERLAY_CHECK_OK`(A 제거 켬: 첫 클릭 재생·팝업 0·가림막 2개 제거·레이어 1개 제거·헤더/모달 유지, B 제거 끔: 재생 없음·팝업 2건·가림막 2개·레이어 1개 유지·제거 보고 0). `overlay_fp_check` `FP_CHECK_OK`(header 5/5, player 3/3, chat 3/3, 제거 보고 0). 엄격 `popup_check` `POPUP_CHECK_OK`. 로컬 페이지 `play_check --click '#play' --first-click` `PLAY_OK`·`PLAY_AFTER_CLICKS=1`. 앱 스크린샷 모드에서 기본 켬일 때 "가림막 제거: 127.0.0.1"·"레이어 광고 제거: 127.0.0.1" 각 1줄(같은 페이지 반복 묶음), `remove_overlays: false` 설정이면 두 줄 모두 없음, 종료 시 `settings.json`에 `remove_overlays` 저장 확인.
- **M7 verify.ps1 전 단계 PASS**: cargo build(경고 0), examples(경고 0), test(146/0/4), selftest YouTube, 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.02초·현재 5.23초, popup_check POPUP_CHECK_OK(84초), overlay_check OVERLAY_CHECK_OK(14.6초).
- **M7 설치 프로그램**: `installer/dist/sni-browser-0.6.0-setup.exe` (4.45MB, 4,666,425바이트). 설치 실행 금지 지침에 따라 설치 실행은 하지 않았다.

## 라운드 10 — 브라우저 사용성 개선과 배포 (Haiku 워커 13개 + MCode)

배경: 북마크, 방문 기록과 자동완성, 검색어 주소창, 사이트별 설정, 기록 파일, 확대·찾기, 다운로드 목록, 우회 전략 자동 선택, DNS·프록시 개선, 설치 프로그램 개선을 더한다. 완료 기준: 각 모듈 단위 테스트, UI 연결, 경고 0·전체 테스트 통과, verify.ps1 전 단계 PASS, 0.7.0 설치 프로그램 빌드.

- [x] H1 r10-docs: README·app/CLAUDE.md 새 기능 절과 버전 0.7.0 (`0b92f1d`, 병합 `f41e022`)
- [x] H2 r10-tests: hello·tls 경계값 테스트 보강 (`d97f5f5`, 병합 `6122351`)
- [x] H3 r10-logfile: `logfile.rs` 기록 파일 회전·패닉 훅 (`23aeccc`, 병합 `af5d283`)
- [x] H4 r10-history: `history.rs` 방문 기록·자동완성 (`bf78981`, 병합 `d96928c`)
- [x] H5 r10-downloads: `downloads.rs` (`a9c8a58`, 병합 `9ce75af`)
- [x] H6 r10-strategy: `strategy.rs` 우회 전략 기억 (`8d46ee2`, 병합 `7362637`)
- [x] H7 r10-bookmarks: `bookmarks.rs` (`bff3f5c`, 병합 `980db30`)
- [x] H8 r10-omnibox: `omnibox.rs` (`e4c0108`, 병합 `7ce995f`)
- [x] H9 r10-pagetools: `page_tools.rs` (`333b7ab`, 병합 `ce05c84`)
- [x] H10 r10-proxy: `proxy.rs` 통계·유휴 120초·연결 실패 분류 (`d7a2acc`, 병합 `22eec96`)
- [x] H11 r10-sitesettings: `site_settings.rs` (`bc49005`, 병합 `dca2737`)
- [x] H12 r10-dns: DoH 경쟁 질의 연결·dns/tls 수정 (`16e4809`, 병합 `cc388be`)
- [x] H13 r10-installer: 설치 프로그램 0.7.0(제거 데이터 질문, 실행 중 앱 확인, 로그 폴더 바로가기, 버전 일치 검사) (`c1763f0`, 병합 `2424367`)
- [x] MCode M8: 13개 브랜치 `--no-ff` 병합, `main.rs`·`webview.rs`·`proxy.rs` 연결과 r10-review 반영, 문서 대조 (`fe46afb`)

### 라운드 10 통합 결과 (MCode M8)

- **UI 연결**: 툴바에 ☆/★ 북마크 버튼·배율 표시·"검색:" 콤보·"북마크 N"·"기록 N"·"이 사이트"·"다운로드 N" 메뉴, 주소창 자동완성(↑/↓·Enter), Ctrl+F 찾기 입력줄(즉시 찾기·▲▼·일치 수·Esc 닫기), 하단 패널 머리말 프록시 통계를 붙였다. `drain_engine_events`가 `EngineEvent`를 순서대로 처리하며 LoadStarted·UrlChanged에서 페이지 상태를 비우고 사이트별 설정을 적용한다. 북마크·방문 기록·사이트별 설정·전략·settings.json은 tmp+rename으로 저장하고, `push_log`가 하단 패널과 `logs\sni-browser.log`에 같은 줄을 남기며 `main()`에서 패닉 훅을 심는다.
- **r10-review 반영**: 가림막은 배경 알파 0·`backdrop-filter` 없음·`a[href]` 범위·z-index 1000 이상·전환 지연 1초로 좁히고 pointerdown 가로채기/합성 click을 삭제했다. 레이어는 blank iframe 필수 + (광고 토큰 또는 iframe 밖 글자 20자 미만)으로 정상 고정 띠·배너를 남긴다. `LoadStarted` 상태 초기화, `blocklist.txt` BOM 디코더 공유, 유휴 120초 양방향 판정, `finish_handshake` 8회 제한 제거, `doh_query` 삭제와 `doh_query_at` 대체, `hello.rs` `find_sni` 범위 검사, IPv6 한계 README 기재를 반영했다.
- **검증**: `cargo build`·`cargo build --examples` 경고 0, `cargo test` 405 통과·0 실패·4 무시(5회 연속). `overlay_check` `OVERLAY_CHECK_OK`(A: 첫 클릭 재생·가림막 2·레이어 1 제거, B: 유지), `overlay_fp_check` `FP_CHECK_OK`(11/11 유지·제거 보고 0), `popup_check` `POPUP_CHECK_OK`. verify.ps1 전 단계 PASS: selftest YouTube, 프록시 HTTP 200, play_check PLAY_OK 재생 시작 0.99초, popup_check 83.1초, overlay_check 14.4초. 앱 스크린샷 `app/shots/r10-main.png`에서 새 툴바와 통계(연결 7·활성 6·↑20.0 KB ↓2.6 MB·차단 0·실패 0), 임시 APPDATA의 `logs\sni-browser.log`·`strategy.json` 생성을 확인했다.
- **설치 프로그램**: `installer/dist/sni-browser-0.7.0-setup.exe` (4.55MB, 4,775,711바이트). 설치 실행 금지 지침에 따라 설치 실행은 하지 않았다.

## M9 — 0.7.0 설치 실측 UI 버그 수정과 0.7.1 설치 프로그램 (MCode)

배경: 0.7.0 설치 실측에서 egui 팝업·메뉴가 WebView2 자식 창 뒤에 가려지는 문제와 북마크 메뉴 삭제 버튼의 빈 네모 표시를 찾았다. 완료 기준: 메뉴·팝업·콤보·자동완성 동안 웹뷰 숨김과 복귀, 기호 점검, 단위·실앱 회귀 확인, 경고 0·테스트 통과, verify.ps1 -Quick PASS, 0.7.1 설치 프로그램 빌드.

- [x] `BrowserView::set_visible(bool)` 추가. `App`이 `ctx.memory.any_popup_open()`(콤보·팝업)과 `egui::menu::BarState`의 열림 상태(툴바 메뉴 5곳), 주소창 자동완성 표시(`addr_focused && !suggestions.is_empty()`)를 `webview_cover_reason`으로 합쳐 판정하고, 열려 있는 동안에만 `set_visible(false)`로 숨기고 닫히면 `set_visible(true)`로 되돌린다. 숨김 동안 중앙 영역에 빈 패널 배경을 그리고, 전체 화면에서는 숨기지 않는다. 상태 변화는 기록 패널과 기록 파일에 `웹뷰 숨김: 메뉴`/`웹뷰 숨김: 팝업·콤보`/`웹뷰 숨김: 주소창 자동완성`/`웹뷰 표시`로 남긴다.
- [x] `webview_cover_reason` 순수 함수 단위 테스트 2개 추가(각 열림 상태·우선순위·전체 화면). `main.rs`의 기호 문자열을 등록 글꼴(Malgun Gothic + egui 기본 글꼴)의 글리프와 대조해 없는 글리프는 북마크 메뉴의 `✕`뿐임을 확인하고 `삭제` 텍스트로 바꿨다. 나머지 `◀ ▶ ⟳ ■ ★ ☆ ▲ ▼ · × — ↑ → ↓`는 글꼴에 글리프가 있다.
- [x] 실앱 회귀(임시 APPDATA·LOCALAPPDATA·WEBVIEW2_USER_DATA_FOLDER): "이 사이트" 메뉴와 "북마크" 메뉴, 검색 엔진 콤보를 열면 `WRY_WEBVIEW visible False`와 `웹뷰 숨김: 메뉴`/`웹뷰 숨김: 팝업·콤보`가, 닫으면 `visible True`와 `웹뷰 표시`가 확인됐다. 주소창 포커스 시 자동완성이 뜨며 `웹뷰 숨김: 주소창 자동완성`, 다른 곳을 클릭하면 `웹뷰 표시`가 확인됐다. 북마크 메뉴에서 "삭제" 버튼이 글자로 보이는 스크린샷을 확인했다. 메뉴를 닫은 뒤 Ctrl+L 단축키로 주소창 포커스·자동완성이 동작했다.
- [x] 재생 확인(임시 하네스, 검증 뒤 삭제): 로컬 페이지의 소리 있는 영상은 웹뷰를 2.2초 숨긴 동안에도 `currentTime`이 1.444→3.708초로 늘고 `paused=false`를 유지했다(표시 후 5.143초). 음소거 영상은 Chromium이 숨김 동안 자동 일시정지하지만 표시하면 자동 재개됐다.
- [x] 버전 0.7.1: `app/Cargo.toml`, `app/Cargo.lock` 앱 항목, `installer/sni-browser.iss`의 `AppVersion`.
- [x] 검증: `cargo build`·`cargo build --examples` 경고 0, `cargo test` 407 통과·0 실패·4 무시. `scripts/verify.ps1 -Quick` PASS(cargo build 경고 0, examples 경고 0, 테스트 407/0/4, selftest PASS, 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK; play_check·popup_check는 -Quick으로 생략). 첫 verify 실행에서 기존 `proxy::tests::refused_port_is_reported_as_refused`가 간헐 실패(406/1/4)했으나 재실행 `cargo test`와 verify 모두 407/0/4로 통과했다.
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.7.1-setup.exe` 생성(4.56MB, 4,776,320바이트, 파일 버전 0.7.1). 설치 실행 금지 지침에 따라 설치 실행은 하지 않았다.

## M10 — 0.7.1 키보드 실측 버그 수정과 0.7.2 설치 프로그램 (MCode)

배경: 0.7.1 실측에서 (A) Ctrl+=/-를 누르면 페이지 배율과 함께 egui 툴바 UI까지 커져 오른쪽 콤보가 잘림, (B) 주소창 자동완성에 같은 페이지가 두 번 나옴, (C) 찾기 막대를 Esc로 닫은 직후 북마크된 페이지의 별이 ☆로 보임을 찾았다. 완료 기준: (A)(B)(C) 수정과 순수 함수 단위 테스트, 경고 0·전체 테스트 통과, verify.ps1 -Quick PASS, 0.7.2 설치 프로그램 빌드.

- [x] H1 r11-normalize: `bookmarks::normalize_url`을 스킴·호스트 소문자, 기본 포트(https 443, http 80), 끝 슬래시, `#` 프래그먼트 제거 규칙으로 넓히고 `history`가 같은 키를 쓰도록 통일, `history::same_page` 추가 (`ce7fcf2`, 병합 `a94c9ae`)
- [x] H2 r11-docs: README 0.7.2 수정 절과 버전 0.7.2 (`0e7d2b1`, `5e9b584`, 병합 `7694d64`)
- [x] H3 r11-zoom·r11-star(읽기 전용 조사): egui 0.29.1 `Options::zoom_with_keyboard` 기본 true와 `end_pass` 소비 위치 확인, 별 상태는 `current_url` 비교이며 LoadStarted 덮어쓰기·정규화 잔여 예외가 원인 후보임을 확인
- [x] MCode M10 (A): 앱 컨텍스트 설정 `configure_egui`에서 `ctx.options_mut(|o| o.zoom_with_keyboard = false)`로 egui 키보드 확대를 끈다. 앱의 Ctrl+=/-/0은 `egui_shortcut`과 웹뷰 JS가 계속 처리해 페이지 배율만 바꾼다. `app_egui_context_turns_off_keyboard_zoom` 테스트.
- [x] MCode M10 (B): `update_suggestions`가 순수 함수 `merge_suggestions`로 기록·북마크 후보를 `bookmarks::normalize_url` 키로 합친다. 겹치면 기록 순서의 그 자리에서 ★ 북마크 항목으로 바꾸고, 기록에 없는 북마크는 뒤에 붙여 8개로 자른다. 테스트 5개.
- [x] MCode M10 (C): 별 상태를 `star_is_on(&self.current_url, 북마크 주소들)`로 판정한다(주소창 편집값 `addr` 사용 안 함, `history::same_page` 정규화 비교, 빈 주소·about:는 ☆). r11-star 지적 반영: `current_url` 초기값을 빈 문자열로, `LoadStarted`의 `view.url()` 덮어쓰기 제거(UrlChanged에서만 갱신, 사이트 설정 적용도 UrlChanged), `normalize_url`이 빈 `?`를 지우고 쿼리 안 `/`를 보존. 순수 함수 `bookmarkable_url`·`url_from_web_event`와 테스트 4개.
- [x] 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo build --release` 경고 0, `cargo test` 425 통과·0 실패·4 무시(1회차에 기존 간헐 실패 `proxy::tests::refused_port_is_reported_as_refused` 1건 발생, 재실행과 verify에서 통과). `scripts/verify.ps1 -Quick` PASS(cargo build 경고 0, examples 경고 0, 테스트 425/0/4, selftest PASS, 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK; play_check·popup_check는 -Quick으로 생략).
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.7.2-setup.exe` 생성(4.56MB, 4,779,509바이트, 파일 버전 0.7.2). 설치 실행 금지 지침에 따라 설치 실행은 하지 않았다.

## 라운드 12 — 0.8.0 공개 릴리스 준비 (Haiku 워커 2개 + MCode)

배경: 0.8.0을 첫 공개 GitHub 릴리스로 낼 준비를 한다. 완료 기준: 버전 0.8.0, CHANGELOG·릴리스 노트, 라이선스와 서드파티 고지, readiness 지적 반영, 경고 0·테스트 통과, verify.ps1 -Quick PASS, 0.8.0 설치 프로그램과 SHA256.

- [x] H1 r12-version: 0.8.0 버전 올림(`app/Cargo.toml`, `app/Cargo.lock`, `installer/sni-browser.iss`, README) (`83b2353`, 병합 `f22711a`)
- [x] H2 r12-changelog: `CHANGELOG.md`(0.1.0~0.8.0)와 `installer/RELEASE_NOTES.md` 초안 (`0ba6ff3`, `7119dea`, 병합 `1c627da`)
- [x] H3 r12-readiness·r12-verify(읽기 전용): 공개 점검 보고서와 전체 검증 결과를 지휘자가 전달
- [x] MCode M11 라이선스: 루트 `LICENSE`(MIT, Copyright (c) 2026 mikichat), `app/Cargo.toml`의 `license = "MIT"`, README 라이선스 절, `installer/sni-browser.iss`의 `LicenseFile=..\LICENSE`와 [Files] `LICENSE`·`THIRD_PARTY_NOTICES.md`
- [x] MCode M11 readiness 반영: iss에 `AppPublisherURL`·`AppSupportURL`·`AppUpdatesURL`(`AppURL`은 Inno Setup 지시어가 아니어서 `AppUpdatesURL`로 대체), `THIRD_PARTY_NOTICES.md`(egui 기본 글꼴 OFL-1.1/UFL-1.0 등 고지 전문과 Rust 의존성 409개 라이선스 요약), `app/Cargo.toml` `description`·`repository`, `build.rs` `LegalCopyright`, `scripts/package.ps1` zip에 세 문서 포함, README 제거 절 정정, CHANGELOG 0.8.0 절 작성
- [x] MCode M11 저장소 정리: `app/shots/r10-main.png.log`, `app/out.txt`, `app/selftest.log`, `app/shots/now.png`와 `capture/`, `app/MECHANICS.md`, `app/mechanics.json`, `craft.json`, `app/probe_*.rs` 23개를 추적에서 뺐다(`git rm`/`git rm --cached`, 로컬 파일 유지, `.gitignore` 추가). 히스토리 재작성과 git config 변경은 하지 않았다.
- [x] MCode M11 H4: 진단 요청의 User-Agent를 `SNIBrowser/<버전>`(`env!("CARGO_PKG_VERSION")`)으로 바꿨다. 데이터 폴더 이름 `UnicornHttpsBrowser`는 호환을 위해 유지하고, `main.rs`·`tls.rs` 주석의 원본 DLL 이름을 지웠다.
- [x] 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 425 통과·0 실패·4 무시. `scripts/verify.ps1 -Quick` PASS(cargo build 경고 0, examples 경고 0, 테스트 425/0/4, selftest PASS, 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK; play_check·popup_check는 -Quick으로 생략).
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.8.0-setup.exe` 생성(4.56MB, 4,785,824바이트, 파일 버전 0.8.0). `installer/dist/sni-browser-0.8.0-setup.exe.sha256`에 `db27d6ee4d9fedd6e233fe6a4260165e99ee41b16c37a86d3b3d06a98c439a59  sni-browser-0.8.0-setup.exe`를 적고 `installer/RELEASE_NOTES.md`의 SHA256 자리에도 같은 값을 넣었다. 설치 실행은 하지 않았다.


## 라운드 13 — 시작 창 최소화 방어 복원과 0.8.1 설치 프로그램 (Haiku 워커 4개 + MCode)

배경: 설치된 앱을 셸에서 실행했을 때 간헐적으로(4회 중 2회) 창이 최소화된 채 떴다. 완료 기준: 시작 직후 최소화·숨김 상태를 감지해 한 번만 복원하는 방어 코드와 순수 함수 테스트, 창 상태 변화 진단 기록, 두 워커 브랜치 병합, launch-check로 전 실행 방식 확인, 경고 0·테스트 통과, verify.ps1 -Quick PASS, 0.8.1 설치 프로그램과 SHA256.

- [x] H1 r13-docs: 0.8.1 버전 올림(`app/Cargo.toml`, `app/Cargo.lock`, `installer/sni-browser.iss`)과 CHANGELOG·README·RELEASE_NOTES 갱신 (`234e7bc`, 병합 `36908ed`)
- [x] H2 r13-launchcheck: 실행 방식별 창 상태 점검 스크립트 `scripts/launch-check.ps1` 추가(Start-Process Normal/Minimized/Hidden, CreateProcess SW_SHOWMINNOACTIVE, cmd start /min, 1·3·6초 IsIconic·IsWindowVisible, 임시 APPDATA) (`5bb189e`, 병합 `de5a945`)
- [x] H3 r13-winit·r13-paths(읽기 전용): STARTUPINFO 가설 기각(winit 0.30.13은 SW_SHOW를 명시 호출, Start-Process Minimized 3/3·Git Bash nohup 3/3 정상, 대조군 cmd 콘솔만 iconic=True), 앱 코드에 메인 창 최소화 경로 없음, 첫 표시는 첫 프레임 뒤 winit `set_visible(true)`의 SW_SHOW
- [x] MCode M12 복원: `App::update` 초반 `watch_window_state`가 일반 실행에서 첫 90프레임(약 1.5초) 동안 창 상태를 지켜보고, 최소화되었거나 보이지 않으면 한 번만 `ViewportCommand::Visible(true)`·`Minimized(false)`·`Focus`를 보낸다. Win32 `ShowWindow(SW_RESTORE/SW_SHOW)`·`SetForegroundWindow` 직접 복원을 함께 보낸다. 복원 뒤에는 `startup_restored`로 잠겨 사용자가 나중에 최소화한 창을 건드리지 않는다. 판정은 순수 함수 `startup_restore_reason(frame, minimized, visible, restored)`로 분리하고 테스트했다.
- [x] MCode M12 진단: `window_state_changes`·`window_state_detail`이 최소화·복원·포커스·보임·크기·전체 화면 변화를 `창 상태: ... (시작 후 N.NN초, 최소화 …, 포커스 …, 보임 …, 전체 화면 …, 크기 WxH)`로 기록 패널과 `%APPDATA%\SNI Browser\logs\sni-browser.log`에 남긴다. 복원 줄은 `시작 창 복원: 최소화됨`/`보이지 않음 (시작 후 N.NN초)`다. egui 0.29 `ViewportInfo`에 visible이 없어 Win32 `IsIconic`·`IsWindowVisible`로 읽고, 같은 프로세스의 `NVOpenGLPbuffer`·winit 메시지 창·IME 창을 피하려고 제목이 `SNI Browser`인 최상위 창을 고른다.
- [x] MCode M12 테스트·실측: 단위 테스트 2개 추가(`startup_restore_reason_restores_minimized_or_hidden_window_once`, `window_state_changes_log_minimize_restore_focus_visibility_size_and_fullscreen`). 임시 스크립트로 시작 0.25초에 강제 `SW_MINIMIZE` → `창 상태: 최소화`·`시작 창 복원: 최소화됨`·0.34초 `창 상태: 복원`·1.5초 뒤 `IsIconic=False` 확인, 관찰 기간(3.39초) 뒤 사용자 최소화는 그대로 `IsIconic=True` 유지 확인. 정상 실행은 상태 줄·복원 없음.
- [x] `scripts/launch-check.ps1` 결과(release 빌드, 1·3·6초 모두): Start-Process Normal/Minimized/Hidden, CreateProcess SW_SHOWMINNOACTIVE, cmd start /min 다섯 방식 모두 `IsIconic=False`, `IsWindowVisible=True`(정상). Start-Process Minimized도 시작 복원으로 정상이 됐다.
- [x] 문서 문구: 지휘자 지시에 따라 CHANGELOG·RELEASE_NOTES·README를 "원인 미확정, 시작 직후 최소화 상태를 감지하면 복원하고 진단 기록을 남긴다"로 고쳤다.
- [x] 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo build --release` 경고 0, `cargo test` 427 통과·0 실패·4 무시(첫 회차에 기존 간헐 실패 `proxy::tests::refused_port_is_reported_as_refused` 1건, 재실행 PASS). `scripts/verify.ps1 -Quick` PASS(cargo build 경고 0, examples 경고 0, 테스트 427/0/4, selftest PASS YouTube, 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK; play_check·popup_check는 -Quick으로 생략).
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.8.1-setup.exe` 생성(4,789,724바이트, 4.57MB, 파일 버전 0.8.1). `installer/dist/sni-browser-0.8.1-setup.exe.sha256`에 `d871cb0aeec962a3236b4ca3bc0b66e43f1c87eb7ea6b5daa3354cd40c7d24d9  sni-browser-0.8.1-setup.exe`를 적고 `installer/RELEASE_NOTES.md`의 SHA256 자리에도 같은 값을 넣었다. push·태그·릴리스·설치 실행은 하지 않았다.
## 라운드 14 — 탭 지원·세션 복원·프록시 IPv6 연결·0.9.0 설치 프로그램 (Haiku 워커 5개 + MCode)

배경: 0.9.0에 탭, 세션 복원, 팝업 정책 "새 탭", 프록시 IPv6 연결, 간헐 실패 테스트 정리를 더한다. 완료 기준: 다섯 Haiku r14 브랜치를 `--no-ff`로 병합, main.rs/webview.rs에 탭 UI·세션·단축키·지연 웹뷰·LRU 해제 구현, IPv6 DoH 지연 수정, 경고 0·테스트 전부 통과, verify.ps1 -TimeoutSec 600 전 단계 PASS(popup_check·overlay_check 엄격), README 구현 대조, 0.9.0 설치 프로그램과 SHA256.

- [x] H1 r14-tabs: `app/src/tabs.rs` 탭 목록·활성 탭·닫은 탭 복구 스택(최대 탭 50, 닫은 탭 10) (`8535252`, `130bc2c`, 병합 `e39400b`)
- [x] H2 r14-session: `app/src/session.rs` `session.json` 저장·불러오기(`about:`·`data:`·빈 주소 제외, 손상 파일 `.bak` 보존) (`075c93a`, 병합 `7157a57`)
- [x] H3 r14-ipv6: 프록시 업스트림 연결에 간이 happy-eyeballs(IPv4 먼저, 250ms 뒤 반대 계열 병렬, 시도마다 5초, IPv6 로그 `[::1]`), `dns::resolve_addrs_cached` 사용, `::1` 중계·IPv4 거절 뒤 IPv6 폴백 테스트 (`53f1f7f`, 병합 `25b77e6`)
- [x] H4 r14-docs: 0.9.0 버전 올림과 CHANGELOG·README·RELEASE_NOTES, 구현 대조 목록 23항목 (`545f5ab`, `1090d7d`, 병합 `7de8a8d`)
- [x] H5 r14-flaky: `proxy::tests::refused_port_is_reported_as_refused`를 직렬 실행 + 127.0.0.2 닫힌 포트로 바꾸고, `connect_forwards_client_hello_split_after_one_sni_byte`의 첫 읽기 크기 단언 제거, 전체 `cargo test` 20회 연속 통과 (`6df35e1`, 병합 `da4ff8a`)
- [x] MCode M13 구현 (`6d5821b`): main.rs/webview.rs 탭 줄(+ 버튼, 끌어 순서, 가운데 클릭 닫기, 로딩 `◌`, design/toolbar-spec 토큰), 단축키(Ctrl+T·W·Tab·Shift+Tab·Shift+T·1~9, init_script IPC 포함), 웹뷰 지연 생성·`set_visible(false)` 숨김·15개 초과 LRU 해제, 마지막 탭 닫기→빈 새 탭, 닫은 탭 10개, 세션 30초 주기·종료 시 저장과 `restore_session`·명령줄 주소 새 활성 탭, 팝업 정책 `tab`(window.open·target=_blank → 백그라운드 새 탭), egui·사이트별 설정·팝업/가림막 콜백의 활성 탭 뷰 적용, 백그라운드 기록 `[탭 <제목>]` 접두사
- [x] MCode M13 IPv6 DoH 지연 수정: `dns.rs` `resolve_with`가 A와 AAAA를 `std::thread::scope`로 동시에 질의(`doh_asks_a_and_aaaa_concurrently` 테스트 추가, 기존 순서 단언은 정렬 비교로 변경)
- [x] MCode M13 후속(`52a93b4`): `write_pieces`를 Write 제네릭으로 바꾸고 분할 구간별 따로 쓰기를 기록으로 확인하는 `write_pieces_writes_each_split_range_separately` 테스트 추가, `logfile.rs` 패닉 훅 테스트가 끝나면 원래 훅으로 복원
- [x] 대조 목록 23항목 반영: 1 마지막 탭 닫기→빈 새 탭, 2 닫은 탭 10개, 3 init_script 키 목록+UiEvent::Shortcut, 4 Ctrl+n 범위 밖 무시, 5 Shift 예외 일치, 6 탭 줄 위치·+ 버튼 README 기재, 7 가운데 클릭 경로, 8 session.json 항목·경로, 9 restore_session 끔·명령줄 주소 우선순위, 10 settings.json 키로만 문서화, 11 window.open도 새 탭, 12 콤보 "새 탭"·이 사이트 메뉴, 13 play_check/popup_check tab 수용(play_check 옵션 표에 tab), 14~17 프록시가 resolve_addrs_cached·IpAddr 목록·SocketAddr::from 사용, 18 AAAA 테스트 확인, 19~20 flaky 정리·20회 반복, 21 테스트 수 523으로 갱신, 22 SHA256 기입, 23 tabs.rs·session.rs 구조 기재
- [x] 앱 실행 검증(디버그 exe, 임시 APPDATA·WEBVIEW2): 스크린샷 모드 "세션 복원 없음", 3탭 세션+명령줄 주소 복원과 탭 줄 렌더(shot2.png), 라이브 실행에서 새 탭·탭 전환·닫기·다시 열기·세션 저장 로그와 session.json/settings.json 확인(Alt+F4 정상 종료, 종료 코드 0)
- [x] IPv6 첫 연결 시간 실측: `--selftest` 4개 호스트 × 4회(총 16회) 구버전(순차 A→AAAA) 중앙값 544ms·평균 549ms, 신버전(동시) 중앙값 534ms·평균 481ms. 네트워크 변동이 커서 차이가 뚜렷하지 않다. 동시 질의는 `doh_asks_a_and_aaaa_concurrently`로 확인(가짜 DoH에서 A가 AAAA 시작을 기다려도 450ms 안에 완료)
- [x] 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 523 통과·0 실패·4 무시. `scripts/verify.ps1 -TimeoutSec 600` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 523/0/4, selftest PASS YouTube, curl 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.01초, popup_check 엄격 POPUP_CHECK_OK, overlay_check OVERLAY_CHECK_OK)
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.9.0-setup.exe` 생성(4.6MB, 4,820,988바이트, 파일 버전 0.9.0). `.sha256`에 `a556ec30071ef7466556490c3371465eb28cc208999678b50adc73166405a52f  sni-browser-0.9.0-setup.exe`를 적고 RELEASE_NOTES SHA256 자리에도 같은 값을 넣었다. push·태그·릴리스·설치 실행은 하지 않았다.

## 라운드 15 — 상단 메뉴 재설계와 0.10.0 설치 프로그램 (Haiku 워커 5개 + MCode)

배경: 0.10.0에 `docs/design/toolbar.md` 명세(끝의 지휘자 결정 포함)대로 상단 메뉴를 탭 줄(36px)·탐색 줄(44px) 두 줄로 재설계하고, 체크박스 줄·팝업/검색 콤보·"이 사이트" 버튼을 없애 기능을 우회 칩 패널과 ⋯ 메뉴로 옮긴다. 완료 기준: r15 브랜치 다섯 개 `--no-ff` 병합, theme/widgets/tabstrip의 임시 allow 제거와 색·아이콘 통합, 오버레이 동안 웹뷰 숨김·시작 창 복원·단축키 유지, 720px 최소 폭에서 탐색 줄 안 넘침, 한국어 툴팁, 경고 0·테스트 통과, verify.ps1 -TimeoutSec 600 전 단계 PASS, 스크린샷 3장, 0.10.0 설치 프로그램과 SHA256.

- [x] Haiku r15 브랜치 `--no-ff` 병합: r15-theme(`05fc042`), r15-widgets(`8c052b5`), r15-tabstrip(`9d736ed`), r15-gallery(`9605995`), r15-designdocs(`c5fd200`)
- [x] `theme.rs`: 임시 `#![allow(dead_code)]` 제거, CHIP·OFF·KNOB_ON·KNOB_OFF 색 추가, `Icon::Minus` 추가와 아이콘 테스트 12개
- [x] `widgets.rs`: 임시 allow와 private 색 상수 제거→`theme::color`, 미사용 `segmented`·SEG_* 삭제
- [x] `tabstrip.rs`: 임시 allow 제거, private 색 상수→`theme::{self, color}`, ✕·＋를 `theme::paint_icon`으로 교체, 탭 ✕ "탭 닫기 (Ctrl+W)"·＋ "새 탭 (Ctrl+T)" 툴팁
- [x] `site_settings.rs`: 팝업 정책 `tab` 허용과 문서·테스트 갱신
- [x] `main.rs` 구현: `configure_egui`에서 `theme::apply(ctx)` 호출, 탭 줄 36px·탐색 줄 44px(`tabstrip::tab_strip`, 뒤로·앞으로·새로고침/정지 아이콘 버튼 3개), 알약 주소창(우회 칩·차단 수 dim 배지·호스트/경로 색 분리·배율 배지·별·자동완성 ↑↓/Enter), 오른쪽 다운로드(있을 때만+배지)·북마크 목록·⋯ 버튼
- [x] 우회 칩 패널: 머리 호스트·"이 사이트 설정" 태그·클릭 가능한 "연결 N · 실패 N", SNI/DoH/TLS 스위치와 상태 설명, 가림막·광고 차단 스위치, 팝업 5값 드롭다운(순서: 뒤에서 열기(권장)·새 탭·가짜 열기·차단·같은 화면), 차단된 팝업 인라인 목록(열기·이 도메인 차단), "이 사이트에만 적용"(켜면 가림막·팝업·자동재생 저장, 끄면 규칙 삭제), 들여 쓴 "자동재생 차단", "이 사이트 설정 지우기"
- [x] ⋯ 메뉴 9항목(새 탭·닫은 탭 다시 열기·방문 기록·다운로드·페이지에서 찾기·확대·축소 인라인 −/100%/+·검색 엔진·패킷 처리 기록 보기·기록 폴더 열기), 북마크 목록 패널, 찾기 줄("이전"·"다음"·"닫기"·일치 상태)
- [x] 하단 기록 패널 기본 접힘: `Settings.log_panel_open`(기본 false) 추가와 format/parse·"패킷 처리 기록 패널: 펼침/접힘" 저장, ⋯ 메뉴·패널 머리 "연결 N · 실패 N"·접기/펼치기 모두 `toggle_log_panel`
- [x] 오버레이(우회 패널·⋯ 메뉴·북마크 목록·자동완성)가 열린 동안 웹뷰 숨김 규칙 유지, 전체 화면에서 오버레이 닫기, 바깥 클릭으로 닫기, Esc는 찾기→오버레이→주소창 순서, 시작 창 방어 복원과 단축키 유지
- [x] 우회 칩 실패 깜박임: `proxy::stats().failures` 증가 감지 시 0.6초(`failure_flash_until`)
- [x] 스크린샷(디버그 exe, 임시 APPDATA·WEBVIEW2, `--screenshot ... https://example.com/`): 기본 1120×760 `C:/Users/cmy/AppData/Local/Temp/r15-shots/default.png`, 우회 패널 연 상태(`SNI_TEST_PANEL=bypass`) `C:/Users/cmy/AppData/Local/Temp/r15-shots/bypass-panel.png`, 720×480(`SNI_TEST_SIZE=720x480`) `C:/Users/cmy/AppData/Local/Temp/r15-shots/min-720.png`. 추가로 ⋯ 메뉴(`SNI_TEST_PANEL=more`) `more-menu.png` 확인
- [x] 명세와 다른 점: (1) 팝업 정책은 세그먼트 대신 패널 안 드롭다운 5값(명세 끝 지휘자 결정), 차단된 팝업 목록은 별도 메뉴 대신 패널 안 인라인 목록(같은 결정), (2) "이 사이트에만 적용"은 가림막·팝업·자동재생 세 값만 `sites.json`에 저장하고 SNI/DoH/TLS/광고 도메인 차단은 프록시 전역(`ProxyConfig`)이라 사이트별로 저장하지 않는다, (3) ⋯ 메뉴의 방문 기록·다운로드·검색 엔진 하위 목록과 차단된 팝업 목록은 별도 팝업 대신 메뉴·패널 안에서 펼쳐진다, (4) 찾기 줄은 탐색 줄 아래 별도 줄이며 ▲▼ 대신 "이전"·"다음"·"닫기" 버튼, (5) 스크린샷 검증용 `SNI_TEST_PANEL`·`SNI_TEST_SIZE` 환경변수 추가(스크린샷 모드에서만 동작)
- [x] 문서: README(0.10.0 새 기능, 화면 구성 절을 실제 구현에 맞춰 다시 쓰고 "구현 상태는 명세와 다를 수 있다" 문구 제거, 옛 툴바 서술 정리, SNI_TEST_* 환경변수, 테스트 570, 프로젝트 구조에 theme/widgets/tabstrip/docs/design), app/CLAUDE.md(설명·구조·테스트 570·알려진 한계), CHANGELOG 0.10.0, RELEASE_NOTES 0.10.0, 버전 0.10.0(Cargo.toml·Cargo.lock·iss)
- [x] 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 570 통과·0 실패·4 무시. `scripts/verify.ps1 -TimeoutSec 600` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 570/0/4, selftest PASS YouTube, curl 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.05초, popup_check 엄격 POPUP_CHECK_OK, overlay_check OVERLAY_CHECK_OK)
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.10.0-setup.exe` 생성(4.61MB, 4,836,162바이트, 파일 버전 0.10.0). `.sha256`에 `c494bd0e91eb58fc722a5409300082d423e15fd98ddb062c1ae5d7422490051e  sni-browser-0.10.0-setup.exe`를 적고 RELEASE_NOTES SHA256 자리에도 같은 값을 넣었다. push·태그·릴리스·설치 실행은 하지 않았다.

## 라운드 16 — 파비콘, 탭 우클릭 메뉴·고정 탭, 업데이트 확인, 0.11.0 설치 프로그램 (Haiku 워커 5개 + MCode)

배경: 0.11.0에 탭 완성도(파비콘, 탭 우클릭 메뉴, 고정 탭, 업데이트 확인, 스위치 연속 클릭 수정)를 더한다. 완료 기준: 다섯 Haiku r16 브랜치를 `--no-ff`로 병합하고 main.rs/webview.rs에 파비콘·탭 메뉴·업데이트 확인을 연결, 경고 0·테스트 통과, verify.ps1 -TimeoutSec 600 전 단계 PASS, 파비콘 탭 스크린샷, GitHub 최신 릴리스 실측, README 대조, 0.11.0 설치 프로그램과 SHA256.

- [x] W1 r16-favicon: `app/src/favicon.rs` — `favicon_script`, `parse_report`, `decode_to_rgba`(PNG·ICO 내장 PNG/32비트 BMP, 16×16), `FaviconCache`(favicons/, 최대 500·오래된 것 정리), `fetch`(프록시 경유, 5초·64KB·리다이렉트 3회), 테스트 15개 이상 (`b4d21ce`, 병합 `c75fa81`)
- [x] W2 r16-tabmenu: `tabs.rs`에 `pin`/`unpin`/`duplicate`/`close_others`/`close_to_right`/`close_by_ids`, `tabstrip.rs`에 고정 탭 폭 36·파비콘·이니셜 원·우클릭 메뉴(새로고침·복제·고정/해제·다른 탭 닫기·오른쪽 탭 닫기·닫기)와 새 `TabAction` 6개 (`61a74c6`, `f41104e`, 병합 `2b585e6`)
- [x] W3 r16-update: `app/src/update.rs` — `RELEASES_API`, `Release`, `parse_latest`, `is_newer`, `should_check`, `fetch_latest`(프록시 경유 HTTPS, User-Agent SNIBrowser/버전, 5초), 파서·비교 테스트 20개 이상 (`abae114`, 병합 `3499f45`)
- [x] W4 r16-clickbug: 한 프레임에 합쳐지는 두 번 클릭을 `toggle_switch`가 모두 토글하도록 수정, 헤드리스 테스트 3개 (`4fd08af`, 병합 `67d29d3`)
- [x] W5 r16-docs: 0.11.0 버전(Cargo.toml·Cargo.lock·iss), README "탭 완성도 (0.11.0)" 절, CHANGELOG·app/CLAUDE.md·RELEASE_NOTES (`7a4c045`, 병합 `5e79bc3`)
- [x] MCode 병합·연결 1 (`bbd1bce`): TabView에 `pinned`·`favicon` 필드와 새 TabAction 6개 처리(`reload_tab`, `duplicate_tab`, `set_tab_pinned`, `close_other_tabs`, `close_tabs_to_right`), 고정 상태 즉시 세션 저장, Settings에 `check_updates`(기본 true)·`last_update_check`, 30초 뒤·하루 1회 백그라운드 확인, ⋯ 버튼 SIGNAL 점·메뉴 맨 위 "업데이트 0.x.y 받기"(새 탭으로 릴리스 페이지), 우회 칩 패널 "업데이트 확인" 스위치, 실패는 기록 파일에만
- [x] MCode 연결 2 (`02a80fb`): webview.rs `EngineEvent::FaviconReport`, IPC 분기, LoadFinished·UrlChanged에서 `favicon_script()` 실행, 백그라운드 스레드 fetch→decode→캐시→`ctx.load_texture`, TabView.favicon 전달, 로딩 중 회전 원호 유지, 복원 탭은 첫 프레임에 디스크 캐시에서 읽음, CDN 호스트 아이콘은 페이지 호스트로 캐시, 탭 닫을 때 텍스처 정리. 설정 저장 300ms 디바운스(`flush_settings`, 종료는 즉시 저장). `favicon.rs`·`update.rs` 임시 `allow(dead_code)` 제거
- [x] 구현 대조: (1) 업데이트 메뉴 항목 이름을 명세("업데이트 0.x.y 받기")에 맞추고 README·CHANGELOG·RELEASE_NOTES를 고쳤다, (2) 다른 탭 닫기·오른쪽 탭 닫기는 고정 탭을 남긴다(README에 명시), (3) 우클릭 메뉴는 닫기까지 6항목이고 고정 탭에는 ✕가 없으며 Ctrl+W·메뉴 "닫기"로는 닫힌다, (4) 파비콘 디코드는 PNG·32비트 BMP ICO만 지원해 4·8비트 BMP ICO 사이트는 이니셜 원으로 남고, 아이콘을 다른 호스트(CDN)에서 주면 그 주소로 받아 페이지 호스트 이름으로 캐시한다(README·app/CLAUDE.md에 한계 기재), (5) 늦게 온 파비콘 결과는 현재 페이지 호스트와 비교해 버린다
- [x] 문서: README 0.11.0 절·화면 구성 절·환경변수(`SNI_TEST_SHOT_DELAY_MS`)·테스트 수(666/7/7)와 프로젝트 구조(favicon.rs·update.rs), app/CLAUDE.md, CHANGELOG·RELEASE_NOTES 문구를 구현에 맞췄다
- [x] 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 666 통과·0 실패·7 무시. `scripts/verify.ps1 -TimeoutSec 600` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 666/0/7, selftest PASS YouTube, curl 프록시 HTTP 200, play_check PLAY_OK 재생 시작 1.24초, popup_check 엄격 POPUP_CHECK_OK, overlay_check OVERLAY_CHECK_OK)
- [x] 업데이트 확인 실측: `cargo test live_update_check -- --ignored --nocapture` → `LIVE_UPDATE_CHECK tag=v0.8.0 version=(0, 8, 0)` 통과. 현재 0.11.0보다 낮아 `is_newer` false, 점과 메뉴 항목 없음
- [x] 파비콘 스크린샷: `C:/Users/cmy/AppData/Local/Temp/r16-shots/favicon-tab.png`(1120×760, 임시 APPDATA·WEBVIEW2, `SNI_TEST_SHOT_DELAY_MS=10000`, 일반 공개 사이트). 탭에 16×16 파비콘이 보이고 `favicons/6b1bf3dbc7755d59.png`(936바이트) 캐시 생성 확인
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.11.0-setup.exe` 생성(4.7MB, 4,923,279바이트, 파일 버전 0.11.0). `.sha256`에 `5454022fdafeda2e2945507bfbb9de7d21f6d66f60945782a2ef62191a9cfb16  sni-browser-0.11.0-setup.exe`를 적고 RELEASE_NOTES SHA256 자리에도 같은 값을 넣었다. push·태그·릴리스·설치 실행은 하지 않았다.

## 라운드 17 — 0.11.0 실측 버그 수정과 0.11.1 설치 프로그램 (Haiku 워커 3개 + 조사 1 + MCode)

배경: 0.11.0 설치 실측에서 찾은 두 버그(탭 우클릭 메뉴가 웹뷰에 가려지고 페이지 클릭으로 닫히지 않음, 우회 칩 패널 스위치를 같은 자리에서 다시 누를 때 무반응)를 고치고 SPA 파비콘 갱신·4·8비트 ICO·상대 경로 리다이렉트를 더해 0.11.1을 낸다. 완료 기준: 브랜치 `--no-ff` 병합, 웹뷰 숨김 판정을 `widgets::any_overlay_open` 하나로 통일, 오버레이 바깥 클릭·웹뷰 포커스 이벤트로 모든 오버레이 닫기, 같은 픽셀 반복 클릭 수정, 경고 0·테스트 통과, verify.ps1 -Quick PASS, 0.11.1 설치 프로그램과 SHA256.

- [x] W1 r17-popuphide: `widgets::any_overlay_open(ctx)`(memory().any_popup_open()·`ctx.is_context_menu_open()`·`mark_overlay` 등록 기록), `widgets::mark_overlay(ctx, id)`, tabstrip 탭 우클릭 메뉴가 열린 동안 `mark_overlay`, 헤드리스 테스트 (`c74809f`, 병합 `2465f48`)
- [x] W2 r17-favspa: `favicon_script`가 head link MutationObserver·pushState/replaceState·popstate 뒤 300ms 재확인 후 href가 바뀐 때만 보고, `fetch` 상대 경로 Location 최대 3회, 4·8비트 BMP ICO 팔레트+AND 마스크 디코드, 테스트 11개 추가 (`e4c9ba4`, 병합 `5a24c14`)
- [x] W3 r17-docs: 0.11.1 버전(`Cargo.toml`·`Cargo.lock`·`installer/sni-browser.iss`), CHANGELOG·RELEASE_NOTES 0.11.1(SHA256 칸 비움), README 갱신 (`b0a9643`·`0c91dd4`, 병합 `4c27bdf`)
- [x] W4 r17-samepixel: 같은 픽셀 반복 클릭 무반응 원인 조사(읽기 전용, 저장소 밖 임시 egui probe와 실제 앱 기준 빌드 실험). 조사 보고가 전달되기 전에 M16이 원인을 직접 확인해 수정함
- [x] MCode 통합 (`563deba`): `webview_cover_reason(fullscreen, overlay_open)`으로 줄이고 `widgets::any_overlay_open(ctx)`만 사용, `draw_overlays`에서 우회 패널·⋯ 메뉴·북마크 목록·자동완성을 그린 프레임마다 `widgets::mark_overlay`로 등록, `widgets.rs`의 `#[allow(dead_code)]` 제거. 오버레이 바깥 클릭과 `UiEvent::PageFocused`·`PagePressed`(및 Esc)에서 `close_all_overlays`로 자체 오버레이·egui `close_popup()`·egui 컨텍스트 메뉴(`egui::menu::BarState` 기본값)를 모두 닫음
- [x] 스위치 같은 픽셀 반복 클릭 수정: winit 0.30.13은 직전과 같은 좌표의 `WM_MOUSEMOVE`를 거르고(`event_loop.rs`의 `cursor_moved = last_position != Some(position)`), 실제 커서가 창 밖이면 `WM_MOUSELEAVE`→`CursorLeft`로 egui-winit 0.29.1의 `pointer_pos_in_points`가 지워져 `PointerButton`이 버려진다(`egui-winit/src/lib.rs` `on_mouse_button_input`). 그래서 배경 클릭으로 같은 픽셀을 다시 누르면 반응이 없고 2~4px 옆이면 `CursorMoved`가 나와 동작한다. `win32_window::install_mouse_capture`가 메인 창에 `SetWindowSubclass`로 붙은 `mouse_clicks::record_message`로 버튼 메시지의 클라이언트 좌표를 기록하고, `raw_input_hook`의 `inject_missing_clicks`가 이번 프레임 egui 이벤트와 맞춰 빠진 클릭은 `PointerMoved`+`PointerButton`으로 보충하고 낡은 위치는 바로잡는다(위치가 같은 정상 클릭은 그대로). `merge_clicks` 단위 테스트 4개 추가
- [x] 실측(실제 앱, 임시 APPDATA·WEBVIEW2_USER_DATA_FOLDER, 일반 공개 사이트, PostMessage 배경 클릭): 기준 0.11.0 빌드(bc6c6fa)는 패널을 연 뒤 스위치 클릭 4번(이동+클릭, 같은 픽셀 클릭 2번, 같은 좌표 이동+클릭)이 모두 무반응이었고, 수정 빌드는 4번 모두 토글됨(`SNI 쪼개기: 끔/켬/끔/켬`)
- [x] 문서 대조: README·app/CLAUDE.md·CHANGELOG·RELEASE_NOTES의 4·8비트 ICO·SPA 파비콘·상대 경로 리다이렉트 문구와 스위치 문제 원인·수정 설명을 구현에 맞추고, README 테스트 수를 687/7로 고쳤다
- [x] 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 687 통과·0 실패·7 무시. `scripts/verify.ps1 -Quick -TimeoutSec 300` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 687/0/7, selftest PASS YouTube, curl 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK, play_check·popup_check는 -Quick으로 생략)
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.11.1-setup.exe` 생성(4.7MB, 4,930,171바이트). `.sha256`에 `6501583b7af6cb02eb0e3d190024d3cf045715d97143b6d079f293428bb53156  sni-browser-0.11.1-setup.exe`를 적고 RELEASE_NOTES SHA256 자리에도 같은 값을 넣었다. push·태그·릴리스·설치 실행은 하지 않았다.

## 라운드 18 — 0.11.1 우클릭 회귀 수정과 0.11.2 설치 프로그램 (Haiku 워커 2개 + MCode)

배경: 0.11.1에서 탭 우클릭 메뉴가 열리지 않던 회귀와 우회 칩 패널 스위치 같은 자리 클릭 문제를 조사 보고로 확인한 실제 원인에 맞게 고치고, 입력 회귀 자동 검사(`input_check`)와 진단 기록을 더해 0.11.2를 낸다. 완료 기준: 창 메시지 가로채기·빠진 클릭 보충 제거(진단 기록은 유지), 오버레이 스크롤바 항상 숨김과 휠 스크롤 유지, 같은 프레임 닫기 회귀 수정과 회귀 테스트, `SNI_INPUT_TRACE=1` 입력·오버레이 기록, `input_check` 정합, 워커 브랜치 `--no-ff` 병합, 경고 0·테스트 통과, verify.ps1 -Quick PASS, 0.11.2 설치 프로그램과 SHA256.

- [x] H1 r18-docs: 0.11.2 버전 올림(`app/Cargo.toml`, `app/Cargo.lock`, `installer/sni-browser.iss`)과 CHANGELOG·RELEASE_NOTES 초안 (`c2dc073`, 병합 `1167de6`)
- [x] H2 r18-inputcheck: `app/examples/input_check.rs`(PostMessage 배경 클릭 7건: 왼쪽·오른쪽·가운데·더블클릭·드래그·휠·탭 우클릭)와 `scripts/verify.ps1` [9/9] 단계 (`f41b63a`, `371f5ca`, 병합 `f01c039`)
- [x] r17-samepixel·r18-subclassreview 조사 보고(읽기 전용, 지휘자 전달): 같은 자리 스위치 문제의 실제 원인은 우회 패널 `ScrollArea` 오른쪽 가장자리 스크롤바 띠, 탭 우클릭 회귀의 실제 원인은 r17 "바깥 클릭으로 오버레이 닫기" 블록이 같은 프레임에 들어온 누름·뗌에서 방금 연 메뉴를 닫은 것
- [x] MCode M17 수정 (`a1c893c`): 0.11.1의 `mouse_clicks` 모듈·`SetWindowSubclass`(`install_mouse_capture`)·`inject_missing_clicks`·`merge_clicks` 테스트 4개 제거. `input_trace_enabled()`(`SNI_INPUT_TRACE=1`)·`pointer_button_kind()`·`input_trace_lines()`가 `raw_input_hook`에서 `입력: <종류> x,y`를 기록 파일에 남김. `update()` 시작에 `overlay_was_open = self.overlay_open() || widgets::any_overlay_open(ctx)`를 잡고, 프레임 시작에 열려 있지 않았거나 `context_menu_rect(ctx)`(egui `BarState`의 `__egui::context_menu` 메뉴 사각형) 안을 누르면 바깥 클릭 닫기를 건너뜀. `overlay_scroll_area(max_height)`로 우회 패널·⋯ 메뉴·북마크 목록·주소창 자동완성 `ScrollArea`에 `scroll_bar_visibility(AlwaysHidden)` 적용(기록 패널은 그대로). 테스트 `context_menu_rect_reports_open_menu_area`·`input_trace_lines_name_each_pointer_event`·`overlay_scroll_regression::right_edge_switch_clicks_twice_and_wheel_still_scrolls` 추가
- [x] MCode 정합 (`f62c660`): `open_overlay_names`·`trace_overlay_changes`가 `SNI_INPUT_TRACE=1`일 때 `오버레이: 열림 <이름>`/`오버레이: 닫힘 <이름> <이유>`를 기록(이름: 탭 메뉴·더보기 메뉴·우회 패널·북마크 목록·주소창 자동완성·팝업; 이유: 웹뷰 포커스·웹뷰 누름·Escape·전체 화면·바깥 클릭·닫기 등). `input_check.rs`의 종류를 `left-down`/`left-up`/`right-down`/`right-up`/`middle-down`/`middle-up`/`wheel`/`move`로 맞추고 좌표를 논리 egui 포인트로 비교, 탭 우클릭 뒤 0.5초 동안 메뉴 닫힘 줄이 없는지 확인, 단위 테스트 `tab_right_click_expects_right_button_and_kinds_cover_every_input` 추가
- [x] 문서 문구: CHANGELOG 0.11.2와 RELEASE_NOTES를 실제 원인(같은 프레임 닫기 블록, 패널 오른쪽 스크롤바 띠, 창 메시지 보충 제거, `SNI_INPUT_TRACE`·오버레이 진단, `input_check`)에 맞게 수정
- [x] 검증: `cargo build` 경고 0, `cargo build --examples` 경고 0, `cargo test` 686 통과·0 실패·7 무시, `cargo test --example input_check` 5 통과. `input_check.exe <release exe>` 6회 연속 `INPUT_CHECK_OK 입력 7 건 모두 기록됨`(종료 코드 0). `scripts/verify.ps1 -Quick -TimeoutSec 300` 전 단계 PASS(cargo build 경고 0, examples 경고 0, 테스트 686/0/7, selftest PASS YouTube, curl 프록시 HTTP 200, overlay_check OVERLAY_CHECK_OK, input_check PASS `INPUT_CHECK_OK 입력 7 건 모두 기록됨`; play_check·popup_check는 -Quick으로 생략)
- [x] 설치 프로그램: `scripts/build-installer.ps1`로 `installer/dist/sni-browser-0.11.2-setup.exe` 생성(4.7MB, 4,931,702바이트, 파일 버전 0.11.2). `.sha256`에 `86f7c8e96b59e7c106d707ee7aa81950081743bca18d60d8bf25bf184e81762e  sni-browser-0.11.2-setup.exe`를 적고 RELEASE_NOTES SHA256 자리에도 같은 값을 넣었다. push·태그·릴리스·설치 실행은 하지 않았다.
- [x] 참고: 가운데 클릭 탭 닫기·드래그 순서 바꾸기는 PowerShell PostMessage 실측에서 `WM_MOUSELEAVE`가 뗌 메시지를 버리는 경합으로 로그 확인을 못 했고, 탭 줄 단위 테스트와 `input_check`의 middle-down/up·move·wheel·drag 전달 기록으로 확인했다.

## 라운드 7 이후

- [ ] 실사용 테스트에서 나온 문제 수정 (라운드마다 추가)

## 라운드 20 — 자동 업데이트 (0.12.0, MCode 3 + Haiku 1)

새 버전을 찾으면 설치 파일을 백그라운드로 내려받아 GitHub 자산 digest로 SHA256을 검증하고, 메뉴 "설치하고 다시 시작"으로 무인 설치 후 앱을 다시 실행한다.

- [x] r20-core (MCode): `update.rs` 다운로드(리다이렉트·호스트 제한·크기 상한), SHA256 검증, 무인 설치 실행, `ring` 의존성, 버전 0.12.0
- [x] r20-ui (MCode): `main.rs` 자동 다운로드 상태, 메뉴 항목, `SNI_UPDATE_TEST_CURRENT` 테스트 경로
- [x] r20-installer (MCode): iss `/RELAUNCH=1` 재실행, 무인 설치 시 앱 종료 대기, 문서
- [x] r20-review (Haiku): 보안·무인 업그레이드 위험 점검
- [x] 병합, 테스트, 0.12.0 설치 프로그램, deskcrew 설치 확인, `SNI_UPDATE_TEST_CURRENT`로 실제 자동 업데이트 확인

## 라운드 21 — VPN 모드 기반 모듈 (MCode 2 + Haiku 1)

배경: `C:\Users\cmy\freevpn\collector`(VPN Gate 목록·측정)를 참고해 브라우저 + 병렬 VPN 방향으로 간다. 계획은 `docs/vpn-mode-plan.md`. 사용자 결정(2026-12-20): Rust 내장 OpenVPN 클라이언트 + smoltcp, sni-browser 안의 VPN 모드(기본 꺼짐), 사이트별 고정 + 빠른 출구 경쟁 + CDN 연결 분산.

- [x] r21-vpngate (Haiku, f1ac939): `vpngate.rs` 목록 받기·파싱·OpenVPN 설정 해석·캐시·병렬 측정·순위
- [x] r21-ovpn (MCode, 이어받기는 Haiku): `ovpn/` 내장 OpenVPN TCP 클라이언트, `ovpn_probe` 예제로 실제 서버 터널 안 DNS 응답 확인 — 상위 5곳 핸드셰이크·터널·DNS 5/5 성공 (단위 테스트 40개 통과, 전체 769 통과·실패 0)
- [x] r21-netstack (MCode 중단 → Haiku 이어받기, 4db3b6a, 메모리 파이프 36 MiB/s release): `netstack.rs` smoltcp 위 블로킹 TCP 스트림, 메모리 파이프 테스트
- [x] 병합, 경고 0, 테스트 791 통과, 병합본 ovpn_probe 3/3
- [x] R22 계약 `vpn_api.rs` (475ea00)

## 라운드 22 — VPN 모드 통합 (Haiku 4, MCode 한도 초과로 Haiku 사용)

- [x] r22-router (097532e): `vpn/router.rs` SiteRouter (사이트 고정·경쟁·CDN 분산)
- [x] r22-pool (0834d75·1b5e74c·38b0b2f·c8df026, vpn_bench 출구 1개 0.74 MB/s → 3개 3.75 MB/s, 1회): `vpn/pool.rs`·`tunnel.rs`·`stream.rs` ExitPool(VpnDialer), `NetTcpStream::try_clone`, `vpn_bench` 예제
- [x] r22-proxy (134c902): `proxy.rs` VPN 경로, relay 일반화, 실패 시 직접 연결 금지(502), `vpn_list_fetcher`
- [x] r22-ui (c31709d): VPN 모드 스위치·⋯ 메뉴 VPN 출구·설정·첫 켬 안내
- [x] 병합·연결(cf20d66): `make_vpn_dialer`가 ExitPool+SiteRouter를 만들고 `apply_vpn_to_proxy`로 프록시에 건다. 목록은 프록시 실패 시 시스템 curl. 경고 0, 테스트 845 통과
- [x] 실측(격리 인스턴스): 출구 3개 연결(새 목록 31초, 캐시 7초), api.ipify.org가 출구 IP 175.193.104.112 표시(직접 116.121.94.9), YouTube 홈이 출구 1·2·3에 나뉘어 로드

## 라운드 23 후보

- [x] (r23-pool d7957e0·25ebca0) 출구 준비 전 연결은 즉시 502 대신 첫 출구까지 기다리기(시작 직후 실패 9건)
- [x] 새 목록 측정 24초 단축 → 첫 출구 약 1초, 3개 8.3초(캐시 1.4초)(상위 후보만 측정, 측정 결과 캐시)
- [x] AUTH_FAILED 서버 기억해(30분) 건너뛰기, 실서버 출구 교체 확인
- [x] (r23-perf, recv 20ms 대기 수정 360439c) 처리량 격자: 출구 3개·동시 12 9.60 MB/s, 직접 10.95 — 영상 재생(출구 1개 대 3개), 손실 시 netstack 처리량
- [x] (r23-docs 2741bc1) README·CHANGELOG·app/CLAUDE.md VPN 모드 문서
- [x] 0.13.0 릴리스(2026-12-21): 릴리스 exe 격리 실행 VPN 출구 IP 219.100.37.244, 테스트 855 통과, 설치 파일 5,225,745바이트 SHA256 4d6260b0…1ade1d1, GitHub Latest digest 일치, 무인 설치 후 설치본 0.13.0 VPN 모드 동작 확인

## 라운드 23 — 출구 풀 시작 대기·빠른 시작·실패 서버 기억 (r23-pool 워커)

- [x] dial 시작 대기: 출구 0개이고 시작 중이면 첫 출구까지 Condvar로 timeout만큼 기다림, 시작 끝 0개면 즉시 실패 (`pool.rs` `wait_for_exit`)
- [x] 빠른 시작: score 내림차순·같으면 ping 오름차순 상위 후보에 목표 + 2개 동시 연결 (`quick_order`, `fill(SPARE_ATTEMPTS)`)
- [x] 전체 측정 백그라운드화: `measure_and_rank`가 교체 후보 순위만 바꿈, 결과는 `vpngate-probe.csv`에 1시간 캐시 (`vpngate.rs` `load_probe_cache`·`save_probe_cache`)
- [x] 실패 서버 기억: 연결 실패(AUTH_FAILED·핸드셰이크·TCP 시간 초과·거부)를 `ip:port`로 30분 제외, 풀 수명 동안만 (`FailMemory`)
- [x] 실서버 교체 확인: `live_cut_exit_is_replaced_within_15s`(#[ignore]), 출구 TCP shutdown 뒤 4.2초에 다른 서버로 교체, 끊긴 출구 고정 해제
- [x] 단위 테스트 추가 10개: 대기 2초 뒤 성공, 시작 끝 0개 즉시 실패, 대기 시간 초과, 실패 기억 만료, 빠른 시작 순서, 목표+2 시도와 여분 닫기, 측정 캐시 읽기·만료·파일 왕복, 측정 후 큐 재정렬
- [x] 실측 (`vpn_bench`, 목록 `list.csv` 83개 중 TCP JP·KR): 새 목록 출구 1개 첫 출구 0.9초, 새 목록 3개 첫 출구 1.2초·목표 8.3초, 캐시 3개 첫 출구 1.1초·목표 1.4초 (R22: 새 목록 31초, 캐시 7초)
- [x] 검증: `cargo build` 경고 0, `cargo test` 855 통과·0 실패·15 무시 (R22 기준 845)
- [ ] 남은 문제: 출구 1개 다운로드 한 건이 읽기 시간 초과(87초, 0.11 MB/s)로 끝남. 원인은 보지 않음. 3개 다운로드는 0.94 MB/s(새 목록)·0.45 MB/s(캐시)
- [ ] 남은 문제: 빠른 시작으로 뽑힌 서버 중 AUTH_FAILED가 여럿 나와 목표 3개 도달이 KR 서버까지 기다림(8.3초). 실패가 많은 목록에서 목표 도달 시간이 늘어남

## 라운드 24 — 사이트별 VPN 자동 선택과 혼잡 제어 실험 (MCode 2 + Haiku 1)

배경: 직접 연결(11 MB/s)이 VPN(출구 3개 9.6 MB/s)보다 빠르므로 VPN 모드에서 일반 사이트는 직접, 막힌 사이트만 VPN으로 보낸다. 계약 `app/src/site_route.rs`(4b8d9c3). 범위 `vpn_scope`: `auto`(새 기본, 직접 먼저·실패 시 같은 연결에서 VPN 전환·학습) / `all`(0.13.0 동작, 키 없이 `vpn_mode`가 켜져 있던 설정은 `all`로 유지).

- [x] r24-route (MCode, 8e0f55c): 프록시 DirectThenVpn 전환, warning.or.kr 판정, 학습(`vpn_routes.json`, 7일)
- [x] r24-ui (Haiku, e65f263): `vpn_scope` 설정·마이그레이션, `sites.json` route, 우회 패널 범위·이 사이트 선택, ⋯ 메뉴 VPN 사이트 목록
- [ ] r24-cc (MCode): smoltcp Reno·Cubic 측정과 기본값 결정
- [x] 병합·통합(8963556): 프록시와 UI가 같은 `RouteTable`, 시작 때 `vpn_routes.json` 연결, 학습 목록·해제 메뉴 연결. 불안정 테스트 `auto_route_direct_success_keeps_vpn_unused` 원인(레코드 분할로 늘어난 바이트를 시험 서버가 안 읽고 닫아 RST) 수정, 10회 연속 통과, 전체 884 통과
- [x] GUI 실측(격리): 자동 범위에서 ipify는 직접 IP(116.121.94.9), 칩 "자동". 이 사이트 → VPN 누르면 칩 "VPN"·`sites.json` route=vpn·기록 `사이트 경로: ipify.org → VPN`. 재시작 뒤 출구 IP 219.100.37.244
- [x] 경로를 바꿔도 열린 연결이 예전 경로를 쓰던 문제(42990f5, 병합 e1f503b): 사이트 경로 변경·학습 해제는 그 사이트 터널, VPN 모드·범위 변경은 전체 터널을 닫는다. 실측: VPN으로 바꾸자 `열린 연결 2개를 닫아...` 뒤 새로고침 즉시 출구 IP 219.100.37.234, 직접으로 되돌리자 116.121.94.9. 테스트 887 통과
- [ ] 자동 전환 실측: 막힌 사이트가 대부분 성인·도박 사이트라 실제 사이트로는 확인하지 않음(단위 테스트로 확인)
- [x] r24-cc (72aeac1, 병합 110780f): Reno·Cubic 기능과 `SNI_NS_CC`·`vpn_bench --cc/--exits/--conns`. 손실 없는 경우 나빠지거나 편차 범위라 기본값 None 유지
- [x] 실출구 처리량 저하 원인(빠른 시작이 점수 순으로 먼 서버 선택) 수정: `latency_order`·`quick_latency`. 출구 1개 동시 1 2.96 → 8.24, 출구 3개 동시 6 5.09 → 9.59 MB/s. 테스트 888 통과
- [x] 0.14.0 릴리스(2026-12-21): README·CHANGELOG·RELEASE_NOTES, 릴리스 exe 격리 실측(범위 키 없음 + VPN 켬 → all, 가까운 KR 출구 3개, 출구 IP 59.15.56.175 → 범위 자동으로 바꾸자 직접 IP 116.121.94.9), 테스트 888 통과, 설치 파일 5,258,482바이트 SHA256 b513b310…8c645, GitHub Latest digest 일치, 무인 설치 후 설치본 0.14.0에서 사이트 VPN 지정이 출구 IP 121.162.205.141

## 라운드 24 — 사이트별 VPN 경로 UI와 설정 (r24-ui 워커)

- [x] 설정 `vpn_scope`(auto|all): 새 설치 auto, 키가 없고 `vpn_mode`가 켜진 예전 설정은 all, 시작 때 `RouteTable::new`, 바꿀 때 `set_scope` (`main.rs` `parse_settings`·`set_vpn_scope`)
- [x] `SiteRule.route`(direct|vpn만 저장, auto는 없음), 잘못된 값 무시, 시작 때 `apply_site_routes`로 표에 넣기 (`site_settings.rs`)
- [x] 우회 패널 VPN 영역: 범위 선택(자동·전체)과 "이 사이트" 세 칸(자동·직접·VPN), VPN 꺼짐 안내, 바꾸면 sites.json 저장·표 갱신·기록 `사이트 경로: <도메인> → <값>` (`set_site_route`, `widgets::choice_cells`)
- [x] 주소창 칩: VPN 모드 켬이면 `routes.decide(host)` 결과로 VPN·자동·직접 글자 (`vpn_chip_label`, `bypass_chip`은 `vpn_label` 인자)
- [x] ⋯ 메뉴 "VPN 출구"에 "VPN을 쓰는 사이트" 목록: 사용자 지정은 "해제"로 자동 복귀, 학습 목록은 빈 목록과 `// R24 통합` 자리
- [x] 첫 켬 안내에 범위 설명 한 줄 (`VPN_SCOPE_NOTICE`)
- [x] 테스트 10개 추가: vpn_scope 기본값·마이그레이션·왕복, route 왕복·잘못된 값·auto 미저장·경로만 있는 규칙, 세 칸 선택의 표 반영, 사이트 설정 지우기가 경로를 남김, 시작 때 표 채우기
- [x] 검증: `cargo build` 경고 0, `cargo test` 865 통과·0 실패·16 무시 (기준 855 + 신규 10)
- [x] 스크린샷(`SNI_TEST_PANEL=bypass`·`more`, `SNI_TEST_VPN_FAKE=1`, 임시 APPDATA): VPN 꺼짐·켬 패널, 칩 VPN, ⋯ 메뉴 사이트 목록 확인. 이미지는 임시 폴더에만 있고 커밋하지 않음
- [ ] 남은 문제: 학습 목록(`routes.learned()`)과 해제(`routes.forget`)는 route 워커 작업 뒤 연결. `ProxyConfig.routes`와 App의 `routes`를 같은 Arc로 묶는 일은 지휘자 통합 때 한다

## 라운드 25 — 사이트별 VPN 국가 지정과 UDP 서버 (MCode 2 + Haiku 1)

배경: 직접 연결이 회선 한계(약 11.5 MB/s)에 닿아 속도보다 지역 우회를 넓힌다. 계약(a3946fe): `VpnDialer::dial_in(.., country)`, `RouteTable::set_country`·`country_for`(프록시가 이미 넘김), `Session::connect_udp` 자리.

- [x] r25-udp (MCode, e640836): `connect_udp`, UDP 제어 채널 재전송, 실서버 UDP 5곳 이상
- [x] r25-pool (MCode, c68e7dd): 국가별 출구(필요할 때 연결, 10분 유휴 정리, 다른 나라로 넘어가지 않음), TCP+UDP 후보
- [x] r25-ui (Haiku, c8c7836): `sites.json` country, 패널 출구 나라 선택, 칩 "VPN JP"
- [x] ui·pool 병합 후 실측에서 찾은 두 문제 수정: 나라 후보 정렬이 지연을 모르는 서버(VPN Gate ping_ms 수 ms)를 응답한 서버보다 앞에 두어 죽은 서버부터 시도하던 것, 나라 출구를 2곳씩만 동시에 시도해 프록시 대기 10초를 다 쓰던 것(`COUNTRY_PARALLEL` 4, 넘치게 붙은 서버는 큐 앞으로 되돌림). 테스트 909 통과
- [x] 실측(격리): ipify.org를 VPN·JP로 지정하자 첫 연결부터 실패 없이 일본 출구 IP 219.100.37.234, 칩 "VPN JP"
- [x] r25-udp 병합: 테스트 916 통과. 워커 실측 UDP 14곳 중 7곳·5개국(JP·KR·TH·US) 핸드셰이크와 터널 DNS 성공. 앱 실측(격리): US 지정은 TCP 출구 2곳으로 24.35.93.219, TH 지정은 UDP 출구 2곳(27.130.72.64·27.130.117.219)으로 27.130.72.64
- [x] 0.15.0 릴리스(2026-12-21): 릴리스 exe 격리 실측 JP 지정 219.100.37.243, 테스트 916 통과, 설치 파일 5,295,770바이트 SHA256 7bd7b222…09f310, GitHub Latest digest 일치, 무인 설치 후 설치본 0.15.0 TH 지정이 UDP 출구 27.130.42.107
- [x] 설치 시험에서 찾은 문제: 목록 서버가 가끔 30초 넘게 응답하지 않아(같은 때 단독 curl은 1.3초) 목록 받기가 실패하면 풀이 다시 받지 않아 앱을 다시 켤 때까지 VPN이 멈춤(0.13.0부터). 30초부터 두 배(최대 5분)로 다시 받게 수정(9b8d9ba), 테스트 917 통과
- [x] 0.15.1 릴리스(2026-12-21): 릴리스 exe 격리 실측 JP 219.100.37.243, 테스트 917 통과, 설치 파일 5,294,055바이트 SHA256 6015dc6d…05c875, GitHub Latest digest 일치, 무인 설치 후 설치본 0.15.1 TH 지정 첫 실행에 출구 IP 223.204.195.102

## 라운드 25 — 출구 풀 국가별 출구와 UDP 후보 (r25-pool 워커)

- [x] `dial_in(.., Some("JP"))`: 건강한 JP 출구가 있으면 라우터 정책(사이트 고정·경쟁)으로 고르고, 없으면 JP 후보(가까운 순) 최대 2곳에 동시 연결해 첫 출구가 붙을 때까지 기다림. 실패는 `io::Error("<국가> 출구를 붙이지 못했습니다: <사유>")`, 다른 나라 출구로 넘어가지 않음
- [x] 국가 출구 묶음(`CountryPool`): 국가당 최대 2개, 전체(기본+국가) 10개 상한, 10분 유휴(열린 연결·시도 중 없음) 시 닫음, 실패 서버 30분 기억·헬스 점검 교체 적용
- [x] 기본 출구 후보는 국가 필터(`vpn_countries`) 유지, 국가 출구는 필터 무관. 후보에 UDP 포함(`pool_candidates`·`country_candidates`), `Proto::Tcp`는 `Session::connect`, `Proto::Udp`는 `Session::connect_udp` 호출(미지원이면 그 서버 실패)
- [x] UDP 지연은 TCP connect로 잴 수 없어 VPN Gate 목록 `ping_ms`를 쓰고, 기본 출구 순서에서 TCP 우선 여유 25 ms(`UDP_LATENCY_MARGIN_MS`)를 더해 확실히 짧을 때만 UDP를 먼저 씀. 국가 출구는 TCP 후보를 가까운 순으로 먼저, 모자라거나 실패할 때만 UDP
- [x] `status()`의 `ExitStatus`에 국가 출구 포함, `summary`에 "출구 0/1 연결됨 · JP 1" 형식. `SiteRouter`는 다른 출구 묶음(기본↔국가)의 고정을 버리고 새 묶음에서 경쟁·재고정
- [x] `vpn_bench --country JP` 옵션 추가(example.com:80 GET, 2MB 다운로드 처리량)
- [x] 실측(2026-12-21, 최신 목록 1,333,709바이트, `--country JP`): JP 출구 1(vpn615046637) 연결 1.01초(다른 JP 후보 1곳 AUTH_FAILED 건너뜀), example.com 200 OK 928바이트, 2MB 다운로드 0.61초 3.26 MB/s
- [x] 검증: `cargo build` 경고 0, `cargo test` 899 통과·0 실패·16 무시(기준 889 + 신규 10)

## 라운드 26 — 병렬 VPN 경로 개선 (워크플로 구현 5 + 검토)

배경: 분석 4관점 결과는 `chat-scratch/.../r26-findings.md`(저장소 밖). 계획은 `docs/vpn-mode-plan.md` "병렬 경로 개선 (R26)".

- [x] 사용자 기록 확인: 유휴 뒤 조용히 죽은 출구 2곳(연속 실패 7·8회 뒤 제외), `os error 997`로 출구 1곳 잃음, SOFT_RESET 0건
- [x] 계약: `ExitView.rtt_ms`·`busy_streams`, `Exit.rtt_ms`·`busy_streams()` 자리, Windows 997을 읽기 시간 초과로(테스트 1개), `cargo test` 918 통과
- [x] r26-dial(구현 Opus, 검토·수정 MiniMax ceb634b): 헤지 다이얼·오류 분류·최소 예산·fallback 점수·같은 사이트 동시 첫 연결
- [x] r26-busy(cbc4a8e): 바쁜 연결 수·DNS 재전송
- [x] r26-probe(검토 지적 반영 MiniMax ec627b8): 출구 탐침·rtt_ms·탐침 무응답 제외·실패 한계 확인
- [x] r26-fill(검토·수정 MiniMax a1e8f29): 비동기 교체·남는 서버 되돌림·큐 다시 만들기·내리기 분리·TCP 쓰기 제한
- [x] r26-route(MiniMax 마무리 b4e2ef8): 점수(rtt·busy)·CDN 점수·vpn_bench 라우터 모드와 연결 꼬리 측정
- [x] 병합(3fc0fca, pool.rs 필드·테스트 블록 충돌은 양쪽 유지, 비동기 fill에 맞춰 다른 브랜치 테스트를 `fill_wait`로): `cargo test` 951 통과·경고 0, 전체 4회·VPN 12회 반복 통과. 병합 직후 첫 전체 실행 1회가 10분 넘게 멈춰 강제 종료(재현 안 됨, 원인 미확인)
- [x] 실측: vpn_bench 꼬리(실패 0, p99 93~122 ms)·처리량(출구 3 동시 6 10.18 → 10.74) 전후, 표는 docs/vpn-mode-plan.md
- [x] 격리 앱(release, 범위 전체): api.ipify.org가 KR 출구 IP 125.141.46.116, 출구 3/3 즉시 연결, 70초 동안 탐침이 건강한 출구를 빼지 않음. 앱 종료·임시 폴더 삭제
