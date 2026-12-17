# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 프로젝트 개요

Windows용 Rust 데스크톱 브라우저다. UI는 eframe 0.29 (glow) + egui 0.29, TLS는 rustls 0.23 (ring, webpki-roots)를 쓴다.
원본 `UnicornHTTPS-core.dll`의 동작(TLS ClientHello SNI 분할, DoH 이름 해석)을 브라우저 자체 연결에서 재현한다.
원본에서 확인한 내용과 추정한 내용의 구분은 `MECHANICS.md`가 기준이다. `mechanics.json`은 값 목록이고 코드는 읽지 않는다.

이 폴더는 git 저장소가 아니다. 전역 CLAUDE.md의 git pull/push 규칙은 적용되지 않는다.

## 명령어

모든 명령은 `app/`에서 실행한다.

- 빌드: `cargo build` (산출물 `target/debug/unicorn-https-browser.exe`). 현재 경고 2건이 나온다 (`App.cfg` 미사용 필드 포함).
- 실행(GUI): `cargo run`
- 스크린샷 모드: `cargo run -- --screenshot <저장경로.png>`. 120프레임 뒤 캡처하고 종료하며, `<저장경로.png>.log`에 로그를 쓴다.
- 자가 테스트(창 없음, 실제 네트워크 사용): `cargo run -- --selftest <호스트 또는 URL>`. 결과를 출력하고 현재 디렉터리에 `selftest.log`를 쓴다.
- 테스트: `#[test]`가 없어 `cargo test`는 0개를 실행한다. 동작 검증은 `--selftest`와 `--screenshot`으로 한다.

## 코드 구조

- `src/main.rs`: CLI 인자 처리와 egui `App`. UI 스레드가 `Job`을 mpsc 채널로 워커 스레드에 보내고, 워커는 `Done`(Log, Busy, Page, Error)으로 응답한다.
  - 핵심 파이프라인은 `fetch()`다. URL 파싱 → `resolve()` → https면 `tls::connect_tls`, http면 `tls::http_plain` → 헤더와 본문 분리, chunked 해제(`dechunk`) → `html`로 제목과 본문 추출.
  - `resolve()`는 IP 리터럴이면 그대로 쓰고, 아니면 DoH를 먼저 시도한 뒤 실패하면 시스템 DNS(`ToSocketAddrs`)로 폴백한다. A 레코드는 첫 번째 것만 쓴다.
- `src/tls.rs`: 분할 로직의 중심은 `send_first_flight`다. `split=true`이면 ClientHello를 SNI 시작 위치에서 `SNI_HEAD_BYTES`(1바이트) 지점에서 끊고, 나머지는 `CHUNK`(64바이트) 단위로 `TCP_NODELAY` 소켓에 나눠 쓴다. 조각 사이에 2ms를 쉰다. 이후 `finish_handshake`가 핸드셰이크를 마친다.
  - `doh_query`는 1.1.1.1:443에 TLS로 붙어 `POST /dns-query`(application/dns-message)를 보낸다. 이 연결은 분할하지 않는다.
- `src/hello.rs`: `find_sni()`가 ClientHello에서 SNI 호스트명의 오프셋과 길이를 찾는다. 찾지 못하면 분할하지 않고 한 번에 보낸다.
- `src/doh.rs`: DNS 질의 생성(`build_query`)과 A 레코드 파싱(`parse_answers`)을 맡는다.
- `src/html.rs`: 제목과 본문 추출, charset 판별(`charset_from`)을 맡는다.

## 제약

프로젝트 조사 브리프(`investigation.cany/investigation/brief.md`)에서 온 제약이다.

- 커널 드라이버나 WinDivert 설치 없이 동작해야 한다.
- 결과물은 `app/` 안에만 쓴다.
- 디컴파일한 코드나 원본 브랜드를 복사하지 않는다.

## 알려진 한계와 주의점

- 사실상 Windows 전용이다. 폰트 경로 `C:\Windows\Fonts\malgun.ttf`가 하드코딩되어 있고, 없으면 `install_fonts`가 조용히 넘어가서 한글이 깨진다.
- 창은 포커스를 뺏지 않도록 `with_active(false)`와 `AlwaysOnBottom`으로 연다. 의도된 설정이므로 지우지 않는다.
- EUC-KR 페이지는 `decode_euc_kr`가 한글 음절을 해독하지 않고 대체 문자로 바꾼다. 구형 한국 사이트 본문이 깨지는 이유다.
- 분할 크기(1바이트, 64바이트 조각)는 원본에서 확인한 값이 아니라 이 프로젝트가 정한 값이다(`tls.rs` 주석, `MECHANICS.md`의 estimated 항목).
- 루트의 `probe_*.rs`는 조사용 파일이다. `Cargo.toml`에 `[[bin]]`이 없고 `src/bin`도 없으므로 빌드되지 않는다.
- `app/target/`은 빌드 산출물이라 파일이 수천 개다. 검색할 때 제외한다.
- 상위 폴더 `investigation.cany/evidence/`(증거 파일 156개)는 원본 분석 기록이다. 빌드와 무관하다.
