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
