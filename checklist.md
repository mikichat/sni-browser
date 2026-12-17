# 체크리스트 — WebView2 브라우저 전환과 반복 개선

## 계획

egui 창 안에 WebView2(wry 자식 웹뷰)를 넣고, 앱 내부 로컬 HTTP 프록시(127.0.0.1)가 CONNECT 요청을 받아 DoH로 이름을 해석하고 ClientHello를 분할해 보낸다.
웹뷰는 `--proxy-server`로 이 프록시만 쓰고 QUIC은 끈다.
기존 텍스트 파이프라인(`fetch`, `--selftest`)은 진단용으로 남기고 알려진 버그를 고친다.

**완료 기준**: 앱에서 유튜브 영상 페이지를 열어 영상이 재생된다(`video.currentTime`이 증가). 프록시 로그에 해당 연결의 ClientHello 분할이 남는다.

## 라운드 1 — 모듈 작성과 버그 수정 (워커 5개, 파일 소유 분리)

- [ ] W1 `html.rs` 버그: 이중 엔티티 해석, 이름·16진 엔티티, 따옴표 charset, 닫히지 않은 script/style, 블록 태그 줄바꿈, EUC-KR 정식 해독(encoding_rs)
- [ ] W2 `proxy.rs`, `dns.rs` 신규: CONNECT/평문 HTTP 프록시, ClientHello 분할, DoH 해석
- [ ] W3 `webview.rs` 신규: wry 자식 웹뷰 래퍼(프록시 설정, QUIC 끔, 탐색·경계 조정)
- [ ] W4 `main.rs` 버그: 오류 페이지 표시, chunked 헤더 판별, 중지 취소, 기록 인덱스, 죽은 코드·경고
- [ ] W5 `tls.rs`/`doh.rs`/`hello.rs`: 단위 테스트, DoH chunked 응답 처리, DoH 대체 서버

## 라운드 2 — 통합

- [ ] main.rs에 프록시 시작과 웹뷰 본문 연결, 툴바 연동, `--proxy-only` 플래그
- [ ] 유튜브 재생 확인

## 라운드 3 이후

- [ ] 실사용 테스트에서 나온 문제 수정 (라운드마다 추가)
