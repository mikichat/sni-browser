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

- [ ] W1 main.rs/webview.rs: 포커스 전환, 단축키, 전체 화면, 시작 URL 인자, stop/url 사용, dechunk 중복 제거, 로그 패널 토글
- [ ] W2 README.md/app/CLAUDE.md 갱신
- [ ] W3 play_check: 다중 URL, 품질 지표, 탐색(seek), 비교 모드
- [ ] W4 tls.rs/dns.rs: DoH keep-alive 재사용, 부정 캐시, 진행 중 질의 합치기, TTL
- [ ] W5 릴리스 프로필, 아이콘·버전 정보, scripts/package.ps1

## 라운드 4 이후

- [ ] 실사용 테스트에서 나온 문제 수정 (라운드마다 추가)
