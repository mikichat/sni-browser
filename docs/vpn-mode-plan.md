# VPN 모드 계획 (브라우저 + 병렬 VPN)

작성 2026-12-20. 근거 자료는 `C:\Users\cmy\freevpn\collector`(VPN Gate 목록 수집·TCP 응답 측정)와 `C:\Users\cmy\freevpn\design.md`(여러 VPN 분산 브라우저 초안)다.

## 목표
- sni-browser에 끄고 켤 수 있는 "VPN 모드"를 넣는다. 기본값은 꺼짐이고, 꺼져 있으면 지금 동작(SNI 분할·DoH)과 같다.
- 무료 공개 VPN(VPN Gate) 출구 여러 개를 동시에 붙잡아 두고, 연결을 출구별로 나눠 VPN 하나를 쓸 때보다 빠르게 만든다.
- 관리자 권한·드라이버·외부 OpenVPN 설치 없이 설치 파일 하나로 배포한다.

## 확정된 결정 (사용자 선택, 2026-12-20)
1. 엔진: Rust 내장 OpenVPN 클라이언트 + 사용자 공간 TCP/IP 스택(smoltcp). TAP·Wintun 어댑터를 쓰지 않는다.
2. 위치: sni-browser 안의 VPN 모드. collector의 목록 수집·측정 코드는 앱으로 옮긴다.
3. 분산 정책: 사이트(등록 도메인)별 출구 고정 + 새 사이트는 상위 출구 2~3곳 연결 경쟁 + 상태 없는 CDN 호스트는 연결 단위 분산.

## 조사로 확인한 사실
- VPN Gate 목록 95개 중 72개가 TCP 응답. 일본 37, 한국 29 위주. 한국 서버 응답 8~11 ms.
- OpenVPN 설정 95개가 모두 같은 형식이다. `<ca>`(ISRG Root X1)·`<cert>`·`<key>`(공용 VPNGateClientCert, PKCS#1 RSA) 내장, `auth-user-pass`·`tls-auth` 없음, `cipher AES-128-CBC`, `auth SHA1`, `proto tcp|udp`, `dev tun`.
- 프록시의 업스트림 연결은 `proxy.rs`의 `Connector`(SocketAddr → TcpStream) 한 곳으로 모여 있다. VPN 출구는 여기에 끼운다.

## 속도 개선의 범위 (정직한 한계)
- TCP 연결 하나는 출구 하나만 쓴다. 개선은 동시 연결(페이지 리소스, 영상 조각)을 출구 여러 개로 나누는 것과, 가장 빨리 연결된 출구를 고르는 것에서 나온다.
- 큰 파일 하나를 Range로 나눠 여러 출구로 받는 기능은 2단계다.
- 무료 VPN이 직접 연결보다 빠르다는 보장은 없다. 비교 기준은 "VPN 하나".

## 구조
```
WebView2 ─ 로컬 프록시(127.0.0.1) ─ 라우터(사이트 고정 / 경쟁 / 분산)
                                        ├─ 직접 연결 (기존 Connector, VPN 모드 꺼짐)
                                        └─ 출구 풀: 출구 N개
                                              출구 = OpenVPN 세션(TCP 443/995 등) + smoltcp 인터페이스
                                              smoltcp TCP 소켓 ↔ 프록시의 연결 하나
```

## 라운드 계획
- R21 기반 모듈 (병렬 워커 3개, 서로 독립)
  - `vpngate.rs`: 목록 받기·파싱·설정 해석·병렬 측정·캐시 (collector 이식)
  - `ovpn/`: OpenVPN TCP 클라이언트(제어 채널 신뢰 계층, rustls TLS, key-method 2, PRF, AES-128-CBC+HMAC-SHA1 데이터 채널, PUSH_REPLY) — 실제 VPN Gate 서버로 IP 패킷 왕복 확인 예제
  - `netstack.rs`: smoltcp 기반 패킷 장치 위 TCP 연결을 `Read + Write` 스트림으로 제공
- R22 통합: `Connector`를 스트림 트레이트로 일반화, 출구 풀·라우터·헬스 체크, DNS를 출구 경유 DoH로
- R23 UI: VPN 모드 스위치, 출구 목록(국가·지연·상태), 사이트별 출구 표시, 기록
- R24 측정·튜닝·릴리스: 출구 1개 대비 페이지 로드·영상 시작 시간 비교, 0.13.0

## 보안과 위험
- 무료 VPN 운영자는 평문 트래픽을 볼 수 있다. HTTPS 인증서 검증은 절대 끄지 않는다.
- OpenVPN 서버 인증서는 설정의 `<ca>`로 체인 검증만 한다(OpenVPN 기본 동작과 같고 호스트 이름은 보지 않는다). 검증 실패 출구는 버린다.
- 출구 분산을 계정 차단·캡차 우회 용도로 쓰지 않는다. 사이트 고정이 기본인 이유이기도 하다.
- VPN Gate는 학술 실험 서비스다. 목록 요청 빈도를 낮게(캐시 1시간 이상) 유지한다.
