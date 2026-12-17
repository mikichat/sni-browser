# sni-browser

WebView2(Chromium) 기반 Windows용 Rust 데스크톱 브라우저다. 유튜브 영상 재생이 된다.
창 본문은 egui 창 안에 붙인 WebView2 자식 웹뷰가 맡는다. 웹뷰가 쓰는 연결은 앱 안에 띄운 로컬 HTTP 프록시(127.0.0.1)를 거치며, 프록시가 TLS ClientHello의 SNI를 나눠 보내고 이름은 DNS over HTTPS(DoH)로 해석한다.

Unicorn HTTPS의 핵심 동작(SNI 분할, 암호화 DNS)을 이 앱 안에서 다시 구현했다. 원본 프로그램의 코드는 들어 있지 않다. 원본에서 확인한 내용과 추정한 내용의 구분은 `app/MECHANICS.md`에 있다.

UI는 eframe/egui 0.29, 웹뷰는 wry 0.58, TLS는 rustls 0.23을 쓴다.

## 동작 구조

```text
 WebView2 자식 웹뷰 (eframe 창 안)
        │  --proxy-server=http://127.0.0.1:<포트>, --disable-quic
        ▼
 앱 내부 프록시 127.0.0.1:<포트>            (proxy.rs)
        │
        ├─ 이름 해석                          (dns.rs)
        │    캐시(5분) → DoH 1.1.1.1 → 1.0.0.1 → 8.8.8.8 → 시스템 DNS
        │    DoH 질의는 앱이 서버 IP:443에 직접 TLS로 연결한다(분할 없음).
        │
        ├─ CONNECT host:443
        │    200 응답 뒤 첫 TLS 레코드(ClientHello)를 SNI 근처에서 나눠 보낸다(tls.rs split_plan).
        │    이후 바이트는 그대로 양방향 중계한다.
        │
        └─ 평문 http:// 요청
             origin-form으로 바꿔 전달한다(분할 없음).
        ▼
 원격 서버 (:443, :80)
```

## 기능

- **SNI 쪼개기**: ClientHello의 서버 이름 한가운데를 TCP 조각 경계로 쪼갠다. 첫 조각에는 이름의 1바이트만 실린다.
- **암호화 DNS (DoH)**: `1.1.1.1`, `1.0.0.1`, `8.8.8.8` 순서로 DoH 질의를 보낸다. 모두 실패하면 시스템 DNS를 쓴다. 결과는 5분 동안 캐시한다.
- **WebView2 본문**: 페이지 렌더링, JavaScript, 미디어 재생을 WebView2가 맡는다. 자동재생 정책을 풀어 사용자 클릭 없이도 영상이 재생된다.
- **패킷 처리 기록**: 프록시의 연결마다 해석 방식, 첫 전송 크기, 분할 사유, 조각 수를 하단 패널에 남긴다. 최근 400줄만 유지한다.

두 옵션(SNI 쪼개기, 암호화 DNS)은 화면의 체크박스로 켜고 끈다. 기본값은 둘 다 켜짐이다. 바꾼 값은 이후 새로 여는 연결부터 적용된다.

## 화면 구성

- **상단 첫 줄**: ◀(뒤로), ▶(앞으로), ⟳(새로고침), ■(중지) 버튼과 페이지 제목이 있다. ■는 페이지에서 `window.stop()`을 실행하고 "불러오는 중" 표시를 끈다.
- **상단 둘째 줄**: 주소 입력창과 "이동" 버튼이 있다. 입력창에서 Enter를 눌러도 이동한다. 스킴이 없으면 `https://`를 붙인다. 처음 여는 주소는 `https://www.youtube.com/`다.
- **상단 셋째 줄**: "SNI 쪼개기"와 "암호화 DNS (DoH)" 체크박스가 있다.
- **본문 영역**: WebView2 웹뷰가 이 영역을 채운다. 주소창은 웹뷰의 주소 변경을 따라간다. 입력 중에는 덮어쓰지 않는다.
- **하단 패널**: "패킷 처리 기록"을 보여 주며, "지우기" 버튼으로 비운다.

창은 1120×760으로 열리고 최소 크기는 720×480이다. 다음 동작도 있다.

- `target="_blank"`나 새 창 요청은 새 창을 만들지 않고 같은 웹뷰에서 연다.
- 다운로드는 `%USERPROFILE%\Downloads`에 저장한다. 같은 이름이 있으면 `이름 (n).확장자`로 저장한다.
- SPA의 주소 변경(`pushState`, `replaceState`, `popstate`, `hashchange`, `yt-navigate-finish`)을 감지해 주소창과 제목을 갱신한다.
- 웹뷰 사용자 데이터는 `%LOCALAPPDATA%\UnicornHttpsBrowser\WebView2`에 둔다.

## SNI 분할 동작 원리

### 1. ClientHello에서 SNI 찾기 (`app/src/hello.rs`)

`find_sni()`는 첫 TLS 레코드를 따라가 server_name 확장의 호스트명 위치와 길이를 찾는다.

1. 레코드 타입이 핸드셰이크(`0x16`)이고 주 버전이 `0x03`인지 확인한다. 핸드셰이크 타입이 ClientHello(`0x01`)인지도 본다.
2. `client_version`, `random`, `session_id`, `cipher_suites`, `compression_methods`를 길이 필드만큼 건너뛴다.
3. 확장 목록에서 타입 `0x0000`(server_name)을 찾아 `name_type == 0`인 호스트명의 위치를 돌려준다.

길이 필드가 버퍼를 넘거나 server_name 확장이 없으면 `None`을 돌려주고, 그때는 나누지 않는다.

### 2. 분할 계획과 전송 (`app/src/tls.rs`의 `split_plan`, `send_first_flight`)

| 항목 | 값 | 설명 |
|---|---|---|
| `SNI_HEAD_BYTES` | 1 | 첫 조각은 호스트명 시작 위치에서 1바이트 뒤까지다 |
| `CHUNK` | 64 | 나머지는 64바이트 단위로 자른다 |
| 조각 사이 대기 | 2ms | 마지막 조각 뒤에는 쉬지 않는다 |
| `TCP_NODELAY` | 켜짐 | 조각이 따로 나가도록 한다 |

- 조각 수는 `1 + ceil((ClientHello 길이 − (SNI 시작 + 1)) / 64)`다. 예를 들어 307바이트이고 SNI가 111번 위치이면 5조각이다.
- 옵션이 꺼져 있거나 SNI를 찾지 못하면 한 번에 보낸다.
- 분할은 프록시 CONNECT 터널의 첫 TLS 레코드와 `--selftest` 경로의 ClientHello에만 적용한다. DoH 연결과 평문 HTTP는 나누지 않는다.
- 위 값들은 이 프로젝트가 정한 값이다. 원본에서 확인한 값이 아니다.

### 3. 실측 로그 예

`play_check`로 유튜브를 열었을 때 googlevideo 연결 하나의 프록시 로그다. 첫 조각에 SNI 1바이트만 실렸다.

```text
[proxy] [127.0.0.1:57014] rr14---sn-n3cgv5qc5oq-bh2d6.googlevideo.com:443 → 58.123.220.161 (DoH), 첫 전송 1825바이트 · 서버 이름 510번 위치, 첫 조각에 SNI 1바이트 노출 · 22조각
```

## 프록시 동작 (`app/src/proxy.rs`)

- 127.0.0.1의 포트에 바인드한다. GUI는 포트 0(빈 포트 자동 선택)을 쓰고, 실제 포트는 시작 로그에 남는다. 인증은 없다.
- **CONNECT `host:port`**: 이름을 해석하고 업스트림에 연결한 뒤 `200 Connection Established`를 보낸다. 그다음 클라이언트가 첫 TLS 레코드 전체를 30초 안에 보내야 한다. 받은 레코드를 분할해 전송하고, 이후에는 양방향으로 중계한다. 중계 중에는 유휴 시간 제한이 없다.
- **다중 IP**: 해석된 IPv4 주소를 순서대로 시도한다. 주소마다 연결 제한 시간은 5초다. 모두 실패하면 `502 Bad Gateway`를 보낸다.
- **평문 HTTP**: `GET http://host/...` 형식의 절대 주소를 origin-form으로 바꾸고, `Proxy-Connection`과 `Connection` 헤더를 지운 뒤 `Connection: close`를 붙인다. 분할은 하지 않는다. `https://` 절대 주소를 일반 요청으로 보내면 `400`을 돌려준다.
- 요청 헤더는 16KB까지 읽고, 클라이언트가 읽기마다 15초 안에 보내야 한다.
- 로그는 연결마다 한 줄이다. 오류 줄은 `오류 ·`로 시작한다.

## DNS (`app/src/dns.rs`, `app/src/doh.rs`)

`resolve_all`은 다음 순서로 IPv4 주소 목록을 얻는다.

1. 호스트가 IPv4 리터럴이면 그대로 쓴다. 캐시하지 않는다.
2. 암호화 DNS가 켜져 있으면 DoH를 시도한다. 서버는 `1.1.1.1`, `1.0.0.1`, `8.8.8.8` 순서다. 한 서버가 실패하면 다음 서버를 시도하고, 실패 내용은 로그에 남긴다.
3. DoH가 모두 실패하거나 A 레코드가 없거나 옵션이 꺼져 있으면 시스템 DNS(`ToSocketAddrs`)의 IPv4 주소를 중복 없이 모아 쓴다. 이 경로는 평문이다.

DoH 처리 세부는 다음과 같다.

- **연결**: 서버 IP의 443 포트에 TLS로 연결한다. 서버 이름은 IP이므로 인증서의 IP SAN으로 검증한다. `POST /dns-query`를 `application/dns-message`로 보낸다. 질의마다 새 연결을 쓴다.
- **질의(`build_query`)**: 재귀 요청(RD) 플래그를 켠 A/IN 질의 하나를 만든다. 63바이트를 넘는 레이블은 건너뛴다.
- **응답(`parse_answers`)**: ID, QR 비트, RCODE를 검사하고 TYPE 1(A) 레코드를 응답 순서대로 모은다. TTL은 쓰지 않는다.
- **캐시**: (소문자 호스트, DoH 사용 여부) → 주소 목록을 고정 5분 동안 보관한다. 프록시 경로만 캐시를 쓴다. `--selftest` 경로는 캐시 없이 해석한다.

## CLI 옵션

| 옵션 | 동작 |
|---|---|
| `--selftest <호스트 또는 URL>` | 창과 웹뷰 없이 진단 경로(`fetch`)로 한 번 불러오고 종료한다. SNI 쪼개기와 DoH를 켠 상태다. 콘솔에 `OK <제목>` 또는 `FAIL <오류>`와 로그를 출력하고, 현재 폴더에 `selftest.log`를 쓴다. |
| `--screenshot <경로.png>` | 창을 열고 120프레임 뒤 PNG로 저장한 뒤 종료한다. 로그는 `<경로.png>.log`에 쓴다. 이 모드에서만 창이 포커스를 가져가지 않고 `AlwaysOnBottom`으로 열린다. |
| `--proxy-only <포트>` | 창 없이 프록시만 `127.0.0.1:<포트>`에 띄우고 로그를 표준 출력에 쓴다. 분할과 DoH는 켜져 있다. 프로세스는 끝나지 않으므로 Ctrl+C로 끈다. |

```bash
cd app
cargo run -- --selftest www.youtube.com
cargo run -- --screenshot shots/example.png
cargo run -- --proxy-only 18080
```

`--selftest https://www.youtube.com/watch?v=jNQXAC9IVRw`를 2026-12-18에 실행한 출력 가운데 핵심 줄만 옮겼다. 본문 미리보기 줄과 로그 앞의 시간 표시는 생략했다.

```text
OK Me at the zoo - YouTube
최종 주소: https://www.youtube.com/watch?v=jNQXAC9IVRw
호스트 www.youtube.com, 포트 443, 경로 /watch?v=jNQXAC9IVRw
1.1.1.1:443 로 TCP 연결, 서버 이름 1.1.1.1
ClientHello 283바이트를 한 번에 보냄
TLS 핸드셰이크 완료
DoH 1.1.1.1 응답: 161바이트
DoH 응답: 8개 주소
www.youtube.com → 142.251.152.4
142.251.152.4:443 로 TCP 연결, 서버 이름 www.youtube.com
ClientHello 307바이트를 5조각으로 나눠 보냄 — 서버 이름은 111번 위치, 첫 조각에서 1바이트만 노출
TLS 핸드셰이크 완료
응답: HTTP/1.1 200 OK (본문 1375542바이트)
```

`--proxy-only 18080`을 띄운 뒤 `curl -x http://127.0.0.1:18080 https://www.youtube.com/`을 실행하면 HTTP 200(본문 905911바이트)을 받는다. 같은 실행에서 프록시 로그에 DoH 해석과 SNI 1바이트 노출, 6조각 분할이 남는다.

## 검증 도구: `examples/play_check.rs`

창 안의 웹뷰에서 유튜브 영상이 실제로 재생되는지 자동으로 판정한다.

```bash
cargo run --example play_check -- "https://www.youtube.com/watch?v=jNQXAC9IVRw" --proxy --timeout-secs 90
```

- 옵션: `--proxy`(프로세스 안에서 프록시를 띄우고 그 포트로 웹뷰를 연다), `--timeout-secs N`(기본 60초), `--no-split`과 `--no-doh`(`--proxy`와 함께 써야 효과가 있다).
- 판정: 2초마다 `video.currentTime`을 읽는다. 일시정지 상태면 음소거한 뒤 재생을 시도한다. 처음 읽은 값보다 5초 이상 늘면 `PLAY_OK t=<값>`을 출력하고 종료 코드 0으로 끝난다. 제한 시간이 지나면 `PLAY_FAIL`을 출력하고 종료 코드 1로 끝난다.
- 동의·로그인 화면(`consent.youtube.com`, `consent.google.com`, `accounts.google.com`)으로 이동하면 `[차단]` 줄을 출력한다.

2026-12-18 실측 결과는 `PLAY_OK t=7.83`(종료 코드 0)이다. 같은 실행의 프록시 로그에서 `www.youtube.com`, `i.ytimg.com`, `fonts.gstatic.com`, `googlevideo.com` 연결이 모두 첫 조각에 SNI 1바이트만 노출되도록 나뉘었다.

## 요구 사항

- **OS**: Windows다. 한글 글꼴 `C:\Windows\Fonts\malgun.ttf`(맑은 고딕) 경로가 코드에 고정되어 있다. 파일이 없으면 기본 글꼴로 나온다.
- **WebView2 런타임**: 설치되어 있어야 한다. 없으면 웹뷰 생성에 실패하고 본문 자리에 오류 문구가 보인다.
- **Rust**: 2021 에디션, stable MSVC 툴체인.
- **네트워크**: 인터넷 연결이 필요하다. DoH 질의는 각 DoH 서버의 443 포트로 나간다.

주요 의존성은 다음과 같다(`app/Cargo.toml`).

| 크레이트 | 버전 | 용도 |
|---|---|---|
| `eframe` | 0.29 (`glow`, `default_fonts`) | 창과 이벤트 루프 |
| `egui` | 0.29 | UI |
| `wry` | 0.58 | WebView2 자식 웹뷰 |
| `rustls` | 0.23 (`ring`, `tls12`) | TLS 클라이언트 |
| `webpki-roots` | 0.26 | 루트 인증서 |
| `encoding_rs` | 0.8 | 진단 경로의 문자 인코딩 |
| `image` | 0.25 (`png`) | 스크린샷 저장 |

## 빌드와 실행

모든 명령은 `app/`에서 실행한다.

```bash
cd app
cargo build    # target/debug/unicorn-https-browser.exe
cargo run      # GUI 실행
```

## 테스트

```bash
cargo test                # 68개 통과, 2개 무시
cargo test -- --ignored   # 실제 네트워크가 필요한 2개 실행
```

무시되는 두 테스트는 `proxy::tests::real_youtube_handshake_through_proxy`(프록시 경유 YouTube 핸드셰이크)와 `tls::tests::doh_servers_answer_over_network`(DoH 서버 3곳 질의)다.

## 알려진 한계

- **QUIC 끔**: 웹뷰는 `--disable-quic`으로 실행되어 TCP만 쓴다. 프록시는 UDP를 다루지 않는다.
- **IPv6 이름 해석 없음**: 이름은 A 레코드(IPv4)만 해석한다. AAAA 질의를 하지 않고 시스템 DNS 결과도 IPv4만 쓴다. `[::1]:443`처럼 IPv6 주소를 직접 적은 CONNECT 대상은 연결할 수 있다.
- **DoH 실패 시 평문 DNS**: DoH가 모두 실패하면 시스템 DNS(암호화되지 않음)로 넘어간다. 로그에 남는다.
- **DoH 연결 재사용 없음**: 질의마다 새 TCP·TLS 연결을 연다.
- **분할 효과 미검증**: 조각이 실제로 별도 TCP 세그먼트로 나가는지, 특정 DPI 장비를 피하는지는 검증하지 않았다. 재생 성공은 확인했지만, 분할을 끈 상태(`--no-split`)와 비교한 실험은 하지 않았다.
- **분할 범위**: CONNECT 터널의 첫 TLS 레코드에만 적용한다. 연결마다 분할을 한 번만 시도하며, 재시도 카운터나 순환 규칙은 없다.
- **오류 줄**: 클라이언트가 첫 TLS 레코드를 보내기 전에 연결을 끊으면 `오류 · 첫 TLS 레코드 읽기 실패`가 기록된다. 재생 판정 중에도 이런 줄이 나온다.
- **프록시 인증 없음**: 127.0.0.1에만 바인드하지만 같은 PC의 다른 프로그램이 쓸 수 있다.
- **Windows 전용**: 글꼴 경로와 WebView2 런타임에 의존한다.

진단 경로(`--selftest`, `fetch`, `html.rs`)의 한계는 다음과 같다. 이 경로는 웹뷰를 쓰지 않는다.

- 리다이렉트는 최대 5회까지 따라간다. 압축을 요청하지 않고, HTTPS 응답은 8MiB에서 읽기를 멈춘다.
- 본문은 제목과 텍스트만 추출한다. 이름 엔티티는 `html.rs`의 `named_entity` 목록에 있는 것만 해석하고, 나머지는 원문 그대로 보인다.

## 이번 라운드 추가 예정

아래 항목은 아직 main 브랜치에 없다. 병합이 끝나면 이 절을 정리하면서 확정된 항목을 본문으로 옮긴다.

- 단축키: Ctrl+L과 F6(주소창 포커스), Alt+←/→(뒤로와 앞으로), F5와 Ctrl+R(새로고침), Esc(로드 중지)
- 전체 화면
- 시작 URL 인자
- 로그 패널 토글
- 릴리스 빌드와 패키징 스크립트
- DoH 연결 재사용

## 프로젝트 구조

```text
.
├── app/
│   ├── src/
│   │   ├── main.rs      CLI 인자, egui App(툴바·주소창·기록 패널), 진단용 fetch 파이프라인, resolve
│   │   ├── proxy.rs     로컬 HTTP 프록시: CONNECT 터널, 평문 HTTP 중계, 첫 레코드 분할
│   │   ├── dns.rs       이름 해석: DoH → 시스템 DNS, 5분 캐시
│   │   ├── tls.rs       split_plan, ClientHello 분할 전송, TLS 핸드셰이크, DoH 질의
│   │   ├── hello.rs     ClientHello에서 SNI 위치 찾기
│   │   ├── doh.rs       DNS 질의 생성과 A 레코드 파싱
│   │   ├── webview.rs   WebView2 자식 웹뷰 래퍼: 탐색, 이벤트, 프록시 인자, 다운로드
│   │   └── html.rs      진단용 제목·본문 추출과 charset 판별
│   ├── examples/
│   │   ├── play_check.rs     유튜브 재생 자동 판정(PLAY_OK / PLAY_FAIL)
│   │   └── webview_demo.rs   웹뷰 래퍼 단독 데모
│   ├── probe_*.rs       의존 크레이트 API 조사용 파일 (빌드에 포함되지 않음)
│   ├── shots/           --screenshot 출력
│   ├── MECHANICS.md     원본 동작 기록 (확인과 추정 구분)
│   └── mechanics.json   위 기록의 값 목록 (코드가 읽지 않음)
├── capture/README.md    원본 분석 메모
├── checks/round-1/      검증 스크린샷과 로그
├── craft.json           프로젝트 상태 기록
└── CLAUDE.md            에이전트 작업 지침
```
