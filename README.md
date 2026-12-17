# sni-browser

TLS ClientHello의 SNI를 여러 조각으로 나눠 보내고 DNS over HTTPS(DoH)로 이름을 해석하는 Windows용 Rust 텍스트 브라우저다.
UI는 eframe/egui 0.29, TLS는 rustls 0.23을 쓴다.

Unicorn HTTPS의 핵심 동작(SNI 분할, 암호화 DNS)을 브라우저 자기 연결 안에서 다시 구현했다. 원본 프로그램의 코드는 들어 있지 않다.

![메인 창](app/shots/now.png)

> **주의** 이 브라우저는 HTML에서 제목과 본문 텍스트만 뽑아 보여 준다. JavaScript, CSS 렌더링, 이미지, 동영상 재생은 지원하지 않는다.

## 기능

- **SNI 쪼개기**: HTTPS 연결의 ClientHello를 나눠 보내, 첫 조각에는 서버 이름이 1바이트만 담기게 한다.
- **암호화 DNS (DoH)**: `1.1.1.1`에 DNS over HTTPS로 A 레코드를 질의한다. 실패하면 시스템 DNS를 쓴다.
- **텍스트 보기**: HTTP/1.1로 페이지를 받아 chunked 응답을 풀고, 문자 인코딩을 판별한 뒤 제목과 본문 텍스트를 보여 준다.
- **패킷 처리 기록**: 이름 해석, 조각 수, 핸드셰이크, 응답 상태를 하단 로그 패널에 남긴다. 최근 400줄만 남긴다.

두 옵션은 화면의 체크박스로 켜고 끌 수 있으며, 기본값은 둘 다 켜짐이다.

### 화면 구성

- **상단 첫 줄**: ◀(뒤로), ▶(앞으로), ⟳(새로고침), ■(중지) 버튼이 있다. ■는 진행 중인 요청을 취소하지 않고 "불러오는 중" 표시만 끈다.
- **상단 둘째 줄**: 주소 입력창과 "이동" 버튼이 있다. 입력창에서 Enter를 눌러도 이동한다.
- **상단 셋째 줄**: "SNI 쪼개기"와 "암호화 DNS (DoH)" 체크박스가 있다.
- **본문 영역**: 제목, 주소, 본문 텍스트를 보여 준다.
- **하단 패널**: "패킷 처리 기록"을 보여 주며, "지우기" 버튼으로 비운다.

창은 1120×760으로 열린다. 열릴 때 포커스를 가져가지 않고, Windows에서는 다른 창 아래(`AlwaysOnBottom`)에 놓인다.

## SNI 분할 동작 원리

### 1. ClientHello에서 SNI 찾기 (`app/src/hello.rs`)

`find_sni()`는 rustls가 만든 첫 TLS 레코드를 따라가 server_name 확장의 호스트명 오프셋과 길이를 찾는다.

1. 레코드 헤더가 `0x16 0x03`(handshake)으로 시작하고, 핸드셰이크 타입이 `0x01`(ClientHello)인지 확인한다.
2. `client_version`, `random`, `session_id`, `cipher_suites`, `compression_methods`를 길이 필드만큼 건너뛴다.
3. 확장 목록에서 타입 `0x0000`(server_name)을 찾아 `name_type == 0`인 호스트명의 위치를 돌려준다.

길이 필드가 버퍼를 넘거나 server_name 확장이 없으면 `None`을 돌려준다.

### 2. 분할 전송 (`app/src/tls.rs`의 `send_first_flight`)

| 항목 | 값 | 설명 |
|---|---|---|
| `SNI_HEAD_BYTES` | 1 | 첫 조각은 호스트명 시작 위치에서 1바이트 뒤까지다 |
| `CHUNK` | 64 | 나머지는 64바이트 단위로 자른다 |
| 조각 사이 대기 | 2ms | 마지막 조각 뒤에는 쉬지 않는다 |
| `TCP_NODELAY` | 켜짐 | 조각이 따로 나가도록 의도한 설정이다 |

- 조각 수는 `1 + ceil((ClientHello 길이 - 분할 지점) / 64)`다.
- 분할은 ClientHello에만 적용한다. 나머지 핸드셰이크 메시지와 DoH 연결은 나누지 않는다.
- SNI를 찾지 못하거나 옵션이 꺼져 있으면 ClientHello를 한 번에 보낸다.
- 위 값들은 이 프로젝트가 정한 값이다. 원본에서 확인한 값이 아니다.

### 3. 핸드셰이크 완료

`connect_tls()`의 진행 순서는 다음과 같다.

1. TCP로 연결한다.
2. `TCP_NODELAY`를 켜고, 읽기·쓰기 제한 시간을 각각 20초로 둔다.
3. 루트 인증서는 `webpki-roots`를 써서 rustls `ClientConnection`을 만든다.
4. ClientHello를 보낸다(위 2절).
5. `finish_handshake()`가 서버 응답 읽기, 처리, 전송을 최대 8회 반복해 핸드셰이크를 마친다.

## DNS over HTTPS(DoH) 이름 해석

`resolve()`(`app/src/main.rs`)는 호스트를 IPv4 주소 하나로 바꾼다.

1. 호스트가 IPv4 리터럴이면 그대로 쓴다.
2. DoH가 켜져 있으면 `1.1.1.1:443`에 TLS로 연결해 `POST /dns-query`를 보낸다. `Content-Type`과 `Accept`는 `application/dns-message`다.
3. DoH가 실패하거나 A 레코드가 없거나 옵션이 꺼져 있으면, 시스템 DNS(`ToSocketAddrs`)의 첫 번째 IPv4 주소를 쓴다.

DoH 처리 세부는 다음과 같다.

- **질의(`app/src/doh.rs`의 `build_query`)**: RD 플래그를 켠 A/IN 질의 하나를 만든다. 63바이트를 넘는 레이블은 질의에서 빠진다.
- **응답 해석(`parse_answers`)**: ID, QR 비트, RCODE를 검사하고 TYPE 1(A) 레코드만 모은다. 답변 순서상 첫 번째 주소를 쓰며, TTL은 쓰지 않는다.
- **연결**: 고른 주소 하나에 한 번만 연결하고, 실패해도 다른 주소로 다시 시도하지 않는다.

## 요구 사항

- **OS**: Windows다. 한글 글꼴 `C:\Windows\Fonts\malgun.ttf`(맑은 고딕) 경로가 코드에 고정되어 있다.
- **Rust**: 2021 에디션, stable MSVC 툴체인.
- **네트워크**: 인터넷 연결이 필요하다. DoH 질의는 `1.1.1.1:443`으로 나간다.

주요 의존성은 다음과 같다(`app/Cargo.toml`).

| 크레이트 | 버전 | 용도 |
|---|---|---|
| `eframe` | 0.29 (`glow`) | 창과 이벤트 루프 |
| `egui` | 0.29 | UI |
| `rustls` | 0.23 (`ring`, `tls12`) | TLS 클라이언트 |
| `webpki-roots` | 0.26 | 루트 인증서 |
| `image` | 0.25 (`png`) | 스크린샷 저장 |

## 빌드 및 실행

모든 명령은 `app/`에서 실행한다.

```bash
cd app
cargo build    # target/debug/unicorn-https-browser.exe
cargo run      # GUI 실행
```

GUI 사용 순서는 다음과 같다.

1. 주소를 입력한다. 스킴이 없으면 `https://`가 붙는다.
2. Enter나 "이동"을 누른다.
3. 하단 "패킷 처리 기록"에서 진행 과정을 확인한다.

### CLI 옵션

| 옵션 | 동작 |
|---|---|
| `--selftest <호스트 또는 URL>` | 창 없이 한 번 불러오고 종료한다. SNI 쪼개기와 DoH를 켠 상태로 실행한다. 콘솔에 `OK <제목>` 또는 `FAIL <오류>`와 로그를 출력하고, 현재 폴더에 `selftest.log`를 쓴다. |
| `--screenshot <경로.png>` | 창을 열고 120프레임 뒤 PNG로 저장한 뒤 종료한다. 로그는 `<경로.png>.log`에 쓴다. |

```bash
cargo run -- --selftest www.youtube.com
cargo run -- --screenshot shots/now.png
```

## 테스트와 검증

`#[test]`가 없어서 `cargo test`는 테스트를 실행하지 않는다. 동작 확인은 `--selftest`와 `--screenshot`으로 한다.

`--selftest https://www.youtube.com/watch?v=jNQXAC9IVRw` 실행 결과는 다음과 같다.

```text
OK Me at the zoo - YouTube
1.1.1.1:443 로 TCP 연결, 서버 이름 1.1.1.1
ClientHello 283바이트를 한 번에 보냄
DoH(1.1.1.1) 응답: 8개 주소
142.251.155.4:443 로 TCP 연결, 서버 이름 www.youtube.com
ClientHello 307바이트를 5조각으로 나눠 보냄 — 서버 이름은 111번 위치, 첫 조각에서 1바이트만 노출
TLS 핸드셰이크 완료
응답: HTTP/1.1 200 OK (본문 1375171바이트)
```

## 원본 동작 재현 범위

원본 엔진은 WinDivert 드라이버로 PC 전체의 나가는 패킷을 가로채 고친다. 이 프로젝트는 그중 일부만, 브라우저 자기 연결 안에서 재현한다.

| 원본 기능 | 이 프로젝트 |
|---|---|
| 443번 포트 ClientHello 분할 | 재현. 분할 위치와 크기는 원본 규칙을 확인하지 못해 설계값을 쓴다 |
| 암호화 DNS | DoH(`1.1.1.1`)로 재현 |
| WinDivert 패킷 가로채기·재주입 | 구현하지 않음. 다른 프로그램의 트래픽은 다루지 않는다 |
| 80번 포트 HTTP 기능, UDP 53 DNS 가로채기 | 구현하지 않음 |
| 흐름별 재시도 카운터와 순환 규칙 | 구현하지 않음. 연결마다 분할을 한 번만 시도한다 |
| 기능 모드 선택, DNS 서버 설정 | 구현하지 않음. DoH 서버는 `1.1.1.1`로 고정이다 |

원본에서 확인한 내용과 추정한 내용의 구분은 `app/MECHANICS.md`에 있다.

## 알려진 한계

- **분할 효과**: 조각이 실제로 별도 TCP 세그먼트로 나가는지, 특정 DPI 장비를 피하는지는 검증하지 않았다.
- **DNS 폴백**: DoH가 실패하면 암호화되지 않은 시스템 DNS를 쓴다.
- **IPv6**: 지원하지 않는다. AAAA 질의와 IPv6 주소를 쓰지 않는다.
- **HTTP**: 리다이렉트를 따라가지 않는다. 압축을 요청하지 않고, HTTPS 응답은 8MiB에서 읽기를 멈춘다.
- **HTML 처리**:
  - 태그를 공백으로 바꾸기만 해서 문단 구분이 없다.
  - `&copy;` 같은 이름 엔티티와 16진수 엔티티(`&#x…;`)는 그대로 보인다.
- **EUC-KR**: 한글이 `·`로 바뀐다. 따옴표로 감싼 `charset="..."`는 인식하지 못한다.
- **오류 표시**: 오류가 나면 본문에 오류 문구 대신 "텍스트가 아닌 내용 (0바이트)"가 보인다.

## 프로젝트 구조

```text
.
├── app/
│   ├── src/
│   │   ├── main.rs       CLI 인자, egui 앱, 워커 스레드, fetch 파이프라인, resolve
│   │   ├── tls.rs        ClientHello 분할 전송, TLS 핸드셰이크, HTTP 요청, DoH 질의
│   │   ├── hello.rs      ClientHello에서 SNI 위치 찾기
│   │   ├── doh.rs        DNS 질의 생성과 A 레코드 파싱
│   │   └── html.rs       charset 판별, 제목과 본문 텍스트 추출
│   ├── probe_*.rs        의존 크레이트 API 조사용 파일 (빌드에 포함되지 않음)
│   ├── shots/            --screenshot 출력
│   ├── MECHANICS.md      원본 동작 기록 (확인과 추정 구분)
│   └── mechanics.json    위 기록의 값 목록 (코드가 읽지 않음)
├── capture/README.md     원본 분석 메모
├── checks/round-1/       검증 스크린샷과 로그
├── craft.json            프로젝트 상태 기록
└── CLAUDE.md             에이전트 작업 지침
```
