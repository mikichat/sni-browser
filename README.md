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
        │    캐시(TTL 30초~5분, 실패 30초) → DoH 1.1.1.1 → 1.0.0.1 → 8.8.8.8 → 시스템 DNS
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
- **TLS 레코드 분할**: ClientHello를 여러 TLS 레코드로 나눠 호스트 이름 중간에 레코드 경계를 둔다. 자세한 내용은 아래 "TLS 레코드 분할" 절을 본다.
- **암호화 DNS (DoH)**: `1.1.1.1`, `1.0.0.1`, `8.8.8.8` 순서로 DoH 질의를 보낸다. 모두 실패하면 시스템 DNS를 쓴다. 성공한 결과는 응답 TTL(30초~5분) 동안, 실패한 결과는 30초 동안 캐시한다. DoH 연결은 쉬는 연결을 최대 4개까지 두고, 같은 서버 IP로 가는 다음 질의에 재사용한다.
- **WebView2 본문**: 페이지 렌더링, JavaScript, 미디어 재생을 WebView2가 맡는다. 자동재생 정책을 풀어 사용자 클릭 없이도 영상이 재생된다.
- **팝업 정책**: 새 창과 광고 팝업(`window.open`, `target="_blank"`)을 기본으로 가짜로 열어 광고 스크립트가 다음 클릭으로 넘어가게 하고, 주소는 기록에 남긴다. 정책은 가짜 열기, 차단, 같은 화면 중 고른다. 아래 "팝업" 절을 본다.
- **광고 도메인 차단**: 설정으로 켜면 광고 도메인으로 가는 요청을 403으로 막는다. 기본은 꺼짐이다. 아래 "광고 도메인 차단" 절을 본다.
- **영상 상태 로그**: http(s) 페이지의 모든 프레임에서 `video` 재생 시작, 10초 간격 재생 중, 일시정지를 하단 기록에 남긴다. 아래 "영상 상태 로그" 절을 본다.
- **단축키**: 주소창 포커스, 뒤로·앞으로, 새로고침, 입력 취소를 키보드로 한다. 아래 표를 본다.
- **전체 화면**: 페이지가 전체 화면을 켜면 창도 전체 화면이 되고, 툴바와 기록 패널을 숨긴다.
- **시작 주소**: 명령줄 인자로 처음 여는 주소를 정한다.
- **패킷 처리 기록**: 프록시의 연결마다 해석 방식, 첫 전송 크기, 분할 사유, 조각 수를 하단 패널에 남긴다. 최근 400줄만 유지하며, 패널은 접었다 펼 수 있다.

화면 옵션은 체크박스 셋("SNI 쪼개기", "암호화 DNS (DoH)", "TLS 레코드 분할"), "팝업:" 콤보박스, "광고 도메인 차단" 체크박스다. 체크박스 셋은 기본값이 켜짐이고, 바꾼 값은 이후 새로 여는 연결부터 적용된다. "팝업:"은 기본값이 "가짜 열기(권장)"이며 설정 키 `popup_policy`에 저장되고, 바꾸면 다음 페이지 로드부터 적용된다(아래 "팝업" 절). "광고 도메인 차단"은 기본값이 꺼짐이며 설정 키 `block_ads`에 저장되고, 바꾼 값은 이후 새로 여는 연결부터 적용된다.

## TLS 레코드 분할

SNI 쪼개기는 ClientHello 바이트를 TCP 조각으로 나눈다. TLS 레코드 분할은 한 층 위에서 ClientHello를 여러 TLS 레코드로 나눈다. 레코드마다 5바이트 헤더(타입, 버전, 길이)가 붙으므로, 호스트 이름 한가운데에 레코드 헤더가 끼게 된다.

### 원리

- TLS는 핸드셰이크 메시지 하나를 여러 레코드에 나눠 실을 수 있다. 서버는 레코드를 이어 붙여 ClientHello를 읽으므로 핸드셰이크는 그대로 성공한다.
- SNI를 읽는 DPI가 첫 레코드 안에서만 이름을 찾으면, 이름이 두 레코드에 걸쳐 있어 온전한 이름을 찾지 못한다.
- TCP 조각을 다시 합치는 DPI도 이름을 한 덩어리로 보지 못한다. 레코드 헤더가 이름 사이에 남아 있어서, 조각을 합친 뒤에도 호스트 이름이 연속으로 나타나지 않는다.

### TCP 분할과의 조합

- 두 방식은 같은 ClientHello에 함께 적용할 수 있고, 기본값은 둘 다 켜짐이다.
- 함께 적용하면 레코드 경계와 TCP 조각 경계가 동시에 생긴다. 어느 한쪽만 켜도 해당 경계만 생긴다.

### 설정

- 화면 셋째 줄의 "TLS 레코드 분할" 체크박스로 켜고 끈다. 기본값은 켜짐이다.
- 체크박스 값은 `%APPDATA%\SNI Browser\settings.json`에 저장된다.
- 바꾼 값은 이후 새로 여는 연결부터 적용된다.

### 한계

- 서버가 분할된 레코드를 받아야 한다. 서버가 여러 레코드로 나뉜 ClientHello를 처리하지 못하면 핸드셰이크가 실패한다.
- 일부 DPI는 레코드 분할 뒤에도 이름을 찾아 연결을 막을 수 있다. 장비마다 동작이 달라서 이 방식이 모든 차단을 넘는다고 보지 않는다.

## 팝업

일부 동영상 사이트는 외부 도메인의 플레이어 iframe에서 재생 버튼을 누를 때마다 광고 팝업(`window.open`)을 연다. 예전에는 이 새 창 요청을 같은 웹뷰에서 열었으므로 영상 페이지가 광고 페이지로 바뀌어 재생할 수 없었다.

### 정책

새 창 요청(`window.open`, `target="_blank"`)을 처리하는 방식은 세 가지다. 기본값은 가짜 열기다.

| 정책 | 설정 값 | 동작 |
|---|---|---|
| 가짜 열기 (기본) | `fake` | 실제 창을 만들지 않고, 열린 것처럼 보이는 창 객체를 `window.open`의 결과로 돌려준다. 주소는 차단 목록에 남긴다. 최상위 페이지와 모든 iframe에 적용된다. |
| 차단 | `block` | 새 창을 만들지 않고 `window.open`은 `null`을 돌려준다. 주소는 차단 목록에 남긴다. |
| 같은 화면 | `same` | 예전 동작이다. 같은 웹뷰에서 그 주소를 연다. 영상 페이지가 광고 페이지로 바뀔 수 있다. |

차단은 광고 스크립트가 `null`을 받은 뒤에도 팝업을 계속 시도하므로 재생이 막힐 수 있다. 그럴 때는 가짜 열기를 쓴다.

### 가짜 열기의 원리

광고 스크립트는 `window.open`이 창을 돌려주면 팝업이 열렸다고 보고 다음 동작으로 넘어간다. 가짜 열기는 실제 창 없이 창처럼 보이는 객체를 돌려주므로 광고 스크립트가 만족한다. 그러면 다음 클릭이 광고가 아니라 플레이어로 가서 영상이 재생된다. 실제 창이 없으므로 영상 페이지도 바뀌지 않는다. 같은 생각을 쓴 것이 uBlock Origin의 `no-window-open-if` 규칙이다.

### 설정과 적용 시점

- 설정 키는 `%APPDATA%\SNI Browser\settings.json`의 `popup_policy`다. 값은 `fake`(가짜 열기), `block`(차단), `same`(같은 화면) 중 하나다.
- 예전 설정 파일의 `popup_block` 키는 호환을 위해 읽는다. `popup_block`이 `true`면 `fake`, `false`면 `same`으로 본다. `popup_policy` 키가 있으면 그 값을 쓴다. 두 키가 모두 없거나 모르는 값이면 `fake`다.
- 툴바의 "팝업:" 콤보박스에는 "가짜 열기(권장)", "차단", "같은 화면"이 있다. 고르면 설정 파일에 저장되고 기록에 `팝업 설정: <이름>. 다음 페이지 로드부터 적용됩니다.` 줄이 남는다. 새 창 핸들러(`target="_blank"`, `window.open`의 네이티브 경로)는 바꾼 값을 즉시 쓰고, 각 프레임의 `window.open` 래퍼는 다음 최상위 페이지 로드(새로고침) 때 새 정책을 받는다. 앱을 시작할 때는 저장된 정책이 첫 페이지와 모든 프레임에 바로 적용된다.
- 툴바의 "차단된 팝업 N" 버튼은 차단 목록에 남은 주소 수를 보여 주며, 누르면 최근 항목을 메뉴로 보여 준다. 항목을 고르면 그 주소를 같은 웹뷰에서 연다. 가짜 열기 항목은 `가짜 열기: ` 접두사를 떼고 보여 주며, `(빈 주소)`처럼 실제 주소가 없는 항목은 클릭할 수 없다.
- 팝업 정책은 새 창 요청만 다룬다. 같은 화면의 페이지 이동(스크립트의 주소 변경, 리다이렉트)은 막지 않는다.
- 가짜 창은 `closed`, `opener`, `name`, `location`, `document`와 `focus`·`close`·`postMessage` 같은 흔한 속성·메서드만 흉내 내는 JS 객체(Proxy)다. 특수 API는 동작하지 않을 수 있다.

## 광고 도메인 차단

광고 도메인으로 가는 요청을 앱의 로컬 프록시가 막는다. 기본은 꺼짐이다.

- 차단 목록은 두 곳을 합친다. 앱에 들어 있는 내장 목록(33개)과 `%APPDATA%\SNI Browser\blocklist.txt`다.
- 내장 목록은 `doubleclick.net`, `googlesyndication.com`, `adnxs.com`, `popads.net` 등 공개 필터 목록에 흔한 광고·팝업 도메인 33개다(`app/src/dns.rs`의 `DEFAULT_AD_DOMAINS`).
- `blocklist.txt`는 한 줄에 도메인 하나를 적는다. `#` 뒤는 주석이고, 빈 줄과 공백이 남는 줄은 무시한다. 앞뒤의 `.`은 떼고 소문자로 비교하며, 적은 도메인과 그 하위 도메인을 모두 막는다(`a.example.com`은 `example.com`에 걸리고 `badexample.com`은 걸리지 않는다).
- 사용자 목록 파일은 60초마다 수정 시각을 확인해 바뀐 경우에만 다시 읽는다.
- 차단 대상 CONNECT와 평문 `http://` 요청에는 `403 Forbidden` 응답(본문 `광고 도메인 차단`)을 보내고 업스트림 연결과 이름 해석을 하지 않는다.
- 차단할 때마다 하단 "패킷 처리 기록"에 `광고 도메인 차단: <호스트>` 줄을 남긴다. 시작할 때는 `광고 차단 목록 기본 33개, 사용자 N개` 줄을 남긴다.
- 설정 키는 `settings.json`의 `block_ads`(`true` 또는 `false`, 기본 `false`)다. 툴바의 "광고 도메인 차단" 체크박스로 바꾸며, 이후 새로 여는 연결부터 적용된다.

## 영상 상태 로그

앱은 http(s) 페이지의 모든 프레임(최상위 페이지와 iframe)이 보고한 `video` 요소 재생 상태를 하단 "패킷 처리 기록"에 남긴다. 프레임 주소에서 포트와 경로를 뺀 호스트만 표시한다(`file:` 주소는 "로컬 파일", 읽지 못하면 "알 수 없음"). 줄은 다음 세 가지다.

- **영상 재생 시작**: `영상 재생 시작: <호스트>` — 재생 중이 아니던 프레임이 재생을 시작한 순간 한 번 남긴다.
- **재생 중**: `영상 재생 중: <호스트> t=<위치>초` — 재생 시작 뒤 재생 위치가 마지막 기록보다 10초 이상 늘 때마다 남긴다. 위치가 뒤로 가면(반복 재생·탐색) 기준 위치만 다시 잡고 바로 기록하지 않는다.
- **일시정지**: `영상 일시정지` — 재생 중이던 프레임이 멈춘 순간 한 번 남긴다.

같은 상태의 반복 보고는 무시하고, 최상위 페이지 주소가 바뀌면 프레임별 상태를 잊는다. 영상 상태 줄도 "지우기"로 함께 비운다. 영상 재생 여부를 보려면 이 줄을 보면 된다.

## 사용법

### 실행

```bash
unicorn-https-browser.exe                        # 유튜브 메인 페이지를 연다
unicorn-https-browser.exe https://example.com/   # 주어진 주소를 연다
```

- 첫 번째 명령줄 인자가 `http://` 또는 `https://`로 시작해야 시작 주소로 쓴다. 그 밖의 인자이면 기본 주소를 연다.
- 주소창에 주소를 넣고 Enter를 누르거나 "이동"을 누른다. 스킴이 없으면 `https://`를 붙인다.

### 단축키

| 키 | 동작 |
|---|---|
| Ctrl+L, F6 | 주소창으로 포커스를 옮기고 주소 전체를 고른다 |
| Alt+←, Alt+→ | 뒤로 가기, 앞으로 가기 |
| F5, Ctrl+R | 새로고침 |
| Esc | 주소창에서 입력 중이면 입력을 버리고 현재 페이지 주소로 되돌린 뒤 페이지로 포커스를 준다. 그 밖에는 앱이 처리하지 않는다 |

- 단축키는 주소창에 포커스가 있을 때와 페이지에 포커스가 있을 때 모두 같다.
- Shift가 함께 눌리면 단축키가 아니다.
- Esc는 로드를 멈추지 않는다. 로드를 멈추려면 툴바의 ■ 버튼을 누른다.
- 팝업 정책에는 단축키가 없다. 차단된 팝업은 툴바의 "차단된 팝업 N" 버튼으로 다시 연다.

### 전체 화면

유튜브 플레이어의 전체 화면 버튼이나 f 키로 전체 화면을 켜면 창도 전체 화면이 되고 툴바와 기록 패널이 숨는다. 앱은 f 키를 따로 받지 않고, 페이지가 전체 화면을 켰다는 사실만 감지한다. 전체 화면이 꺼지면 툴바가 다시 보인다.

### 화면 구성

- **상단 첫 줄**: ◀(뒤로), ▶(앞으로), ⟳(새로고침), ■(중지) 버튼과 페이지 제목이 있다. ■는 페이지에서 `window.stop()`을 실행하고 "불러오는 중" 표시를 끈다.
- **상단 둘째 줄**: 주소 입력창과 "이동" 버튼이 있다. 입력창에서 Enter를 눌러도 이동한다.
- **상단 셋째 줄**: "SNI 쪼개기", "암호화 DNS (DoH)", "TLS 레코드 분할" 체크박스, "팝업:" 콤보박스("가짜 열기(권장)"·"차단"·"같은 화면"), "광고 도메인 차단" 체크박스, 차단 목록이 있을 때만 "차단된 팝업 N" 메뉴 버튼이 있다.
- **본문 영역**: WebView2 웹뷰가 이 영역을 채운다. 주소창은 웹뷰의 주소 변경을 따라간다. 입력 중에는 덮어쓰지 않는다.
- **하단 패널**: "패킷 처리 기록"을 보여 준다. "지우기"로 비우고, "접기"와 "펼치기"로 패널을 접고 편다. 기본은 펼친 상태다.

창은 1120×760으로 열리고 최소 크기는 720×480이다. 다음 동작도 있다.

- `target="_blank"`나 `window.open`으로 여는 새 창 요청은 팝업 정책(`fake`, `block`, `same`)에 따라 처리한다. 자세한 내용은 "팝업" 절을 본다.
- 다운로드는 `%USERPROFILE%\Downloads`에 저장한다. 같은 이름이 있으면 `이름 (n).확장자`로 저장한다.
- SPA의 주소 변경(`pushState`, `replaceState`, `popstate`, `hashchange`, `yt-navigate-finish`)을 감지해 주소창과 제목을 갱신한다.
- 웹뷰 사용자 데이터는 `%LOCALAPPDATA%\UnicornHttpsBrowser\WebView2`에 둔다.

## 설치

### 설치 프로그램 사용법

1. `installer/dist/sni-browser-<버전>-setup.exe`를 실행한다.
2. 설치 언어로 한국어 또는 영어를 고른다.
3. 시작 메뉴와 바탕화면에 바로가기가 만들어진다.

앱 본문은 WebView2 런타임이 있어야 보인다. 설치 중에 WebView2 런타임을 확인한다. 런타임이 없으면 웹뷰 생성에 실패하고 본문 자리에 오류 문구가 나온다.

### 제거

Windows 설정 > 앱 > 설치된 앱(또는 제어판 > 프로그램 및 기능)에서 SNI Browser를 고르고 제거한다. 제거 후에도 `%LOCALAPPDATA%\UnicornHttpsBrowser\WebView2`(웹뷰 사용자 데이터)는 남을 수 있다. 완전히 지우려면 직접 지운다.

### 직접 빌드

필요한 것은 Rust stable(MSVC), PowerShell이다. 설치 프로그램을 만들려면 Inno Setup 6도 필요하다.

```powershell
# 1. 릴리스 exe와 배포 zip: dist/sni-browser-<버전>-win-x64.zip
powershell -ExecutionPolicy Bypass -File scripts/package.ps1

# 2. 설치 프로그램: installer/dist/sni-browser-<버전>-setup.exe (Inno Setup 6 필요)
powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1
```

- `<버전>`은 `app/Cargo.toml`의 `version`이다. 지금은 `0.4.0`이다.
- zip에는 exe와 README.md가 들어간다. LICENSE 파일이 있으면 같이 넣는다.
- 릴리스 프로필은 `opt-level = 3`, thin LTO, `codegen-units = 1`, 심볼 제거를 쓴다.
- Windows 빌드에서는 `app/build.rs`가 exe에 아이콘과 버전 정보(제품 이름 SNI Browser)를 넣는다.

## CLI 옵션

| 옵션 | 동작 |
|---|---|
| `--selftest <호스트 또는 URL>` | 창과 웹뷰 없이 진단 경로(`fetch`)로 한 번 불러오고 종료한다. SNI 쪼개기와 DoH를 켠 상태다. 콘솔에 `OK <제목>` 또는 `FAIL <오류>`와 로그를 출력하고, 현재 폴더에 `selftest.log`를 쓴다. |
| `--screenshot <경로.png>` | 창을 열고 120프레임 뒤 PNG로 저장한 뒤 종료한다. 로그는 `<경로.png>.log`에 쓴다. 이 모드에서만 창이 포커스를 가져가지 않고 `AlwaysOnBottom`으로 열린다. |
| `--proxy-only <포트>` | 창 없이 프록시만 `127.0.0.1:<포트>`에 띄우고 로그를 표준 출력에 쓴다. 분할과 DoH는 켜져 있고 광고 도메인 차단은 꺼져 있다. 프로세스는 끝나지 않으므로 Ctrl+C로 끈다. |
| `<http(s) 주소>` | 시작 주소를 바꾼다(사용법 절 참고). |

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

## 검증

### 팝업 판정: `examples/popup_check.rs`

팝업 정책과 재생 시나리오를 로컬 페이지로 확인한다. 외부 사이트를 쓰지 않는다. 검증 페이지는 임시 폴더에 쓰고 127.0.0.1의 빈 포트로 띄운 로컬 HTTP 서버로 제공한다(wry가 `file://` 페이지가 보낸 IPC를 버리므로 HTTP 출처에서 확인한다).

```bash
cd app
cargo run --example popup_check
cargo run --example popup_check -- --allow-pending
```

- 검증 페이지에는 버튼 셋(`window.open`, `target="_blank"`, `about:blank`), iframe 안의 `window.open` 버튼, 재생 시나리오용 최상위·iframe 버튼이 있다.
- 정책 시나리오를 돌린다. `block`은 최상위 주소가 그대로이고 차단 목록에 네 항목(주소·blank 링크·iframe·빈 주소)이 쌓이는지, `same`은 최상위 주소가 `https://example.com/`로 바뀌는지 본다.
- 재생 시나리오는 정책 세 가지(`fake`, `block`, `same`)와 버튼 위치 두 가지(최상위, iframe)를 조합한 6건이다. 페이지의 재생 함수는 `window.open` 결과가 살아 있으면 제목에 `PLAY_STARTED`(iframe은 `FRAME_PLAY_STARTED`)를 세운다. 기대는 `fake`만 재생 표시가 서고 최상위 주소가 `play.html`로 유지되며 차단 목록이 1건(`example.com/ad`)인 것이고, `block`은 재생 표시 없이 같은 주소·차단 목록 1건, `same`은 `https://example.com/ad`로 이동하는 것이다.
- 기본(플래그 없음)은 엄격 모드다. 모든 검사가 통과하면 `POPUP_CHECK_OK`, 하나라도 어긋나면 `POPUP_CHECK_FAIL: <실패 항목>`을 내고 종료 코드 1로 끝난다.
- `--allow-pending`을 주면 `fake` 시나리오의 기대 미달을 실패 대신 `FAKEOPEN_PENDING: ...` 보류로 남기고 종료 코드 0으로 끝낸다. 이때 `POPUP_CHECK_OK`는 나오지 않는다.

### 재생 판정: `examples/play_check.rs`

창 안의 웹뷰에서 유튜브 영상이 실제로 재생되는지 자동으로 판정한다. URL마다 자식 프로세스의 웹뷰를 띄운다.

```bash
cd app
cargo run --example play_check -- "https://www.youtube.com/watch?v=jNQXAC9IVRw" --proxy --timeout-secs 90
cargo run --example play_check -- "https://www.youtube.com/watch?v=jNQXAC9IVRw" --compare
```

| 옵션 | 동작 |
|---|---|
| `<url>...` | 검사할 주소. 여러 개를 나열할 수 있다. `--urls-file <파일>`로 한 줄에 하나씩 적은 파일을 읽을 수도 있다(빈 줄과 `#` 줄은 건너뛴다). |
| `--proxy` | 앱의 로컬 프록시를 거쳐 연다. 없으면 직접 연다. |
| `--no-split`, `--no-doh`, `--no-tlsrec` | 프록시의 SNI 분할, DoH, TLS 레코드 분할을 각각 끈다. `--proxy`와 함께 쓴다. |
| `--play-secs N` | `currentTime`이 N초 이상 늘면 재생 성공이다. 기본은 5초다. |
| `--seek` | 재생이 확인되면 길이의 절반으로 옮기고 3초 더 재생되는지 본다. `SEEK_OK` 또는 `SEEK_FAIL`을 낸다. |
| `--compare` | 프록시 분할 켬+레코드 켬, 분할 켬+레코드 끔, 분할 끔, 프록시 없음 순서로 돌려 표를 낸다. `--proxy`와 `--no-*`는 무시한다. |
| `--timeout-secs N` | 재생 확인 제한 시간이다. 기본은 60초다. 탐색 확인은 같은 시간을 따로 쓴다. |
| `--handshake-only <호스트>` | 웹뷰 없이 프로세스 안의 프록시에 CONNECT해 TLS 핸드셰이크만 해 본다. 설정 조합마다 OK/FAIL을 내고 페이지 본문은 읽지 않는다. URL과 함께 쓸 수 없다. |
| `--popup-policy <정책>` | 웹뷰의 팝업 정책을 `fake`, `block`, `same` 중 하나로 정한다. 생략하면 `fake`다. 차단 목록 수를 결과에 싣는다. |
| `--click <선택자>` | 페이지 로드가 끝나면 최상위 문서에서 그 CSS 선택자 요소를 `element.click()`으로 누른다. 클릭 전후 최상위 주소가 바뀌면 `NAV_CHANGED`를 낸다. |
| `--click-count N`, `--click-interval-ms M` | 클릭 횟수(기본 1)와 클릭 간격(기본 1000ms)이다. 클릭 뒤에도 영상 상태를 계속 본다. |
| iframe 판정 | `video`가 iframe 안에 있으면 그 프레임이 보고한 `currentTime`과 `paused`로 판정한다. 최상위 프레임만 보지 않는다. |

```bash
cargo run --example play_check -- "<url>" --proxy --click "#play-button" --popup-policy fake
```

- 2초마다 `video.currentTime`을 읽는다. 일시정지 상태면 음소거한 뒤 재생을 시도한다.
- 실행마다 `[요약] <주소> | <모드> | PLAY_OK 또는 PLAY_FAIL | 재생 시작 N초 | ...` 줄을 낸다. 마지막 줄은 `RESULT_JSON`이다.
- 모든 실행이 통과하면 종료 코드 0, 하나라도 실패하면 1이다.
- 동의·로그인 화면(`consent.youtube.com`, `consent.google.com`, `accounts.google.com`)으로 이동하면 `[차단]` 줄을 낸다.

2026-12-18에 `--proxy`로 실행한 출력 한 줄이다.

```text
[요약] https://www.youtube.com/watch?v=jNQXAC9IVRw | 프록시 분할 켬 | PLAY_OK | 재생 시작 2.16초 | 해상도 320x240 | 버퍼 여유 13.91초 | 드롭 4/80
```

### 실측 결과 (2026-12-18)

| 항목 | 옵션 | 결과 |
|---|---|---|
| 짧은 영상 재생 (`jNQXAC9IVRw`, 19초) | `--proxy` | `PLAY_OK`, 재생 시작 1.24초 |
| 탐색 (Big Buck Bunny) | `--seek` | `SEEK_OK` |
| 비교, 프록시 분할 켬 | `--compare` | `PLAY_OK`, 재생 시작 1.18초 |
| 비교, 프록시 분할 끔 | `--compare` | `PLAY_OK`, 재생 시작 1.14초 |
| 비교, 프록시 없음 | `--compare` | `PLAY_OK`, 재생 시작 1.17초 |
| 앱 본체 GUI (Big Buck Bunny) | `cargo run` 후 재생 | 재생 확인. deskcrew로 조작하고 화면을 확인했다 |

같은 주소를 다시 돌린 실행에서는 재생 시작이 크게 달랐다. 짧은 영상은 2.16초, 비교 분할 켬은 1.26초, 분할 끔은 10.76초, 프록시 없음은 1.30초였다. 실행마다 차이가 커서, 한 번의 측정으로 SNI 분할이 빠르거나 느리다고 말하지 않는다.

## 테스트

```bash
cargo test                # 118개 통과, 4개 무시
cargo test -- --ignored   # 실제 네트워크가 필요한 4개 실행, 4개 통과
```

무시되는 네 테스트는 다음과 같다. `dns::tests::real_doh_result_is_cached_with_ttl`(DoH 응답 TTL 캐시), `proxy::tests::real_youtube_handshake_through_proxy`(프록시 경유 YouTube 핸드셰이크), `tls::tests::doh_servers_answer_over_network`(DoH 서버 3곳 질의), `tls::tests::doh_reuses_one_connection_for_ten_hosts`(DoH 연결 재사용).

## 빌드와 실행

모든 명령은 `app/`에서 실행한다.

```bash
cd app
cargo build    # target/debug/unicorn-https-browser.exe, 경고 0건
cargo run      # GUI 실행
```

## 요구 사항

- **OS**: Windows다. 한글 글꼴 `C:\Windows\Fonts\malgun.ttf`(맑은 고딕) 경로가 코드에 고정되어 있다. 파일이 없으면 기본 글꼴로 나온다.
- **WebView2 런타임**: 설치되어 있어야 한다. 없으면 웹뷰 생성에 실패하고 본문 자리에 오류 문구가 보인다.
- **Rust**: 2021 에디션, stable MSVC 툴체인.
- **Inno Setup 6**: 설치 프로그램을 직접 만들 때만 필요하다.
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
| `winresource` | 0.1 (빌드 의존성) | exe 아이콘과 버전 정보 |

## 프록시 동작 (`app/src/proxy.rs`)

- 127.0.0.1의 포트에 바인드한다. GUI는 포트 0(빈 포트 자동 선택)을 쓰고, 실제 포트는 시작 로그에 남는다. 인증은 없다.
- **CONNECT `host:port`**: 이름을 해석하고 업스트림에 연결한 뒤 `200 Connection Established`를 보낸다. 그다음 클라이언트가 첫 TLS 레코드 전체를 30초 안에 보내야 한다. 받은 레코드를 분할해 전송하고, 이후에는 양방향으로 중계한다. 중계 중에는 유휴 시간 제한이 없다.
- **다중 IP**: 해석된 IPv4 주소를 순서대로 시도한다. 주소마다 연결 제한 시간은 5초다. 모두 실패하면 `502 Bad Gateway`를 보낸다.
- **평문 HTTP**: `GET http://host/...` 형식의 절대 주소를 origin-form으로 바꾸고, `Proxy-Connection`과 `Connection` 헤더를 지운 뒤 `Connection: close`를 붙인다. 분할은 하지 않는다. `https://` 절대 주소를 일반 요청으로 보내면 `400`을 돌려준다.
- 요청 헤더는 16KB까지 읽고, 클라이언트가 읽기마다 15초 안에 보내야 한다.
- 로그는 연결마다 한 줄이다. 오류 줄은 `오류 ·`로 시작한다.

## DNS (`app/src/dns.rs`, `app/src/doh.rs`, `app/src/tls.rs`)

`resolve_all`은 다음 순서로 IPv4 주소 목록을 얻는다.

1. 호스트가 IPv4 리터럴이면 그대로 쓴다. 캐시하지 않는다.
2. 암호화 DNS가 켜져 있으면 DoH를 시도한다. 서버는 `1.1.1.1`, `1.0.0.1`, `8.8.8.8` 순서다. 한 서버가 실패하면 다음 서버를 시도하고, 실패 내용은 로그에 남긴다.
3. DoH가 모두 실패하거나 A 레코드가 없거나 옵션이 꺼져 있으면 시스템 DNS(`ToSocketAddrs`)의 IPv4 주소를 중복 없이 모아 쓴다. 이 경로는 평문이다.

DoH 처리 세부는 다음과 같다.

- **연결**: 서버 IP의 443 포트에 TLS로 연결한다. 서버 이름은 IP이므로 인증서의 IP SAN으로 검증한다. `POST /dns-query`를 `application/dns-message`로 보낸다.
- **연결 재사용**: 응답이 온전하고 keep-alive로 끝났으면 연결을 풀에 돌려준다. 풀 전체는 최대 4개이고, 꺼낼 때는 같은 서버 IP의 연결만 고른다. 쉬던 연결이 실패하면 새 연결로 한 번 다시 한다. 로그에 `연결 재사용` 또는 `새 연결`이 남는다.
- **질의(`build_query`)**: 재귀 요청(RD) 플래그를 켠 A/IN 질의 하나를 만든다. 63바이트를 넘는 레이블은 건너뛴다.
- **응답(`parse_answers`)**: ID, QR 비트, RCODE를 검사하고 TYPE 1(A) 레코드를 응답 순서대로 모은다. TTL은 `min_a_ttl`이 따로 읽는다.

캐시(`dns.rs`)는 다음과 같다.

- **키**: (소문자 호스트, DoH 사용 여부). IP 리터럴은 캐시하지 않는다.
- **성공**: DoH 응답의 A 레코드 중 가장 작은 TTL을 30초~5분 범위로 잘라 보관한다. 시스템 DNS 결과는 TTL을 알 수 없으므로 5분을 쓴다.
- **실패**: 30초 동안 부정 캐시한다.
- **동시 질의**: 같은 키의 질의가 진행 중이면 새로 보내지 않고 그 결과를 기다려 나눈다.
- 만료된 항목은 다음 조회 때 지운다. 로그에 `캐시에서 … 결과 사용`과 `결과를 N초 캐시` 줄이 남는다.
- 프록시 경로만 캐시를 쓴다. `--selftest` 경로는 캐시 없이 해석한다.

## 프로젝트 구조

```text
.
├── app/
│   ├── src/
│   │   ├── main.rs      CLI 인자, egui App(툴바·주소창·기록 패널·단축키·전체 화면), 진단용 fetch 파이프라인
│   │   ├── proxy.rs     로컬 HTTP 프록시: CONNECT 터널, 평문 HTTP 중계, 첫 레코드 분할, 광고 도메인 차단(403)
│   │   ├── dns.rs       이름 해석: DoH → 시스템 DNS, TTL·부정 캐시, 동시 질의 합치기
│   │   ├── tls.rs       split_plan, ClientHello 분할 전송, TLS 핸드셰이크, DoH 질의와 연결 풀
│   │   ├── hello.rs     ClientHello에서 SNI 위치 찾기
│   │   ├── doh.rs       DNS 질의 생성과 A 레코드 파싱
│   │   ├── webview.rs   WebView2 자식 웹뷰 래퍼: 탐색, 이벤트, 단축키·전체 화면 스크립트, 프록시 인자, 다운로드, 새 창 정책(PopupPolicy), 영상 상태 보고(VideoStatus)
│   │   └── html.rs      진단용 제목·본문 추출과 charset 판별
│   ├── examples/
│   │   ├── play_check.rs     유튜브 재생 판정, 프레임 판정, 클릭, 탐색, 비교(PLAY_OK / SEEK_OK / --compare)
│   │   ├── popup_check.rs    팝업·재생 시나리오 판정, 로컬 HTTP 서버(POPUP_CHECK_OK)
│   │   └── webview_demo.rs   웹뷰 래퍼 단독 데모
│   ├── assets/
│   │   ├── app.ico      exe 아이콘
│   │   └── make_icon.py 아이콘 생성 스크립트
│   ├── build.rs         Windows exe에 아이콘과 버전 정보 리소스를 넣는다
│   ├── probe_*.rs       의존 크레이트 API 조사용 파일 (빌드에 포함되지 않음)
│   ├── shots/           --screenshot 출력
│   ├── MECHANICS.md     원본 동작 기록 (확인과 추정 구분)
│   └── mechanics.json   위 기록의 값 목록 (코드가 읽지 않음)
├── scripts/
│   ├── package.ps1          릴리스 exe와 배포 zip 생성
│   ├── build-installer.ps1  설치 프로그램 생성 (Inno Setup 6)
│   └── verify.ps1           빌드·테스트·재생·팝업 회귀 검증
├── installer/
│   └── sni-browser.iss  Inno Setup 스크립트
├── capture/README.md    원본 분석 메모
├── checks/round-1/      검증 스크린샷과 로그
├── craft.json           프로젝트 상태 기록
└── CLAUDE.md            에이전트 작업 지침
```

## 알려진 한계

- **QUIC 끔**: 웹뷰는 `--disable-quic`으로 실행되어 TCP만 쓴다. 프록시는 UDP를 다루지 않는다.
- **IPv6 이름 해석 없음**: 이름은 A 레코드(IPv4)만 해석한다. AAAA 질의를 하지 않고 시스템 DNS 결과도 IPv4만 쓴다. `[::1]:443`처럼 IPv6 주소를 직접 적은 CONNECT 대상은 연결할 수 있다.
- **DoH 실패 시 평문 DNS**: DoH가 모두 실패하면 시스템 DNS(암호화되지 않음)로 넘어간다. 로그에 남는다.
- **분할 효과 미검증**: 조각이 실제로 별도 TCP 세그먼트로 나가는지, 특정 DPI 장비를 피하는지는 검증하지 않았다. 재생 성공은 확인했지만, 재생 시작 시간은 실행마다 크게 달라서 분할의 효과를 시간으로 비교하지 않았다.
- **분할 범위**: CONNECT 터널의 첫 TLS 레코드에만 적용한다. 연결마다 분할을 한 번만 시도하며, 재시도 카운터나 순환 규칙은 없다.
- **오류 줄**: 클라이언트가 첫 TLS 레코드를 보내기 전에 연결을 끊으면 `오류 · 첫 TLS 레코드 읽기 실패`가 기록된다. 재생 판정 중에도 이런 줄이 나온다.
- **프록시 인증 없음**: 127.0.0.1에만 바인드하지만 같은 PC의 다른 프로그램이 쓸 수 있다.
- **팝업 정책 범위**: 새 창 요청만 다룬다. 같은 화면의 페이지 이동은 막지 않는다.
- **가짜 열기의 한계**: 가짜 창은 `window.open` 결과에 기대는 스크립트에만 효과가 있다. 모든 광고 팝업을 없앤다고 보장하지 않는다. 가짜 창은 흔한 속성·메서드만 흉내 내는 JS 객체라 특수 API는 동작하지 않을 수 있고, 툴바에서 정책을 바꾼 뒤 각 프레임의 `window.open` 래퍼에는 다음 최상위 페이지 로드부터 적용된다.
- **광고 도메인 차단**: 기본은 꺼짐이다. 내장 목록(33개)과 `blocklist.txt`에 없는 광고 도메인은 막지 않는다. 사용자 목록 변경은 60초 안에 다시 읽는다.
- **`file://` 페이지 IPC**: wry가 `file:///C:/...` 출처의 IPC를 URI 파싱 단계에서 버리므로, 로컬 파일 페이지에서는 팝업 차단 목록 기록과 영상 상태 보고가 동작하지 않는다. http(s) 페이지는 정상이다. `popup_check`가 로컬 HTTP 서버를 쓰는 이유이기도 하다.
- **Windows 전용**: 글꼴 경로와 WebView2 런타임에 의존한다.

진단 경로(`--selftest`, `fetch`, `html.rs`)의 한계는 다음과 같다. 이 경로는 웹뷰를 쓰지 않는다.

- 리다이렉트는 최대 5회까지 따라간다. 압축을 요청하지 않고, HTTPS 응답은 8MiB에서 읽기를 멈춘다.
- 본문은 제목과 텍스트만 추출한다. 이름 엔티티는 `html.rs`의 `named_entity` 목록에 있는 것만 해석하고, 나머지는 원문 그대로 보인다.
