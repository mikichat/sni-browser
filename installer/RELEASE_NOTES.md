# SNI Browser 0.11.3

Windows용 데스크톱 브라우저다. 웹 페이지는 WebView2(Chromium)가 그리고, 네트워크 연결은 앱 안에서 도는 로컬 프록시(127.0.0.1)가 맡는다. 프록시는 TLS ClientHello의 SNI를 나눠 보내고, 이름은 DNS over HTTPS(DoH)로 해석한다.

이 릴리스는 동영상 페이지에 다시 나타난 video형 레이어 광고를 놓치던 문제를 고치고, 내장 광고 도메인 목록에 공개 필터 목록(EasyList)에 흔한 팝업·레이어 광고 네트워크 서버 도메인 20개를 더한다.

## 새 기능

- **광고 도메인 목록 보강**: 내장 목록(`DEFAULT_AD_DOMAINS`)에 팝업·레이어 광고 네트워크 서버 도메인 20개를 더해 33개에서 53개가 됐다. `magsrv.com`, `popmyads.com`, `clickadu.com`, `hilltopads.net`, `adcash.com`, `ad-maven.com`, `adsupply.com`, `clickaine.com`, `realsrv.com`, `exdynsrv.com`, `exoclick.com`, `tsyndicate.com`, `adskeeper.com`, `pushnami.com`, `bidvertiser.com`, `zemanta.com`, `adyoulike.com`, `ligatus.com`, `adtechus.com`, `lijit.com`이 들어갔다. 성인 사이트 자체 도메인은 넣지 않았고, 내장 목록은 기존처럼 "광고 도메인 차단" 설정이 켜졌을 때만 적용된다.

## 수정

- **video형 레이어 광고**: 동영상 페이지 오른쪽 아래에 고정 위치로 뜨는 레이어 광고가 다시 보이던 문제를 고쳤다. 레이어 판정이 `srcdoc`·`about:blank` iframe을 필수로 요구해 iframe 없이 `video`와 닫기 버튼 이미지로만 된 고정 위치 레이어 광고를 놓치던 것을 보강했다.

## 주요 기능

- **우회 전략 자동 선택**: TCP 조각 나누기와 TLS 레코드 분할을 쓴다. 호스트별로 성공한 전략을 기억하고, 실패하면 다음 전략으로 다시 시도한다.
- **암호화 DNS(DoH)**: 세 DoH 서버에 질의를 경쟁시켜 먼저 받은 성공 응답을 쓴다. 모두 실패하면 시스템 DNS를 쓴다.
- **팝업 정책**: 기본은 뒤에서 열기다. 새 탭, 가짜 열기, 차단, 같은 화면 중에서 고를 수 있고, 사이트마다 따로 정할 수 있다.
- **광고 도메인 차단**: 내장 목록과 `blocklist.txt`로 광고 도메인을 막는다. 기본값은 꺼짐이다. "이 도메인 차단"으로 추가한 도메인은 설정과 관계없이 항상 막는다.
- **가림막·레이어 광고 제거**: 동영상 페이지의 투명한 클릭 가림막과 고정 위치 레이어 광고를 지운다. 기본값은 켜짐이다.
- **탭과 세션 복원**: 탭 줄의 + 버튼이나 Ctrl+T로 새 탭을 열고, 열린 탭과 고정 상태를 세션으로 저장해 다음 실행 때 복원한다.
- **상단 메뉴**: 탭 줄(36px)과 탐색 줄(44px) 두 줄이다. 우회 칩 패널과 ⋯ 메뉴에서 설정과 도구를 고른다. 하단 기록 패널은 기본으로 접혀 있다.
- **브라우저 기능**: 북마크, 방문 기록과 주소창 자동완성, 검색어 입력(검색 엔진 선택), 확대·축소, Ctrl+F 페이지 내 찾기, 전체 화면, 다운로드 목록을 제공한다.
- **진단 기록**: `%APPDATA%\SNI Browser\logs\sni-browser.log`에 기록을 남기고, 패닉이 나면 `%APPDATA%\SNI Browser\logs\crash-*.txt`를 만든다. 하단 패널에서 프록시 통계와 영상 상태를 볼 수 있다.

자세한 동작과 알려진 한계는 `README.md`를 본다.

## 설치 방법

1. `sni-browser-0.11.3-setup.exe`를 실행한다.
2. 설치 언어를 고른다. 기본은 한국어이고 English도 고를 수 있다.
3. 설치 위치는 `%LOCALAPPDATA%\Programs\SNI Browser`다. 기본 설치는 현재 사용자만 쓰므로 관리자 권한이 필요 없다.
4. 바탕 화면 바로가기를 만들지 고른다. 기본값은 체크되어 있다. 시작 메뉴에도 바로가기가 생긴다.
5. 설치가 끝나면 "지금 실행"으로 바로 실행할 수 있다.

## 실행할 때 나오는 경고

이 실행 파일은 코드 서명이 없다. 그래서 Windows SmartScreen 경고가 뜰 수 있다. "Windows의 PC 보호" 창이 나오면 "추가 정보"를 누른 뒤 "실행"을 누른다.

경고가 뜨기 전에 설치 파일을 받은 곳과 아래의 SHA256 값을 먼저 확인하는 것을 권한다.

## 요구 사항

- Windows 10 또는 11, 64비트(x64)
- Microsoft WebView2 런타임. Windows 11과 최신 Windows 10에는 보통 이미 설치되어 있다. 설치 중에 런타임이 없으면 다운로드 페이지를 열지 묻는다.
- 인터넷 연결. DoH 질의는 각 서버의 443 포트로 나간다. 업데이트 확인을 켜 두면 하루 1회 GitHub API로 조회한다.

## 제거 방법

1. 설정 > 앱 > 설치된 앱에서 SNI Browser를 고르고 제거한다. 제어판 > 프로그램 및 기능에서도 제거할 수 있다. 시작 메뉴의 "SNI 브라우저 제거"를 눌러도 된다.
2. 제거를 시작하면 사용자 데이터도 지울지 묻는다. 기본 선택은 아니요다.
   - 예: `%APPDATA%\SNI Browser`(설정, 북마크, 방문 기록, 세션, 파비콘 캐시, 기록 파일, 사이트별 설정, 우회 전략 기억, 차단 목록)와 `%LOCALAPPDATA%\UnicornHttpsBrowser`(웹 데이터, 쿠키, 로그인 정보) 두 폴더를 모두 지운다.
   - 아니요: 두 폴더를 그대로 둔다.

## SHA256 확인

받은 설치 파일의 SHA256 값이 아래 값과 릴리스 자산 목록에 적힌 값과 같은지 확인한다. 값이 다르면 설치하지 않는다.

- `sni-browser-0.11.3-setup.exe` SHA256: `44d88b42bc8099fb3cf7681b9d9a8b861d8dabfd70b27733045d4921469fe0ae`

PowerShell에서 다음을 실행한다.

```powershell
Get-FileHash -Algorithm SHA256 .\sni-browser-0.11.3-setup.exe
```

명령 프롬프트에서는 다음을 실행한다.

```bat
certutil -hashfile sni-browser-0.11.3-setup.exe SHA256
```

## 라이선스

SNI Browser는 MIT 라이선스로 배포한다. 설치 폴더에 들어가는 `LICENSE`와 `THIRD_PARTY_NOTICES.md`에서 라이선스 전문과 서드파티 고지를 볼 수 있다.
