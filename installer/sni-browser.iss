; SNI Browser Windows 설치 프로그램 스크립트: 언어 선택, WebView2 확인, 바로가기, 제거 시 데이터 질문
#ifndef AppVersion
  #define AppVersion "0.12.4"
#endif
#ifndef ExePath
  #define ExePath "..\app\target\release\unicorn-https-browser.exe"
#endif

[Setup]
AppId={{EDC4465C-366A-4702-A7A7-8641F369E787}
AppName=SNI Browser
AppVersion={#AppVersion}
AppPublisher=mikichat
AppPublisherURL=https://github.com/mikichat/sni-browser
AppSupportURL=https://github.com/mikichat/sni-browser
AppUpdatesURL=https://github.com/mikichat/sni-browser
LicenseFile=..\LICENSE
DefaultDirName={autopf}\SNI Browser
DefaultGroupName=SNI Browser
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\app\assets\app.ico
UninstallDisplayIcon={app}\sni-browser.exe
WizardStyle=modern
Compression=lzma2/ultra64
SolidCompression=yes
OutputDir=dist
OutputBaseFilename=sni-browser-{#AppVersion}-setup
ShowLanguageDialog=yes
LanguageDetectionMethod=none
CloseApplications=yes
RestartApplications=no
; 덮어쓰기 설치 때 이전 설치의 작업 선택(바탕화면 바로가기 포함)을 기본값으로 쓴다
UsePreviousTasks=yes
; setup.exe 파일 속성의 자세히 탭에 보이는 버전 정보. VersionInfoVersion은 숫자 4자리여야 한다
VersionInfoVersion={#AppVersion}.0
VersionInfoTextVersion={#AppVersion}
VersionInfoProductName=SNI Browser
VersionInfoProductTextVersion={#AppVersion}
VersionInfoCompany=mikichat
VersionInfoDescription=SNI Browser Setup

[Languages]
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
; 설치 준비 완료 화면에 버전(AppVerName)이 보이게 한다
korean.ReadyLabel1=[name/ver]을(를) 컴퓨터에 설치할 준비가 되었습니다.
english.ReadyLabel1=Setup is now ready to begin installing [name/ver] on your computer.

[CustomMessages]
korean.SniAppShortcut=SNI 브라우저
english.SniAppShortcut=SNI Browser
korean.SniUninstallShortcut=SNI 브라우저 제거
english.SniUninstallShortcut=Uninstall SNI Browser
korean.SniAdditionalIcons=추가 바로가기
english.SniAdditionalIcons=Additional shortcuts
korean.SniDesktopIcon=바탕 화면에 바로가기 만들기
english.SniDesktopIcon=Create a desktop shortcut
korean.SniLaunchNow=지금 실행
english.SniLaunchNow=Launch now
korean.SniWebView2Missing=이 PC에서 Microsoft WebView2 런타임을 찾지 못했다. SNI 브라우저는 웹 페이지를 표시하려고 이 런타임이 필요하다.
english.SniWebView2Missing=The Microsoft WebView2 Runtime was not found on this PC. SNI Browser needs it to display web pages.
korean.SniWebView2Ask=설치는 계속할 수 있다. WebView2 설치 페이지를 지금 여시겠습니까?
english.SniWebView2Ask=You can continue the installation. Open the WebView2 download page now?
korean.SniRemoveData=사용자 설정과 기록도 삭제할까요?
english.SniRemoveData=Also delete your settings and history?
korean.SniRemoveDataPaths=삭제 대상은 %APPDATA%\SNI Browser(설정, 차단 목록, 기록)와 %LOCALAPPDATA%\UnicornHttpsBrowser(웹 데이터, 쿠키, 로그인 정보)다. 아니요를 고르면 두 폴더를 그대로 둔다.
english.SniRemoveDataPaths=This deletes %APPDATA%\SNI Browser (settings, block list, history) and %LOCALAPPDATA%\UnicornHttpsBrowser (web data, cookies, sign-in data). Choose No to keep both folders.
korean.SniRunningClose=SNI 브라우저가 실행 중입니다. 창을 닫은 뒤 다시 시도를 누르세요. 설치를 멈추려면 취소를 누르세요.
english.SniRunningClose=SNI Browser is running. Close its window and click Retry. Click Cancel to stop the installation.
korean.SniStillRunning=SNI 브라우저가 아직 실행 중이라 설치를 계속할 수 없다. 창을 모두 닫은 뒤 다시 시도한다.
english.SniStillRunning=SNI Browser is still running, so Setup cannot continue. Close all its windows and try again.
korean.SniLogsShortcut=SNI Browser 기록 폴더 열기
english.SniLogsShortcut=Open SNI Browser log folder

[Tasks]
; Flags를 두지 않으면 기본으로 체크된다. checkedonce는 이전 버전이 있으면 체크를 끄므로 쓰지 않는다. 덮어쓰기 설치는 UsePreviousTasks가 이전 선택을 따른다
Name: "desktopicon"; Description: "{cm:SniDesktopIcon}"; GroupDescription: "{cm:SniAdditionalIcons}"

[Dirs]
; 기록 폴더 바로가기가 빈 폴더를 열지 않도록 설치 때 미리 만든다
Name: "{userappdata}\SNI Browser\logs"

[Files]
Source: "{#ExePath}"; DestDir: "{app}"; DestName: "sni-browser.exe"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{cm:SniAppShortcut}"; Filename: "{app}\sni-browser.exe"
Name: "{group}\{cm:SniUninstallShortcut}"; Filename: "{uninstallexe}"
Name: "{group}\{cm:SniLogsShortcut}"; Filename: "{userappdata}\SNI Browser\logs"
Name: "{autodesktop}\{cm:SniAppShortcut}"; Filename: "{app}\sni-browser.exe"; Tasks: desktopicon

[Run]
; 대화형 설치는 기존처럼 마침 화면의 "지금 실행" 체크 항목으로 실행한다. /RELAUNCH=1이면 겹치지 않게 건너뛴다
Filename: "{app}\sni-browser.exe"; Description: "{cm:SniLaunchNow}"; Flags: nowait postinstall skipifsilent; Check: not ShouldRelaunch
; 무인 업그레이드는 /RELAUNCH=1일 때 설치가 끝난 뒤 앱을 다시 실행한다. skipifsilent와 postinstall을 두지 않는다
Filename: "{app}\sni-browser.exe"; Flags: nowait; Check: ShouldRelaunch

[Code]
const
  WebView2Guid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  WebView2DownloadUrl = 'https://go.microsoft.com/fwlink/p/?LinkId=2124703';

var
  WebView2Missing: Boolean;
  RemoveUserData: Boolean;

// EdgeUpdate 클라이언트 키에 pv 값이 있으면 WebView2 런타임이 설치된 것으로 본다
function HasWebView2Version(RootKey: Integer; const SubKey: String): Boolean;
var
  PvValue: String;
begin
  PvValue := '';
  Result := RegQueryStringValue(RootKey, SubKey, 'pv', PvValue) and (PvValue <> '') and (PvValue <> '0.0.0.0');
end;

// 레지스트리 세 곳 중 하나나 설치 폴더 두 곳 중 하나가 있으면 설치된 것으로 본다
function IsWebView2Installed(): Boolean;
begin
  Result :=
    HasWebView2Version(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\' + WebView2Guid) or
    HasWebView2Version(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WebView2Guid) or
    HasWebView2Version(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\' + WebView2Guid) or
    DirExists(ExpandConstant('{pf32}\Microsoft\EdgeWebView\Application')) or
    DirExists(ExpandConstant('{localappdata}\Microsoft\EdgeWebView\Application'));
end;

function InitializeSetup(): Boolean;
begin
  // 언어 선택 화면보다 먼저 실행되므로 여기서는 판정만 하고 안내는 InitializeWizard에서 띄운다
  WebView2Missing := not IsWebView2Installed();
  if WebView2Missing then
    Log('WebView2 런타임을 찾지 못했다. 설치는 계속하고 안내만 표시한다.')
  else
    Log('WebView2 런타임을 확인했다.');
  Result := True;
end;

procedure InitializeWizard();
var
  ResultCode: Integer;
begin
  // 언어를 고른 뒤 실행되므로 안내 문구가 선택한 언어로 나온다. 무인 설치에서는 묻지 않는다
  if WebView2Missing and (not WizardSilent()) then
    if MsgBox(CustomMessage('SniWebView2Missing') + #13#10 + #13#10 + CustomMessage('SniWebView2Ask'), mbConfirmation, MB_YESNO) = IDYES then
      ShellExec('open', WebView2DownloadUrl, '', '', SW_SHOWNORMAL, ewNoWait, ResultCode);
end;

// tasklist 출력을 find로 거른다. find가 0을 돌려주면 sni-browser.exe가 실행 중이다
function IsSniRunning(): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\cmd.exe'),
    '/c tasklist /FI "IMAGENAME eq sni-browser.exe" | find /I "sni-browser.exe" >nul',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

// 설치를 시작하기 전에 실행 중인 브라우저를 닫도록 안내한다. 취소하면 설치를 멈춘다
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = wpReady then
    while Result and IsSniRunning() do
      if MsgBox(CustomMessage('SniRunningClose'), mbError, MB_RETRYCANCEL) = IDCANCEL then
        Result := False;
end;

// 앱이 설치 프로그램을 무인으로 띄우면서 /RELAUNCH=1을 넘긴다. 이 값이 1이면 설치가 끝난 뒤 앱을 다시 실행한다
function ShouldRelaunch(): Boolean;
begin
  Result := ExpandConstant('{param:RELAUNCH|0}') = '1';
end;

// 무인 설치에서는 앱이 설치 프로그램을 띄운 직후 아직 종료 중일 수 있어 500ms 간격으로 최대 15초 기다린다
function WaitForSniExit(): Boolean;
var
  Elapsed: Integer;
  Running: Boolean;
begin
  Elapsed := 0;
  Running := IsSniRunning();
  while Running and (Elapsed < 15000) do
  begin
    Sleep(500);
    Elapsed := Elapsed + 500;
    Running := IsSniRunning();
  end;
  Result := not Running;
end;

// 대화형 설치는 기존 NextButtonClick 안내를 그대로 쓰고, 무인 설치만 앱 종료를 기다렸다가 계속할 수 없으면 오류 문자열을 돌려 멈춘다
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if WizardSilent() and (not WaitForSniExit()) then
    Result := CustomMessage('SniStillRunning');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  // 제거 시작 전에 한 번 묻는다. 기본값은 아니요이고, 무인 제거에서는 묻지 않아 데이터를 남긴다
  if (CurUninstallStep = usUninstall) and (not UninstallSilent()) then
    RemoveUserData := MsgBox(CustomMessage('SniRemoveData') + #13#10 + #13#10 + CustomMessage('SniRemoveDataPaths'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  if (CurUninstallStep = usPostUninstall) and RemoveUserData then
  begin
    DelTree(ExpandConstant('{userappdata}\SNI Browser'), True, True, True);
    DelTree(ExpandConstant('{localappdata}\UnicornHttpsBrowser'), True, True, True);
  end;
end;
