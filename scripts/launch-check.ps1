# 실행 방식별로 앱 메인 창의 IsIconic과 IsWindowVisible을 1, 3, 6초에 확인하고 프로세스를 끄는 창 상태 점검 스크립트
# 사용법: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/launch-check.ps1 [-Exe <실행 파일 경로>]
#   -Exe   점검할 앱 실행 파일. 기본은 app/target/release/unicorn-https-browser.exe 이다
#   방식은 Start-Process Normal/Minimized/Hidden, CreateProcess(STARTUPINFO SW_SHOWMINNOACTIVE), cmd start /min 다섯 가지다
#   방식마다 임시 APPDATA와 WEBVIEW2_USER_DATA_FOLDER를 따로 쓰고, 끝나면 그 실행의 프로세스 트리를 끈다. 실제 %APPDATA%와 설치된 앱은 건드리지 않는다
#   시작 인자는 about:blank다. 앱은 http(s) 인자만 시작 주소로 받으므로 실제로는 앱의 기본 시작 주소가 열린다
#   판정: IsIconic이 참이면 최소화, IsWindowVisible이 거짓이면 숨김, 둘 다 아니면 정상이다. 창 클래스는 winit 기본값 'Window Class'다
param(
    [string]$Exe = ''
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$root = Split-Path -Parent $PSScriptRoot
if (-not $Exe) { $Exe = Join-Path $root 'app\target\release\unicorn-https-browser.exe' }
$exePath = [System.IO.Path]::GetFullPath($Exe)
$exeName = [System.IO.Path]::GetFileNameWithoutExtension($exePath)
$startArg = 'about:blank'
$winitClass = 'Window Class'
$sampleSeconds = @(1, 3, 6)
$methods = @('Start-Process Normal', 'Start-Process Minimized', 'Start-Process Hidden', 'CreateProcess SW_SHOWMINNOACTIVE', 'cmd start /min')

if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    Write-Host "실행 파일이 없다: $exePath"
    exit 2
}

if (-not ('LaunchCheckNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class LaunchCheckNative
{
    private const uint GW_OWNER = 4;
    private const uint STARTF_USESHOWWINDOW = 0x00000001;
    private const short SW_SHOWMINNOACTIVE = 7;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public uint dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcess(string lpApplicationName, StringBuilder lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll")]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    // CreateProcess를 직접 불러 STARTUPINFO.wShowWindow를 SW_SHOWMINNOACTIVE로 준다. 자식의 첫 창 표시가 이 값을 따르는지 보려는 것이다
    public static uint CreateWithShowMinNoActive(string exe, string arguments, string workDir)
    {
        var si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWMINNOACTIVE;
        PROCESS_INFORMATION pi;
        var cmd = new StringBuilder("\"" + exe + "\" " + arguments);
        if (!CreateProcess(null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, workDir, ref si, out pi))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return pi.dwProcessId;
    }

    // 프로세스가 가진 최상위 창(소유자 없음)을 숨김 상태와 상관없이 모두 모은다
    public static List<IntPtr> TopLevelWindows(uint processId)
    {
        var found = new List<IntPtr>();
        EnumWindows((hWnd, lParam) =>
        {
            uint owner;
            GetWindowThreadProcessId(hWnd, out owner);
            if (owner == processId && GetWindow(hWnd, GW_OWNER) == IntPtr.Zero)
            {
                found.Add(hWnd);
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    public static string ClassName(IntPtr hWnd)
    {
        var sb = new StringBuilder(256);
        int n = GetClassName(hWnd, sb, sb.Capacity);
        return n > 0 ? sb.ToString() : string.Empty;
    }
}
'@
}

# 점검 대상 경로와 같은 실행 파일의 프로세스 ID를 모은다. 다른 경로의 같은 이름 프로세스는 제외한다
function Get-AppIds {
    return @(Get-CimInstance Win32_Process -Filter "Name='$exeName.exe'" |
        Where-Object { $_.ExecutablePath -eq $exePath } |
        ForEach-Object { [uint32]$_.ProcessId })
}

# 앱 프로세스가 나타날 때까지 최대 10초 기다린다. 나타나지 않으면 0을 돌려준다
function Wait-AppId {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 10) {
        $ids = @(Get-AppIds)
        if ($ids.Count -gt 0) { return $ids[0] }
        Start-Sleep -Milliseconds 100
    }
    return [uint32]0
}

# 방식대로 앱을 띄우고 프로세스 ID를 돌려준다. cmd start는 자식 프로세스를 따로 만들므로 경로로 다시 찾는다
function Start-ByMethod([string]$Method, [string]$WorkDir) {
    switch ($Method) {
        'Start-Process Normal' {
            $p = Start-Process -FilePath $exePath -ArgumentList $startArg -WorkingDirectory $WorkDir -WindowStyle Normal -PassThru
            return [uint32]$p.Id
        }
        'Start-Process Minimized' {
            $p = Start-Process -FilePath $exePath -ArgumentList $startArg -WorkingDirectory $WorkDir -WindowStyle Minimized -PassThru
            return [uint32]$p.Id
        }
        'Start-Process Hidden' {
            $p = Start-Process -FilePath $exePath -ArgumentList $startArg -WorkingDirectory $WorkDir -WindowStyle Hidden -PassThru
            return [uint32]$p.Id
        }
        'CreateProcess SW_SHOWMINNOACTIVE' {
            return [LaunchCheckNative]::CreateWithShowMinNoActive($exePath, $startArg, $WorkDir)
        }
        'cmd start /min' {
            # cmd 창 자체는 숨겨서 띄운다. 앱이 받는 값은 cmd의 start가 정한 것이다
            $cmdArgs = '/d /s /c "start "" /min "' + $exePath + '" ' + $startArg + '"'
            # -Wait를 쓰면 Start-Process가 앱이 끝날 때까지 돌아오지 않는다. cmd는 바로 끝나므로 제한 시간만 건다
            $p = Start-Process -FilePath 'cmd.exe' -ArgumentList $cmdArgs -WorkingDirectory $WorkDir -WindowStyle Hidden -PassThru
            [void]$p.WaitForExit(10000)
            return Wait-AppId
        }
    }
}

# 프로세스의 최상위 창 중 winit 창 클래스인 것을 골라 IsIconic과 IsWindowVisible을 잰다
function Get-WindowState([uint32]$AppId) {
    $all = @([LaunchCheckNative]::TopLevelWindows($AppId))
    $main = $all | Where-Object { [LaunchCheckNative]::ClassName($_) -eq $winitClass } | Select-Object -First 1
    if ($null -eq $main) {
        return [pscustomobject]@{ '창 수' = $all.Count; 'IsIconic' = '-'; 'IsWindowVisible' = '-'; '판정' = '창 없음' }
    }
    $iconic = [LaunchCheckNative]::IsIconic($main)
    $visible = [LaunchCheckNative]::IsWindowVisible($main)
    $judge = '정상'
    if ($iconic) { $judge = '최소화' } elseif (-not $visible) { $judge = '숨김' }
    return [pscustomobject]@{ '창 수' = $all.Count; 'IsIconic' = $iconic; 'IsWindowVisible' = $visible; '판정' = $judge }
}

# 이번 실행의 앱 프로세스 트리와, 이번 임시 WebView2 폴더를 쓰는 웹뷰 프로세스만 끈다. 다른 Edge나 WebView2는 건드리지 않는다
function Stop-Run([uint32]$AppId, [string]$UserData) {
    if ($AppId -gt 0) { cmd.exe /c "taskkill /PID $AppId /T /F >nul 2>&1" }
    foreach ($id in @(Get-AppIds)) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($UserData, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 800
}

# 같은 경로의 앱이 이미 떠 있으면 그 프로세스를 건드리지 않으려고 멈춘다
if (@(Get-AppIds).Count -gt 0) {
    Write-Host "같은 경로의 앱이 이미 실행 중이다. 끈 뒤 다시 실행하라: $exePath"
    exit 3
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('r13-launchcheck-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null
Write-Host "점검 대상: $exePath"
Write-Host "시작 인자: $startArg (앱은 http(s) 인자만 시작 주소로 받아, 실제로는 앱의 기본 시작 주소가 열린다)"
Write-Host "판정 기준: IsIconic 참 = 최소화, IsWindowVisible 거짓 = 숨김. 시점은 실행 호출부터 잰 초다."

try {
    $index = 0
    foreach ($method in $methods) {
        $index++
        $runDir = Join-Path $work ('run' + $index)
        $appData = Join-Path $runDir 'appdata'
        $userData = Join-Path $runDir 'webview2'
        New-Item -ItemType Directory -Path $appData, $userData -Force | Out-Null

        $savedAppData = $env:APPDATA
        $savedUserData = $env:WEBVIEW2_USER_DATA_FOLDER
        $env:APPDATA = $appData
        $env:WEBVIEW2_USER_DATA_FOLDER = $userData
        $appId = [uint32]0
        try {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $appId = Start-ByMethod $method $runDir
            $rows = @()
            foreach ($t in $sampleSeconds) {
                $wait = $t - $sw.Elapsed.TotalSeconds
                if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
                if ($appId -gt 0) {
                    $state = Get-WindowState $appId
                } else {
                    $state = [pscustomobject]@{ '창 수' = 0; 'IsIconic' = '-'; 'IsWindowVisible' = '-'; '판정' = '프로세스 없음' }
                }
                $rows += [pscustomobject]@{
                    '방식' = $method
                    '시점(초)' = $t
                    '창 수' = $state.'창 수'
                    'IsIconic' = $state.IsIconic
                    'IsWindowVisible' = $state.IsWindowVisible
                    '판정' = $state.'판정'
                }
            }
            Write-Host ''
            Write-Host "[$method] 앱 PID: $appId"
            Write-Host ($rows | Format-Table -AutoSize | Out-String)
        } finally {
            Stop-Run $appId $userData
            $env:APPDATA = $savedAppData
            $env:WEBVIEW2_USER_DATA_FOLDER = $savedUserData
        }
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
