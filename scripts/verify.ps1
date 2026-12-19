# 빌드 경고, 테스트, 프록시 HTTP 200, 유튜브 재생 판정, 팝업 차단 검사를 한 번에 돌려 결과 표와 종료 코드를 내는 회귀 검증 스크립트
# 사용법: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify.ps1 [-Quick] [-TimeoutSec 180] [-BlockedHost <호스트>]
#   -Quick         유튜브 재생 판정(play_check)과 팝업 검사(popup_check) 단계를 건너뛴다. 가림막 검사(overlay_check)는 실행한다
#   -TimeoutSec    단계마다 허용하는 시간(초). 넘기면 프로세스 트리를 끈다
#   -BlockedHost   차단 확인용 호스트. 주면 --selftest https://<호스트>/ 와 프록시 curl 상태 코드를 추가로 본다.
#                  결과 출력에는 호스트 이름 대신 'blocked-host'로 쓰고, 페이지 내용과 출력 로그는 남기지 않는다. 기본은 생략한다.
#   CARGO_TARGET_DIR가 설정되어 있으면 그 폴더의 산출물을 쓴다. 상대 경로는 app/ 기준으로 푼다
param(
    [switch]$Quick,
    [int]$TimeoutSec = 180,
    [string]$BlockedHost = ''
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

if ($BlockedHost -and $BlockedHost -notmatch '^[A-Za-z0-9.-]+$') {
    Write-Host "-BlockedHost 값은 호스트 이름만 쓸 수 있다(스킴, 경로, 포트 제외)."
    exit 2
}

$root = Split-Path -Parent $PSScriptRoot
$app = Join-Path $root 'app'
$exeName = 'unicorn-https-browser.exe'
$videoUrl = 'https://www.youtube.com/watch?v=jNQXAC9IVRw'

if ($env:CARGO_TARGET_DIR) {
    $target = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($app, $env:CARGO_TARGET_DIR))
} else {
    $target = Join-Path $app 'target'
}
$exe = Join-Path $target "debug\$exeName"
$example = Join-Path $target 'debug\examples\play_check.exe'
$popupExample = Join-Path $target 'debug\examples\popup_check.exe'
$overlayExample = Join-Path $target 'debug\examples\overlay_check.exe'
$overlaySource = Join-Path $app 'examples\overlay_check.rs'
$cargo = (Get-Command cargo -ErrorAction Stop).Source
$curl = (Get-Command curl.exe -ErrorAction Stop).Source

# 실행 파일은 이 임시 폴더를 현재 디렉터리로 해서 돌린다. 실패가 없으면 지우고, 있으면 로그 확인용으로 남긴다
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('sni-verify-' + [guid]::NewGuid().ToString('N'))
$logDir = Join-Path $work 'logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null

$rows = New-Object System.Collections.Generic.List[object]

# 차단 호스트 이름이 결과 표에 나오지 않도록 'blocked-host'로 바꾼다. -BlockedHost가 없으면 그대로 둔다
function Hide-Host([string]$Text) {
    if (-not $BlockedHost) { return $Text }
    return $Text -replace [regex]::Escape($BlockedHost), 'blocked-host'
}

function Add-Row([string]$Step, [string]$Status, [string]$Detail, [double]$Seconds) {
    $script:rows.Add([pscustomobject]@{
        '단계' = Hide-Host $Step
        '결과' = $Status
        '시간(초)' = [math]::Round($Seconds, 1)
        '세부' = Hide-Host $Detail
    })
}

function Get-Status([bool]$Ok) {
    if ($Ok) { return 'PASS' }
    return 'FAIL'
}

function Get-Note($Run) {
    if ($Run.TimedOut) { return "$TimeoutSec 초 제한 시간 초과" }
    return "종료 코드 $($Run.Code)"
}

function Stop-Tree([int]$ProcId) {
    # 자식 프로세스(웹뷰 등)까지 함께 끈다
    cmd.exe /c "taskkill /PID $ProcId /T /F >nul 2>&1"
}

function Read-Text([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ($null -eq $text) { return '' }
    return $text
}

# 공백이나 cmd 특수 문자가 있는 인자만 따옴표로 감싼다
function Quote-Arg([string]$Arg) {
    if ($Arg -eq '' -or $Arg -match '[\s"&|<>^]') { return '"' + $Arg + '"' }
    return $Arg
}

# 실행 파일을 cmd로 띄우고 출력을 파일로 보낸다. Start-Process에 리디렉션을 주면 ExitCode가 비어 나와서 cmd 쪽에서 리디렉션한다
function Start-Logged([string]$File, [string[]]$Arguments, [string]$WorkDir, [string]$OutFile, [string]$ErrFile) {
    $parts = @(Quote-Arg $File) + @($Arguments | ForEach-Object { Quote-Arg $_ })
    $cmdLine = ($parts -join ' ') + " >`"$OutFile`" 2>`"$ErrFile`""
    return Start-Process -FilePath 'cmd.exe' -ArgumentList ('/d /s /c "' + $cmdLine + '"') -WorkingDirectory $WorkDir -WindowStyle Hidden -PassThru
}

# 실행 파일을 제한 시간 안에 돌리고 종료 코드와 출력을 모은다. 시간을 넘기면 트리를 끄고 TimedOut을 표시한다
# NoLog가 참이면 출력 파일을 읽은 뒤 지운다(페이지 내용이 로그 폴더에 남지 않게 한다)
function Invoke-Limited([string]$File, [string[]]$Arguments, [string]$WorkDir, [int]$Seconds, [bool]$NoLog = $false) {
    $id = [guid]::NewGuid().ToString('N')
    $outFile = Join-Path $logDir "$id.out.txt"
    $errFile = Join-Path $logDir "$id.err.txt"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Logged $File $Arguments $WorkDir $outFile $errFile
    $timedOut = -not $p.WaitForExit($Seconds * 1000)
    if ($timedOut) {
        Stop-Tree $p.Id
        $p.WaitForExit(5000) | Out-Null
    }
    $sw.Stop()
    $code = -1
    if (-not $timedOut) { $code = $p.ExitCode }
    $out = Read-Text $outFile
    $err = Read-Text $errFile
    if ($NoLog) { Remove-Item -LiteralPath $outFile, $errFile -Force -ErrorAction SilentlyContinue }
    [pscustomobject]@{
        Code = $code
        TimedOut = $timedOut
        Out = $out
        Err = $err
        Seconds = $sw.Elapsed.TotalSeconds
    }
}

# 컴파일러 경고 줄만 센다. 요약 줄(generated N warnings)과 build failed 줄은 뺀다
function Count-Warnings([string]$Text) {
    $count = 0
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^warning(\[[^\]]+\])?: ' -and $line -notmatch 'generated \d+ warning|build failed') { $count++ }
    }
    return $count
}

# 테스트 바이너리마다 나오는 test result 줄을 모두 더한다
function Sum-Tests([string]$Text) {
    $blocks = 0; $passed = 0; $failed = 0; $ignored = 0
    foreach ($m in [regex]::Matches($Text, 'test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored')) {
        $blocks++
        $passed += [int]$m.Groups[1].Value
        $failed += [int]$m.Groups[2].Value
        $ignored += [int]$m.Groups[3].Value
    }
    [pscustomobject]@{ Blocks = $blocks; Passed = $passed; Failed = $failed; Ignored = $ignored }
}

function Find-Line([string]$Text, [string]$Pattern) {
    return ($Text -split '\r?\n' | Where-Object { $_ -match $Pattern } | Select-Object -First 1)
}

function Test-Port([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect('127.0.0.1', $Port)
        return $true
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Format-Sec($Value) {
    if ($null -eq $Value) { return '-' }
    return ([double]$Value).ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture)
}

# 빈 포트에 --proxy-only를 띄우고 curl.exe -x로 $TargetUrl에 요청해 상태 코드를 본 뒤 프록시를 끈다
# NoLog가 참이면 프록시와 curl의 출력 파일을 지운다(차단 호스트 검사용)
function Test-ProxyCurl([string]$TargetUrl, [bool]$NoLog) {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $listener.Stop()

    $tag = [guid]::NewGuid().ToString('N')
    $proxyOut = Join-Path $logDir "$tag.proxy.out.txt"
    $proxyErr = Join-Path $logDir "$tag.proxy.err.txt"
    $proxy = Start-Logged $exe @('--proxy-only', "$port") $work $proxyOut $proxyErr
    $ok = $false
    $detail = ''
    $sec = 0.0
    try {
        $ready = $false
        $deadline = (Get-Date).AddSeconds($TimeoutSec)
        while (-not $ready -and -not $proxy.HasExited -and (Get-Date) -lt $deadline) {
            $ready = Test-Port $port
            if (-not $ready) { Start-Sleep -Milliseconds 200 }
        }
        if ($ready) {
            $run = Invoke-Limited $curl @('-s', '-x', "http://127.0.0.1:$port", $TargetUrl, '-o', 'NUL', '-w', '%{http_code}', '--max-time', '60') $work $TimeoutSec $NoLog
            $code = $run.Out.Trim()
            # 2xx와 3xx는 TLS 연결 뒤 서버가 응답한 것이므로 통과로 본다.
            $ok = ($code -match '^[23][0-9][0-9]$' -and -not $run.TimedOut)
            $detail = "HTTP $code (포트 $port)"
            if ($run.TimedOut) { $detail = Get-Note $run }
            $sec = $run.Seconds
        } else {
            $detail = "프록시 포트 $port 가 열리지 않았다"
        }
    } finally {
        if (-not $proxy.HasExited) { Stop-Tree $proxy.Id }
        $proxy.WaitForExit(5000) | Out-Null
    }
    if ($proxy.HasExited) {
        $detail += ' · 프록시 종료 확인'
    } else {
        $detail += ' · 프록시 종료 실패'
        $ok = $false
    }
    if ($NoLog) { Remove-Item -LiteralPath $proxyOut, $proxyErr -Force -ErrorAction SilentlyContinue }
    [pscustomobject]@{ Ok = $ok; Detail = $detail; Seconds = $sec }
}

$buildOk = $false
$examplesOk = $false

try {
    # 1. 앱 빌드와 경고 집계
    Write-Host '[1/9] cargo build (app/)'
    $run = Invoke-Limited $cargo @('build') $app $TimeoutSec
    $buildOk = ($run.Code -eq 0 -and -not $run.TimedOut)
    if ($buildOk) {
        $warn = Count-Warnings ($run.Out + "`n" + $run.Err)
        $detail = "경고 $warn 건"
    } else {
        $detail = Get-Note $run
    }
    Add-Row 'cargo build' (Get-Status $buildOk) $detail $run.Seconds

    # 2. 예제 빌드(play_check 포함)
    Write-Host '[2/9] cargo build --examples'
    $run = Invoke-Limited $cargo @('build', '--examples') $app $TimeoutSec
    $examplesOk = ($run.Code -eq 0 -and -not $run.TimedOut)
    if ($examplesOk) {
        $warn = Count-Warnings ($run.Out + "`n" + $run.Err)
        $detail = "경고 $warn 건"
    } else {
        $detail = Get-Note $run
    }
    Add-Row 'cargo build --examples' (Get-Status $examplesOk) $detail $run.Seconds

    # 3. 테스트 통과, 실패, 무시 수 파싱
    Write-Host '[3/9] cargo test'
    $run = Invoke-Limited $cargo @('test') $app $TimeoutSec
    $tests = Sum-Tests ($run.Out + "`n" + $run.Err)
    $testOk = ($run.Code -eq 0 -and -not $run.TimedOut -and $tests.Blocks -gt 0 -and $tests.Failed -eq 0)
    if ($run.TimedOut) {
        $detail = Get-Note $run
    } elseif ($tests.Blocks -eq 0) {
        $detail = "테스트 결과 줄이 없다 · 종료 코드 $($run.Code)"
    } else {
        $detail = "통과 $($tests.Passed) · 실패 $($tests.Failed) · 무시 $($tests.Ignored)"
        if ($run.Code -ne 0) { $detail += " · 종료 코드 $($run.Code)" }
    }
    Add-Row 'cargo test' (Get-Status $testOk) $detail $run.Seconds

    # 4. 자체 진단: 임시 폴더에서 --selftest www.youtube.com 이 OK로 끝나는지 본다
    Write-Host '[4/9] exe --selftest www.youtube.com'
    if (-not $buildOk) {
        Add-Row '--selftest www.youtube.com' 'SKIP' '빌드 실패로 건너뜀' 0
    } else {
        $run = Invoke-Limited $exe @('--selftest', 'www.youtube.com') $work $TimeoutSec
        $okLine = Find-Line $run.Out '^OK '
        $failLine = Find-Line $run.Out '^FAIL '
        if ($okLine) {
            Add-Row '--selftest www.youtube.com' 'PASS' $okLine.Substring(3) $run.Seconds
        } elseif ($failLine) {
            Add-Row '--selftest www.youtube.com' 'FAIL' $failLine.Substring(5) $run.Seconds
        } else {
            Add-Row '--selftest www.youtube.com' 'FAIL' (Get-Note $run) $run.Seconds
        }
    }

    # 5. 프록시 스모크: 빈 포트에 --proxy-only를 띄우고 curl.exe로 HTTP 200을 확인한 뒤 프로세스를 끈다
    Write-Host '[5/9] exe --proxy-only (빈 포트) + curl.exe -x'
    if (-not $buildOk) {
        Add-Row 'curl -x 프록시 HTTP 200' 'SKIP' '빌드 실패로 건너뜀' 0
    } else {
        $smoke = Test-ProxyCurl 'https://www.youtube.com/' $false
        Add-Row 'curl -x 프록시 HTTP 200' (Get-Status $smoke.Ok) $smoke.Detail $smoke.Seconds
    }

    # 6. 유튜브 재생 판정(play_check). -Quick이면 생략한다
    Write-Host '[6/9] examples play_check (유튜브 재생 판정)'
    if ($Quick) {
        Add-Row 'play_check 재생' 'SKIP' '-Quick 으로 생략' 0
    } elseif (-not $examplesOk) {
        Add-Row 'play_check 재생' 'SKIP' '예제 빌드 실패로 건너뜀' 0
    } else {
        $prevWv2 = $env:WEBVIEW2_USER_DATA_FOLDER
        $env:WEBVIEW2_USER_DATA_FOLDER = Join-Path $work 'webview2'
        try {
            $run = Invoke-Limited $example @($videoUrl, '--proxy', '--play-secs', '5') $work $TimeoutSec
        } finally {
            $env:WEBVIEW2_USER_DATA_FOLDER = $prevWv2
        }
        if ($run.TimedOut) {
            Add-Row 'play_check 재생' 'FAIL' (Get-Note $run) $run.Seconds
        } else {
            $resultLine = Find-Line $run.Out '^RESULT_JSON '
            if (-not $resultLine) {
                Add-Row 'play_check 재생' 'FAIL' "RESULT_JSON 줄이 없다 · 종료 코드 $($run.Code)" $run.Seconds
            } else {
                $json = $resultLine.Substring(12) | ConvertFrom-Json
                $item = $json.runs[0]
                $playOk = ($item.verdict -eq 'PLAY_OK' -and $run.Code -eq 0)
                $detail = "$($item.verdict) · 재생 시작 $(Format-Sec $item.play_start)초 · 현재 $(Format-Sec $item.current_time)초"
                if (-not $playOk) { $detail += " · $($item.reason)" }
                Add-Row 'play_check 재생' (Get-Status $playOk) $detail $run.Seconds
            }
        }
    }

    # 7. 팝업 검사(popup_check). 새 창 요청이 차단되는지 본다. 없으면 SKIP, -Quick이면 생략한다
    Write-Host '[7/9] examples popup_check (팝업 차단 검사)'
    if ($Quick) {
        Add-Row 'popup_check 팝업' 'SKIP' '-Quick 으로 생략' 0
    } elseif (-not $examplesOk) {
        Add-Row 'popup_check 팝업' 'SKIP' '예제 빌드 실패로 건너뜀' 0
    } elseif (-not (Test-Path -LiteralPath $popupExample)) {
        Add-Row 'popup_check 팝업' 'SKIP' 'popup_check 예제 없음' 0
    } else {
        # 웹뷰 데이터와 APPDATA를 임시 폴더로 돌려 실제 사용자 설정을 건드리지 않는다
        $popupAppData = Join-Path $work 'appdata-popup'
        New-Item -ItemType Directory -Path $popupAppData -Force | Out-Null
        $prevWv2 = $env:WEBVIEW2_USER_DATA_FOLDER
        $prevAppData = $env:APPDATA
        $env:WEBVIEW2_USER_DATA_FOLDER = Join-Path $work 'webview2-popup'
        $env:APPDATA = $popupAppData
        try {
            $run = Invoke-Limited $popupExample ([string[]]@()) $work $TimeoutSec
        } finally {
            $env:WEBVIEW2_USER_DATA_FOLDER = $prevWv2
            $env:APPDATA = $prevAppData
        }
        $okLine = Find-Line $run.Out 'POPUP_CHECK_OK'
        $failLine = Find-Line $run.Out '^POPUP_CHECK_FAIL'
        $scenarioLine = Find-Line $run.Out '^FAILED_SCENARIOS: '
        if ($run.TimedOut) {
            Add-Row 'popup_check 팝업' 'FAIL' (Get-Note $run) $run.Seconds
        } elseif ($okLine -and -not $failLine -and $run.Code -eq 0) {
            Add-Row 'popup_check 팝업' 'PASS' $okLine.Trim() $run.Seconds
        } elseif ($failLine) {
            # 세부에는 실패한 시나리오 이름을 쓰고, 어긋난 항목 전체는 실패 시 남는 로그 폴더의 popup_check 출력에 있다
            if ($scenarioLine) {
                $names = $scenarioLine.Substring('FAILED_SCENARIOS: '.Length).Trim()
                $count = @($names -split ', ').Count
                $detail = "실패 시나리오 $count 건: $names"
            } else {
                $detail = $failLine.Trim()
            }
            Add-Row 'popup_check 팝업' 'FAIL' $detail $run.Seconds
        } else {
            Add-Row 'popup_check 팝업' 'FAIL' "결과 줄 확인 실패 · 종료 코드 $($run.Code)" $run.Seconds
        }
    }

    # 8. 가림막 검사(overlay_check). 예제 파일이 없으면 SKIP하고 실패로 치지 않는다. -Quick이어도 실행한다
    Write-Host '[8/9] examples overlay_check (가림막 검사)'
    if (-not (Test-Path -LiteralPath $overlaySource)) {
        Add-Row 'overlay_check 가림막' 'SKIP' 'overlay_check 예제 없음' 0
    } elseif (-not $examplesOk) {
        Add-Row 'overlay_check 가림막' 'SKIP' '예제 빌드 실패로 건너뜀' 0
    } elseif (-not (Test-Path -LiteralPath $overlayExample)) {
        Add-Row 'overlay_check 가림막' 'FAIL' 'overlay_check 실행 파일이 없다' 0
    } else {
        # 웹뷰 데이터와 APPDATA를 임시 폴더로 돌려 실제 사용자 설정을 건드리지 않는다
        $overlayAppData = Join-Path $work 'appdata-overlay'
        New-Item -ItemType Directory -Path $overlayAppData -Force | Out-Null
        $prevWv2 = $env:WEBVIEW2_USER_DATA_FOLDER
        $prevAppData = $env:APPDATA
        $env:WEBVIEW2_USER_DATA_FOLDER = Join-Path $work 'webview2-overlay'
        $env:APPDATA = $overlayAppData
        try {
            $run = Invoke-Limited $overlayExample ([string[]]@()) $work $TimeoutSec
        } finally {
            $env:WEBVIEW2_USER_DATA_FOLDER = $prevWv2
            $env:APPDATA = $prevAppData
        }
        $okLine = Find-Line $run.Out 'OVERLAY_CHECK_OK'
        $failLine = Find-Line $run.Out '^OVERLAY_CHECK_FAIL'
        if ($run.TimedOut) {
            Add-Row 'overlay_check 가림막' 'FAIL' (Get-Note $run) $run.Seconds
        } elseif ($okLine -and $run.Code -eq 0) {
            Add-Row 'overlay_check 가림막' 'PASS' $okLine.Trim() $run.Seconds
        } elseif ($failLine) {
            Add-Row 'overlay_check 가림막' 'FAIL' $failLine.Trim() $run.Seconds
        } else {
            Add-Row 'overlay_check 가림막' 'FAIL' "결과 줄 확인 실패 · 종료 코드 $($run.Code)" $run.Seconds
        }
    }

    # 9. 입력 회귀 검사(input_check). 릴리스 exe를 메인 창에 입력을 보내 기록 줄("입력: <종류> x,y")로 확인한다. exe가 없으면 SKIP하고 -Quick이어도 실행한다
    Write-Host '[9/9] examples input_check (입력 회귀 검사)'
    $releaseExe = Join-Path $target 'release\unicorn-https-browser.exe'
    $inputExample = Join-Path $target 'debug\examples\input_check.exe'
    if (-not (Test-Path -LiteralPath $releaseExe)) {
        Add-Row 'input_check 입력' 'SKIP' 'release exe 없음' 0
    } elseif (-not $examplesOk) {
        Add-Row 'input_check 입력' 'SKIP' '예제 빌드 실패로 건너뜀' 0
    } elseif (-not (Test-Path -LiteralPath $inputExample)) {
        Add-Row 'input_check 입력' 'FAIL' 'input_check 실행 파일이 없다' 0
    } else {
        # 예제가 앱을 임시 APPDATA와 WEBVIEW2_USER_DATA_FOLDER로 띄우므로 실제 사용자 설정은 건드리지 않는다
        $run = Invoke-Limited $inputExample @($releaseExe) $work $TimeoutSec
        $okLine = Find-Line $run.Out 'INPUT_CHECK_OK'
        $failLine = Find-Line $run.Out '^INPUT_CHECK_FAIL'
        if ($run.TimedOut) {
            Add-Row 'input_check 입력' 'FAIL' (Get-Note $run) $run.Seconds
        } elseif ($okLine -and $run.Code -eq 0) {
            Add-Row 'input_check 입력' 'PASS' $okLine.Trim() $run.Seconds
        } elseif ($failLine) {
            Add-Row 'input_check 입력' 'FAIL' $failLine.Trim() $run.Seconds
        } else {
            Add-Row 'input_check 입력' 'FAIL' "결과 줄 확인 실패 · 종료 코드 $($run.Code)" $run.Seconds
        }
    }

    # 추가. 차단 호스트 추가 검사(-BlockedHost). 페이지 제목과 본문은 출력하지 않고, 출력 로그는 읽은 뒤 지운다
    if ($BlockedHost) {
        Write-Host '[추가] 차단 호스트 검사 (blocked-host)'
        if (-not $buildOk) {
            Add-Row '--selftest 차단 호스트' 'SKIP' '빌드 실패로 건너뜀' 0
            Add-Row 'curl -x 프록시 차단 호스트 HTTP 2xx/3xx' 'SKIP' '빌드 실패로 건너뜀' 0
        } else {
            $blockedDir = Join-Path $work 'blocked-host-run'
            New-Item -ItemType Directory -Path $blockedDir -Force | Out-Null
            $run = Invoke-Limited $exe @('--selftest', "https://$BlockedHost/") $blockedDir $TimeoutSec $true
            $okLine = Find-Line $run.Out '^OK '
            $failLine = Find-Line $run.Out '^FAIL '
            if ($run.TimedOut) {
                Add-Row '--selftest 차단 호스트' 'FAIL' (Get-Note $run) $run.Seconds
            } elseif ($okLine) {
                Add-Row '--selftest 차단 호스트' 'PASS' 'OK (페이지 제목은 출력하지 않음)' $run.Seconds
            } elseif ($failLine) {
                Add-Row '--selftest 차단 호스트' 'FAIL' $failLine.Substring(5) $run.Seconds
            } else {
                Add-Row '--selftest 차단 호스트' 'FAIL' (Get-Note $run) $run.Seconds
            }
            Remove-Item -LiteralPath $blockedDir -Recurse -Force -ErrorAction SilentlyContinue

            $blocked = Test-ProxyCurl "https://$BlockedHost/" $true
            Add-Row 'curl -x 프록시 차단 호스트 HTTP 2xx/3xx' (Get-Status $blocked.Ok) $blocked.Detail $blocked.Seconds
        }
    }
} catch {
    Add-Row '스크립트 오류' 'FAIL' $_.Exception.Message 0
}

Write-Host ''
Write-Host '=== 검증 결과 ==='
$rows | Format-Table -AutoSize -Wrap

$failCount = @($rows | Where-Object { $_.'결과' -eq 'FAIL' }).Count
if ($failCount -gt 0) {
    Write-Host "실패 $failCount 단계. 로그 폴더는 남겨 둔다: $work"
    exit 1
}
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host '모든 단계 통과.'
exit 0
