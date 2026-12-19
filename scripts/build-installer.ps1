# SNI Browser 설치 프로그램(setup.exe)을 만든다: release 빌드 후 Inno Setup(ISCC)으로 컴파일
param(
    # Cargo.toml과 iss 버전이 달라도 계속한다(버전을 올리는 중의 테스트 빌드용)
    [switch]$SkipVersionCheck
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$app = Join-Path $root 'app'
$iss = Join-Path $root 'installer\sni-browser.iss'

# 버전은 Cargo.toml의 첫 version 줄에서 읽는다(의존성 줄은 version = 으로 시작하지 않는다)
$cargoToml = Join-Path $app 'Cargo.toml'
$versionMatch = Select-String -Path $cargoToml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $versionMatch) { throw "Cargo.toml에서 version을 찾지 못했다: $cargoToml" }
$version = $versionMatch.Matches[0].Groups[1].Value

# 설치 프로그램 스크립트의 AppVersion이 같은 버전인지 확인한다. 다르면 빌드를 멈춘다
$issMatch = Select-String -Path $iss -Pattern '^\s*#define\s+AppVersion\s+"([^"]+)"' | Select-Object -First 1
if (-not $issMatch) { throw "iss에서 AppVersion을 찾지 못했다: $iss" }
$issVersion = $issMatch.Matches[0].Groups[1].Value
if ($issVersion -ne $version) {
    $mismatch = "버전이 다르다. Cargo.toml: $version, iss: $issVersion. 두 곳을 맞춘다."
    if (-not $SkipVersionCheck) { throw "$mismatch (검사를 건너뛰려면 -SkipVersionCheck를 준다)" }
    Write-Warning "$mismatch -SkipVersionCheck로 검사를 건너뛰고 계속한다."
}

# 산출물 경로: CARGO_TARGET_DIR가 있으면 그 아래 release, 없으면 app/target/release
$targetRoot = $env:CARGO_TARGET_DIR
if (-not $targetRoot) {
    $targetRoot = Join-Path $app 'target'
}
elseif (-not [System.IO.Path]::IsPathRooted($targetRoot)) {
    $targetRoot = Join-Path $app $targetRoot
}
$exe = [System.IO.Path]::GetFullPath((Join-Path $targetRoot 'release\unicorn-https-browser.exe'))

Push-Location $app
try {
    Write-Host '[1/3] 릴리스 빌드를 시작한다 (cargo build --release).'
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release 실패 (종료 코드 $LASTEXITCODE)" }
}
finally {
    Pop-Location
}
if (-not (Test-Path $exe)) { throw "릴리스 exe를 찾지 못했다: $exe" }

# Inno Setup 6은 사용자별 설치와 Program Files 두 곳 중 한 곳에 있을 수 있다
$isccCandidates = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe')
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw "ISCC.exe를 찾지 못했다. Inno Setup 6을 설치한다. 검색한 곳: $($isccCandidates -join ', ')" }

Write-Host "[2/3] 설치 프로그램을 컴파일한다 (버전 $version, ISCC: $iscc)."
& $iscc "/DAppVersion=$version" "/DExePath=$exe" $iss
if ($LASTEXITCODE -ne 0) { throw "ISCC 컴파일 실패 (종료 코드 $LASTEXITCODE)" }

Write-Host '[3/3] 결과를 확인한다.'
$setup = Join-Path $root "installer\dist\sni-browser-$version-setup.exe"
if (-not (Test-Path $setup)) { throw "setup.exe를 찾지 못했다: $setup" }
$item = Get-Item $setup
Write-Host "설치 프로그램 생성 완료: $($item.FullName)"
Write-Host "크기: $([math]::Round($item.Length / 1MB, 2)) MB ($($item.Length) 바이트)"
