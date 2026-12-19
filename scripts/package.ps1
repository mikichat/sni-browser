# 릴리스 exe를 빌드하고 README와 LICENSE, THIRD_PARTY_NOTICES를 묶어 dist/ 아래 배포 zip을 만드는 스크립트
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$app = Join-Path $root 'app'

Push-Location $app
try {
    Write-Host '릴리스 빌드를 시작한다.'
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release 실패 (종료 코드 $LASTEXITCODE)" }

    $meta = cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata 실패' }
}
finally {
    Pop-Location
}

# 버전과 exe 이름은 Cargo.toml에서 읽고, 산출물 경로는 target_directory(CARGO_TARGET_DIR 포함)를 따른다
$pkg = $meta.packages[0]
$version = $pkg.version
$binName = ($pkg.targets | Where-Object { $_.kind -contains 'bin' } | Select-Object -First 1).name
$exe = Join-Path $meta.target_directory "release\$binName.exe"
if (-not (Test-Path $exe)) { throw "릴리스 exe를 찾지 못했다: $exe" }

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$zip = Join-Path $dist "sni-browser-$version-win-x64.zip"

# 임시 폴더에 모은 뒤 압축해 zip 안에 파일이 평평하게 들어가게 한다
$stage = Join-Path ([System.IO.Path]::GetTempPath()) ('sni-package-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    Copy-Item $exe (Join-Path $stage "$binName.exe")
    foreach ($doc in 'README.md', 'LICENSE', 'THIRD_PARTY_NOTICES.md') {
        $src = Join-Path $root $doc
        if (Test-Path $src) { Copy-Item $src $stage } else { Write-Host "$doc 이 없어 건너뛴다." }
    }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
}
finally {
    Remove-Item $stage -Recurse -Force
}

Write-Host "zip 생성 완료: $zip"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
try {
    $archive.Entries | ForEach-Object { '{0,12}  {1}' -f $_.Length, $_.FullName }
}
finally {
    $archive.Dispose()
}
