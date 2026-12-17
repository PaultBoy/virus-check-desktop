param(
    [string]$Version
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

if (-not $Version) {
    $match = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if (-not $match) {
        throw 'cannot read the workspace version from Cargo.toml'
    }
    $Version = $match.Matches[0].Groups[1].Value
}

foreach ($exe in @('virus-check-desktop.exe', 'vcd.exe')) {
    $path = Join-Path $root "target\release\$exe"
    if (-not (Test-Path -LiteralPath $path)) {
        throw "missing release binary $path; run cargo build --release --locked first"
    }
}

$iscc = @(
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe'
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $iscc) {
    throw 'Inno Setup 6 (ISCC.exe) is not installed; install it, for example with: choco install innosetup'
}

Write-Host "Building Virus Check Desktop $Version installer with $iscc"
& $iscc "/DMyAppVersion=$Version" (Join-Path $PSScriptRoot 'VirusCheckDesktop.iss')
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
