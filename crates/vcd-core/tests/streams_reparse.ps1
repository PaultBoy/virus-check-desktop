$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot '..\src\sandbox\run.ps1'
$src = Get-Content -LiteralPath $run -Raw
$start = $src.IndexOf('function Snapshot-Files {')
$end = $src.IndexOf('function Snapshot-Registry', $start)
if ($start -lt 0 -or $end -le $start) { throw 'Snapshot-Files markers not found' }
$func = $src.Substring($start, $end - $start)
$fixture = Join-Path $env:TEMP ("vcd-walk-{0}" -f [guid]::NewGuid())
$targetA = Join-Path $fixture 'A'
$targetB = Join-Path $fixture 'B'
$junction = Join-Path $fixture 'vcd-junction'
New-Item -ItemType Directory -Force $targetA, $targetB | Out-Null
$oldProfile = $env:USERPROFILE
$ok = $false
$skip = $false
try {
    cmd /c mklink /J "$junction" "$targetA" | Out-Null
    if (-not (Test-Path -LiteralPath $junction)) {
        $skip = $true
    } else {
        $env:USERPROFILE = $fixture
        $out = Join-Path $fixture 'out-missing'
        $payload = Join-Path $fixture 'payload-missing'
        Invoke-Expression $func
        $before = Snapshot-Files
        $beforeValue = [string]$before[$junction]
        cmd /c rmdir "$junction" | Out-Null
        cmd /c mklink /J "$junction" "$targetB" | Out-Null
        $after = Snapshot-Files
        $afterValue = [string]$after[$junction]
        "before=$beforeValue"
        "after=$afterValue"
        "changed=$($beforeValue -ne $afterValue)"
        $ok = ($beforeValue -like 'reparse|*') -and
            ($afterValue -like 'reparse|*') -and
            ($beforeValue -ne $afterValue)
    }
} finally {
    $env:USERPROFILE = $oldProfile
    cmd /c rmdir "$junction" | Out-Null
    Remove-Item -Recurse -Force $fixture -ErrorAction SilentlyContinue
}
if ($skip) { "skip=junction-unsupported"; exit 0 }
if (-not $ok) { exit 1 }
exit 0
