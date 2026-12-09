$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot '..\src\sandbox\run.ps1'
$src = Get-Content -LiteralPath $run -Raw
$start = $src.IndexOf('function Snapshot-Files {')
$end = $src.IndexOf('function Snapshot-Registry', $start)
if ($start -lt 0 -or $end -le $start) { throw 'Snapshot-Files markers not found' }
$func = $src.Substring($start, $end - $start)
$fixture = Join-Path $env:TEMP ("vcd-walk-{0}" -f [guid]::NewGuid())
New-Item -ItemType Directory -Force $fixture | Out-Null
$fixture = (Get-Item -LiteralPath $fixture).FullName
$targetA = Join-Path $fixture 'A'
$targetB = Join-Path $fixture 'B'
$junction = Join-Path $fixture 'vcd-junction'
New-Item -ItemType Directory -Force $targetA, $targetB | Out-Null
$oldProfile = $env:USERPROFILE
$ok = $false
$skip = ''
try {
    cmd /c mklink /J "$junction" "$targetA" | Out-Null
    if (-not (Test-Path -LiteralPath $junction)) {
        $skip = 'junction-unsupported'
    } else {
        $env:USERPROFILE = $fixture
        $out = Join-Path $fixture 'out'
        $payload = Join-Path $fixture 'payload'
        New-Item -ItemType Directory -Force $out, $payload | Out-Null
        'child' | Set-Content -LiteralPath (Join-Path $out 'child.txt')
        'child' | Set-Content -LiteralPath (Join-Path $payload 'child.txt')
        'keep' | Set-Content -LiteralPath (Join-Path $fixture 'out.txt')
        'keep' | Set-Content -LiteralPath (Join-Path $fixture 'output')
        'control' | Set-Content -LiteralPath (Join-Path $fixture 'vcd-control.txt')
        Invoke-Expression $func
        $before = Snapshot-Files
        $keys = @($before.Keys)
        $controlSeen = @($keys | Where-Object { $_ -like '*vcd-control.txt' }).Count -gt 0
        $outSeen = @($keys | Where-Object { $_ -like '*\out.txt' }).Count -gt 0
        $outputSeen = @($keys | Where-Object { $_ -like '*\output' }).Count -gt 0
        $outChild = @($keys | Where-Object { $_ -like '*\out\child.txt' }).Count -gt 0
        $payloadChild = @($keys | Where-Object { $_ -like '*\payload\child.txt' }).Count -gt 0
        $beforeKey = @($keys | Where-Object { $_ -like '*vcd-junction' } | Select-Object -First 1)
        $beforeValue = if ($beforeKey.Count -gt 0) { [string]$before[$beforeKey[0]] } else { '' }
        cmd /c rmdir "$junction" | Out-Null
        cmd /c mklink /J "$junction" "$targetB" | Out-Null
        $after = Snapshot-Files
        $afterKey = @($after.Keys | Where-Object { $_ -like '*vcd-junction' } | Select-Object -First 1)
        $afterValue = if ($afterKey.Count -gt 0) { [string]$after[$afterKey[0]] } else { '' }
        "control=$controlSeen out_txt=$outSeen output=$outputSeen out_child=$outChild payload_child=$payloadChild"
        "before_keys=$($beforeKey.Count)"
        "after_keys=$($afterKey.Count)"
        "before=$beforeValue"
        "after=$afterValue"
        "changed=$($beforeValue -ne $afterValue)"
        if (-not $controlSeen) {
            $skip = 'walker-cannot-see-fixture'
        } elseif (-not $beforeValue -or -not $afterValue) {
            $ok = $false
        } else {
            $ok = ($beforeValue -like 'reparse|*') -and
                ($afterValue -like 'reparse|*') -and
                ($beforeValue -ne $afterValue) -and
                $outSeen -and $outputSeen -and (-not $outChild) -and (-not $payloadChild)
        }
    }
} finally {
    $env:USERPROFILE = $oldProfile
    cmd /c rmdir "$junction" | Out-Null
    Remove-Item -Recurse -Force $fixture -ErrorAction SilentlyContinue
}
if ($skip) { "skip=$skip"; exit 0 }
if (-not $ok) { exit 1 }
exit 0
