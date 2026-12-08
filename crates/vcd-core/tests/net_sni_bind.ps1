$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot '..\src\sandbox\run.ps1'
$text = Get-Content -LiteralPath $run -Raw
$fn = $text.IndexOf('function Start-SniListener {')
$stop = $text.IndexOf('if ($etwStarted)', $fn)
if ($fn -lt 0 -or $stop -le $fn) { throw 'Start-SniListener not found' }
$body = $text.Substring($fn, $stop - $fn)

$out = Join-Path $env:TEMP ("vcd-sni-bind-{0}" -f [guid]::NewGuid())
New-Item -ItemType Directory -Force $out | Out-Null
$holder = $null
$okProcess = $null
$ok = $false
try {
    $errors = New-Object System.Collections.ArrayList
    function Add-CollectionError([string]$m) { [void]$errors.Add($m) }
    $sniScript = Join-Path $out 'fail.ps1'
    $sniLog = Join-Path $out 'fail.log'
    Invoke-Expression ($body -replace 'Loopback, 443', 'Loopback, 15444')
    $holder = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 15444)
    $holder.Start()
    $result = Start-SniListener
    $holder.Stop()
    "fail.returnedNull=$($null -eq $result)"
    "fail.errors=$($errors -join ' | ')"
    $failOk = ($null -eq $result) -and
        ($errors -contains 'sni listener did not start')

    $errors.Clear()
    $sniScript = Join-Path $out 'ok.ps1'
    $sniLog = Join-Path $out 'ok.log'
    Invoke-Expression ($body -replace 'Loopback, 443', 'Loopback, 15445')
    $okProcess = Start-SniListener
    "ok.returnedProcess=$($null -ne $okProcess)"
    "ok.errors=$($errors -join ' | ')"
    $okOk = ($null -ne $okProcess) -and
        (Test-Path $sniLog) -and
        (Select-String -LiteralPath $sniLog -Pattern '^sni-bind$' -Quiet)
    $ok = $failOk -and $okOk
    "RESULT=$(if ($ok) { 'PASS' } else { 'FAIL' })"
} finally {
    if ($null -ne $holder) { $holder.Stop() }
    if ($null -ne $okProcess -and -not $okProcess.HasExited) {
        Stop-Process -Id $okProcess.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
}
if (-not $ok) { exit 1 }
exit 0
