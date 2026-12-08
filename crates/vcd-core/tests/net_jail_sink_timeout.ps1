$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot '..\src\sandbox\run.ps1'
$text = Get-Content -LiteralPath $run -Raw
$start = $text.IndexOf('function Start-DnsSink {')
$end = $text.IndexOf('if ($etwStarted) { Start-Sleep -Milliseconds 500 }', $start)
if ($start -lt 0 -or $end -le $start) { throw 'Start-DnsSink markers not found' }
$functionText = $text.Substring($start, $end - $start)

$out = Join-Path $env:TEMP ("vcd-sink-timeout-{0}" -f [guid]::NewGuid())
New-Item -ItemType Directory -Force $out | Out-Null
$ok = $false
$hold = $null
try {
    $hold = New-Object System.Net.Sockets.UdpClient
    try { $hold.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Loopback, 53))) } catch { }
    $state = [ordered]@{ collection_errors = @() }
    function Add-CollectionError([string]$t) {
        if ($state.collection_errors -notcontains $t) { $state.collection_errors += $t }
    }
    $dnsSinkScript = Join-Path $out 'dns-sink.ps1'
    $dnsSinkLog = Join-Path $out 'dns-sink.log'
    Invoke-Expression $functionText

    $watch = [Diagnostics.Stopwatch]::StartNew()
    $result = Start-DnsSink
    $watch.Stop()
    $sinkError = (Test-Path -LiteralPath $dnsSinkLog) -and
        (Select-String -LiteralPath $dnsSinkLog -Pattern '^sink-error' -Quiet)
    "result=$($null -eq $result)"
    "error=$($state.collection_errors -join '; ')"
    "sinkError=$sinkError"
    "elapsed_ms=$($watch.ElapsedMilliseconds)"
    $ok = ($null -eq $result) -and
        ($state.collection_errors -contains 'network jail: the DNS sink did not start')
} finally {
    if ($null -ne $hold) { $hold.Close() }
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
}
if (-not $ok) { exit 1 }
exit 0
