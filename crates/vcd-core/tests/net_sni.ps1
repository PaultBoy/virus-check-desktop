$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot '..\src\sandbox\run.ps1'
$text = Get-Content -LiteralPath $run -Raw
$function = $text.IndexOf('function Start-SniListener {')
if ($function -lt 0) { throw 'Start-SniListener not found' }
$start = $text.IndexOf("@'", $function)
$end = $text.IndexOf("'@", $start)
if ($start -lt 0 -or $end -le $start) { throw 'SNI script markers not found' }
$script = $text.Substring($start + 2, $end - $start - 2)
$script = $script -replace 'Loopback, 443', 'Loopback, 15443'

$out = Join-Path $env:TEMP ("vcd-sni-{0}" -f [guid]::NewGuid())
New-Item -ItemType Directory -Force $out | Out-Null
$listener = $null
$ok = $false
try {
    $scriptPath = Join-Path $out 'sni.ps1'
    $log = Join-Path $out 'sni.log'
    Set-Content -LiteralPath $scriptPath -Value $script -Encoding UTF8
    $listener = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$scriptPath`"", '-LogPath', "`"$log`"" -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path $log) -and (Select-String -LiteralPath $log -Pattern '^sni-bind$' -Quiet -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 200
    }

    $dead = New-Object System.Net.Sockets.TcpClient
    $dead.Connect('127.0.0.1', 15443)
    $dead.Close()
    Start-Sleep -Milliseconds 300

    $client = New-Object System.Net.Sockets.TcpClient
    $client.Connect('127.0.0.1', 15443)
    $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, { $true })
    try { $ssl.AuthenticateAsClient('probe.example') } catch { }
    $client.Close()

    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path $log) -and (Select-String -LiteralPath $log -Pattern '^sni probe\.example$' -Quiet)) { break }
        Start-Sleep -Milliseconds 200
    }
    $found = (Test-Path $log) -and (Select-String -LiteralPath $log -Pattern '^sni probe\.example$' -Quiet)
    "sni=$found"
    "log=$(if (Test-Path $log) { (Get-Content $log) -join ' | ' })"
    $ok = $found
} finally {
    if ($null -ne $listener -and -not $listener.HasExited) {
        Stop-Process -Id $listener.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
}
if (-not $ok) { exit 1 }
exit 0
