$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot '..\src\sandbox\run.ps1'
$text = Get-Content -LiteralPath $run -Raw
$fn = $text.IndexOf('function Start-SniListener {')
$start = $text.IndexOf("@'", $fn)
$end = $text.IndexOf("'@", $start)
if ($fn -lt 0 -or $start -lt 0 -or $end -le $start) { throw 'SNI listener markers not found' }
$listener = $text.Substring($start + 2, $end - $start - 2)
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

$out = Join-Path $env:TEMP ("vcd-sni-robust-{0}" -f [guid]::NewGuid())
New-Item -ItemType Directory -Force $out | Out-Null
$proc = $null
$ok = $false
try {
    $scriptPath = Join-Path $out 'sni.ps1'
    $log = Join-Path $out 'sni.log'
    Set-Content -LiteralPath $scriptPath -Value ($listener -replace 'Loopback, 443', 'Loopback, 15446') -Encoding UTF8
    $proc = Start-Process -FilePath $ps -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$scriptPath`"", '-LogPath', "`"$log`"" -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path $log) -and (Select-String -LiteralPath $log -Pattern '^sni-bind$' -Quiet -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 100
    }
    if (-not (Select-String -LiteralPath $log -Pattern '^sni-bind$' -Quiet -ErrorAction SilentlyContinue)) { throw 'listener did not bind' }

    function Send-Raw([byte[]]$bytes) {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect('127.0.0.1', 15446)
        $stream = $client.GetStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $client.Close()
    }
    function New-SniClientHello([string]$name) {
        $nameBytes = [Text.Encoding]::ASCII.GetBytes($name)
        $nameLen = $nameBytes.Length
        $listSize = 3 + $nameLen
        $extSize = 2 + $listSize
        $extTotal = 4 + $extSize
        $body = New-Object System.Collections.Generic.List[byte]
        $body.Add(3); $body.Add(3)
        for ($k = 0; $k -lt 32; $k++) { $body.Add(0) }
        $body.Add(0)
        $body.Add(0); $body.Add(2); $body.Add(0x13); $body.Add(1)
        $body.Add(1); $body.Add(0)
        $body.Add([byte](($extTotal -shr 8) -band 0xff)); $body.Add([byte]($extTotal -band 0xff))
        $body.Add(0); $body.Add(0)
        $body.Add([byte](($extSize -shr 8) -band 0xff)); $body.Add([byte]($extSize -band 0xff))
        $body.Add([byte](($listSize -shr 8) -band 0xff)); $body.Add([byte]($listSize -band 0xff))
        $body.Add(0)
        $body.Add([byte](($nameLen -shr 8) -band 0xff)); $body.Add([byte]($nameLen -band 0xff))
        $body.AddRange($nameBytes)
        $hsLen = $body.Count
        $record = New-Object System.Collections.Generic.List[byte]
        $record.Add(0x16); $record.Add(3); $record.Add(1)
        $record.Add([byte](((($hsLen + 4) -shr 8)) -band 0xff)); $record.Add([byte](($hsLen + 4) -band 0xff))
        $record.Add(1)
        $record.Add([byte](($hsLen -shr 16) -band 0xff)); $record.Add([byte](($hsLen -shr 8) -band 0xff)); $record.Add([byte]($hsLen -band 0xff))
        $record.AddRange($body)
        return $record.ToArray()
    }

    Send-Raw (New-SniClientHello 'crafted.example')
    $name255 = 'a' * 255
    $name256 = 'b' * 256
    Send-Raw (New-SniClientHello $name255)
    Send-Raw (New-SniClientHello $name256)
    Send-Raw (New-SniClientHello 'bad name!')
    Send-Raw ([byte[]](0x16,3,1,0,0x28, 1,0x27,0x10, 3,3) + (New-Object byte[] 32) + (New-Object byte[] 1) + (New-Object byte[] 5))
    Send-Raw ([byte[]](0x16,3,1,0,0))
    Send-Raw (New-SniClientHello 'final.example')

    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path $log) -and (Select-String -LiteralPath $log -Pattern '^sni final\.example$' -Quiet)) { break }
        Start-Sleep -Milliseconds 100
    }
    Start-Sleep -Milliseconds 300
    $lines = @(Get-Content -LiteralPath $log)
    $sni = @($lines | Where-Object { $_ -like 'sni *' })
    "a.count=$($sni.Count)"
    "a.alive=$(-not $proc.HasExited)"
    $ok = ($sni -contains 'sni crafted.example') -and
        ($sni -contains ('sni ' + $name255)) -and
        (-not ($sni -contains ('sni ' + $name256))) -and
        (@($sni | Where-Object { $_ -like '*bad*' }).Count -eq 0) -and
        ($sni -contains 'sni final.example') -and
        ($sni.Count -eq 3) -and
        (-not $proc.HasExited)
    "a.RESULT=$(if ($ok) { 'PASS' } else { 'FAIL' })"
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
}
if (-not $ok) { exit 1 }
exit 0
