$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot '..\src\sandbox\run.ps1'
$src = Get-Content -LiteralPath $run
$start = (Select-String -LiteralPath $run -SimpleMatch 'if ($networkJail) {' | Select-Object -First 1).LineNumber - 1
$end = (Select-String -LiteralPath $run -SimpleMatch '$sampleStarted = Get-Date').LineNumber - 2
if ($start -lt 0 -or $end -le $start) { throw 'jail block markers not found' }
$block = $src[$start..$end] -join "`n"

$out = Join-Path $env:TEMP ("vcd-jail-{0}" -f [guid]::NewGuid())
New-Item -ItemType Directory -Force $out | Out-Null
$ok = $false
try {
    $state = [ordered]@{ network_jailed = $false; collection_errors = @() }
    function Add-CollectionError([string]$t) {
        if ($state.collection_errors -notcontains $t) { $state.collection_errors += $t }
    }
    function Set-NetFirewallProfile { param($Profile, $NotifyOnListen, $ErrorAction) }
    function Get-NetAdapter { param($ErrorAction) [pscustomobject]@{ Status = 'Up'; InterfaceDescription = 'vEthernet'; ifIndex = 1 } }
    function Set-DnsClientServerAddress { param($InterfaceIndex, $ServerAddresses, $ErrorAction) }
    function Add-DnsClientNrptRule { param($Namespace, $NameServers, $ErrorAction) }
    function Clear-DnsClientCache { }
    function New-NetFirewallRule { param($DisplayName, $Direction, $Action, $Profile, $ErrorAction) $script:firewallCalled = $true }
    function Start-DnsSink {
        Add-CollectionError 'network jail: the DNS sink did not start'
        return $null
    }
    $dnsSinkScript = Join-Path $out 'dns-sink.ps1'
    $dnsSinkLog = Join-Path $out 'dns-sink.log'
    $sinkProcess = $null
    $networkJail = $true
    $etwStarted = $false

    . ([scriptblock]::Create($block))

    "jailed=$($state.network_jailed)"
    "firewallCalled=$($null -ne $script:firewallCalled)"
    "errors=$($state.collection_errors -join '; ')"
    $ok = (-not $state.network_jailed) -and ($null -eq $script:firewallCalled)
} finally {
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
}
if (-not $ok) { exit 1 }
exit 0
