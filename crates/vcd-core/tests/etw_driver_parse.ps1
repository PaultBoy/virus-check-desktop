$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot '..\src\sandbox\run.ps1'
$src = Get-Content -LiteralPath $run
$start = (Select-String -LiteralPath $run -SimpleMatch 'function Convert-EtwPath' | Select-Object -First 1).LineNumber - 1
$end = (Select-String -LiteralPath $run -SimpleMatch 'function Stop-EtwTrace' | Select-Object -First 1).LineNumber - 2
if ($start -lt 1 -or $end -le $start) { throw 'parser block markers not found' }
$block = $src[$start..$end] -join "`n"

$out = Join-Path $env:TEMP ("vcd-etwparse-{0}" -f [guid]::NewGuid())
New-Item -ItemType Directory -Force $out | Out-Null
$failed = 0
function Check([string]$name, [bool]$ok) {
    if (-not $ok) { "FAIL $name" } else { "ok   $name" }
    if (-not $ok) { $script:failed++ }
}
try {
    $state = [ordered]@{ etw_events = @(); etw_truncated = $false; etw_error = $null }
    $sampleProcess = [pscustomobject]@{ Id = 100 }
    $sampleStarted = [datetime]::UtcNow
    $etwEventCap = 2000
    $etwDnsCap = 1000
    $payload = Join-Path $out 'payload'
    New-Item -ItemType Directory -Force $payload | Out-Null
    $images = @{
        VcdBeepBin = '\??\C:\Users\WDAGUtilityAccount\AppData\Local\Temp\vcd-beep.sys'
        VcdFail = '\??\C:\Users\WDAGUtilityAccount\AppData\Local\Temp\vcd-fail.sys'
    }
    function Get-ItemProperty {
        param($LiteralPath, $Name, $ErrorAction)
        $svc = ([string]$LiteralPath -split '\\')[-1]
        if ($images.ContainsKey($svc)) { return [pscustomobject]@{ ImagePath = $images[$svc] } }
        return $null
    }
    . ([scriptblock]::Create($block))

    function Ev([string]$provider, [int]$id, [int]$procId, [string]$dataXml, [int]$offsetMs) {
        $t = [datetime]::UtcNow.AddMilliseconds($offsetMs).ToString('o')
        "<Event><System><Provider Name=`"$provider`"/><EventID>$id</EventID><TimeCreated SystemTime=`"$t`"/><Execution ProcessID=`"$procId`"/></System><EventData>$dataXml</EventData></Event>"
    }
    $xml = '<?xml version="1.0"?><Events>' +
        (Ev 'Microsoft-Windows-Kernel-Process' 1 100 '<Data Name="ProcessID">100</Data><Data Name="ParentProcessID">0</Data><Data Name="ImageName">C:\payload\sample.exe</Data>' 0) +
        (Ev 'Microsoft-Windows-Kernel-PnP' 213 4 '<Data Name="ServiceName">VcdBeepBin</Data><Data Name="Status">0</Data>' 1000) +
        (Ev 'Microsoft-Windows-Kernel-PnP' 213 4 '<Data Name="ServiceName">Ghost</Data><Data Name="Status">0</Data>' 1100) +
        (Ev 'Microsoft-Windows-Kernel-PnP' 213 4 '<Data Name="ServiceName">VcdFail</Data><Data Name="Status">3221226341</Data>' 1200) +
        (Ev 'Microsoft-Windows-Kernel-File' 30 4 '<Data Name="FileName">\Device\HarddiskVolume1\Users\WDAGUtilityAccount\AppData\Local\Temp\dropped.sys</Data>' 1300) +
        (Ev 'Microsoft-Windows-CodeIntegrity' 3001 4 '<Data Name="FileNameLength">84</Data><Data Name="FileNameBuffer">\Device\HarddiskVolume1\Users\WDAGUtilityAccount\AppData\Local\Temp\unsigned.sys</Data><Data Name="ProcessNameBuffer">\Device\HarddiskVolume1\Windows\System32\services.exe</Data>' 1400) +
        (Ev 'Microsoft-Windows-CodeIntegrity' 3077 4 '<Data Name="File Name">\Device\HarddiskVolume1\Users\WDAGUtilityAccount\AppData\Local\Temp\user.dll</Data><Data Name="SI Signing Scenario">1</Data>' 1500) +
        (Ev 'Microsoft-Windows-CodeIntegrity' 3077 4 '<Data Name="File Name">\Device\HarddiskVolume1\Users\WDAGUtilityAccount\AppData\Local\Temp\evil.sys</Data><Data Name="SI Signing Scenario">0</Data>' 1600) +
        '</Events>'
    $xmlPath = Join-Path $out 'etw.xml'
    Set-Content -LiteralPath $xmlPath -Value $xml -Encoding utf8
    Parse-EtwTrace $xmlPath

    $loads = @($state.etw_events | Where-Object { $_.kind -eq 'driver-load' })
    $failedLoads = @($state.etw_events | Where-Object { $_.kind -eq 'driver-load-failed' })
    $policies = @($state.etw_events | Where-Object { $_.kind -eq 'driver-policy' })
    Check 'PnP 213 success resolves ImagePath and bypasses the tree' (($loads | Where-Object { $_.detail -eq 'C:\Users\WDAGUtilityAccount\AppData\Local\Temp\vcd-beep.sys' -and $null -eq $_.pid }) -ne $null)
    Check 'PnP 213 unresolved keeps the service name' (($loads | Where-Object { $_.detail -eq 'service Ghost' }) -ne $null)
    Check 'PnP 213 failure is a failed load' (($failedLoads | Where-Object { $_.detail -eq 'C:\Users\WDAGUtilityAccount\AppData\Local\Temp\vcd-fail.sys' }) -ne $null)
    Check 'a file-create outside the sample tree is still dropped' (-not ($state.etw_events | Where-Object { $_.kind -eq 'file-create' }))
    Check 'CodeIntegrity 3001 FileNameBuffer is a driver policy event' (($policies | Where-Object { $_.detail -eq 'C:\Users\WDAGUtilityAccount\AppData\Local\Temp\unsigned.sys' }) -ne $null)
    Check 'CodeIntegrity 3077 user-mode image is not a driver event' (-not ($policies | Where-Object { $_.detail -like '*.dll' }))
    Check 'CodeIntegrity 3077 kernel image is a driver policy event' (($policies | Where-Object { $_.detail -eq 'C:\Users\WDAGUtilityAccount\AppData\Local\Temp\evil.sys' }) -ne $null)
} finally {
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
}
"failures=$failed"
if ($failed -gt 0) { exit 1 }
exit 0
