$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$desktop = Join-Path $env:USERPROFILE 'Desktop'
$out = Join-Path $desktop 'out'
$payload = Join-Path $desktop 'payload'
$droppedDir = Join-Path $out 'dropped'
New-Item -ItemType Directory -Force -Path $droppedDir | Out-Null

# Known guest caches: recorded in the file inventory but not copied out or
# scanned automatically (stated as a caveat). Anchored to the real profile
# roots so a sample path that merely contains the same words is not marked.
$cachePrefixes = @(
    (Join-Path $env:USERPROFILE 'AppData\Local\Packages\'),
    (Join-Path $env:USERPROFILE 'AppData\Local\Microsoft\Windows\'),
    (Join-Path $env:USERPROFILE 'AppData\Local\Microsoft\Edge\')
)
function Is-CachePath([string]$path) {
    foreach ($prefix in $cachePrefixes) {
        if ($path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

$duration = 30
$durationFile = Join-Path $out 'duration.txt'
if (Test-Path $durationFile) {
    $parsed = 0
    if ([int]::TryParse((Get-Content $durationFile -Raw).Trim(), [ref]$parsed) -and $parsed -gt 0 -and $parsed -le 300) {
        $duration = $parsed
    }
}

$state = [ordered]@{
    executed         = $false
    unsupported      = $null
    error            = $null
    started_at       = (Get-Date).ToString('o')
    finished_at      = $null
    finished         = $false
    duration_seconds = $duration
    sample           = $null
    sample_pid       = $null
    sample_exit_ms   = $null
    sample_exit_code = $null
    defender_disabled = $false
    processes        = @()
    connections      = @()
    dns              = @()
    files_created    = @()
    files_modified   = @()
    file_events      = @()
    copy_errors      = @()
    hash_errors      = @()
    copy_skipped     = 0
    hash_skipped     = 0
    registry_changed = @()
    etw_events       = @()
    etw_error        = $null
    etw_truncated    = $false
}

function Save-State {
    $state.finished_at = (Get-Date).ToString('o')
    try {
        $json = $state | ConvertTo-Json -Depth 8
        $tmp = Join-Path $out 'result.tmp'
        [IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding $false))
        Move-Item -Force -Path $tmp -Destination (Join-Path $out 'result.json')
    } catch { }
}

function Snapshot-Files {
    $map = @{}
    foreach ($root in @($env:USERPROFILE, 'C:\Users\Public', 'C:\Windows\Temp')) {
        Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notlike "$out*" -and $_.FullName -notlike "$payload*" } |
            ForEach-Object { $map[$_.FullName] = "$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }
    }
    return $map
}

function Snapshot-Registry {
    $map = @{}
    foreach ($key in @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')) {
        $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if ($null -eq $item) { continue }
        foreach ($name in $item.GetValueNames()) { $map["$key\$name"] = "$($item.GetValue($name))" }
    }
    return $map
}

function Clip([string]$text, [int]$max) {
    if ($null -eq $text) { return $null }
    if ($text.Length -le $max) { return $text }
    return $text.Substring(0, $max) + '...'
}

# CreateProcess, not ShellExecute: an unsigned executable started through the
# shell is held by SmartScreen, which nobody can answer inside the sandbox, and
# the sample then never runs a single instruction.
function Start-Sample([string]$file, [string[]]$arguments, [string]$workingDirectory) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $file
    if ($arguments.Count -gt 0) { $info.Arguments = ($arguments -join ' ') }
    $info.WorkingDirectory = $workingDirectory
    $info.UseShellExecute = $false
    return [System.Diagnostics.Process]::Start($info)
}

# ETW: process/file/registry events with their own timestamps. The guest is
# disposable and runs as an administrator inside the sandbox, so a local
# session is allowed. Polling stays as a fallback if this fails.
$etwSession = 'VCDEtwTrace'
$etwFile = Join-Path $out 'etw.etl'
$etwXml = Join-Path $out 'etw.xml'
$etwProviders = Join-Path $out 'etw-providers.txt'
$etwStarted = $false
$etwEventCap = 2000

function Start-EtwTrace {
    @(
        '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} 0x10 0x4',
        '{EDD08927-9CC4-4E65-B970-C2560FB5C289} 0x1C90 0x4',
        '{70EB4F03-C1DE-4F73-A051-33D13D5413BD} 0x5100 0x4'
    ) | Set-Content -LiteralPath $etwProviders -Encoding ascii

    & "$env:WINDIR\System32\logman.exe" stop $etwSession -ets 2>$null | Out-Null
    & "$env:WINDIR\System32\logman.exe" create trace $etwSession -pf $etwProviders -o $etwFile -f bincirc -max 128 -ets 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { return $true }
    $state.etw_error = 'logman could not start the ETW session'
    Remove-Item -LiteralPath $etwProviders -Force -ErrorAction SilentlyContinue
    return $false
}

function Convert-EtwPath([string]$path) {
    if ($path -match '^\\Device\\HarddiskVolume\d+(.*)$') { return "C:$($matches[1])" }
    return $path
}

function Get-EtwData($event) {
    $data = @{}
    foreach ($item in $event.EventData.Data) {
        $data[[string]$item.Name] = [string]$item.'#text'
    }
    return $data
}

function Parse-EtwTrace([string]$xmlPath) {
    [xml]$doc = Get-Content -LiteralPath $xmlPath -Raw
    $processParent = @{}
    $keyPaths = @{}
    $events = @()
    $etwSampleTime = $null

    foreach ($event in $doc.Events.Event) {
        $provider = [string]$event.System.Provider.Name
        $id = [int]$event.System.EventID
        if ($provider -eq 'Microsoft-Windows-Kernel-Process' -and $id -eq 1) {
            $data = Get-EtwData $event
            if ($data.ProcessID) {
                $processPid = [int]$data.ProcessID.Trim()
                $processParent[$processPid] = [int]$data.ParentProcessID.Trim()
                if ($null -ne $sampleProcess -and $processPid -eq [int]$sampleProcess.Id) {
                    try {
                        $etwSampleTime = ([DateTimeOffset]::Parse([string]$event.System.TimeCreated.SystemTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)).UtcDateTime
                    } catch { }
                }
            }
        }
    }

    $reference = if ($null -ne $etwSampleTime) { $etwSampleTime } else { $sampleStarted.ToUniversalTime() }

    $tree = @{}
    if ($null -ne $sampleProcess) { $tree[[int]$sampleProcess.Id] = $true }
    $changed = $true
    while ($changed) {
        $changed = $false
        foreach ($entry in $processParent.GetEnumerator()) {
            if ($tree.ContainsKey([int]$entry.Value) -and -not $tree.ContainsKey([int]$entry.Key)) {
                $tree[[int]$entry.Key] = $true
                $changed = $true
            }
        }
    }

    foreach ($event in $doc.Events.Event) {
        $provider = [string]$event.System.Provider.Name
        $id = [int]$event.System.EventID
        if ($provider -notin @('Microsoft-Windows-Kernel-Process', 'Microsoft-Windows-Kernel-File', 'Microsoft-Windows-Kernel-Registry')) { continue }
        $timeText = [string]$event.System.TimeCreated.SystemTime
        try {
            $dto = [DateTimeOffset]::Parse($timeText, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
            $time = $dto.UtcDateTime
        } catch { continue }
        $at = [int](($time - $reference).TotalMilliseconds)
        if ($at -lt -50) { continue }
        $data = Get-EtwData $event
        $eventPid = $null
        if ($event.System.Execution.ProcessID) { $eventPid = [int]$event.System.Execution.ProcessID }
        $kind = $null
        $detail = $null

        if ($provider -eq 'Microsoft-Windows-Kernel-Process') {
            if ($data.ProcessID) { $eventPid = [int]$data.ProcessID.Trim() }
            if ($id -eq 1) { $kind = 'process-start'; $detail = Convert-EtwPath ([string]$data.ImageName) }
            elseif ($id -eq 2) { $kind = 'process-stop'; $detail = "exit code $($data.ExitCode.Trim())" }
        } elseif ($provider -eq 'Microsoft-Windows-Kernel-File') {
            $path = [string]$data.FileName
            if ([string]::IsNullOrEmpty($path)) { $path = [string]$data.FilePath }
            if ([string]::IsNullOrEmpty($path)) { continue }
            $path = Convert-EtwPath $path
            if ($path -like "$out*" -or $path -like "$payload*" -or $path -like '\Device\vmsmb\*') { continue }
            if ($id -eq 12 -or $id -eq 30) { $kind = 'file-create' }
            elseif ($id -eq 26) { $kind = 'file-delete' }
            elseif ($id -eq 27) { $kind = 'file-rename' }
            $detail = $path
        } elseif ($provider -eq 'Microsoft-Windows-Kernel-Registry') {
            if ($id -eq 1) {
                if ($data.KeyObject) {
                    $path = [string]$data.RelativeName
                    if (-not [string]::IsNullOrEmpty($data.BaseName)) {
                        $path = [string]$data.BaseName
                    } elseif ($data.BaseObject -and $keyPaths.ContainsKey([string]$data.BaseObject)) {
                        $path = $keyPaths[[string]$data.BaseObject]
                        if (-not [string]::IsNullOrEmpty($data.RelativeName)) { $path = "$path\$($data.RelativeName)" }
                    }
                    $keyPaths[[string]$data.KeyObject] = $path
                    $kind = 'registry-create'
                    $detail = $path
                }
            } elseif ($id -eq 5) {
                $key = $keyPaths[[string]$data.KeyObject]
                if ($key) { $kind = 'registry-set'; $detail = "$key\$($data.ValueName)" }
            } elseif ($id -eq 3) {
                $key = $keyPaths[[string]$data.KeyObject]
                if ($key) { $kind = 'registry-delete'; $detail = $key }
            }
        }

        if ($null -eq $kind -or $null -eq $eventPid -or -not $tree.ContainsKey($eventPid)) { continue }
        if ($null -eq $detail -or [string]::IsNullOrEmpty($detail)) { continue }
        if ($kind -like 'registry-*' -and ($detail.StartsWith('\') -or $detail.Contains('\Device\') -or $detail.Contains('\\'))) { continue }
        $events += [ordered]@{ at_ms = $at; kind = $kind; pid = $eventPid; detail = $detail }
    }

    $events = @($events | Sort-Object at_ms)
    if ($events.Count -gt $etwEventCap) {
        $state.etw_truncated = $true
        $events = @($events | Select-Object -First $etwEventCap)
    }
    $state.etw_events = @($events)
}

function Stop-EtwTrace {
    if (-not $etwStarted) { return }
    & "$env:WINDIR\System32\logman.exe" stop $etwSession -ets 2>$null | Out-Null
    Start-Sleep -Milliseconds 500
    try {
        & "$env:WINDIR\System32\tracerpt.exe" $etwFile -of XML -o $etwXml -y 2>$null | Out-Null
        if (-not (Test-Path -LiteralPath $etwXml)) { throw 'tracerpt produced no XML' }
        Parse-EtwTrace $etwXml
    } catch {
        $state.etw_error = $_.Exception.Message
    }
    Remove-Item -LiteralPath $etwFile, $etwXml, $etwProviders -Force -ErrorAction SilentlyContinue
}

# Everything alive before the payload starts is background noise.
$initialPids = @{}
foreach ($process in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {
    $initialPids[$process.ProcessId] = $true
}

# The initial state is written before anything that can block, so a Defender
# provider that stalls still leaves an identifiable run behind.
Save-State | Out-Null

# The guest is disposable and never touches the host: stop its real-time
# protection so a sample is not killed before it can act. Reported as a fact
# only when the setting actually took effect.
try {
    Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
    $defender = Get-MpComputerStatus -ErrorAction Stop
    $state.defender_disabled = -not $defender.RealTimeProtectionEnabled
} catch {
    $state.defender_disabled = $false
}

$beforeFiles = Snapshot-Files
$beforeRegistry = Snapshot-Registry
Save-State | Out-Null

$sample = Get-ChildItem -LiteralPath $payload -File | Select-Object -First 1
if ($null -eq $sample) {
    $state.error = 'no sample in payload'
    $state.finished = $true
    Save-State | Out-Null
    Start-Sleep -Seconds 1
    Stop-Computer -Force
    exit
}

$state.sample = $sample.Name
$extension = $sample.Extension.ToLowerInvariant()
$sampleProcess = $null
$etwStarted = Start-EtwTrace
if ($etwStarted) { Start-Sleep -Milliseconds 500 }
$sampleStarted = Get-Date

try {
    switch ($extension) {
        { $_ -in '.exe', '.scr', '.com', '.pif', '.cpl' } {
            $sampleProcess = Start-Sample $sample.FullName @() $payload
            $state.executed = $true
        }
        '.msi' {
            $sampleProcess = Start-Sample "$env:WINDIR\System32\msiexec.exe" @('/i', "`"$($sample.FullName)`"") $payload
            $state.executed = $true
        }
        { $_ -in '.bat', '.cmd' } {
            $sampleProcess = Start-Sample "$env:WINDIR\System32\cmd.exe" @('/c', "`"$($sample.FullName)`"") $payload
            $state.executed = $true
        }
        '.ps1' {
            $sampleProcess = Start-Sample "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$($sample.FullName)`"") $payload
            $state.executed = $true
        }
        { $_ -in '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta' } {
            $sampleProcess = Start-Sample "$env:WINDIR\System32\wscript.exe" @("`"$($sample.FullName)`"") $payload
            $state.executed = $true
        }
        default { $state.unsupported = $extension }
    }
} catch {
    $state.error = $_.Exception.Message
}

# The sample is always in its own report, even when it exits before the first
# poll: "nothing observed" must not mean "nothing was started".
if ($null -ne $sampleProcess) {
    $state.sample_pid = $sampleProcess.Id
    $state.processes += [ordered]@{
        pid           = $sampleProcess.Id
        parent        = $PID
        name          = $sampleProcess.ProcessName
        path          = Clip $sample.FullName 260
        command       = Clip $sample.FullName 300
        first_seen_ms = 0
    }
}

$knownConnections = @{}
$deadline = (Get-Date).AddSeconds($duration)
$lastSave = Get-Date

while ((Get-Date) -lt $deadline) {
    if ($null -ne $sampleProcess -and $null -eq $state.sample_exit_ms -and $sampleProcess.HasExited) {
        $state.sample_exit_ms = [int]((Get-Date) - $sampleStarted).TotalMilliseconds
        $state.sample_exit_code = $sampleProcess.ExitCode
    }

    if ($state.processes.Count -lt 250) {
        foreach ($process in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {
            if ($initialPids.ContainsKey($process.ProcessId)) { continue }
            if ($null -ne ($state.processes | Where-Object { $_.pid -eq $process.ProcessId } | Select-Object -First 1)) { continue }

            $state.processes += [ordered]@{
                pid           = $process.ProcessId
                parent        = $process.ParentProcessId
                name          = $process.Name
                path          = Clip $process.ExecutablePath 260
                command       = Clip $process.CommandLine 300
                first_seen_ms = [int]((Get-Date) - $sampleStarted).TotalMilliseconds
            }
        }
    }

    foreach ($connection in Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Where-Object { $_.State -in 'Established', 'SynSent' }) {
        $owner = $connection.OwningProcess
        # Only connections owned by a process this run started; otherwise the
        # sandbox's own telemetry is the whole list and the sample's traffic
        # cannot be told from the system's.
        if (-not ($state.processes | Where-Object { $_.pid -eq $owner } | Select-Object -First 1)) { continue }

        $key = "$($connection.RemoteAddress):$($connection.RemotePort)-$owner"
        if (-not $knownConnections.ContainsKey($key)) {
            $knownConnections[$key] = $true
            $state.connections += [ordered]@{
                remote        = "$($connection.RemoteAddress):$($connection.RemotePort)"
                pid           = $connection.OwningProcess
                state         = "$($connection.State)"
                first_seen_ms = [int]((Get-Date) - $sampleStarted).TotalMilliseconds
            }
        }
    }

    if (((Get-Date) - $lastSave).TotalSeconds -ge 2) {
        Save-State | Out-Null
        $lastSave = Get-Date
    }

    Start-Sleep -Milliseconds 250
}

Stop-EtwTrace

$state.dns = @(Get-DnsClientCache -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty Entry -Unique | Select-Object -First 50)

$afterFiles = Snapshot-Files
$copied = 0
$copyAttempts = 0
$hashed = 0
$startTicks = $sampleStarted.ToUniversalTime().Ticks
$paths = @($afterFiles.Keys | Sort-Object {
    $ticks = [int64](($afterFiles[$_] -split '\|')[1])
    $relative = $ticks - $startTicks
    if ($relative -lt 0) { [int64]::MaxValue } else { $relative }
})
foreach ($path in $paths) {
    $known = $beforeFiles.ContainsKey($path)
    if ($known -and $beforeFiles[$path] -eq $afterFiles[$path]) { continue }
    $isCache = Is-CachePath $path

    $info = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
    if ($known) {
        $state.files_modified += $path
    } else {
        $state.files_created += $path
    }

    $hash = $null
    if (-not $known -and $null -ne $info -and $info.Length -le 5MB) {
        if ($hashed -ge 20) {
            $state.hash_skipped++
        } else {
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            $hashed++
            if ($null -eq $hash) {
                $state.hash_errors += "${path}: could not hash"
            }
        }
    }

    if ($null -ne $info -and $state.file_events.Count -lt 500) {
        $modified = [int64](($info.LastWriteTime - $sampleStarted).TotalMilliseconds)
        if ($modified -lt 0) { $modified = $null }
        $state.file_events += [ordered]@{
            path        = $path
            created     = (-not $known)
            size        = [int64]$info.Length
            modified_ms = $modified
            sha256      = $hash
            cache       = $isCache
        }
    }

    if (-not $known -and $info -and $info.Length -le 5MB -and -not $isCache) {
        if ($copied -ge 10 -or $copyAttempts -ge 20) {
            $state.copy_skipped++
        } else {
            $copyAttempts++
            $destination = Join-Path $droppedDir ('{0:D2}_{1}' -f $copied, $info.Name)
            try {
                Copy-Item -LiteralPath $path -Destination $destination -ErrorAction Stop
                $copied++
            } catch {
                Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
                $state.copy_errors += "${path}: $($_.Exception.Message)"
            }
        }
    }
}

$afterRegistry = Snapshot-Registry
foreach ($key in $afterRegistry.Keys) {
    if (-not $beforeRegistry.ContainsKey($key) -or $beforeRegistry[$key] -ne $afterRegistry[$key]) {
        $state.registry_changed += "$key = $($afterRegistry[$key])"
    }
}

$state.finished = $true
Save-State | Out-Null
Start-Sleep -Seconds 2
Stop-Computer -Force
