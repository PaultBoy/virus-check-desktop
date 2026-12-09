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

# Memory capture is opt-in (the host writes memory.txt only with --memory) and
# bounded: large processes and the total cap are skipped with a collection
# error, never silently.
$memoryCapture = $false
$memoryFlag = Join-Path $out 'memory.txt'
if (Test-Path $memoryFlag) {
    $memoryCapture = ((Get-Content $memoryFlag -Raw).Trim() -eq '1')
}
$memoryTotalCap = 128MB
$memoryPerProcessCap = 64MB
$memoryDir = Join-Path $out 'memory'

$networkJail = $false
$jailFlag = Join-Path $out 'net-jail.txt'
if (Test-Path $jailFlag) {
    $networkJail = ((Get-Content $jailFlag -Raw).Trim() -eq '1')
}
$dnsSinkScript = Join-Path $out 'dns-sink.ps1'
$dnsSinkLog = Join-Path $out 'dns-sink.log'
$sinkProcess = $null
$sniScript = Join-Path $out 'sni.ps1'
$sniLog = Join-Path $out 'sni.log'
$sniProcess = $null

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
    udp              = @()
    dns              = @()
    files_created    = @()
    files_modified   = @()
    file_events      = @()
    copy_errors      = @()
    hash_errors      = @()
    copy_skipped     = 0
    hash_skipped     = 0
    registry_changed = @()
    persistence      = @()
    memory           = @()
    network_jailed   = $false
    network_dns      = @()
    network_sni      = @()
    streams          = @()
    reparse          = @()
    collection_errors = @()
    etw_events       = @()
    etw_error        = $null
    etw_truncated    = $false
}

function Add-CollectionError([string]$text) {
    if ($state.collection_errors -notcontains $text) { $state.collection_errors += $text }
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

function Save-MemoryDumps {
    if (-not $memoryCapture) { return }
    New-Item -ItemType Directory -Force -Path $memoryDir | Out-Null
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VcdMemDump {
    [DllImport("Dbghelp.dll", SetLastError=true)]
    public static extern bool MiniDumpWriteDump(IntPtr hProcess, uint processId, IntPtr hFile, uint dumpType, IntPtr exceptionParam, IntPtr userStreamParam, IntPtr callbackParam);
}
'@
    $total = [int64]0
    foreach ($pidValue in $sampleTree.Keys) {
        if ($total -ge $memoryTotalCap) {
            Add-CollectionError 'memory: the total cap was reached'
            break
        }
        $process = Get-Process -Id $pidValue -ErrorAction SilentlyContinue
        if ($null -eq $process) { continue }
        if ($process.PrivateMemorySize64 -gt $memoryPerProcessCap) {
            Add-CollectionError "memory: pid $pidValue skipped, $([int]($process.PrivateMemorySize64 / 1MB)) MB is over the per-process cap"
            $process.Dispose()
            continue
        }
        $name = if ($process.ProcessName) { $process.ProcessName } else { 'process' }
        $safe = ($name -replace '[^A-Za-z0-9_.-]', '_')
        $file = "${pidValue}_${safe}.dmp"
        $path = Join-Path $memoryDir $file
        $stream = $null
        $ok = $false
        try {
            $stream = [IO.File]::Create($path)
            $ok = [VcdMemDump]::MiniDumpWriteDump($process.Handle, [uint32]$pidValue, $stream.SafeFileHandle.DangerousGetHandle(), 2, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)
        } finally {
            if ($null -ne $stream) { $stream.Close() }
        }
        $process.Dispose()
        if (-not $ok) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            Add-CollectionError "memory: pid $pidValue dump failed"
            continue
        }
        $size = [int64]0
        if (Test-Path -LiteralPath $path) { $size = (Get-Item -LiteralPath $path).Length }
        if ($size -le 0 -or $size -gt $memoryPerProcessCap -or ($total + $size) -gt $memoryTotalCap) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            Add-CollectionError "memory: pid $pidValue exceeded the per-process or total cap"
            if (($total + $size) -gt $memoryTotalCap) { break }
            continue
        }
        $total += $size
        $state.memory += [ordered]@{ pid = [int]$pidValue; name = $name; file = $file; size = $size }
    }
}

function Snapshot-Files {
    $map = @{}
    foreach ($root in @($env:USERPROFILE, 'C:\Users\Public', 'C:\Windows\Temp')) {
        $stack = New-Object System.Collections.Stack
        $stack.Push($root)
        while ($stack.Count -gt 0) {
            $directory = $stack.Pop()
            foreach ($entry in Get-ChildItem -LiteralPath $directory -Force -ErrorAction SilentlyContinue) {
                try {
                    $excluded = ($entry.FullName -eq $out) -or ($entry.FullName -like "$out\*") -or
                        ($entry.FullName -eq $payload) -or ($entry.FullName -like "$payload\*")
                    if ($excluded) { continue }
                    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                        $map[$entry.FullName] = "reparse|$($entry.Target)"
                        continue
                    }
                    if ($entry.PSIsContainer) {
                        $stack.Push($entry.FullName)
                    } else {
                        $map[$entry.FullName] = "$($entry.Length)|$($entry.LastWriteTimeUtc.Ticks)"
                    }
                } catch {
                    # A file can vanish between enumeration and the property read.
                    continue
                }
            }
        }
    }
    return $map
}

function Snapshot-Registry {
    $map = @{}
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection',
        'HKLM:\SOFTWARE\Microsoft\Windows Defender',
        'HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection')
    foreach ($key in $keys) {
        try {
            $item = Get-Item -LiteralPath $key -ErrorAction Stop
        } catch [System.Management.Automation.ItemNotFoundException] {
            continue
        } catch {
            Add-CollectionError "persistence (registry $key): $($_.Exception.Message)"
            continue
        }
        if ($key -like '*Winlogon') {
            $names = @('Userinit', 'Shell', 'Taskman')
        } elseif ($key -like '*Windows Defender*') {
            $names = @($item.GetValueNames() | Where-Object { $_ -like 'Disable*' })
        } else {
            $names = @($item.GetValueNames())
        }
        foreach ($name in $names) { $map["$key\$name"] = "$($item.GetValue($name))" }
    }
    foreach ($ifeo in @(
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
        try {
            $children = @(Get-ChildItem -LiteralPath $ifeo -ErrorAction Stop)
        } catch [System.Management.Automation.ItemNotFoundException] {
            $children = @()
        } catch {
            Add-CollectionError "persistence (registry $ifeo): $($_.Exception.Message)"
            $children = @()
        }
        foreach ($child in $children) {
            try {
                $debugger = (Get-ItemProperty -LiteralPath $child.PSPath -ErrorAction Stop).PSObject.Properties['Debugger'].Value
            } catch [System.Management.Automation.ItemNotFoundException] {
                continue
            } catch {
                Add-CollectionError "persistence (registry IFEO): $($_.Exception.Message)"
                continue
            }
            if ($null -ne $debugger) { $map["$ifeo\$($child.PSChildName)\Debugger"] = "$debugger" }
        }
    }
    return $map
}

# Persistence surfaces the guest can compare before and after: a service or a
# scheduled task that did not exist, a changed service path or task action, and
# permanent WMI subscriptions. The guest is disposable and runs as admin, so a
# sample can create them here; Sandboxie reports none of this at host level.
# A failed snapshot returns $null and records the reason: an unread surface must
# not look like "nothing changed".
function Snapshot-Services {
    $map = @{}
    try {
        foreach ($service in Get-CimInstance Win32_Service -ErrorAction Stop) {
            $map[[string]$service.Name] = [string]$service.PathName
        }
    } catch {
        Add-CollectionError "persistence (services): $($_.Exception.Message)"
        return $null
    }
    return $map
}

function Snapshot-Tasks {
    $map = @{}
    try {
        foreach ($task in Get-ScheduledTask -ErrorAction Stop) {
            $action = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '
            $map["$($task.TaskPath)$($task.TaskName)"] = $action
        }
    } catch {
        Add-CollectionError "persistence (scheduled tasks): $($_.Exception.Message)"
        return $null
    }
    return $map
}

function Get-WmiPersistence {
    $entries = @()
    try {
        foreach ($filter in Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction Stop) {
            $entries += "wmi: filter $($filter.Name) ($($filter.Query))"
        }
        foreach ($consumer in Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction Stop) {
            $entries += "wmi: consumer $($consumer.Name) ($($consumer.CommandLineTemplate))"
        }
        foreach ($consumer in Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop) {
            $entries += "wmi: consumer $($consumer.Name) (script)"
        }
        foreach ($binding in Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop) {
            $entries += "wmi: binding $($binding.Filter) -> $($binding.Consumer)"
        }
    } catch {
        Add-CollectionError "persistence (WMI subscriptions): $($_.Exception.Message)"
        return $null
    }
    return $entries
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
$etwDnsCap = 1000

function Start-EtwTrace {
    @(
        '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} 0x50 0x4',
        '{EDD08927-9CC4-4E65-B970-C2560FB5C289} 0x1C10 0x4',
        '{70EB4F03-C1DE-4F73-A051-33D13D5413BD} 0x5100 0x4',
        '{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} 0x8000000000000000 0x4',
        '{9C205A39-1250-487D-ABD7-E831C6290539} 0xffffffff 0x4',
        '{4EE76BD8-3CF4-44A0-A0AC-3937643E37A3} 0xffffffff 0x5'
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

# Image loads are frequent; only a library loaded from a user-writable folder is
# evidence, and the filter keeps system DLLs out before the event budget fills.
function Test-UserWritableImage([string]$path) {
    if ([string]::IsNullOrEmpty($path)) { return $false }
    foreach ($marker in @('\Users\', '\AppData\', '\ProgramData\', '\Windows\Temp\')) {
        if ($path.IndexOf($marker, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

# Kernel-PnP reports the service key, not the image path. Resolve it while the
# guest is still alive; the sample may have already removed the key, in which
# case the event keeps the service name and the host does not flag it.
function Resolve-DriverImage([string]$service) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
    $image = (Get-ItemProperty -LiteralPath $key -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
    if ([string]::IsNullOrEmpty($image)) { return '' }
    $image = ([string]$image).Trim().Trim('"')
    $image = [Environment]::ExpandEnvironmentVariables($image)
    $image = $image -replace '^\\\?\?\\', ''
    $image = $image -replace '^\\DosDevices\\', ''
    if ($image -match '^\\SystemRoot\\(.*)$') { $image = Join-Path $env:WINDIR $Matches[1] }
    elseif ($image -match '^system32\\(.*)$') { $image = Join-Path $env:WINDIR "system32\$($Matches[1])" }
    return $image
}

# CodeIntegrity names the image in FileNameBuffer (a device path) on the kernel
# events, and in File Name on some versions. Only a .sys image is a driver:
# user-mode image policy events must not be reported as driver blocks.
function Get-DriverImagePath($data) {
    foreach ($name in @('FileNameBuffer', 'FileName', 'File Name', 'ImageName', 'ImagePath', 'Image Path')) {
        $value = ([string]$data[$name]).Trim([char]0).Trim()
        if ($value -and $value -match '(?i)\.sys$') { return (Convert-EtwPath $value) }
    }
    foreach ($value in $data.Values) {
        $text = ([string]$value).Trim([char]0).Trim()
        if ($text -match '(?i)(^[a-z]:\\|^\\Device\\HarddiskVolume\d+\\).+\.sys$') {
            return (Convert-EtwPath $text)
        }
    }
    return ''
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
    $dnsEvents = @()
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
        if ($provider -notin @('Microsoft-Windows-Kernel-Process', 'Microsoft-Windows-Kernel-File', 'Microsoft-Windows-Kernel-Registry', 'Microsoft-Windows-DNS-Client', 'Microsoft-Windows-Kernel-PnP', 'Microsoft-Windows-CodeIntegrity')) { continue }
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
            elseif ($id -eq 5) {
                $image = Convert-EtwPath ([string]$data.ImageName)
                if (-not ($image -like "$out*" -or $image -like "$payload*") -and (Test-UserWritableImage $image)) {
                    $kind = 'image-load'
                    $detail = $image
                }
            }
        } elseif ($provider -eq 'Microsoft-Windows-Kernel-File') {
            $path = [string]$data.FileName
            if ([string]::IsNullOrEmpty($path)) { $path = [string]$data.FilePath }
            if ([string]::IsNullOrEmpty($path)) { continue }
            $path = Convert-EtwPath $path
            if ($path -like "$out*" -or $path -like "$payload*" -or $path -like '\Device\vmsmb\*') { continue }
            if ($id -eq 30) { $kind = 'file-create' }
            elseif ($id -eq 26) { $kind = 'file-delete' }
            elseif ($id -eq 27) { $kind = 'file-rename' }
            $detail = $path
        } elseif ($provider -eq 'Microsoft-Windows-Kernel-Registry') {
            if ($id -eq 1) {
                if ($data.KeyObject -and [string]$data.KeyObject -ne '0x0') {
                    $path = [string]$data.RelativeName
                    if (-not [string]::IsNullOrEmpty($data.BaseName)) {
                        $path = [string]$data.BaseName
                    } elseif (-not ([string]$path).Contains('\') -and $data.BaseObject -and $keyPaths.ContainsKey([string]$data.BaseObject)) {
                        $path = "$($keyPaths[[string]$data.BaseObject])\$($data.RelativeName)"
                    }
                    $keyPaths[[string]$data.KeyObject] = $path
                    # An open only feeds the path map; a create is the evidence.
                    # OpenKey is enabled to resolve sets on keys that already
                    # existed before the run, which otherwise arrive without a path.
                    if (-not $event.System.Opcode -or [int]$event.System.Opcode -eq 32) {
                        $kind = 'registry-create'
                        $detail = $path
                    }
                }
            } elseif ($id -eq 5) {
                $key = $keyPaths[[string]$data.KeyObject]
                if ($key) { $kind = 'registry-set'; $detail = "$key\$($data.ValueName)" }
                elseif ($data.ValueName) {
                    $kind = 'registry-set-unmapped'; $detail = [string]$data.ValueName
                }
            } elseif ($id -eq 3) {
                $key = $keyPaths[[string]$data.KeyObject]
                if ($key) { $kind = 'registry-delete'; $detail = $key }
            }
        } elseif ($provider -eq 'Microsoft-Windows-Kernel-PnP') {
            if ($id -ne 213) { continue }
            $service = [string]$data.ServiceName
            if ([string]::IsNullOrEmpty($service)) { $service = [string]$data.DriverName }
            if ($service -match '\\Services\\([^\\]+)$') { $service = $Matches[1] }
            elseif ($service -match '^\\Driver\\(.+)$') { $service = $Matches[1] }
            if ([string]::IsNullOrEmpty($service)) { continue }
            $image = Resolve-DriverImage $service
            $status = ([string]$data.Status).Trim()
            $kind = if ($status -eq '0' -or $status -eq '0x0') { 'driver-load' } else { 'driver-load-failed' }
            $detail = if ($image) { $image } else { "service $service" }
            $eventPid = $null
        } elseif ($provider -eq 'Microsoft-Windows-CodeIntegrity') {
            if ($id -notin @(3001, 3004, 3021, 3022, 3023, 3025, 3033, 3037, 3077)) { continue }
            $image = Get-DriverImagePath $data
            if ([string]::IsNullOrEmpty($image)) { continue }
            $kind = 'driver-policy'
            $detail = $image
            $eventPid = $null
        } elseif ($provider -eq 'Microsoft-Windows-DNS-Client') {
            # Event 3008 is the completed query; its Execution.ProcessID is the
            # client that asked, so the sample tree filter attributes it.
            if ($id -eq 3008) {
                $query = ([string]$data.QueryName).Trim()
                if ([string]::IsNullOrEmpty($query)) { continue }
                $answers = ([string]$data.QueryResults).Trim()
                if ([string]::IsNullOrEmpty($answers)) {
                    $detail = "$query (status $(([string]$data.QueryStatus).Trim()))"
                } else {
                    $detail = "$query -> $answers"
                }
                $kind = 'dns-query'
            }
        }

        if ($null -eq $kind) { continue }
        if ($kind -notlike 'driver-*' -and ($null -eq $eventPid -or -not $tree.ContainsKey($eventPid))) { continue }
        if ($null -eq $detail -or [string]::IsNullOrEmpty($detail)) { continue }
        if ($kind -like 'registry-*' -and ($detail.StartsWith('\') -or $detail.Contains('\Device\') -or $detail.Contains('\\'))) { continue }
        $entry = [ordered]@{ at_ms = $at; kind = $kind; pid = $eventPid; detail = $detail }
        # DNS has its own budget: a query flood must not displace process, file
        # and registry events from the main list.
        if ($kind -eq 'dns-query') {
            if ($dnsEvents.Count -lt $etwDnsCap) { $dnsEvents += $entry } else { $state.etw_truncated = $true }
        } else {
            if ($events.Count -lt $etwEventCap) { $events += $entry } else { $state.etw_truncated = $true }
        }
    }

    $events = @($events | Sort-Object at_ms)
    $dnsEvents = @($dnsEvents | Sort-Object at_ms)
    if ($dnsEvents.Count -gt $etwDnsCap) {
        $state.etw_truncated = $true
        $dnsEvents = @($dnsEvents | Select-Object -First $etwDnsCap)
    }
    if ($events.Count -gt $etwEventCap) {
        $state.etw_truncated = $true
        $events = @($events | Select-Object -First $etwEventCap)
    }
    $state.etw_events = @(@($events + $dnsEvents) | Sort-Object at_ms)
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
    $initialPids[$process.ProcessId] = $process.CreationDate
}

# A PID can be recycled while the sample runs. Compare creation times, never
# the bare PID, so a new process is not mistaken for the one that had its PID.
function Test-InitialProcess($process) {
    $id = [int]$process.ProcessId
    if (-not $initialPids.ContainsKey($id)) { return $false }
    $before = $initialPids[$id]
    if ($null -eq $before -or $null -eq $process.CreationDate) { return $true }
    return [Math]::Abs(($process.CreationDate - $before).TotalSeconds) -lt 2
}

# The initial state is written before anything that can block, so a Defender
# provider that stalls still leaves an identifiable run behind.
Save-State | Out-Null

# The guest is disposable and never touches the host: stop its real-time
# protection so a sample is not killed before it can act. Reported as a fact
# only when the setting actually took effect. The account check keeps a copy of
# this script that is later found on disk from disabling protection on a host.
if ($env:USERNAME -eq 'WDAGUtilityAccount') {
    try {
        Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
        $defender = Get-MpComputerStatus -ErrorAction Stop
        $state.defender_disabled = -not $defender.RealTimeProtectionEnabled
    } catch {
        $state.defender_disabled = $false
    }
}

$beforeFiles = Snapshot-Files
$beforeRegistry = Snapshot-Registry
$beforeServices = Snapshot-Services
$beforeTasks = Snapshot-Tasks
$beforeWmi = Get-WmiPersistence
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
function Start-DnsSink {
    $script = @'
param([string]$LogPath)
function L([string]$m) { Add-Content -LiteralPath $LogPath -Value $m }
$ErrorActionPreference = 'Stop'
try {
    L 'sink-start'
    $endpoint = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Loopback, 53)
    $udp = New-Object System.Net.Sockets.UdpClient -ArgumentList $endpoint
    L 'sink-bind'
    while ($true) {
        $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $data = $udp.Receive([ref]$remote)
        if ($null -eq $data -or $data.Length -lt 12) { continue }
        $labels = @()
        $i = 12
        while ($i -lt $data.Length -and $data[$i] -ne 0) {
            $len = [int]$data[$i]
            if ($len -le 0 -or ($i + 1 + $len) -gt $data.Length) { break }
            $labels += [Text.Encoding]::ASCII.GetString($data, $i + 1, $len)
            $i += 1 + $len
        }
        $name = ($labels -join '.')
        if ($name) { L "query $name" }
        $qtype = 1
        if (($i + 4) -lt $data.Length) { $qtype = [int]$data[$i + 1] * 256 + [int]$data[$i + 2] }
        $qend = [Math]::Min($data.Length, $i + 5)
        $resp = New-Object System.Collections.Generic.List[byte]
        $resp.AddRange([byte[]]$data[0..($qend - 1)])
        $resp[2] = 0x81
        $resp[3] = 0x80
        $resp[6] = 0
        $resp[7] = 0
        $resp[8] = 0
        $resp[9] = 0
        $resp[10] = 0
        $resp[11] = 0
        if ($qtype -eq 1) {
            $resp[7] = 1
            $answer = [byte[]](0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 127, 0, 0, 1)
            $resp.AddRange($answer)
        }
        $udp.Send($resp.ToArray(), $resp.Count, $remote) | Out-Null
        L "answered $name"
    }
} catch {
    L "sink-error $($_.Exception.Message)"
}
'@
    Set-Content -LiteralPath $dnsSinkScript -Value $script -Encoding UTF8
    $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    try {
        $process = Start-Process -FilePath $powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$dnsSinkScript`"", '-LogPath', "`"$dnsSinkLog`"" -PassThru -WindowStyle Hidden
    } catch {
        Add-CollectionError "network jail: $($_.Exception.Message)"
        return $null
    }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if ($process.HasExited) { break }
        if ((Test-Path -LiteralPath $dnsSinkLog) -and (Select-String -LiteralPath $dnsSinkLog -Pattern '^sink-bind$' -Quiet)) {
            return $process
        }
        Start-Sleep -Milliseconds 250
    }
    Add-CollectionError 'network jail: the DNS sink did not start'
    if (-not $process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
    return $null
}

function Start-SniListener {
    $script = @'
param([string]$LogPath)
function L([string]$m) { Add-Content -LiteralPath $LogPath -Value $m }
function Read-Exact([System.IO.Stream]$stream, [byte[]]$buffer, [int]$count, [datetime]$deadline) {
    $offset = 0
    while ($offset -lt $count) {
        if ((Get-Date) -gt $deadline) { return $false }
        $read = $stream.Read($buffer, $offset, $count - $offset)
        if ($read -le 0) { return $false }
        $offset += $read
    }
    return $true
}
function Get-SniName([byte[]]$data) {
    if ($data.Length -lt 4 -or $data[0] -ne 1) { return '' }
    $length = ([int]$data[1] * 65536) + ([int]$data[2] * 256) + [int]$data[3]
    $end = [Math]::Min($data.Length, 4 + $length)
    $i = 4 + 2 + 32
    if ($i -ge $end) { return '' }
    $sid = [int]$data[$i]
    $i += 1 + $sid
    if (($i + 2) -gt $end) { return '' }
    $suites = ([int]$data[$i] * 256) + [int]$data[$i + 1]
    $i += 2 + $suites
    if (($i + 1) -gt $end) { return '' }
    $compression = [int]$data[$i]
    $i += 1 + $compression
    if (($i + 2) -gt $end) { return '' }
    $extensions = ([int]$data[$i] * 256) + [int]$data[$i + 1]
    $i += 2
    $extensionEnd = [Math]::Min($end, $i + $extensions)
    while (($i + 4) -le $extensionEnd) {
        $type = ([int]$data[$i] * 256) + [int]$data[$i + 1]
        $size = ([int]$data[$i + 2] * 256) + [int]$data[$i + 3]
        $i += 4
        if (($i + $size) -gt $extensionEnd) { return '' }
        if ($type -eq 0) {
            if ($size -lt 5) { return '' }
            $listSize = ([int]$data[$i] * 256) + [int]$data[$i + 1]
            $j = $i + 2
            $listEnd = [Math]::Min($extensionEnd, $j + $listSize)
            if (($j + 3) -gt $listEnd) { return '' }
            $nameType = [int]$data[$j]
            $nameSize = ([int]$data[$j + 1] * 256) + [int]$data[$j + 2]
            $j += 3
            if ($nameType -ne 0 -or $nameSize -le 0 -or $nameSize -gt 255 -or ($j + $nameSize) -gt $listEnd) { return '' }
            $name = [Text.Encoding]::ASCII.GetString($data, $j, $nameSize)
            if ($name -match '^[A-Za-z0-9._-]+$') { return $name }
            return ''
        }
        $i += $size
    }
    return ''
}
$ErrorActionPreference = 'Stop'
try {
    L 'sni-start'
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 443)
    $listener.Start()
    L 'sni-bind'
    while ($true) {
        $client = $listener.AcceptTcpClient()
        try {
            $client.ReceiveTimeout = 2000
            $deadline = (Get-Date).AddSeconds(5)
            $stream = $client.GetStream()
            $header = New-Object byte[] 5
            if (-not (Read-Exact $stream $header 5 $deadline)) { continue }
            if ($header[0] -ne 22) { continue }
            $length = ([int]$header[3] * 256) + [int]$header[4]
            if ($length -le 0 -or $length -gt 16384) { continue }
            $payload = New-Object byte[] $length
            if (-not (Read-Exact $stream $payload $length $deadline)) { continue }
            $name = Get-SniName $payload
            if ($name) { L "sni $name" }
        } catch {
            L "sni-error $($_.Exception.Message)"
        } finally {
            $client.Close()
        }
    }
} catch {
    L "sni-error $($_.Exception.Message)"
}
'@
    Set-Content -LiteralPath $sniScript -Value $script -Encoding UTF8
    $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    try {
        $process = Start-Process -FilePath $powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$sniScript`"", '-LogPath', "`"$sniLog`"" -PassThru -WindowStyle Hidden
    } catch {
        Add-CollectionError "sni listener: $($_.Exception.Message)"
        return $null
    }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if ($process.HasExited) { break }
        if ((Test-Path -LiteralPath $sniLog) -and (Select-String -LiteralPath $sniLog -Pattern '^sni-bind$' -Quiet)) {
            return $process
        }
        Start-Sleep -Milliseconds 250
    }
    Add-CollectionError 'sni listener did not start'
    if (-not $process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
    return $null
}

if ($etwStarted) { Start-Sleep -Milliseconds 500 }
if ($networkJail) {
    try {
        Set-NetFirewallProfile -Profile Domain, Private, Public -NotifyOnListen False -ErrorAction Stop
    } catch {
        Add-CollectionError "network jail: could not silence listen prompts: $($_.Exception.Message)"
    }
    $sinkProcess = Start-DnsSink
    if ($null -ne $sinkProcess) {
        $sniProcess = Start-SniListener
        try {
            Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notlike '*Loopback*' } | ForEach-Object {
                Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses 127.0.0.1 -ErrorAction Stop
            }
            Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -ErrorAction Stop
            Clear-DnsClientCache
            New-NetFirewallRule -DisplayName 'VCD-NetJail' -Direction Outbound -Action Block -Profile Any -ErrorAction Stop | Out-Null
            $state.network_jailed = $true
        } catch {
            Add-CollectionError "network jail: $($_.Exception.Message)"
        }
    }
}
$sampleStarted = Get-Date

try {
    switch ($extension) {
        { $_ -in '.exe', '.scr', '.com', '.pif' } {
            $sampleProcess = Start-Sample $sample.FullName @() $payload
            $state.executed = $true
        }
        # A `.cpl` is a DLL: CreateProcess cannot load it, so the Control Panel
        # host starts the applet inside the sandbox.
        '.cpl' {
            $sampleProcess = Start-Sample "$env:WINDIR\System32\control.exe" @("`"$($sample.FullName)`"") $payload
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
        { $_ -in '.vbs', '.vbe', '.js', '.jse', '.wsf' } {
            $sampleProcess = Start-Sample "$env:WINDIR\System32\wscript.exe" @("`"$($sample.FullName)`"") $payload
            $state.executed = $true
        }
        '.hta' {
            # HTA documents run under the HTML Application host, not WScript.
            $sampleProcess = Start-Sample "$env:WINDIR\System32\mshta.exe" @("`"$($sample.FullName)`"") $payload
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
$knownUdp = @{}
$tcpErrorReported = $false
$udpErrorReported = $false
$deadline = (Get-Date).AddSeconds($duration)
$lastSave = Get-Date

while ((Get-Date) -lt $deadline) {
    if ($null -ne $sampleProcess -and $null -eq $state.sample_exit_ms -and $sampleProcess.HasExited) {
        $state.sample_exit_ms = [int]((Get-Date) - $sampleStarted).TotalMilliseconds
        $state.sample_exit_code = $sampleProcess.ExitCode
    }

    if ($state.processes.Count -lt 250) {
        foreach ($process in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {
            if (Test-InitialProcess $process) { continue }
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

    try {
        $tcpConnections = Get-NetTCPConnection -ErrorAction Stop
    } catch {
        if (-not $tcpErrorReported) {
            Add-CollectionError "TCP connections: $($_.Exception.Message)"
            $tcpErrorReported = $true
        }
        $tcpConnections = @()
    }
    foreach ($connection in $tcpConnections | Where-Object { $_.State -in 'Established', 'SynSent' }) {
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

    try {
        $udpEndpoints = Get-NetUDPEndpoint -ErrorAction Stop
    } catch {
        if (-not $udpErrorReported) {
            Add-CollectionError "UDP endpoints: $($_.Exception.Message)"
            $udpErrorReported = $true
        }
        $udpEndpoints = @()
    }
    foreach ($endpoint in $udpEndpoints) {
        $owner = [int]$endpoint.OwningProcess
        if (-not ($state.processes | Where-Object { $_.pid -eq $owner } | Select-Object -First 1)) { continue }
        $key = "$($endpoint.LocalAddress):$($endpoint.LocalPort)-$owner"
        if ($knownUdp.ContainsKey($key)) { continue }
        $knownUdp[$key] = $true
        if ($state.udp.Count -lt 50) {
            $state.udp += [ordered]@{
                local         = "$($endpoint.LocalAddress):$($endpoint.LocalPort)"
                pid           = $owner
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

# The sample tree is final when the observation loop ends. Compute it before
# the memory dump so the dump covers exactly the sample's processes.
$sampleTree = @{}
if ($null -ne $state.sample_pid) {
    $sampleTree[[int]$state.sample_pid] = $true
    $parentByPid = @{}
    foreach ($process in $state.processes) {
        $parentByPid[[int]$process.pid] = [int]$process.parent
    }
    $changed = $true
    while ($changed) {
        $changed = $false
        foreach ($entry in $parentByPid.GetEnumerator()) {
            if ($sampleTree.ContainsKey([int]$entry.Value) -and -not $sampleTree.ContainsKey([int]$entry.Key)) {
                $sampleTree[[int]$entry.Key] = $true
                $changed = $true
            }
        }
    }
}
Save-MemoryDumps
Stop-EtwTrace

if ($null -ne $sinkProcess -and -not $sinkProcess.HasExited) {
    Stop-Process -Id $sinkProcess.Id -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $dnsSinkLog) {
    $state.network_dns = @(Get-Content -LiteralPath $dnsSinkLog -ErrorAction SilentlyContinue |
        Where-Object { $_ -like 'query *' } |
        ForEach-Object { $_.Substring(6) } |
        Where-Object { $_ } | Select-Object -Unique | Select-Object -First 200)
}
if ($null -ne $sniProcess -and -not $sniProcess.HasExited) {
    Stop-Process -Id $sniProcess.Id -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $sniLog) {
    $state.network_sni = @(Get-Content -LiteralPath $sniLog -ErrorAction SilentlyContinue |
        Where-Object { $_ -like 'sni *' } |
        ForEach-Object { $_.Substring(4) } |
        Where-Object { $_ } | Select-Object -Unique | Select-Object -First 200)
}

if ($networkJail) {
    # The sink log is the DNS evidence; the system cache read can block while
    # the resolver points at the sink, so it is skipped in a jailed run.
} else {
    $state.dns = @(Get-DnsClientCache -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty Entry -Unique | Select-Object -First 50)
}

$afterFiles = Snapshot-Files
$copied = 0
$copyAttempts = 0
$hashed = 0
$startTicks = $sampleStarted.ToUniversalTime().Ticks
$paths = @($afterFiles.Keys | Sort-Object {
    if ([string]$afterFiles[$_] -like 'reparse*') { return [int64]::MaxValue }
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

    $afterValue = [string]$afterFiles[$path]
    if ($afterValue -like 'reparse*' -or ($null -ne $info -and ($info.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        $target = if ($afterValue -like 'reparse|*') { $afterValue.Substring(8) } else { '' }
        if ($state.reparse.Count -lt 200) {
            $state.reparse += if ($target) { "$path|$target" } else { $path }
        }
        continue
    }
    if ($null -ne $info) {
        $named = @(Get-Item -LiteralPath $path -Stream * -ErrorAction SilentlyContinue |
            Where-Object { $_.Stream -ne ':$DATA' })
        foreach ($stream in $named) {
            if ($state.streams.Count -lt 200) {
                $state.streams += "$path|$($stream.Stream)|$($stream.Length)"
            }
        }
    }

    $hash = $null
    if ($null -ne $info -and $info.Length -le 5MB) {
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

$afterServices = Snapshot-Services
if ($null -ne $beforeServices -and $null -ne $afterServices) {
    foreach ($name in $afterServices.Keys) {
        if (-not $beforeServices.ContainsKey($name) -or $beforeServices[$name] -ne $afterServices[$name]) {
            if ($state.persistence.Count -lt 50) { $state.persistence += "service: $name -> $($afterServices[$name])" }
        }
    }
}
$afterTasks = Snapshot-Tasks
if ($null -ne $beforeTasks -and $null -ne $afterTasks) {
    foreach ($name in $afterTasks.Keys) {
        if (-not $beforeTasks.ContainsKey($name) -or $beforeTasks[$name] -ne $afterTasks[$name]) {
            if ($state.persistence.Count -lt 50) { $state.persistence += "task: $name -> $($afterTasks[$name])" }
        }
    }
}
$afterWmi = Get-WmiPersistence
if ($null -ne $beforeWmi -and $null -ne $afterWmi) {
    foreach ($entry in $afterWmi) {
        if ($beforeWmi -notcontains $entry -and $state.persistence.Count -lt 50) {
            $state.persistence += $entry
        }
    }
}

# The guest lists every process for context, but a connection or UDP endpoint
# owned by a system service is not the sample's traffic. Reduce both lists to
# the sample tree before the final report.
$state.connections = @($state.connections | Where-Object { $sampleTree.ContainsKey([int]$_.pid) })
$state.udp = @($state.udp | Where-Object { $sampleTree.ContainsKey([int]$_.pid) })

$state.finished = $true
Save-State | Out-Null
Start-Sleep -Seconds 2
Stop-Computer -Force
