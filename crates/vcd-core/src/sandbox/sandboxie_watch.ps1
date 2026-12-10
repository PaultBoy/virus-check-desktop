param(
    [Parameter(Mandatory = $true)][string]$StartExe,
    [Parameter(Mandatory = $true)][string]$Box,
    [Parameter(Mandatory = $true)][string]$Sample,
    [Parameter(Mandatory = $true)][int]$Seconds,
    [Parameter(Mandatory = $true)][string]$Out,
    [Parameter(Mandatory = $true)][string]$BoxRoot,
    [Parameter(Mandatory = $true)][string]$CopyTo,
    [switch]$Memory
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# System programs by the Windows API, never through %WINDIR% or %SystemRoot%:
# the user can set those variables in their own environment, and these paths
# are handed to the elevated helper. GetSystemDirectory does not read the
# environment.
$system32 = [Environment]::SystemDirectory
$powershell = Join-Path $system32 'WindowsPowerShell\v1.0\powershell.exe'

# Process.ExitCode stays empty for a process obtained with GetProcessById in
# Windows PowerShell 5.1. GetExitCodeProcess over the handle captured while the
# process is alive is the reliable way to read the code after it ends.
try {
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class VcdProcessExit {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
}
"@
} catch { }
New-Item -ItemType Directory -Force -Path $CopyTo | Out-Null

$state = [ordered]@{
    executed         = $false
    unsupported      = $null
    error            = $null
    finished         = $false
    started_at       = (Get-Date).ToString('o')
    finished_at      = $null
    duration_seconds = $Seconds
    sample           = (Split-Path $Sample -Leaf)
    sample_pid       = $null
    sample_exit_ms   = $null
    sample_exit_code = $null
    processes        = @()
    connections      = @()
    udp              = @()
    collection_errors = @()
    dns              = @()
    files_created    = @()
    files_modified   = @()
    file_events      = @()
    copy_errors      = @()
    hash_errors      = @()
    copy_skipped     = 0
    hash_skipped     = 0
    streams          = @()
    reparse          = @()
    registry_changed = @()
    memory           = @()
    etw_events       = @()
    etw_error        = $null
    etw_truncated    = $false
}

$beforePids = @{}
foreach ($process in Get-CimInstance Win32_Process) {
    $beforePids[[int]$process.ProcessId] = $process.CreationDate
}

# A PID can be recycled while the watcher runs. Compare creation times, never
# the bare PID, so a new process is not mistaken for the one that had its PID.
function Test-BeforeProcess($process) {
    $processId = [int]$process.ProcessId
    if (-not $beforePids.ContainsKey($processId)) { return $false }
    $before = $beforePids[$processId]
    if ($null -eq $before -or $null -eq $process.CreationDate) { return $true }
    return [Math]::Abs(($process.CreationDate - $before).TotalSeconds) -lt 2
}

# The re-executed Start.exe has an unreadable path (null). That is the only
# case where the image name identifies it: a real sample named Start.exe has a
# path and must still be tracked. A command line that carries the Start.exe
# path is not enough: the boxed cmd can inherit it.
function Test-StartExe($process) {
    $path = [string]$process.ExecutablePath
    if ($path -eq $StartExe) { return $true }
    return ([string]::IsNullOrEmpty($path) -and [string]$process.Name -eq 'Start.exe')
}

$harnessPids = @{}
# The watcher, the CLI and the shell are one command line: they all carry the
# sample path as an argument and existed before the run. They are never the
# sample, regardless of what their command lines contain.
$walk = [int]$PID
for ($depth = 0; $depth -lt 6; $depth++) {
    if ($walk -le 0 -or $harnessPids.ContainsKey($walk)) { break }
    $harnessPids[$walk] = $true
    $row = Get-CimInstance Win32_Process -Filter "ProcessId=$walk" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $row) { break }
    $walk = [int]$row.ParentProcessId
}


# Known guest caches: recorded in the file inventory but not copied out or
# scanned automatically (stated as a caveat). Anchor to the box's real profile
# roots, not to a substring a sample can reproduce elsewhere.
$cacheRoots = @((Join-Path $BoxRoot 'user\current'))
$boxUsers = Join-Path $BoxRoot 'drive\C\Users'
if (Test-Path $boxUsers) {
    Get-ChildItem -LiteralPath $boxUsers -Directory -ErrorAction SilentlyContinue | ForEach-Object { $cacheRoots += $_.FullName }
}
$cachePrefixes = @()
foreach ($root in $cacheRoots) {
    $cachePrefixes += Join-Path $root 'AppData\Local\Packages\'
    $cachePrefixes += Join-Path $root 'AppData\Local\Microsoft\Windows\'
    $cachePrefixes += Join-Path $root 'AppData\Local\Microsoft\Edge\'
}
$cachePrefixes += Join-Path $BoxRoot 'drive\C\WINDOWS\system32\CatRoot2\'
function Is-CachePath([string]$path) {
    foreach ($prefix in $cachePrefixes) {
        if ($path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Walk the box without following reparse points: a sample can create a junction
# inside it, and the host must not read or copy files outside the box.
function Get-BoxFile([string]$root) {
    $stack = New-Object System.Collections.Stack
    $stack.Push($root)
    while ($stack.Count -gt 0) {
        $directory = $stack.Pop()
        foreach ($entry in Get-ChildItem -LiteralPath $directory -Force -ErrorAction SilentlyContinue) {
            try {
                if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    [pscustomobject]@{
                        FullName         = $entry.FullName
                        Reparse          = $true
                        Length           = [int64]0
                        LastWriteTimeUtc = $entry.LastWriteTimeUtc
                        Target           = $entry.Target
                    }
                    continue
                }
                if ($entry.PSIsContainer) {
                    $stack.Push($entry.FullName)
                } else {
                    $entry
                }
            } catch {
                continue
            }
        }
    }
}

$beforeFiles = @{}
if (Test-Path $BoxRoot) {
    Get-BoxFile $BoxRoot | ForEach-Object {
        if ($_.Reparse) { $beforeFiles[$_.FullName] = "reparse|$($_.Target)" }
        else { $beforeFiles[$_.FullName] = "$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }
    }
}

# One place that records a process, used by both the launch window and the
# observation loop, so a process seen only during launch is not lost. -Force
# records the sample's root even when its PID was recycled from a host process
# that the watcher has already seen; the stale record is replaced.
function Add-Process($process, [switch]$Force) {
    $processId = [int]$process.ProcessId
    if ($Force) {
        $state.processes = @($state.processes | Where-Object { [int]$_.pid -ne $processId })
        $seen[$processId] = $true
    } elseif (Test-BeforeProcess $process) {
        return
    } elseif ($seen.ContainsKey($processId)) {
        return
    } else {
        $seen[$processId] = $true
    }
    $state.processes += [ordered]@{
        pid           = $processId
        parent        = [int]$process.ParentProcessId
        name          = $process.Name
        path          = $process.ExecutablePath
        command       = $process.CommandLine
        first_seen_ms = [int]((Get-Date) - $sampleStarted).TotalMilliseconds
    }
}

function Get-Sha256([string]$file) {
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $stream = [System.IO.File]::Open($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try { return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '') }
        finally { $stream.Dispose(); $sha.Dispose() }
    } catch { return $null }
}

# ETW needs a kernel session, and a kernel session needs administrator. The
# watcher stays unelevated so the sample keeps its normal token: a small helper
# asks for elevation once per run, starts the session, waits for the stop file,
# converts the ETL and cleans up. The helper writes only under an admin-only
# LogFiles folder: nothing elevated is ever created in a user-writable path.
# Polling remains the fallback when the prompt is declined or ignored.
$etwWorkspace = Split-Path -Parent $Out
$etwSessionPrefix = 'VCDEtw_'
$etwEventCap = 2000
$etwDnsCap = 1000
$etwTraceCap = 256MB
$etwToken = $null
$etwActive = $false
$etwBootstrap = $null
$etwReadyFile = $null
$etwDoneFile = $null
$etwXmlFile = $null
$etwStopFile = $null
$etwCleanFile = $null
$etwDeclineFile = $null
$etwRunEnded = $null

function Read-Text([string]$path) {
    try {
        if (Test-Path -LiteralPath $path) { return (Get-Content -LiteralPath $path -Raw -Encoding UTF8) }
    } catch { }
    return $null
}

function Write-Marker([string]$path, [string]$text) {
    try { [IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding $false)) } catch { }
}

function Quote-Literal([string]$text) { return $text.Replace("'", "''") }

function Start-EtwTrace {
    $script:etwToken = [Guid]::NewGuid().ToString('N').Substring(0, 12)
    $dir = Join-Path $system32 "LogFiles\VCD-$($script:etwToken)"
    $script:etwReadyFile = Join-Path $dir 'ready.txt'
    $script:etwDoneFile = Join-Path $dir 'done.txt'
    $script:etwXmlFile = Join-Path $dir 'etw.xml'
    $script:etwStopFile = Join-Path $etwWorkspace "etw-stop-$($script:etwToken).txt"
    $script:etwCleanFile = Join-Path $etwWorkspace "etw-clean-$($script:etwToken).txt"
    $script:etwDeclineFile = Join-Path $etwWorkspace "etw-decline-$($script:etwToken).txt"

    $helper = @'
$ErrorActionPreference = 'SilentlyContinue'
$session = '__SESSION__'
$dir = '__DIR__'
$etl = '__ETL__'
$xml = '__XML__'
$providers = '__PROVIDERS__'
$ready = '__READY__'
$done = '__DONE__'
$stop = '__STOP__'
$clean = '__CLEAN__'
$deadline = (Get-Date).AddSeconds(__TIMEOUT__)
$logman = '__LOGMA__'
$tracerpt = '__TRACERPT__'

# A run whose watcher died leaves its own directory behind; it is ours, and the
# new run owns this folder.
Get-ChildItem -LiteralPath (Split-Path -Parent $dir) -Directory -Filter 'VCD-*' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $dir | Out-Null
@(
    '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} 0x50 0x4',
    '{EDD08927-9CC4-4E65-B970-C2560FB5C289} 0x1C10 0x4',
    '{70EB4F03-C1DE-4F73-A051-33D13D5413BD} 0x5100 0x4',
    '{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} 0x8000000000000000 0x4'
) | Set-Content -LiteralPath $providers -Encoding ascii
& $logman create trace $session -pf $providers -o $etl -f bincirc -max 128 -ets 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    [IO.File]::WriteAllText($ready, 'error logman could not start the ETW session', (New-Object System.Text.UTF8Encoding $false))
    exit 2
}
[IO.File]::WriteAllText($ready, ('ok ' + (Get-Date).ToString('o')), (New-Object System.Text.UTF8Encoding $false))
while (-not (Test-Path -LiteralPath $stop) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
& $logman stop $session -ets 2>$null | Out-Null
Start-Sleep -Milliseconds 500
if (Test-Path -LiteralPath $etl) {
    & $tracerpt $etl -of XML -o $xml -y 2>$null | Out-Null
}
Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $xml) {
    [IO.File]::WriteAllText($done, 'ok', (New-Object System.Text.UTF8Encoding $false))
} else {
    [IO.File]::WriteAllText($done, 'error tracerpt produced no XML', (New-Object System.Text.UTF8Encoding $false))
}
$cleanupDeadline = (Get-Date).AddSeconds(90)
while (-not (Test-Path -LiteralPath $clean) -and (Get-Date) -lt $cleanupDeadline) { Start-Sleep -Milliseconds 250 }
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
exit 0
'@
    $helper = $helper.Replace('__SESSION__', "$etwSessionPrefix$($script:etwToken)")
    $helper = $helper.Replace('__DIR__', (Quote-Literal $dir))
    $helper = $helper.Replace('__ETL__', (Quote-Literal (Join-Path $dir 'etw.etl')))
    $helper = $helper.Replace('__XML__', (Quote-Literal $script:etwXmlFile))
    $helper = $helper.Replace('__PROVIDERS__', (Quote-Literal (Join-Path $dir 'providers.txt')))
    $helper = $helper.Replace('__READY__', (Quote-Literal $script:etwReadyFile))
    $helper = $helper.Replace('__DONE__', (Quote-Literal $script:etwDoneFile))
    $helper = $helper.Replace('__STOP__', (Quote-Literal $script:etwStopFile))
    $helper = $helper.Replace('__CLEAN__', (Quote-Literal $script:etwCleanFile))
    $helper = $helper.Replace('__LOGMA__', (Quote-Literal (Join-Path $system32 'logman.exe')))
    $helper = $helper.Replace('__TRACERPT__', (Quote-Literal (Join-Path $system32 'tracerpt.exe')))
    $helper = $helper.Replace('__TIMEOUT__', [string]($Seconds + 120))
    $encodedHelper = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($helper))

    $bootstrap = @'
$ErrorActionPreference = 'Stop'
try {
    Start-Process -FilePath '__POWERSHELL__' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-EncodedCommand','__HELPER__') -Verb RunAs -WindowStyle Hidden | Out-Null
    exit 0
} catch {
    try { [IO.File]::WriteAllText('__DECLINE__', $_.Exception.Message, (New-Object System.Text.UTF8Encoding $false)) } catch { }
    exit 1
}
'@
    $bootstrap = $bootstrap.Replace('__HELPER__', $encodedHelper)
    $bootstrap = $bootstrap.Replace('__POWERSHELL__', (Quote-Literal $powershell))
    $bootstrap = $bootstrap.Replace('__DECLINE__', (Quote-Literal $script:etwDeclineFile))
    $encodedBootstrap = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($bootstrap))

    try {
        $script:etwBootstrap = Start-Process -FilePath $powershell -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-EncodedCommand',$encodedBootstrap) -WindowStyle Hidden -PassThru
    } catch {
        $state.etw_error = "could not ask for administrator approval: $($_.Exception.Message)"
        return $false
    }

    # The prompt blocks the desktop until it is answered. Wait for the session,
    # then dismiss an unanswered prompt instead of leaving it up all run. 30 s
    # covers a person reading the prompt without holding the desktop forever.
    $waitUntil = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $waitUntil) {
        $ready = Read-Text $script:etwReadyFile
        if ($ready) {
            $ready = $ready.Trim()
            if ($ready.StartsWith('ok')) { return $true }
            $state.etw_error = ($ready -replace '^error\s*', '')
            return $false
        }
        if ($null -ne $script:etwBootstrap -and $script:etwBootstrap.HasExited -and $script:etwBootstrap.ExitCode -ne 0) { break }
        Start-Sleep -Milliseconds 250
    }

    if ($null -ne $script:etwBootstrap -and -not $script:etwBootstrap.HasExited) {
        try { $script:etwBootstrap.Kill() } catch { }
    }
    $decline = Read-Text $script:etwDeclineFile
    if ($decline) {
        $state.etw_error = "the administrator prompt was declined: $($decline.Trim())"
    } else {
        $state.etw_error = 'ETW did not report a running session; this run used polling only'
    }
    return $false
}

function Convert-EtwPath([string]$path) {
    if ($path -match '^\\Device\\HarddiskVolume\d+(.*)$') { return "C:$($matches[1])" }
    return $path
}

# Image loads are frequent; only a library loaded from a user-writable folder is
# evidence, and the filter keeps system DLLs out before the event budget fills.
# Sandboxie paths carry the real profile under the box root, so the markers still
# match.
function Test-UserWritableImage([string]$path) {
    if ([string]::IsNullOrEmpty($path)) { return $false }
    foreach ($marker in @('\Users\', '\AppData\', '\ProgramData\', '\Windows\Temp\')) {
        if ($path.IndexOf($marker, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

# Sandboxie virtualizes the registry into a per-box hive, and the trace names
# that hive: map it back to the key the sample used. The user and box segments
# come from the real box root, which is authoritative. A full \REGISTRY path
# from a machine without the box is translated the same way.
$boxLeaf = Split-Path $BoxRoot -Leaf
$boxUser = Split-Path (Split-Path $BoxRoot -Parent) -Leaf
$registryBoxUser = "\REGISTRY\USER\Sandbox_${boxUser}_${boxLeaf}\user\current"
$registryBoxMachine = "\REGISTRY\MACHINE\Sandbox_${boxUser}_${boxLeaf}"
function Convert-RegistryPath([string]$path) {
    if ([string]::IsNullOrEmpty($path)) { return $path }
    if ($path.StartsWith($registryBoxUser, [StringComparison]::OrdinalIgnoreCase)) {
        $rest = $path.Substring($registryBoxUser.Length).TrimStart('\')
        if ([string]::IsNullOrEmpty($rest)) { return 'HKCU' }
        return "HKCU\$rest"
    }
    if ($path.StartsWith($registryBoxMachine, [StringComparison]::OrdinalIgnoreCase)) {
        $rest = $path.Substring($registryBoxMachine.Length).TrimStart('\')
        if ([string]::IsNullOrEmpty($rest)) { return 'HKLM' }
        return "HKLM\$rest"
    }
    if ($path.StartsWith('\REGISTRY\USER\', [StringComparison]::OrdinalIgnoreCase)) {
        $rest = $path.Substring('\REGISTRY\USER\'.Length)
        $slash = $rest.IndexOf('\')
        if ($slash -lt 0) { return 'HKCU' }
        return "HKCU$($rest.Substring($slash))"
    }
    if ($path.StartsWith('\REGISTRY\MACHINE\', [StringComparison]::OrdinalIgnoreCase)) {
        return "HKLM\$($path.Substring('\REGISTRY\MACHINE\'.Length))"
    }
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
    $info = Get-Item -LiteralPath $xmlPath -ErrorAction SilentlyContinue
    if ($null -eq $info) {
        $state.etw_error = 'the ETW trace could not be read'
        return
    }
    if ($info.Length -gt $etwTraceCap) {
        $state.etw_error = "the ETW trace is $([int]($info.Length / 1MB)) MB, too large to read; this run has no ETW events"
        return
    }
    try {
        [xml]$doc = Get-Content -LiteralPath $xmlPath -Raw
    } catch {
        $state.etw_error = "the ETW trace could not be parsed: $($_.Exception.Message)"
        return
    }
    $processParent = @{}
    $processImage = @{}
    $keyPaths = @{}
    $events = @()
    $dnsEvents = @()
    $etwSampleTime = $null
    $rootPid = $samplePid
    if ($null -eq $rootPid -and $extension -notmatch '^\.msi$') { $rootPid = $interpreterPid }

    foreach ($event in $doc.Events.Event) {
        $provider = [string]$event.System.Provider.Name
        $id = [int]$event.System.EventID
        if ($provider -eq 'Microsoft-Windows-Kernel-Process' -and $id -eq 1) {
            $data = Get-EtwData $event
            if ($data.ProcessID) {
                $processPid = [int]$data.ProcessID.Trim()
                $processParent[$processPid] = [int]$data.ParentProcessID.Trim()
                $processImage[$processPid] = Convert-EtwPath ([string]$data.ImageName)
                if ($null -ne $rootPid -and $processPid -eq [int]$rootPid) {
                    try {
                        $etwSampleTime = ([DateTimeOffset]::Parse([string]$event.System.TimeCreated.SystemTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)).UtcDateTime
                    } catch { }
                }
            }
        }
    }

    # An executable that ends before the 250 ms poll still has its own start in
    # the trace; without this the tree would be empty and its events dropped.
    if ($null -eq $rootPid -and $expectsImage) {
        foreach ($entry in $processImage.GetEnumerator()) {
            if ($entry.Value -eq $Sample) { $rootPid = [int]$entry.Key; break }
        }
    }

    $reference = if ($null -ne $etwSampleTime) { $etwSampleTime } else { $sampleStarted.ToUniversalTime() }
    $tree = @{}
    if ($null -ne $rootPid) { $tree[[int]$rootPid] = $true }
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
        if ($provider -notin @('Microsoft-Windows-Kernel-Process', 'Microsoft-Windows-Kernel-File', 'Microsoft-Windows-Kernel-Registry', 'Microsoft-Windows-DNS-Client')) { continue }
        $timeText = [string]$event.System.TimeCreated.SystemTime
        try {
            $dto = [DateTimeOffset]::Parse($timeText, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
            $time = $dto.UtcDateTime
        } catch { continue }
        $at = [int](($time - $reference).TotalMilliseconds)
        if ($at -lt -50) { continue }
        $eventPid = $null
        if ($event.System.Execution.ProcessID) { $eventPid = [int]$event.System.Execution.ProcessID }
        # The host records every process, so drop foreign events before reading
        # their payload: only the sample tree is evidence here.
        if ($provider -ne 'Microsoft-Windows-Kernel-Process' -and ($null -eq $eventPid -or -not $tree.ContainsKey($eventPid))) { continue }
        $data = Get-EtwData $event
        $kind = $null
        $detail = $null

        if ($provider -eq 'Microsoft-Windows-Kernel-Process') {
            if ($data.ProcessID) { $eventPid = [int]$data.ProcessID.Trim() }
            if ($id -eq 1) { $kind = 'process-start'; $detail = Convert-EtwPath ([string]$data.ImageName) }
            elseif ($id -eq 2) { $kind = 'process-stop'; $detail = "exit code $($data.ExitCode.Trim())" }
            elseif ($id -eq 5) {
                $image = Convert-EtwPath ([string]$data.ImageName)
                if (-not ($image -like "$Out*" -or $image -like "$CopyTo*") -and (Test-UserWritableImage $image)) {
                    $kind = 'image-load'
                    $detail = $image
                }
            }
        } elseif ($provider -eq 'Microsoft-Windows-Kernel-File') {
            $path = [string]$data.FileName
            if ([string]::IsNullOrEmpty($path)) { $path = [string]$data.FilePath }
            if ([string]::IsNullOrEmpty($path)) { continue }
            $path = Convert-EtwPath $path
            if ($path -like "$Out*" -or $path -like "$CopyTo*" -or $path -like '\Device\vmsmb\*') { continue }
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
                        if (-not [string]::IsNullOrEmpty($data.RelativeName) -and -not ([string]$data.RelativeName).StartsWith('\') -and -not ([string]$data.RelativeName).Contains('\')) {
                            $path = "$path\$($data.RelativeName)"
                        }
                    } elseif (-not ([string]$path).Contains('\') -and $data.BaseObject -and $keyPaths.ContainsKey([string]$data.BaseObject)) {
                        $path = "$($keyPaths[[string]$data.BaseObject])\$($data.RelativeName)"
                    }
                    $path = Convert-RegistryPath $path
                    $keyPaths[[string]$data.KeyObject] = $path
                    # A create is evidence; a failed open (KeyObject 0x0) is not.
                    if (-not $event.System.Opcode -or [int]$event.System.Opcode -eq 32) {
                        $kind = 'registry-create'
                        $detail = $path
                    }
                }
            } elseif ($id -eq 5) {
                $key = $keyPaths[[string]$data.KeyObject]
                if ($key) {
                    $kind = 'registry-set'; $detail = "$key\$($data.ValueName)"
                } elseif ($data.ValueName) {
                    # The key was already open before the trace captured its
                    # handle. The value name alone still names AppInit.
                    $kind = 'registry-set-unmapped'; $detail = [string]$data.ValueName
                }
            } elseif ($id -eq 3) {
                $key = $keyPaths[[string]$data.KeyObject]
                if ($key) { $kind = 'registry-delete'; $detail = $key }
            }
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

        if ($null -eq $kind -or $null -eq $eventPid -or -not $tree.ContainsKey($eventPid)) { continue }
        if ($null -eq $detail -or [string]::IsNullOrEmpty($detail)) { continue }
        if ($kind -like 'registry-*' -and ($detail.StartsWith('\') -or $detail.Contains('\Device\') -or $detail.Contains('\\'))) { continue }
        $entry = [ordered]@{ at_ms = $at; kind = $kind; pid = $eventPid; detail = $detail }
        # DNS has its own budget: a query flood must not displace process, file
        # and registry events from the main list. The bound is applied while
        # collecting, so a flood cannot build the full list first.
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
    if ($null -eq $script:etwToken) { return }
    if ($null -ne $script:etwBootstrap -and -not $script:etwBootstrap.HasExited) {
        try { $script:etwBootstrap.Kill() } catch { }
    }
    # Approval can land just after the wait above; it still covers the run only
    # if the session started before the sample window closed.
    if (-not $script:etwActive) {
        $ready = Read-Text $script:etwReadyFile
        if ($ready -and $ready.Trim().StartsWith('ok')) {
            try {
                $readyAt = [DateTimeOffset]::Parse($ready.Trim().Substring(3).Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).UtcDateTime
                if ($null -ne $script:etwRunEnded -and $readyAt -lt $script:etwRunEnded.ToUniversalTime()) {
                    $script:etwActive = $true
                } else {
                    $state.etw_error = 'administrator approval arrived after the sample run; ETW has no events for it'
                }
            } catch { }
        }
    }
    Write-Marker $script:etwStopFile 'stop'
    if ($script:etwActive) {
        $done = $null
        $waitUntil = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $waitUntil) {
            $done = Read-Text $script:etwDoneFile
            if ($done) { break }
            Start-Sleep -Milliseconds 250
        }
        if ($null -eq $done) {
            $state.etw_error = 'the elevated ETW session did not finish in time; this run has no ETW events'
        } elseif ($done.Trim().StartsWith('ok')) {
            Parse-EtwTrace $script:etwXmlFile
        } else {
            $state.etw_error = ($done.Trim() -replace '^error\s*', '')
        }
    }
    # The helper deletes its own admin-only folder once it sees this.
    Write-Marker $script:etwCleanFile 'clean'
}

$trackedProcess = $null
$trackedHandle = $null
$trackedForPid = $null

# Capture the process object while it is alive; verify its creation time against
# the CIM row so a recycled PID cannot supply someone else's exit code.
function Get-PriorityPid {
    if ($null -ne $samplePid) { return $samplePid }
    if ($extension -notmatch '^\.msi$') { return $interpreterPid }
    return $null
}

function Track-Process([int]$id, $created) {
    if ($null -eq $id) { return }
    if ($id -ne (Get-PriorityPid)) { return }
    if ($id -eq $script:trackedForPid) { return }
    if ($null -ne $script:trackedProcess) { $script:trackedProcess.Dispose() }
    $script:trackedProcess = $null
    $script:trackedHandle = $null
    $script:trackedForPid = $id
    $candidate = $null
    try {
        $candidate = [System.Diagnostics.Process]::GetProcessById($id)
        if ($null -ne $created -and $created -is [datetime] -and [Math]::Abs(($candidate.StartTime - $created).TotalSeconds) -gt 2) {
            $candidate.Dispose()
            $script:trackedForPid = $null
            return
        }
        $script:trackedProcess = $candidate
        $script:trackedHandle = $candidate.Handle
    } catch {
        if ($null -ne $candidate) { $candidate.Dispose() }
        $script:trackedForPid = $null
    }
}

$samplePid = $null
$sampleCreated = $null
$extension = [IO.Path]::GetExtension($Sample).ToLowerInvariant()
$launcher = $null
$launcherArgs = @()
switch -Regex ($extension) {
    '^\.(exe|com|scr|pif|bat|cmd)$' {
        $launcher = Join-Path $system32 'cmd.exe'
        $launcherArgs = @('/c', "`"`"$Sample`"`"")
    }
    '^\.cpl$' {
        # A .cpl is a DLL; the Control Panel host runs the applet.
        $launcher = Join-Path $system32 'control.exe'
        $launcherArgs = @("`"$Sample`"")
    }
    '^\.ps1$' {
        $launcher = $powershell
        $launcherArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$Sample`"")
    }
    '^\.(vbs|vbe|js|jse|wsf)$' {
        $launcher = Join-Path $system32 'wscript.exe'
        $launcherArgs = @("`"$Sample`"")
    }
    '^\.hta$' {
        # HTA documents need the HTML Application host, not WScript.
        $launcher = Join-Path $system32 'mshta.exe'
        $launcherArgs = @("`"$Sample`"")
    }
    '^\.msi$' {
        $launcher = Join-Path $system32 'msiexec.exe'
        $launcherArgs = @('/i', "`"$Sample`"")
    }
    default { $state.unsupported = $extension }
}

# Start.exe hands a program to ShellExecuteEx, which can leave an unsigned
# executable held by SmartScreen without ever running it. A signed interpreter
# is started instead, and it creates the sample with CreateProcess inside the
# box: the child inherits the sandbox, and the shell is never involved.
$etwActive = Start-EtwTrace

# Copy the box hive before the sample so the host can diff it. The host parses
# the copy read-only; it never mounts a sample-written hive.
$hiveSource = Join-Path $BoxRoot 'RegHive'
$hiveWorkspace = Split-Path -Parent $CopyTo
function Copy-RegHive([string]$Destination) {
    try {
        if (-not (Test-Path -LiteralPath $hiveSource)) { return }
        $info = Get-Item -LiteralPath $hiveSource -ErrorAction Stop
        if ($info.Length -gt 16MB) {
            $state.collection_errors += 'registry hive: larger than 16 MB'
            return
        }
        Copy-Item -LiteralPath $hiveSource -Destination $Destination -Force -ErrorAction Stop
    } catch {
        $state.collection_errors += "registry hive: $($_.Exception.Message)"
    }
}
Copy-RegHive (Join-Path $hiveWorkspace 'reg-before.hive')
$sampleStarted = Get-Date
$seen = @{}

$launcherPid = $null
if ($null -ne $launcher) {
    try {
        $startArgs = @("/box:$Box", '/silent', $launcher) + $launcherArgs
        $launcherProcess = Start-Process -FilePath $StartExe -ArgumentList $startArgs -PassThru
        if ($null -ne $launcherProcess) { $launcherPid = [int]$launcherProcess.Id }
    } catch {
        $state.error = $_.Exception.Message
    }
}

# Start.exe carries the sample path in its own command line and exits about a
# second after launching, so it is never evidence that the sample ran and never
# the process whose lifetime is reported. An executable is found by its image; a
# script by the interpreter it was handed to.
$launchDeadline = (Get-Date).AddSeconds(10)
$expectsImage = $extension -match '^\.(exe|com|scr|pif)$'
$interpreterPid = $null
$interpreterCreated = $null
while ((Get-Date) -lt $launchDeadline) {
    if ((-not $expectsImage -and $null -ne $interpreterPid) -or ($expectsImage -and $null -ne $samplePid)) {
        break
    }

    foreach ($process in Get-CimInstance Win32_Process) {
        if ($harnessPids.ContainsKey([int]$process.ProcessId)) { continue }
        if ($process.ProcessId -eq $launcherPid -or (Test-StartExe $process)) { continue }
        if ($process.ExecutablePath -eq $Sample) {
            $samplePid = [int]$process.ProcessId
            $sampleCreated = $process.CreationDate
            $state.executed = $true
            Add-Process $process -Force
            Track-Process ([int]$process.ProcessId) $process.CreationDate
        } elseif ($process.CommandLine -and $process.CommandLine.Contains($Sample)) {
            if ($null -eq $interpreterPid) {
                $interpreterPid = [int]$process.ProcessId
                $interpreterCreated = $process.CreationDate
            }
            $state.executed = $true
            Add-Process $process -Force
            Track-Process ([int]$process.ProcessId) $process.CreationDate
        }
    }

    if ((-not $expectsImage -and $null -eq $interpreterPid) -or ($expectsImage -and $null -eq $samplePid)) {
        Start-Sleep -Milliseconds 200
    }
}

$seenConnections = @{}
$seenUdp = @{}
$tcpErrorReported = $false
$udpErrorReported = $false
$deadline = (Get-Date).AddSeconds($Seconds)
$lastSave = Get-Date
# The sample may restore its window while it initializes, so keep minimizing it
# during startup; stop after that so a later manual restore sticks.
$minimizeUntil = (Get-Date).AddSeconds(20)
$nextMinimize = Get-Date

function Minimize-SampleWindow {
    $root = if ($null -ne $samplePid) { $samplePid } elseif ($null -ne $interpreterPid) { $interpreterPid } else { return $false }
    try {
        $process = Get-Process -Id $root -ErrorAction Stop
        if ($process.MainWindowHandle -eq 0) { return $false }
        if (-not ('VcdWindow' -as [type])) {
            Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class VcdWindow {
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
}
'@
        }
        $handle = $process.MainWindowHandle
        if ([VcdWindow]::IsIconic($handle)) { return $true }
        [VcdWindow]::ShowWindow($handle, 6) | Out-Null
        return [VcdWindow]::IsIconic($handle)
    } catch { return $false }
}

function Save-State([bool]$final) {
    $state.finished = $final
    $state.finished_at = (Get-Date).ToString('o')
    try {
        $tmp = "$Out.tmp"
        $json = $state | ConvertTo-Json -Depth 8
        [IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding $false))
        Move-Item -Force -LiteralPath $tmp -Destination $Out -ErrorAction Stop
    } catch {
        Remove-Item -Force -LiteralPath "$Out.tmp" -ErrorAction SilentlyContinue
    }
}

$memoryTotalCap = 128MB
$memoryPerProcessCap = 64MB
$memoryDir = Join-Path (Split-Path -Parent $Out) 'memory'
function Save-MemoryDumps {
    if (-not $Memory) { return }
    New-Item -ItemType Directory -Force -Path $memoryDir | Out-Null
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VcdWatcherDump {
    [DllImport("Dbghelp.dll", SetLastError=true)]
    public static extern bool MiniDumpWriteDump(IntPtr hProcess, uint processId, IntPtr hFile, uint dumpType, IntPtr exceptionParam, IntPtr userStreamParam, IntPtr callbackParam);
}
'@
    $roots = @{}
    foreach ($process in $state.processes) {
        if (($process.path -eq $Sample) -or ($process.command -and ([string]$process.command).Contains($Sample))) {
            $roots[[int]$process.pid] = $true
        }
    }
    if ($roots.Count -eq 0) {
        if ($null -ne $samplePid) { $roots[[int]$samplePid] = $true }
        elseif ($null -ne $interpreterPid) { $roots[[int]$interpreterPid] = $true }
    }
    $tree = @{}
    foreach ($rootPid in $roots.Keys) { $tree[[int]$rootPid] = $true }
    if ($tree.Count -gt 0) {
        $parents = @{}
        foreach ($process in $state.processes) { $parents[[int]$process.pid] = [int]$process.parent }
        $changed = $true
        while ($changed) {
            $changed = $false
            foreach ($entry in $parents.GetEnumerator()) {
                if ($tree.ContainsKey([int]$entry.Value) -and -not $tree.ContainsKey([int]$entry.Key)) {
                    $tree[[int]$entry.Key] = $true
                    $changed = $true
                }
            }
        }
    }
    $total = [int64]0
    foreach ($pidValue in $tree.Keys) {
        if ($total -ge $memoryTotalCap) {
            $state.collection_errors += 'memory: the total cap was reached'
            break
        }
        $process = $null
        try {
            $process = Get-Process -Id $pidValue -ErrorAction Stop
            if ($process.PrivateMemorySize64 -gt $memoryPerProcessCap) {
                $state.collection_errors += "memory: pid $pidValue skipped, over the per-process cap"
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
                $ok = [VcdWatcherDump]::MiniDumpWriteDump($process.Handle, [uint32]$pidValue, $stream.SafeFileHandle.DangerousGetHandle(), 2, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)
            } finally {
                if ($null -ne $stream) { $stream.Close() }
            }
            if (-not $ok) {
                Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
                $state.collection_errors += "memory: pid $pidValue dump failed"
                continue
            }
            $size = [int64]0
            if (Test-Path -LiteralPath $path) { $size = (Get-Item -LiteralPath $path).Length }
            if ($size -le 0 -or $size -gt $memoryPerProcessCap -or ($total + $size) -gt $memoryTotalCap) {
                Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
                $state.collection_errors += "memory: pid $pidValue exceeded the per-process or total cap"
                if (($total + $size) -gt $memoryTotalCap) { break }
                continue
            }
            $total += $size
            $state.memory += [ordered]@{ pid = [int]$pidValue; name = $name; file = $file; size = $size }
        } catch {
            $state.collection_errors += "memory: pid $pidValue could not be dumped: $($_.Exception.Message)"
        } finally {
            if ($null -ne $process) { $process.Dispose() }
        }
    }
}

while ((Get-Date) -lt $deadline) {
    # `.msi` runs through msiexec, which returns before the install finishes, so
    # its exit says nothing about the sample and is not reported.
    $trackedPid = $samplePid
    if ($null -eq $trackedPid -and $extension -notmatch '^\.msi$') { $trackedPid = $interpreterPid }
    if ($null -ne $trackedPid -and $trackedForPid -ne $trackedPid) {
        $trackedCreated = if ($trackedPid -eq $samplePid) { $sampleCreated } else { $interpreterCreated }
        Track-Process $trackedPid $trackedCreated
    }
    if ($null -ne $trackedPid -and $null -eq $state.sample_exit_ms) {
        $exited = if ($null -ne $trackedProcess) {
            $trackedProcess.HasExited
        } else {
            $null -eq (Get-Process -Id $trackedPid -ErrorAction SilentlyContinue)
        }
        if ($exited) {
            $state.sample_exit_ms = [int]((Get-Date) - $sampleStarted).TotalMilliseconds
            $state.sample_pid = $trackedPid
            if ($null -ne $trackedHandle -and $trackedForPid -eq $trackedPid) {
                try {
                    [uint32]$exitCode = 0
                    if ([VcdProcessExit]::GetExitCodeProcess($trackedHandle, [ref]$exitCode)) {
                        $state.sample_exit_code = [int64]$exitCode
                    }
                } catch { }
            }
        }
    }

    foreach ($process in Get-CimInstance Win32_Process) {
        $processId = [int]$process.ProcessId
        $force = $seen.ContainsKey([int]$process.ParentProcessId)
        Add-Process $process -Force:$force
        # The watcher's own ancestors (the CLI and the shell) carry the sample
        # path in their command lines; the harness set excludes them.
        if ($harnessPids.ContainsKey([int]$process.ProcessId)) { continue }

        # A sample that starts after the launch window still counts.
        if ($process.ProcessId -eq $launcherPid -or (Test-StartExe $process)) { continue }
        if ($process.ExecutablePath -eq $Sample) {
            if ($null -eq $samplePid) {
                $samplePid = $processId
                $sampleCreated = $process.CreationDate
            }
            $state.executed = $true
            Add-Process $process -Force
            Track-Process $processId $process.CreationDate
        } elseif ($process.CommandLine -and $process.CommandLine.Contains($Sample)) {
            if ($null -eq $interpreterPid) {
                $interpreterPid = $processId
                $interpreterCreated = $process.CreationDate
            }
            $state.executed = $true
            Add-Process $process -Force
            Track-Process $processId $process.CreationDate
        }
    }

    $now = Get-Date
    if ($now -lt $minimizeUntil -and $now -ge $nextMinimize) {
        Minimize-SampleWindow | Out-Null
        $nextMinimize = $now.AddMilliseconds(1200)
    }

    try {
        $tcpConnections = Get-NetTCPConnection -ErrorAction Stop
    } catch {
        if (-not $tcpErrorReported) {
            $state.collection_errors += "TCP connections: $($_.Exception.Message)"
            $tcpErrorReported = $true
        }
        $tcpConnections = @()
    }
    foreach ($connection in $tcpConnections | Where-Object { $_.State -in 'Established', 'SynSent' }) {
        $key = "$($connection.RemoteAddress):$($connection.RemotePort)-$($connection.OwningProcess)"
        if (-not $seenConnections.ContainsKey($key)) {
            $seenConnections[$key] = $true
            $state.connections += [ordered]@{
                remote        = "$($connection.RemoteAddress):$($connection.RemotePort)"
                pid           = [int]$connection.OwningProcess
                state         = "$($connection.State)"
                first_seen_ms = [int]((Get-Date) - $sampleStarted).TotalMilliseconds
            }
        }
    }

    try {
        $udpEndpoints = Get-NetUDPEndpoint -ErrorAction Stop
    } catch {
        if (-not $udpErrorReported) {
            $state.collection_errors += "UDP endpoints: $($_.Exception.Message)"
            $udpErrorReported = $true
        }
        $udpEndpoints = @()
    }
    foreach ($endpoint in $udpEndpoints) {
        $owner = [int]$endpoint.OwningProcess
        if (-not ($state.processes | Where-Object { $_.pid -eq $owner } | Select-Object -First 1)) { continue }
        $key = "$($endpoint.LocalAddress):$($endpoint.LocalPort)-$owner"
        if ($seenUdp.ContainsKey($key)) { continue }
        $seenUdp[$key] = $true
        if ($state.udp.Count -lt 50) {
            $state.udp += [ordered]@{
                local         = "$($endpoint.LocalAddress):$($endpoint.LocalPort)"
                pid           = $owner
                first_seen_ms = [int]((Get-Date) - $sampleStarted).TotalMilliseconds
            }
        }
    }

    if (((Get-Date) - $lastSave).TotalSeconds -ge 2) {
        Save-State $false
        $lastSave = Get-Date
    }

    Start-Sleep -Milliseconds 250
}

$etwRunEnded = Get-Date



if ($null -ne $trackedProcess) {
    $trackedProcess.Dispose()
    $trackedProcess = $null
}

# Decided once, at the end, so a late start is not reported as a failure.
if (-not $state.executed -and -not $state.unsupported -and -not $state.error) {
    $state.error = 'the sample did not start inside the box'
}
if ($null -ne $samplePid) {
    $state.sample_pid = $samplePid
} elseif ($null -ne $interpreterPid -and $extension -notmatch '^\.msi$') {
    $state.sample_pid = $interpreterPid
}

Save-MemoryDumps

& $StartExe "/box:$Box" /terminate | Out-Null
Start-Sleep -Seconds 2
Copy-RegHive (Join-Path $hiveWorkspace 'reg-after.hive')

# The sample is gone: stop the session now so the conversion sees a closed box.
Stop-EtwTrace

# Tie the report to the sample: keep its process and descendants, drop the rest.
# Literal comparisons: `-like` reads `[1]` as a character class and would drop a
# sample named `a[1].bat` together with everything it did.
$inScope = @{}
foreach ($process in $state.processes) {
    if ($process.path -eq $Sample) { $inScope[[int]$process.pid] = $true }
}
if ($inScope.Count -eq 0) {
    foreach ($process in $state.processes) {
        if ($process.pid -ne $launcherPid -and -not $harnessPids.ContainsKey([int]$process.pid) -and -not ($process.path -eq $StartExe -or ([string]::IsNullOrEmpty($process.path) -and $process.name -eq 'Start.exe')) -and $process.command -and $process.command.Contains($Sample)) {
            $inScope[[int]$process.pid] = $true
            break
        }
    }
}

$changed = $true
while ($changed) {
    $changed = $false
    foreach ($process in $state.processes) {
        $processId = [int]$process.pid
        if ($inScope.ContainsKey($processId)) { continue }
        if ($inScope.ContainsKey([int]$process.parent)) {
            $inScope[$processId] = $true
            $changed = $true
        }
    }
}

$state.processes = @($state.processes | Where-Object { $inScope.ContainsKey([int]$_.pid) -and $_.pid -ne $launcherPid -and -not $harnessPids.ContainsKey([int]$_.pid) -and $_.path -ne $StartExe -and -not ([string]::IsNullOrEmpty($_.path) -and $_.name -eq 'Start.exe') })
$state.connections = @($state.connections | Where-Object { $inScope.ContainsKey([int]$_.pid) })
$state.udp = @($state.udp | Where-Object { $inScope.ContainsKey([int]$_.pid) })

$afterFiles = @{}
if (Test-Path $BoxRoot) {
    Get-BoxFile $BoxRoot | ForEach-Object {
        if ($_.Reparse) { $afterFiles[$_.FullName] = "reparse|$($_.Target)" }
        else { $afterFiles[$_.FullName] = "$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }
    }
}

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
    # The box's own root files are Sandboxie bookkeeping, not sample evidence:
    # the hive, its transaction logs, and the shell's desktop.ini. A sample can
    # only write under the box's drive/user subtrees, so this match stays
    # shallow on purpose.
    $name = [IO.Path]::GetFileName($path)
    $atRoot = [IO.Path]::GetDirectoryName($path) -eq $BoxRoot
    if ($atRoot -and ($name -like 'RegHive*' -or $name -eq 'desktop.ini' -or $name -eq 'DONT-USE.TXT')) { continue }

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
            $hash = Get-Sha256 $path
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
            $destination = Join-Path $CopyTo ('{0:D2}_{1}' -f $copied, $info.Name)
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

$state.dns = @(Get-DnsClientCache | Select-Object -ExpandProperty Entry -Unique | Select-Object -First 50)
Save-State $true
