param(
    [Parameter(Mandatory = $true)][string]$StartExe,
    [Parameter(Mandatory = $true)][string]$Box,
    [Parameter(Mandatory = $true)][string]$Sample,
    [Parameter(Mandatory = $true)][int]$Seconds,
    [Parameter(Mandatory = $true)][string]$Out,
    [Parameter(Mandatory = $true)][string]$BoxRoot,
    [Parameter(Mandatory = $true)][string]$CopyTo
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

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
    dns              = @()
    files_created    = @()
    files_modified   = @()
    file_events      = @()
    copy_errors      = @()
    hash_errors      = @()
    copy_skipped     = 0
    hash_skipped     = 0
    registry_changed = @()
}

$beforePids = @{}
foreach ($process in Get-CimInstance Win32_Process) {
    $beforePids[[int]$process.ProcessId] = $true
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
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($entry.PSIsContainer) {
                $stack.Push($entry.FullName)
            } else {
                $entry
            }
        }
    }
}

$beforeFiles = @{}
if (Test-Path $BoxRoot) {
    Get-BoxFile $BoxRoot | ForEach-Object {
        $beforeFiles[$_.FullName] = "$($_.Length)|$($_.LastWriteTimeUtc.Ticks)"
    }
}

$sampleStarted = Get-Date
$seen = @{}

# One place that records a process, used by both the launch window and the
# observation loop, so a process seen only during launch is not lost.
function Add-Process($process) {
    $processId = [int]$process.ProcessId
    if ($beforePids.ContainsKey($processId)) { return }
    if ($seen.ContainsKey($processId)) { return }
    $seen[$processId] = $true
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
$extension = [IO.Path]::GetExtension($Sample).ToLowerInvariant()
$launcher = $null
$launcherArgs = @()
switch -Regex ($extension) {
    '^\.(exe|com|scr|pif|cpl|bat|cmd)$' {
        $launcher = "$env:WINDIR\System32\cmd.exe"
        $launcherArgs = @('/c', "`"`"$Sample`"`"")
    }
    '^\.ps1$' {
        $launcher = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
        $launcherArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$Sample`"")
    }
    '^\.(vbs|vbe|js|jse|wsf|hta)$' {
        $launcher = "$env:WINDIR\System32\wscript.exe"
        $launcherArgs = @("`"$Sample`"")
    }
    '^\.msi$' {
        $launcher = "$env:WINDIR\System32\msiexec.exe"
        $launcherArgs = @('/i', "`"$Sample`"")
    }
    default { $state.unsupported = $extension }
}

# Start.exe hands a program to ShellExecuteEx, which can leave an unsigned
# executable held by SmartScreen without ever running it. A signed interpreter
# is started instead, and it creates the sample with CreateProcess inside the
# box: the child inherits the sandbox, and the shell is never involved.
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
$expectsImage = $extension -match '^\.(exe|com|scr|pif|cpl)$'
$interpreterPid = $null
while ((Get-Date) -lt $launchDeadline) {
    if ((-not $expectsImage -and $null -ne $interpreterPid) -or ($expectsImage -and $null -ne $samplePid)) {
        break
    }

    foreach ($process in Get-CimInstance Win32_Process) {
        if ($beforePids.ContainsKey([int]$process.ProcessId)) { continue }
        if ($process.ProcessId -eq $launcherPid -or $process.ExecutablePath -eq $StartExe) { continue }
        if ($process.ExecutablePath -eq $Sample) {
            $samplePid = [int]$process.ProcessId
            $state.executed = $true
            Add-Process $process
            Track-Process $processId $process.CreationDate
        } elseif ($process.CommandLine -and $process.CommandLine.Contains($Sample)) {
            if ($null -eq $interpreterPid) { $interpreterPid = [int]$process.ProcessId }
            $state.executed = $true
            Add-Process $process
            Track-Process $processId $process.CreationDate
        }
    }

    if ((-not $expectsImage -and $null -eq $interpreterPid) -or ($expectsImage -and $null -eq $samplePid)) {
        Start-Sleep -Milliseconds 200
    }
}

$seenConnections = @{}
$deadline = (Get-Date).AddSeconds($Seconds)
$lastSave = Get-Date

function Save-State([bool]$final) {
    $state.finished = $final
    $state.finished_at = (Get-Date).ToString('o')
    try {
        [IO.File]::WriteAllText($Out, ($state | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding $false))
    } catch { }
}

while ((Get-Date) -lt $deadline) {
    # `.msi` runs through msiexec, which returns before the install finishes, so
    # its exit says nothing about the sample and is not reported.
    $trackedPid = $samplePid
    if ($null -eq $trackedPid -and $extension -notmatch '^\.msi$') { $trackedPid = $interpreterPid }
    if ($null -ne $trackedPid -and $trackedForPid -ne $trackedPid) {
        Track-Process $trackedPid $null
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
        Add-Process $process

        # A sample that starts after the launch window still counts.
        if ($process.ProcessId -eq $launcherPid -or $process.ExecutablePath -eq $StartExe) { continue }
        if ($process.ExecutablePath -eq $Sample) {
            if ($null -eq $samplePid) { $samplePid = $processId }
            $state.executed = $true
            Track-Process $processId $process.CreationDate
        } elseif ($process.CommandLine -and $process.CommandLine.Contains($Sample)) {
            if ($null -eq $interpreterPid) { $interpreterPid = $processId }
            $state.executed = $true
            Track-Process $processId $process.CreationDate
        }
    }

    foreach ($connection in Get-NetTCPConnection | Where-Object { $_.State -in 'Established', 'SynSent' }) {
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

    if (((Get-Date) - $lastSave).TotalSeconds -ge 2) {
        Save-State $false
        $lastSave = Get-Date
    }

    Start-Sleep -Milliseconds 250
}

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

& $StartExe "/box:$Box" /terminate | Out-Null
Start-Sleep -Seconds 2

# Tie the report to the sample: keep its process and descendants, drop the rest.
# Literal comparisons: `-like` reads `[1]` as a character class and would drop a
# sample named `a[1].bat` together with everything it did.
$inScope = @{}
foreach ($process in $state.processes) {
    if ($process.path -eq $Sample) { $inScope[[int]$process.pid] = $true }
}
if ($inScope.Count -eq 0) {
    foreach ($process in $state.processes) {
        if ($process.pid -ne $launcherPid -and $process.path -ne $StartExe -and $process.command -and $process.command.Contains($Sample)) {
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

$state.processes = @($state.processes | Where-Object { $inScope.ContainsKey([int]$_.pid) -and $_.pid -ne $launcherPid -and $_.path -ne $StartExe })
$state.connections = @($state.connections | Where-Object { $inScope.ContainsKey([int]$_.pid) })

$afterFiles = @{}
if (Test-Path $BoxRoot) {
    Get-BoxFile $BoxRoot | ForEach-Object {
        $afterFiles[$_.FullName] = "$($_.Length)|$($_.LastWriteTimeUtc.Ticks)"
    }
}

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
    if ($path -like '*\RegHive' -or $path -like '*\DONT-USE.TXT') { continue }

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
