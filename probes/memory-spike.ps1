# Memory spike for phase 3. Run it as the detonation sample:
#
#   vcd detonate probes\memory-spike.ps1 --backend windows --duration 20
#
# It starts a small process, dumps it with MiniDumpWithFullMemory, and writes
# the dump and a one-line log to %TEMP%. The generic dropped-file collection
# caps at 5 MB, so the full dump is measured through the log, not copied out.
# Productizing the dump needs the dedicated memory path and its own cap.

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class VcdDump {
    [DllImport("Dbghelp.dll", SetLastError=true)]
    public static extern bool MiniDumpWriteDump(IntPtr hProcess, uint processId, IntPtr hFile, uint dumpType, IntPtr exceptionParam, IntPtr userStreamParam, IntPtr callbackParam);
}
"@

$log = Join-Path $env:TEMP 'vcd-mem-spike.log'
$dump = Join-Path $env:TEMP 'vcd-spike.dmp'
$p = Start-Process -FilePath "$env:WINDIR\System32\ping.exe" -ArgumentList '-n', '30', '127.0.0.1' -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 500

$watch = [Diagnostics.Stopwatch]::StartNew()
$stream = $null
$ok = $false
$win32 = 0
try {
    $stream = [IO.File]::Create($dump)
    # 2 = MiniDumpWithFullMemory. 0 (Normal) omits heap memory and is too small
    # to scan for fileless payloads.
    $ok = [VcdDump]::MiniDumpWriteDump($p.Handle, [uint32]$p.Id, $stream.SafeFileHandle.DangerousGetHandle(), 2, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)
    $win32 = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
} finally {
    if ($null -ne $stream) { $stream.Close() }
}
$watch.Stop()
$size = if (Test-Path -LiteralPath $dump) { (Get-Item -LiteralPath $dump).Length } else { 0 }
# GetLastWin32Error is only meaningful after a failure; a stale value confuses
# the log on success.
$win32Text = if ($ok) { 'n/a' } else { [string]$win32 }
"ok=$ok pid=$($p.Id) size=$size ms=$($watch.ElapsedMilliseconds) win32=$win32Text" | Set-Content -LiteralPath $log
# A failed dump leaves a zero-byte file that the collection would copy and scan.
if (-not $ok -and (Test-Path -LiteralPath $dump)) { Remove-Item -LiteralPath $dump -Force }
if (-not $p.HasExited) { $p.Kill() }
