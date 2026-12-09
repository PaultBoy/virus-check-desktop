# Behavior probes

Harmless synthetic samples used to verify the behavior layer without real
malware. Each probe runs inside the disposable sandbox and only writes probe
files, registry keys and command lines.

```powershell
vcd detonate probes\behavior-probe.cmd --backend sandboxie --json
vcd detonate probes\benign-probe.cmd --backend sandboxie --json
```

`behavior-probe.cmd` is the positive probe. Expected technique families:

| Technique | Evidence the probe leaves |
| --- | --- |
| T1547.001 | Run key under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| T1543.003 | `sc.exe create` command line and the service key the box hive received |
| T1105 | dropped `probe.cmd`, `downloaded.exe` and the `.tmp` under `System32` |
| T1014 | dropped `vcd-probe.sys` |
| T1059.001 | encoded PowerShell command line |
| T1059.005 | `wscript.exe` running a script from `%TEMP%` |
| T1555.003 | `Copy-Item` of a Chrome `Login Data` store |
| T1555.004 | `vaultcmd /listcreds` (short-lived) |
| T1003.002 | `esentutl /y` of the config SAM (short-lived) |
| T1033 | `whoami /all` (short-lived) |
| T1087 | `net user` (short-lived) |
| T1482 | `nltest /domain_trusts` (short-lived) |
| T1049 | `netstat -ano` (short-lived) |
| T1082 | `systeminfo` at the end of the probe |
| T1021.001, T1021.002, T1021.006, T1570 | unit tests only: Sandboxie answers NetUseAdd and remote service calls with the SBIE2205 notice, and `mstsc`/`winrs` open UI or wait on the network |
| T1562.001 | `net stop WinDefend`; the Defender `Exclusions\Paths` key may be blocked |
| T1562.002 | `auditpol /clear` and `wevtutil sl Security /e:false` (short-lived) |
| T1562.004 | `netsh advfirewall set allprofiles state off` (short-lived) |
| T1546.010 | `AppInit_DLLs` under `CurrentVersion\Windows` |
| T1129 | a later process loads the DLL registered as AppInit |
| T1546.007 | a value under `HKLM\SOFTWARE\Microsoft\NetSh` |
| T1036.005 | `whoami.exe` copied as `svchost.exe` and run from `%TEMP%` |

The .NET registration tools (`installutil`, `regasm`, `regsvcs`), the LSA package
values, `msiexec` and `rundll32` have unit tests only. The probe does not
overwrite LSA settings; Sandboxie answers an MSI start with the SBIE2194
notification, so the shared probe does not run it; and a DLL without the
requested export opens a modal RunDLL error, so `rundll32` and the image-load
rule are verified with a real DLL instead. `netsh`, `auditpol`, `wevtutil` and
`net` finish under the 250 ms sampling floor, so the probe may omit those
findings; their rules are unit-tested. The box sets `NotifyMsiInstaller=n` to
silence that notice without enabling the isolation-weakening exemption.

## Memory spike

`memory-spike.ps1` starts a small process, dumps it with
`MiniDumpWithFullMemory`, and writes the dump and a one-line log to `%TEMP%`.
The generic dropped-file collection caps at 5 MB, so the full dump is measured
through the log instead of being copied. Windows Sandbox produced 14,506,715
bytes in 102 ms; `MiniDumpNormal` produced 36,571 bytes, too small to scan for
fileless payloads. In Sandboxie the in-box dump fails with
`ERROR_PARTIAL_COPY` (299); the product dumps from the host watcher before the
box is terminated. Productizing this needs the dedicated memory path in the
matrix, not the generic dropped-file copy.

Not every family appears in every backend: Sandboxie does not attribute
host-level services, scheduled tasks or WMI subscriptions, and the network is off
by default, so a download command line is still evidence but no file arrives.
Windows Sandbox reports driver loads and signature-policy events from the guest
ETW trace; `driver-load-probe.cmd` copies beep.sys to %TEMP% and starts it as a
service. The start can fail on the duplicate driver object; the load attempt is
the evidence. Sandboxie does not attribute driver loads: a boxed driver is a
host driver.

`ads-reparse-probe.cmd` creates a file with a named alternate data stream and a
junction. Both backends record the stream and the reparse target without
following the junction, and report T1564.004.

`hive-probe.cmd` writes a Run value so the Sandboxie box RegHive snapshot has a
persistence key to find without mounting the hive on the host.

`leftover-rules-probe.cmd` runs a minimal MSBuild project, copies `version.dll`
into a user temp folder and loads it through a helper script written to the same
temp folder (a `LoadLibrary` P/Invoke run with `-File`), and attempts SMB/RPC
connections to three TEST-NET hosts. The probe avoids dialogs, crashes and
encoded commands on purpose. The report observes MSBuild proxy execution and the
sideload candidate when image-load ETW is available; failed scans that never
establish a connection are not claimed.

`benign-probe.cmd` is the negative probe: it creates a text file, runs
`whoami`, lists a directory and calls plain PowerShell. A report with any
finding from it is a false positive to fix.
