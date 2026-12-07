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
| T1218.011 | `rundll32.exe` loading the copied DLL from `%TEMP%` |
| T1129 | image load of that DLL from the user-writable folder |
| T1059.001 | encoded PowerShell command line |

Not every family appears in every backend: Sandboxie does not attribute
host-level services, scheduled tasks or WMI subscriptions, and the network is off
by default, so a download command line is still evidence but no file arrives.
Windows Sandbox can attribute the service and task snapshots; a dropped driver
does not load inside either disposable guest, so the finding is the drop, not a
running kernel module.

`benign-probe.cmd` is the negative probe: it creates a text file, runs
`whoami`, lists a directory and calls plain PowerShell. A report with any
finding from it is a false positive to fix.
