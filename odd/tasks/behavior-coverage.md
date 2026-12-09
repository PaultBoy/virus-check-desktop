# Behavior coverage

Phase 0-1 of the behavior expansion: a measured coverage matrix, attribution of
evidence to the sample tree, and the first Windows Sandbox evidence additions.
The behavior layer stays observation-only: a rule fires on direct evidence, and
absence of a finding is not a verdict.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner:
`cargo test --workspace`.

## Specs

S1. A coverage matrix lists every current behavior rule with its tactic,
technique, evidence source, backend support, test and plain-language status, plus
the known gaps. The matrix is the prioritization source for new rules.
S2. Behavior rules that consume ETW events only use events attributed to the
sample process tree. Harness events (watcher, Sandboxie UI/service, `SbieSvc`,
`SbieDrv`) are not reported as sample behavior. Snapshot evidence without a PID
is still reported, but the sandbox's own service/driver keys are excluded.
S3. Every technique the engine emits has a specific plain-language description
in English and Spanish; a test fails when a rule technique falls back to
"observed activity".
S4. The app/docs state what each backend can observe. Sandboxie keeps its
host-kernel and host-level-service limits explicit; Windows Sandbox is the
deeper backend.
S5. A synthetic probe set covers the current rules: one positive and one
negative probe per rule or rule family, usable from the CLI/UI without real
malware.
S6. Phase 1 evidence: Windows Sandbox reports image/driver load, service, task
and WMI activity in enough detail for the rules; every new event is bounded,
attributed and tested. Sandboxie only gains what it can attribute safely.
S7. Phase 2 execution: msiexec, InstallUtil, Regasm/Regsvcs and Windows Script
Host running user-supplied content are described; mshta, regsvr32 and rundll32
get their own specific description instead of the generic proxy one.
S8. Phase 2 persistence and masquerading: AppInit, Netsh helper DLLs and LSA
security packages are described; a core Windows process name running outside the
system directories maps to T1036.005.
S9. Sandboxie silences its MSI notification (SBIE2194) without enabling
`MsiInstallerExemptions`, which weakens the token model.
S10. Phase 3 target: deepen evidence per backend. The app runs on the host and
uses Windows Sandbox as the primary backend; Sandboxie stays a first-class
fallback limited to what it can attribute safely (processes, files, registry,
memory). Kernel and controlled-network depth are Windows Sandbox capabilities;
Sandboxie keeps its network off by default.
S11. Memory capture is opt-in (`--memory` or the UI checkbox): full-memory
dumps of the still-running sample tree, at most 64 MB per process and 128 MB per
run, written to the run workspace and scanned with the local engines. Windows
Sandbox dumps from the guest; Sandboxie dumps from the host watcher before the
box is terminated. The host validates names, sizes and reparse points; a blocked
dump is a collection warning.
S12. Controlled network is opt-in and Windows Sandbox first: a guest-side
firewall jail plus a local DNS sink that answers every name with 127.0.0.1. The
sink must be listening before the outbound block goes up; if it is not, the run
continues without the jail and the report says so. The guest points the
resolver at it through adapter DNS and an NRPT rule, so lookups finish fast and
attempted connections fail immediately, with no host egress. The sink binds to
127.0.0.1 only and listen notifications are turned off, so Windows shows no
firewall allow dialog. The sink zeroes NSCOUNT and ARCOUNT and answers every
name, so EDNS0 answers are well formed and NXDOMAIN-based scoring cannot fire
in a jailed run. A loopback TLS listener on port 443 parses the ClientHello and
records SNI names; each connection is bounded to 5 s so a slow client cannot
stall the listener, and a client that sends no SNI or uses another port is not
captured. Sandboxie blocks direct traffic with its own
`NetworkAccess=*,Block` rule by default (`AllowNetworkAccess=n` alone did not
stop Winsock on 5.74.1 without WFP) and `--net-jail` adds the BlockDNS template;
its shared host resolver still answers names, so there is no sink and no name
containment.

S13. Driver load evidence: inside the Windows Sandbox guest the ETW session adds
Kernel-PnP and CodeIntegrity. Kernel-PnP 213 (end load) names the driver service
and carries the status; the guest resolves its ImagePath while it is alive.
CodeIntegrity kernel-module events add the image path (FileNameBuffer or File
Name); only .sys images are driver events, so user-mode image policy events are
not reported as drivers. A successful load, a failed attempt, or a policy
failure from a user-writable folder is a T1014 finding. Driver events carry no
process and bypass the sample-tree PID filter. Sandboxie does not attribute
driver loads: a boxed driver is a host driver.

S14. ADS and reparse points: both backends walk the file tree without following
reparse points and record a reparse point created or modified with its target.
Created or modified regular files have every named stream recorded as
path|name|size; a named stream other than Zone.Identifier and a created or
modified reparse point are T1564.004 findings. The host never reads or copies
through a reparse point. Directory streams are not enumerated.

S15. Sandboxie box registry: the watcher copies the box RegHive before the
sample when it exists and after the box is terminated; the host parses the copy
read-only with nt-hive and never mounts it. The file is capped at 16 MB and
stays in the run workspace (it can contain sensitive data). Only the
Run/RunOnce and Policies\Explorer\Run keys and the AppInit/Load/Run and
Winlogon values (Shell, Userinit, Taskman, AppSetup) are read from the
`user\current` and `machine\software` wrappers; the Windows 9x RunServices keys
are not read. A before/after diff adds the changed values to registry_changed as
HKCU/HKLM paths, where the behavior rules report them as snapshot findings. A
missing after-hive is not an error; a before-copy failure is reported because
every value then counts as changed. A malformed hive is rejected and a parser
panic is contained, so hostile input cannot crash the detonation.

## Tasks

- T1 Coverage matrix and description test. S1, S3. Done (0.7.13).
- T2 Sample-tree attribution and harness exclusions. S2. Done (0.7.13).
- T3 Synthetic probe set and runner. S5. Done (0.7.13): `probes/behavior-probe.cmd`, `probes/benign-probe.cmd`, `probes/README.md`.
- T4 Windows Sandbox evidence expansion (image/driver/service/task/WMI). S6. Image load done (0.7.13); service/task/WMI keep the unattributed snapshot route.
- T5 Backend capability matrix in docs/UI. S4. Done (0.7.13): README observability table; Sandboxie caveats already in the report.
- T6 Tests, docs, release. S1-S6. Done (0.7.13).
- T7 Execution rules and specific proxy descriptions. S7. Done (0.7.15).
- T8 Persistence and masquerading rules. S8. Done (0.7.15).
- T9 Probe, docs, tests, release. S5, S7-S9. Done (0.7.15).
- T10 Phase 3 matrix and memory spike on both backends. S10-S12. Done: Windows Sandbox full dump 14.5 MB/102 ms (Normal 36 KB, too small to scan); Sandboxie in-box dump blocked by ERROR_PARTIAL_COPY, so the host helper must dump boxed PIDs.
- T11 Productize bounded memory dumps and scanning. S11. Done (0.9.0): Windows Sandbox from the guest, Sandboxie from the host watcher; caps, host validation, local engine scan.
- T11b Sandboxie host dump. S11. Done (0.9.0): the unelevated watcher dumps boxed PIDs before the box is terminated; verified live.
- T12 Guest network jail and DNS sink. S12. Done (0.9.2): the sink binds, the resolver is pointed at it (adapter + NRPT), then outbound is blocked; a live run resolved through the sink and blocked egress in 45 s.
- T12b SNI capture at the sink. S12. Done (0.9.6): a 127.0.0.1:443 listener parses the ClientHello and logs the SNI; a live run captured example.com with no collection errors. Hardened (0.9.7): 5 s per-connection deadline, malformed-record and bind-failure tests.
- T12c Sandboxie default-deny and DNS block. S12. Done (0.9.4): box-scoped `NetworkAccess=*,Block` by default and the BlockDNS template with `--net-jail`; TCP and direct UDP 53 blocked live, `--network` restores access, host resolver remains a caveat.
- T12d Review of T12/T12.3 and sink hardening. S12. Done (0.9.5): readiness gate (no block without a listening sink), EDNS0-clean responses, malformed network_dns counted, DGA caveat, connections wording; a direct harness now covers the real sink failure path.
- T13 Driver load evidence. S13. Done (0.9.8, corrected 0.9.9): Kernel-PnP 213 with status, CodeIntegrity kernel events via FileNameBuffer, `.sys` gate, T1014 load/attempt/policy; the live probe reported the drop and the failed load attempt.
- T14 ADS and reparse points. S14. Done (0.9.10, corrected 0.9.14): both snapshots walk without following reparse points, record streams and reparse targets, and the T1564.004 rule flags non-Zone.Identifier streams (including names with `|`) and created or retargeted reparse points; live runs captured both in Windows Sandbox and Sandboxie.
- T15 Box RegHive read-only. S15. Done (0.9.15, corrected 0.9.16): the watcher copies the box hive and the host parses it with nt-hive without mounting it; the Run probe appears as a snapshot finding; a 16 MB cap and the read-only caveat apply. The 0.9.16 fix contains parser panics, treats a missing after-hive as no registry writes, maps every collected key to a finding and dedupes the trace against the snapshot.

## Coverage matrix

| Tactic | Technique | Rule/evidence | Windows Sandbox | Sandboxie | Test | Description |
|---|---|---|---|---|---|---|
| Impact | T1486 | ransomware note/extension, mass file changes | file snapshot | box diff | behavior tests | yes |
| Impact | T1485 | file deletions | ETW/file snapshot | box diff | behavior tests | yes |
| Persistence | T1547.001 | Run/RunOnce keys, Startup folder | ETW + snapshot | ETW + box diff | behavior tests | yes |
| Persistence | T1547.004 | Winlogon Userinit/Shell/Taskman | ETW | ETW | behavior tests | yes |
| Persistence | T1546.012 | IFEO Debugger | ETW | ETW | behavior tests | yes |
| Persistence | T1546.015 | COM InprocServer32 | ETW | ETW | behavior tests | yes |
| Persistence | T1546.010 | AppInit_DLLs | ETW | ETW (unresolved value fallback) | behavior tests | yes |
| Persistence | T1546.007 | Netsh helper DLL | ETW | ETW | behavior tests | yes |
| Persistence | T1547.005 | LSA security packages | ETW + snapshot | ETW | behavior tests | yes |
| Persistence | T1543.003 | service/driver keys, `sc.exe`, service snapshot | ETW + snapshot | ETW (service config values; mirror keys and `SBIE_*` values excluded), host-level snapshot excluded | behavior tests | yes |
| Persistence | T1053.005 | scheduled task snapshot, `schtasks /s` | snapshot + command line | command line (host-level snapshot excluded) | behavior tests | yes |
| Persistence | T1546.003 | WMI subscription snapshot | snapshot | not attributed | behavior tests | yes |
| Defense evasion | T1014 | `.sys`/`.drv` drop, driver load or policy failure | ETW file-create + Kernel-PnP/CodeIntegrity | ETW file-create | behavior tests | yes |
| Defense evasion | T1564.004 | named alternate data stream or reparse point | file snapshot streams/reparse | box diff streams/reparse | behavior tests | yes |
| Defense evasion | T1036.005 | system process name outside the system directories | process-start ETW | process-start ETW | behavior tests | yes |
| Defense evasion | T1562.001 | Defender disable keys, exclusion keys, exclusions on the command line, stopped service | ETW | ETW | behavior tests | yes |
| Defense evasion | T1562.002 | audit policy clear, event log disable | command line | command line | behavior tests | yes |
| Defense evasion | T1562.004 | firewall off | command line | command line | behavior tests | yes |
| Defense evasion | T1490 | recovery inhibition (`vssadmin`, `wbadmin`, `bcdedit`, `wmic shadowcopy`) | command line/snapshot | command line | behavior tests | yes |
| Defense evasion | T1070.001 | event log clear | command line | command line | behavior tests | yes |
| Credential access | T1003.001 | LSASS dump | command line | command line | behavior tests | yes |
| Credential access | T1003.002 | SAM/registry hive, `esentutl`/copies of the config hives | command line | command line | behavior tests | yes |
| Credential access | T1003.003 | NTDS extraction, `ntds.dit` copies | command line | command line | behavior tests | yes |
| Credential access | T1555.003 | browser profile path + password artifact | command line | command line | behavior tests | yes |
| Credential access | T1555.004 | `vaultcmd /listcreds` | command line | command line | behavior tests | yes |
| Execution | T1059.001 | encoded PowerShell | command line | command line | behavior tests | yes |
| Execution | T1218.005 | mshta | command line | command line | behavior tests | yes |
| Execution | T1218.010 | regsvr32 | command line | command line | behavior tests | yes |
| Execution | T1218.011 | rundll32 | command line | command line | behavior tests | yes |
| Execution | T1059.005 | Windows Script Host script | command line | command line | behavior tests | yes |
| Execution | T1218.004 | InstallUtil | command line | command line | behavior tests | yes |
| Execution | T1218.007 | msiexec package | command line | command line | behavior tests | yes |
| Execution | T1218.009 | Regasm/Regsvcs | command line | command line | behavior tests | yes |
| Execution | T1047 | WMI process creation | command line | command line | behavior tests | yes |
| Execution | T1204.002 | Office child shell | process tree | process tree | behavior tests | yes |
| Execution | T1129 | DLL/OCX image load from a user-writable folder | ETW image load | ETW image load | behavior tests | yes |
| Ingress | T1105 | certutil/BITS/curl/iwr, drops | command line + ETW | command line + ETW | behavior tests | yes |
| Ingress | T1197 | BITS job | command line | command line | behavior tests | yes |
| Ingress | T1140 | decode content | command line | command line | behavior tests | yes |
| Network | T1071 | direct IP without DNS | TCP + DNS | TCP + DNS (network on) | behavior tests | yes |
| Network | T1071.004 | long-label DNS queries to one domain | DNS ETW | DNS ETW (network on) | behavior tests | yes |
| Network | T1568.002 | DGA burst | DNS ETW | DNS ETW (network on) | behavior tests | yes |
| Discovery | T1033 | `whoami` | command line | command line | behavior tests | yes |
| Discovery | T1087 | `net`/`net1` `user`/`group`/`localgroup` | command line | command line | behavior tests | yes |
| Discovery | T1018 | `net`/`net1` `view`, `nltest /dclist` | command line | command line | behavior tests | yes |
| Discovery | T1482 | `nltest /domain_trusts` | command line | command line | behavior tests | yes |
| Discovery | T1082 | `systeminfo` | command line | command line | behavior tests | yes |
| Discovery | T1057 | `tasklist` | command line | command line | behavior tests | yes |
| Discovery | T1049 | `netstat` | command line | command line | behavior tests | yes |
| Discovery | T1016 | `ipconfig`, `arp -a` | command line | command line | behavior tests | yes |
| Lateral movement | T1021.001 | `mstsc /v:` | command line | command line | behavior tests | yes |
| Lateral movement | T1021.002 | `net use \\`, `psexec \\`, `sc \\` | command line | command line | behavior tests | yes |
| Lateral movement | T1021.006 | `winrs -r:` | command line | command line | behavior tests | yes |
| Lateral movement | T1570 | `copy`/`xcopy`/`robocopy`/`Copy-Item` to a UNC path | command line | command line | behavior tests | yes |

Known gaps (not yet rules): worm propagation (SMB/RPC scanning, USB/removable),
file-infecting viruses, process injection/hollowing, DLL sideloading,
bootkits/firmware, LOTL beyond the covered binaries, HTTP/HTTPS C2 reputation
and beaconing (need a controlled network), anti-analysis and VM checks,
host-level services/tasks/WMI in Sandboxie.

## Phase 3 target

Deeper evidence, not more rules. Windows Sandbox is the primary backend; Sandboxie
keeps only what it can attribute safely.

| Capability | Windows Sandbox (primary) | Sandboxie (fallback) | State |
|---|---|---|---|
| Bounded memory dump + YARA-X | guest script over the tree: implemented, 64/128 MB caps, scanned | host watcher over boxed PIDs: implemented, same caps and scan | done both |
| Guest network jail + DNS/SNI sink | guest firewall, DNS sink after readiness and a loopback TLS listener on 443, no host egress | box-scoped NetworkAccess default-deny and UDP 53 block; no sink (shared host resolver) | done (T12, T12b, T12c) |
| Driver load ETW | Kernel-PnP/CodeIntegrity inside the guest: done | not planned: a boxed driver is a host driver | done WS / not planned SBX |
| Box RegHive snapshot | not needed: the guest snapshot covers it | host parses the copied hive read-only and diffs the persistence keys | done SBX (read-only) |
| ADS and reparse points | manual walker records named streams on files and reparse targets without following; T1564.004 | box diff records the same without following | done both (directory ADS not covered) |
| Multiple runs and anti-evasion profiles | host orchestration | host orchestration | later | These are candidates, not promises.

## Log

L1. User request: "De acuerdo, gracias por la aclaración. Empecemos con las fases
0 y 1". The plan is Phase 0 (matrix, synthetic corpus, metrics) and Phase 1
(evidence and attribution expansion for Windows Sandbox).

L2. T1-T5 implemented for 0.7.13. Behavior rules read ETW events only from the
sample tree: process PIDs from the report plus any process-start the trace itself
recorded, because short-lived `sc.exe`/`reg.exe` are missing from the 250 ms
snapshot; an empty process list keeps the permissive path. Image-load events
(kernel-process keyword `0x40`, event 5, `ProcessID` + `ImageName`) are collected
by both backends, filtered to images under a user-writable folder so system DLLs
never spend the event budget, and mapped to T1129 with a bilingual description.
`probes/behavior-probe.cmd` produced 14 findings and 7 technique families in
Sandboxie (T1014, T1059.001, T1105, T1129, T1218.011, T1543.003, T1547.001) and
10 findings with the same families in Windows Sandbox. The first Windows Sandbox
attempt timed out because another container was already open; the retry
completed with `executed=true`.

L3. The negative probe found two false positives, both fixed. Sandboxie
materializes host service keys (`cryptsvc`, `crypt32`) in the box hive and writes
`SBIE_*` state values when a process touches a service, so the service rule now
requires a config value (`ImagePath`, `ServiceDll`, `Start`, `Type`,
`ErrorControl`, `ObjectName`, `FailureCommand`) instead of a bare key. Defender's
AMSI platform DLLs load from `ProgramData\Microsoft\Windows Defender` into the
sample's PowerShell child, so the image rule excludes that platform. Image loads
of files created inside the box carry `C:\Sandbox\...\AppData\...`, so the filter
accepts `\AppData\` as well as `\Users\`. The negative probe now reports zero
findings, and a regression test covers both cases.

L4. Verification: 223 core tests (2 ignored), 7 app tests, `fmt` and `clippy`
clean. Released as v0.7.13 (tag `v0.7.13`, commit c17c83d), CI run 47891958253
passed; `vcd.exe` SHA-256
`7d73bd4ef8aad917a38056a64eed7f5bd93b72623a0d8c36a2e4d6ecd50433b6` (18,734,080
bytes) and `virus-check-desktop.exe` SHA-256
`651eac5a6f6f0258697ff8e60545a9f87b076e7d2d674e43aeba534c5187b16a` (28,965,888
bytes).

L5. Phase 2, first slice (0.7.15). Execution: msiexec with a URL or user-folder
package (T1218.007), InstallUtil (T1218.004), Regasm/Regsvcs (T1218.009) and
Windows Script Host (T1059.005). The stricter description test showed that
mshta, regsvr32 and rundll32 only had the generic proxy text; each now has its
own description. Persistence: AppInit_DLLs (T1546.010), Netsh helper DLLs
(T1546.007) and LSA security packages (T1547.005), plus masquerading of a core
system process name outside the system directories (T1036.005). The probe keeps
PowerShell and wscript alive for two seconds so the 250 ms sampler sees them. It
no longer runs msiexec: Sandboxie answered with SBIE2194, and the box now sets
`NotifyMsiInstaller=n` while `MsiInstallerExemptions` stays off. AppInit is
reported in Windows Sandbox; Sandboxie blocks the write, so the rule stays silent
there. Verified: Sandboxie probe 21 findings across 10 families; Windows Sandbox
probe 17 findings including AppInit, where wscript exited in 14 ms because the
guest's Defender stayed on and removed the script (the report states that
caveat); benign probe 0. 225 core tests (2 ignored), 9 app tests, fmt and clippy
clean. Released as v0.7.15 (tag `v0.7.15`, commit a79c28b) manually because
GitHub Actions was in a major outage: the main push recorded a startup_failure
and the tag created no run. Built with `cargo build --release --locked` from the
tagged commit; `vcd.exe` SHA-256
`c1e9716fc37172fe048187b743e0fe7d087c3a2948da27fa731008610f1488e2` (18,742,272
bytes) and `virus-check-desktop.exe` SHA-256
`8fd7cd1eee7b526b9873bb28538e9955fa88191bfe543be08cb8ba07f772ad92` (28,976,640
bytes).

L6. User: "¿Estás seguro de la limitación de AppInit de Sandboxie?". No: the
claim in L5 was wrong. A probe that writes AppInit and reads it back inside the
box showed `ADD=0` and `QUERY=0`; Sandboxie does not block the write. The raw ETW
XML showed the `SetValueKey` event carrying only a `KeyObject`, and the key's
`OpenKey` event (ID 2) was never parsed, so the path map had no entry and the
event was dropped. The provider keywords now include `0x2000` (OpenKey) and the
parser maps event 2 handles without emitting them as evidence; `CreateKey` is
still the only event reported as a key creation. The trace ring grew to 256 MB
because the extra opens make the XML roughly four times larger. Verified: the
Sandboxie probe now reports T1546.010 with the box path; the Windows Sandbox
probe still reports it; the benign probe stays at zero; 226 core tests (2
ignored), 9 app tests, fmt and clippy clean. Released as v0.7.16 (tag
`v0.7.16`, commit 8f446b8), CI run 47908100518 passed; `vcd.exe` SHA-256
`9196399cbfa44665a5423b1e2fee152eecda884e6d014e442b03cc64945192ef` (18,745,344
bytes) and `virus-check-desktop.exe` SHA-256
`467fb8aa1916056aa2c1b341883faec7bc500cc4ed892e892c767931578f3255` (28,979,712
bytes).

L7. User report: a modal RunDLL window ("Falta entrada: Start") appears in some
tests in both backends, for `vcd-probe\probe.dll`. The probe's own `rundll32`
call loaded a DLL without that export, so Windows showed the error and blocked
the sample; the probe no longer calls rundll32 and the rundll32/image-load rules
stay unit-tested. The same run exposed a real defect: the image-load rule also
matched a `.exe` image, so T1129 would fire with "loaded a library" for the
process's own executable (any `.exe` sample running from a user folder). It now
accepts only `.dll`/`.ocx` shared modules. Verified: the probe without rundll32
leaves no dialog and reports 21 findings across 9 families, the benign probe
stays at zero, 226 core tests (2 ignored), 9 app tests, fmt and clippy clean.
Released as v0.7.17 (tag `v0.7.17`, commit bc5abd1), CI run 47913235648 passed;
`vcd.exe` SHA-256
`0fe6e0eff5c5f41440c0472071ee986bc104b42aa4ba41ea275092521b0d527a` (18,745,344
bytes) and `virus-check-desktop.exe` SHA-256
`ef906d5a253a90db956709ce29e9eab22b7d0a64697ba9bbb91fce944eb89252` (28,979,712
bytes).

L8. Review of 74e3f27..HEAD found a critical regression in the L6 fix: enabling
OpenKey made the XML trace about four times larger, and a default 30 s run
produced a 303 MB trace. The watcher refuses traces above 256 MB, so the run
reported `etw_error` and lost **every** ETW event (behaviors dropped to zero).
The keyword set is back to `0x5100` with the 128 MB ring in both backends, and
the OpenKey branch is gone. The AppInit gap is closed with a bounded fallback:
a `SetValueKey` whose key handle predates the trace becomes
`registry-set-unmapped` with the value name, and the behavior layer names
`AppInit_DLLs` from that value alone. Windows Sandbox never needed the extra
keyword, so it stays on the smaller trace. Verified: a 30 s run now reports the
Run key and AppInit from 15 ETW events with no error; the standard probe
reports 9 families; 227 core tests (2 ignored), 9 app tests, fmt and clippy
clean. Released as v0.7.18 (tag `v0.7.18`, commit 5700a38), CI run 47917015320
passed; `vcd.exe` SHA-256
`4763c5783d490a723acfc79881771e1ecfb5a3cab3d91b2331f9b5cd74f742d0` (18,745,344
bytes) and `virus-check-desktop.exe` SHA-256
`22c3fed8b0cdaf72124ab4439b7e7b0779e4aafa34beaea16fc30e62569bdabe` (28,980,224
bytes).

L9. Phase 2, defense evasion (0.7.19). Defender exclusions (`Add-MpPreference` or
`Set-MpPreference` with a user-writable `-ExclusionPath`, `%TEMP%`/`%APPDATA%`
variables, or `-ExclusionProcess`/`-ExclusionExtension`/`-ExclusionIpAddress`)
map to T1562.001, and `net stop WinDefend` joins the service stop. `netsh
advfirewall`/`firewall` with `state off`/`opmode disable` maps to T1562.004;
`auditpol /clear` and `wevtutil sl ... /e:false` map to T1562.002. The existing
benign `Set-MpPreference -ExclusionPath C:\Tools` stays silent. The probe
exercises the exclusion end to end and also shows the AppInit write taking
effect: a later `netsh` process loaded the DLL and T1129 reported it. `netsh`,
`auditpol`, `wevtutil` and `net` finish under the 250 ms sampling floor, so the
probe may omit those findings; their rules are unit-tested. 229 core tests (2
ignored), 9 app tests, fmt and clippy clean. Released as v0.7.19 (tag `v0.7.19`,
commit af3ea8d), CI run 47922700757 passed; `vcd.exe` SHA-256
`d6fa9fda46155f3a36d0e43d87401303119d388e577ad6fae10beead9e11d61e` (18,751,488
bytes) and `virus-check-desktop.exe` SHA-256
`65bad3ace8bb8d612873edb5427a980bafbda00dac8341e60964386a4eebd881` (28,985,856
bytes).

L10. User report: a Sandboxie SBIE2205 notice ("Service not implemented: WMI
IWbemServices") appears during some tests. The probe's `Add-MpPreference` runs
through the Defender WMI provider, which Sandboxie does not implement; the
documented notification settings have no per-message toggle for SBIE2205. The
probe no longer calls the Defender WMI provider: it writes the
`Exclusions\Paths` registry key (Sandboxie blocks that write) and uses `net stop
WinDefend` as the end-to-end T1562.001 case. The behavior layer now maps Defender
exclusion registry keys (`Exclusions\Paths|Processes|Extensions|IpAddresses`) to
T1562.001, so a sample that writes the key directly is still described; the
benign fixture no longer treats an exclusion key as a boundary case. Verified:
the probe reports T1562.001 from `net stop WinDefend` and T1562.004 from
`netsh`; 230 core tests (2 ignored), 9 app tests, fmt and clippy clean. Released
as v0.7.20 (tag `v0.7.20`, commit 5f14006), CI run 47945676458 passed; `vcd.exe`
SHA-256 `f465bd96324c09158ef24f40ca29dd51b48775b5dcc28516c4e7a9a725a74f3d`
(18,751,488 bytes) and `virus-check-desktop.exe` SHA-256
`e0467a8c3825100a9e3d2d5c140209cacf0d109fc926a575d0e0cc2b4dd984ce` (28,986,368
bytes).

L11. Review of 2861e68..HEAD (defense evasion and the WMI fix) found two coverage
gaps in the new rules: Defender exclusions were only recognized through
`$env:TEMP`/`$env:APPDATA`/`$env:USERPROFILE`, so `%APPDATA%`, `%TEMP%`,
`%LOCALAPPDATA%` and `$env:LOCALAPPDATA` were missed; `wevtutil` only matched the
`sl` alias, not `set-log`. Both are fixed and tested; the benign `C:\Tools`
exclusion stays silent. 230 core tests (2 ignored), 9 app tests, fmt and clippy
clean. Released as v0.7.21 (tag `v0.7.21`, commit 8c150fd), CI run 48051903746
passed; `vcd.exe` SHA-256
`e55cd61e4fe06c60a1b1b38ab1b4afffae57a68bad4fe637e87a498a3dd38f12` (18,752,000
bytes) and `virus-check-desktop.exe` SHA-256
`944bdebad69a0826d3ab1dbd9b8d2cd7a326c550966e7a983ea7153285ed5b5f` (28,986,368
bytes).

L12. Phase 2, credentials (0.7.22). A browser profile path (Chrome, Edge, Brave,
Firefox, Opera, Vivaldi) together with a password artifact (`Login Data`,
`Cookies`, `Web Data`, `Local State`, `logins.json`, `key4.db`, `places.sqlite`)
maps to T1555.003; `vaultcmd /listcreds` maps to T1555.004. The UI category is
Credentials. The probe exercises the Chrome store end to end; `vaultcmd` is
short-lived and unit-tested. 232 core tests (2 ignored), 9 app tests, fmt and
clippy clean. Released as v0.7.22 (tag `v0.7.22`, commit 74b0667), CI run
48054930406 passed; `vcd.exe` SHA-256
`fbce3b4e992a22402c05feb7558367e8f6d2379c53e3dc10988fc0ce42627c2c` (18,754,560
bytes) and `virus-check-desktop.exe` SHA-256
`a3be8759cad4a4f34eeb35e102576ded59330151c5fe433f6968d443947d16d9` (28,988,928
bytes).

L13. Review of 8c150fd..HEAD (credentials) found that `esentutl` or a plain copy
of `config\SAM|SYSTEM|SECURITY` and `NTDS\ntds.dit` were not described; only
`reg save` and `ntdsutil` were. A path-boundary rule now names the hive copies,
and `config\systemprofile` stays silent. Chrome/Edge Beta and Dev, Chromium and
Firefox `key3.db` were added to the browser stores. 232 core tests (2 ignored),
9 app tests, fmt and clippy clean. Released as v0.7.23 (tag `v0.7.23`, commit
f854934), CI run 48057937627 passed; `vcd.exe` SHA-256
`ddb97a0345b1451654eb3b61b194686598a0f67a2087e2cfac838c8143fc091e` (18,756,608
bytes) and `virus-check-desktop.exe` SHA-256
`e9cd5f3af602ec9f6069d54a0ddb4fbce2b4105e3f92a73151318cf24e8c839c` (28,990,976
bytes).

L14. Phase 2, discovery (0.7.24). `whoami` maps to T1033; `net
user/group/localgroup` to T1087; `net view` and `nltest /dclist` to T1018;
`nltest /domain_trusts` (and `/trusted_domains`, `/all_trusts`) to T1482;
`systeminfo` to T1082; `tasklist` to T1057; `netstat` to T1049; `ipconfig` and
`arp -a` to T1016. A new Discovery/Descubrimiento UI category groups them. The
probe runs whoami, net user, nltest and netstat; the short-lived tools are
unit-tested. 234 core tests (2 ignored), 9 app tests, fmt and clippy clean.
Released as v0.7.24 (tag `v0.7.24`, commit a7b12c5), CI run 48062491471 passed;
`vcd.exe` SHA-256
`88a06389d0f4d4acb92a346e2e47316a567226ce21658e84bf7912abb3673b83` (18,765,312
bytes) and `virus-check-desktop.exe` SHA-256
`8a063491d8f4a7d8f73eb534a12874a4b17819a0cea9b9a769efb3c46d561245` (29,001,216
bytes).

L15. Review of bf94acd..HEAD (discovery) found that Windows runs `net.exe` as
`net1.exe`; a run sampled only through the child would lose the account and view
commands. Both names now match. 234 core tests (2 ignored), 9 app tests, fmt and
clippy clean. Released as v0.7.25 (tag `v0.7.25`, commit f8f4677), CI run
48078988436 passed; `vcd.exe` SHA-256
`0559e8d8581457759cddc70536d701236c6ee16086041ba66252272667f02a0e` (18,764,800
bytes) and `virus-check-desktop.exe` SHA-256
`75fb461e4b7f0a99a4a2f2c82b1d6d425581dd7cb661050dc3562c84742a5ae3` (29,000,704
bytes).

L16. Phase 2, lateral movement (0.7.26). `mstsc /v:` maps to T1021.001; `net
use \\`, `psexec \\` and `sc \\` to T1021.002; `winrs -r:` to T1021.006;
`schtasks /s` to T1053.005; `copy`, `xcopy`, `robocopy` or `Copy-Item` with a
UNC path to T1570. A Lateral movement/Movimiento lateral UI category groups them.
The probe exercises the remote share, the remote service and the remote copy
against `probe.invalid`; `mstsc` and `winrs` are unit-tested because they open a
window or wait on the network. 236 core tests (2 ignored), 9 app tests, fmt and
clippy clean. Released as v0.7.26 (tag `v0.7.26`, commit 048b466), CI run
48082619051 passed; `vcd.exe` SHA-256
`a2fc2a26c46f7817cde259eef19e2eb47a54968daf73866f389638cfc78658b4` (18,771,968
bytes) and `virus-check-desktop.exe` SHA-256
`6159d1df93ee719d09bad04c98754b5d87111bc4a811aa24edd4afaf93493d79` (29,007,872
bytes).

L17. Review of 10f5e67..HEAD (lateral movement) found a false positive: extended
paths `\\?\C:\...` and device paths `\\.\` contain `\\` and were treated as UNC
shares. A real UNC check now accepts `\\?\UNC\` and rejects the other extended
prefixes; the SMB, PsExec, remote service and lateral copy rules use it. The test
covers both the extended UNC and the extended local path. 236 core tests (2
ignored), 9 app tests, fmt and clippy clean. Released as v0.7.27 (tag `v0.7.27`,
commit 1cfb103), CI run 48097253761 passed; `vcd.exe` SHA-256
`eb08f96e35c76f258df7a5ee03301f8ccd88d05412a78319d919ad9beb766104` (18,772,480
bytes) and `virus-check-desktop.exe` SHA-256
`2582cdcf49cd908b7c9e73f97c1c21c5213d839f9940fb742761cf2a42b7947f` (29,008,896
bytes).

L18. User report: Sandboxie shows the SBIE2205 notice "Service not implemented:
NetUseAdd" during the tests. The lateral probe ran `net use
\\probe.invalid\share`, which calls NetUseAdd; Sandboxie's network service stubs
answer with SBIE2205 and no per-message setting exists. The shared probe no
longer performs lateral network operations; the T1021/T1570 rules stay
unit-tested. Real samples using SMB will still show SBIE2205 in Sandboxie, which
means the operation was blocked. No binary changed; the probe and README change
is committed without a release.

L19. Phase 2, C2 and impact (0.7.28). DNS tunneling: three or more DNS queries
with a label of 40+ characters under the same parent domain map to T1071.004,
with a deterministic parent order and an example name in the detail; short
queries and fewer than three stay silent. Impact: `wmic shadowcopy delete` and
`wbadmin delete systemstatebackup` join `vssadmin delete shadows`, `wbadmin
delete catalog` and `bcdedit recoveryenabled no` under T1490. Beaconing and
HTTP(S) C2 need connection timestamps and a controlled network, so they stay
documented gaps. 239 core tests (2 ignored), 9 app tests, fmt and clippy clean.
Released as v0.7.28 (tag `v0.7.28`, commit 4d7e410), CI run 48108525323 passed;
`vcd.exe` SHA-256
`f18db1b7119a3cd76c54c1fdfefcccddb629dc14d8cf721de2c2f14934f31694` (18,788,352
bytes) and `virus-check-desktop.exe` SHA-256
`38e27b2db79dbb3e87fa2e72ea4478e671c8fdc888aa016742707bbb2a19910e` (29,023,744
bytes).

L20. Review of eb83711..HEAD (C2 and impact) found a false positive in the DNS
tunneling rule: it counted occurrences, so three retries of one long name
triggered it. It now counts distinct names per parent and lowercases them
(DNS 0x20 case variance); the example stays in the detail. A public suffix such
as co.uk still groups under the last two labels, a documented limitation. 240
core tests (2 ignored), 9 app tests, fmt and clippy clean. Released as v0.7.29
(tag `v0.7.29`, commit d0ae301), CI run 48113620154 passed; `vcd.exe` SHA-256
`91731fd27ee349ad778428eaecb55b0910a67add6759569a16abedaf9698d606` (18,790,400
bytes) and `virus-check-desktop.exe` SHA-256
`05ee488c30b2f7db926b312aca97261ec4b4640d2a8ab34de49880b0d9ce19d0` (29,024,768
bytes).

L21. Phase 3.0: matrix and memory spike. Deployment decided: the app runs on
the host with Windows Sandbox as the primary backend; Sandboxie is the Home
fallback with process, file, registry and memory depth and no kernel or network
depth. The spike (`probes/memory-spike.ps1`) dumps a synthetic tree process.
Windows Sandbox: `MiniDumpNormal` 36,571 bytes/123 ms, collected and scanned
(YARA 0 matches: no rule targets a dump); `MiniDumpWithFullMemory` 14,506,715
bytes/102 ms, not collected because the generic dropped-file cap is 5 MB.
Sandboxie: the in-box `MiniDumpWriteDump` fails with `ERROR_PARTIAL_COPY` (299);
the elevated host helper must dump the boxed process. Conclusions: Normal omits
heap memory and is useless for fileless payloads; productizing memory needs a
dedicated artifact path instead of the dropped-file copy, a cap (64-256 MB per
run), explicit consent and YARA-X on the dump. T11 designs that path; T12 the
network jail. No binary changed.

L22. Phase 3.1, memory capture (0.8.0). Opt-in through `--memory` or the app
checkbox: while the sample is still running, the guest dumps the sample tree
with `MiniDumpWithFullMemory`, at most 32 MB per process and 128 MB per run,
into `out/memory`; the host keeps only plain file names, rechecks regular files,
reparse points and caps, and scans the dumps with the local engines (YARA-X
included). Live Windows Sandbox run: cmd 29,679,986 bytes and PING 14,514,907
bytes, both scanned and undetected, with the workspace-sensitivity caveat.
Sandboxie keeps the flag with an explicit "not available yet" caveat; the
elevated host helper is the next step. 243 core tests (2 ignored), 9 app tests,
fmt and clippy clean. Released as v0.8.0 (tag `v0.8.0`, commit cb7ae7a), CI run
48123605543 passed; `vcd.exe` SHA-256
`fd1a8d0bc6bea0a0d4e34c5c888475739233554740e9f23880e1ae4d9c2e0ab4` (18,820,608
bytes) and `virus-check-desktop.exe` SHA-256
`8757c857c9793804d5dfb30c117795fc6ca9b049d96617773bfecd93ec098576` (29,065,216
bytes).

L23. Native review of v0.7.29..HEAD (12 files, 542 lines, high risk): consent
granted, transaction `review-b8e09410a0ffbba3` started. The OpenCode relay
refused all four lenses with `relay_unavailable`; the slots were recorded
unachievable and STATUS stopped with `unachievable_lens_slot`, so no native
approval exists. The manual review found one gap: when memory was requested but
no dump was collected (the sample had exited or every process exceeded the
caps), the report said nothing; it now states that. No other defects: the host
revalidates plain names, reparse points and caps; limits are 32 MB per process
and 128 MB per run; Sandboxie keeps its explicit caveat. 243 core tests (2
ignored), 9 app tests, fmt and clippy clean. Released as v0.8.1 (tag `v0.8.1`,
commit 4c2bd42), CI run 48128807092 passed; `vcd.exe` SHA-256
`eb6b08d74b3e40c0e11a3aaa09a7b22ddcd0eca08486412e74f4191f02c62d2c` (18,821,120
bytes) and `virus-check-desktop.exe` SHA-256
`6a0bd3201e3879dd80bf78a8e15372f3f9465cfb8701e61374a3fa46ee82ceb8` (29,065,728
bytes).

L24. T11b, Sandboxie host dump (0.9.0). The unelevated watcher dumps the boxed
sample tree before `Start.exe /terminate`: roots are the processes whose path or
command line names the sample (the launcher may already be gone), plus their
descendants; caps stay at 32/128 MB. Live run with a `timeout` sample:
`timeout` 33,579,257 bytes and `cmd` 40,383,975 bytes, both scanned and
undetected, with no collection warnings. The in-box attempt remains blocked and
is not the product path. 244 core tests (2 ignored), 9 app tests, fmt and
clippy clean. Released as v0.9.0 (tag `v0.9.0`, commit a25e836), CI run
48136028962 passed; `vcd.exe` SHA-256
`5e81a2079c72ade332d347f0403e3f6383eee72b4290ec0bdbd432d8c8cf91f8` (18,823,680
bytes) and `virus-check-desktop.exe` SHA-256
`b9864020f82988002f44530049790e3ec634428ad2502d5e8bebd834435ff47d` (29,068,288
bytes).

L25. Review of 3fe0a3c..HEAD (T11b). The manual review found that the 32 MB
per-process cap checked private memory, not the dump size, and the live
Sandboxie dump was 40.4 MB, above the documented 32 MB. The cap is now 64 MB per
process (128 MB per run) and the written file size is checked; an oversized dump
is deleted with a collection warning. Windows Sandbox and Sandboxie share the
rule. Verified: the same Sandboxie run collects 33.6 MB and 40.4 MB dumps,
scanned, with no warnings; 244 core tests (2 ignored), 9 app tests, fmt and
clippy clean. Released as v0.9.1 (tag `v0.9.1`, commit ce41132), CI run
48138640507 passed; `vcd.exe` SHA-256
`26274156f6e5f97466c2516674c59ac17756b583da6876c90e100bfb32bbcf2a` (18,823,680
bytes) and `virus-check-desktop.exe` SHA-256
`a75d6ac2e88ef21b4563a4ee6c4120ddc50d2351a9219cef49d6b5290eee58e4` (29,068,800
bytes).

L26. Phase 3.2, controlled network (0.9.2). The guest network jail now waits for
a local DNS sink to bind before it blocks outbound; the resolver is pointed at
the sink with adapter DNS plus an NRPT rule for `.`, so every name resolves to
127.0.0.1 and attempted connections fail in milliseconds instead of waiting out
the resolver. The first attempts hung because the sink lost a race with a port
probe and silently never bound; an isolated `.wsb` spike with milestones proved
the firewall and DNS operations complete in seconds, and that the missing pieces
were readiness and NRPT. Live product run of a probe that resolves
`example.com` and connects to 1.1.1.1: 45.3 s total, `executed=true`,
`network_jailed=true`, sample exit 3,751 ms, sink answered `wpad.mshome.net`
(system) and `example.com`, no collection warnings. The DNS cache caveat is
suppressed in a jailed run because the cache is not read; the sink caveat now
states that every name maps to 127.0.0.1 and the list can include system
queries. Sandboxie keeps its network policy and says so. 245 core tests
(2 ignored), 9 app tests, fmt and clippy clean. Released as v0.9.2 (tag
`v0.9.2`, commit 85e61e5), CI run 48146566953 passed; `vcd.exe` SHA-256
`4a4f2e8144f640d2063579e2f7441c76aaa4044bcce29e1581093d23689742cf` (18,837,504
bytes) and `virus-check-desktop.exe` SHA-256
`a10e399a6c3c741aa387565185a5bcb10fa482533bfb4f3d15d319ee227d0513` (29,085,696
bytes).

L27. T12 firewall prompt (0.9.3). The 0.9.2 jail made Windows show the "allow
this app" dialog in the sandbox on every run: the sink bound UDP 53 on 0.0.0.0
and the guest never silenced listen notifications. The sink now binds 127.0.0.1
only and the guest sets NotifyOnListen=False for all profiles before starting
it, so no dialog appears; a sample that listens is covered by the same setting.
Live run with the same probe: 50.6 s, executed=true, jailed=true, sample exit
4,090 ms, sink answered wpad.mshome.net and example.com, no collection
warnings. 245 core tests (2 ignored), 9 app tests, fmt and clippy clean.
Released as v0.9.3 (tag `v0.9.3`, commit d04710e), CI run 48148994070 passed;
`vcd.exe` SHA-256
`64e9ba8aaf72abb8b639132eae5a4fdbbf7a6c37e55b2a88dbd2b27207aa88fa` (18,838,016
bytes) and `virus-check-desktop.exe` SHA-256
`89dc0638fc5bef8360d95e4426e81fb0db42c5fb0497f08f2b5064f3ce13198f` (29,085,696
bytes). Confirmed by the operator: no allow dialog appeared in the
jailed run after the fix.

L28. T12c, Sandboxie network hardening (0.9.4). The operator asked whether the
controlled network was possible in Sandboxie. The sink is not: there is no
guest resolver, and `NetworkDnsFilter` needs a Supporter Certificate and only
covers intercepted Winsock lookups. Box-scoped blocking is: every Sandboxie run
now sets `NetworkAccess=*,Block` unless `--network` is requested without the
jail (`--net-jail` wins), and `--net-jail` appends
`*,Block;Port=53;Protocol=UDP` and sets the BlockDNS template. Live probe (TCP to 1.1.1.1:443, raw UDP 53 to 8.8.8.8, name lookup):
default and jail block both transports, `--network` allows both, and an open
run clears the rules and template from the box. The verification exposed a real
gap: `AllowNetworkAccess=n` alone did not stop Winsock on Sandboxie 5.74.1 with
WFP off (the default box let the probe connect), so the default-deny rule is a
fix, not redundancy. Caveats now say the block is user-mode unless WFP is
enabled and the shared host resolver still answers names. 250 core tests
(2 ignored), 9 app tests, fmt and clippy clean. Released as v0.9.4 (tag
`v0.9.4`, commit aaaf08d), CI run 48157671041 passed; `vcd.exe` SHA-256
`eb422f80046285e010b1cf6d191bc710b757216d7aa17fee5d4fb382edb9f2f4` (18,838,528
bytes) and `virus-check-desktop.exe` SHA-256
`19baa7107fa72de71c84465950903c0aca82b493ef47e143cdfefc64e8a763fc` (29,086,208
bytes).

L29. Review of b9cd0b2..58576a1 (0.9.5). The retrospective review of the jail
(0.9.2) and the prompt fix (0.9.3) found one blocker: when the DNS sink never
bound, the block still went up, the run was marked jailed and the report added
"DNS was answered by a local sink" with an empty list. The jail now goes up
only when the sink is ready; otherwise the run continues with the network
reachable and the report says so. The sink zeroes NSCOUNT and ARCOUNT, so EDNS0
queries get a well-formed answer; malformed network_dns entries count in the
malformed totals; the report states that every name resolves, so NXDOMAIN-based
DGA scoring cannot fire in a jailed run; and the caveat no longer promises
blocked connections. Live jail run after the fix: 58.0 s, executed=true,
jailed=true, sink answered wpad.mshome.net and example.com, no collection
warnings; the isolated EDNS0 probe now answers ar=0. Regression tests: a
PowerShell harness extracts the jail block and proves a failed sink leaves
jailed=false with no firewall rule, plus the host caveat and the malformed DNS
entry. 253 core tests (2 ignored), 1 integration test, 9 app tests, fmt and
clippy clean with --locked. Advisories left documented: fail-open when a setup
cmdlet throws, rule creation is not runtime enforcement, bind-only sink health,
process-list noise and the silent 200-name cap. Released as v0.9.5 (tag
`v0.9.5`, commit eddffd2), CI run 48172139773 passed; `vcd.exe` SHA-256
`a952464b57e1e4bde222c601b4c77500fb1af4003e7dd8ea61d764e91ccf2063` (18,840,064
bytes) and `virus-check-desktop.exe` SHA-256
`94b42b8d12819ba43c9ab99397dcc0312603d18b7a0fc69b059a928e316f0756` (29,087,744
bytes).

L30. Sink failure test coverage (post-0.9.5). The review's A1 advisory is
closed: a second integration harness extracts the real `Start-DnsSink`, occupies
port 53 and proves the function returns null, records "network jail: the DNS
sink did not start" and leaves `sink-error` in the sink log (a bind failure
exits in about 0.3 s). The jail-block harness now removes its temporary
directory in a finally block and fails closed with a clear message when a
marker disappears (A2/A3). No binary change; 2 integration tests, 253 core
tests (2 ignored), 9 app tests, fmt and clippy clean.

L31. T12b, SNI capture (0.9.6). The jail now starts a loopback TLS listener on
127.0.0.1:443 beside the DNS sink. It reads one TLS record up to 16 KB with a
2 s timeout, walks the ClientHello (session id, cipher suites, compression,
extensions) and logs the server_name extension; malformed records are dropped
and the listener continues. A bind failure is a collection warning and does not
cancel the jail. Live probe that resolves example.com and starts a TLS
handshake: 63.5 s, executed=true, jailed=true, network_dns=[example.com],
network_sni=[example.com], no collection warnings. An integration harness
extracts the listener, sends a dead connection and a real SslStream ClientHello
and asserts the SNI is logged. The caveat states that a client without SNI or on
another port is not captured. 253 core tests (2 ignored), 2 jail integration
tests, 1 SNI integration test, 9 app tests, fmt and clippy clean. Released as
v0.9.6 (tag `v0.9.6`, commit db6b930), CI run 48177422940 passed; `vcd.exe`
SHA-256 `8786508f5202f0c3dd9fe536705a252ddaa48d392c1fdf68cd35e4de96ba50ed`
(18,849,280 bytes) and `virus-check-desktop.exe` SHA-256
`4c73f276019287176aebc4405b87bf14acb975ead9bfa76f063043ccf6c48025` (29,097,472
bytes).

L32. SNI hardening after review (0.9.7). The T12b verifier found no blocker but
noted that the 2 s read timeout was per read, so a slow-drip client could hold
the single-threaded accept loop for hours. Each connection now has a 5 s total
deadline checked before every read. The marker test also asserts the listener
call site, a malformed network_sni entry is counted, and two integration
harnesses cover the malformed-record path (255-byte name accepted, 256-byte and
bad charset dropped, truncated and zero-length records, recovery with a valid
ClientHello) and the bind-failure path (null plus the collection error, then a
live listener on a free port). 254 core tests (2 ignored), 2 jail integration
tests, 3 SNI integration tests, 9 app tests, fmt and clippy clean. Released as
v0.9.7 (tag `v0.9.7`, commit fe348ae), CI run 48179271672 passed; `vcd.exe`
SHA-256 `53142589da30e56c0d324f3f58af3c92c89103eee956902f729206afae1ef4a0`
(18,849,280 bytes) and `virus-check-desktop.exe` SHA-256
`3ac56740958842c5a5b9c0ba1f0abb55e5788bb7a460ebc4891561a18bf5237e` (29,097,984
bytes).

L33. T13, driver load evidence (0.9.8). The guest ETW session now includes
Kernel-PnP (level 4) and CodeIntegrity (level 5). Kernel-PnP 212/213 names the
driver service; the guest resolves its ImagePath from
HKLM\SYSTEM\CurrentControlSet\Services while it is still alive. CodeIntegrity
3001/3025/3033/3037/3077 name a blocked or unsigned image. Driver events are
not tied to a process and bypass the sample-tree PID filter, which would
otherwise drop them. The behavior rule reports a load or a blocked load from a
user-writable folder as T1014. Live probe (`probes/driver-load-probe.cmd`): copy
beep.sys to %TEMP%, create VcdBeepBin and start it; a start failure is the
expected duplicate driver object, the load event still fires. Run: 42.5 s,
executed=true, two driver-load events with
C:\Users\WDAGUtilityAccount\AppData\Local\Temp\vcd-beep.sys, findings T1014
"Kernel driver dropped" and "Kernel driver loaded from a user folder", no ETW
error. The first attempt showed no driver events because the parser required a
PID in the sample tree; the tree filter now exempts driver-* kinds. 256 core
tests (2 ignored), 2 jail + 3 SNI integration tests, 9 app tests, fmt and clippy
clean. Released as v0.9.8 (tag `v0.9.8`, commit 21cf2ee), CI run 48185335711
passed; `vcd.exe` SHA-256
`3f7f041398494d20808cd92b5a6c7c805ed763d7cdb8ccbd8328d6224b948807` (18,853,376
bytes) and `virus-check-desktop.exe` SHA-256
`dbe045614a466b801415141bc5a10723d7870128d254b3256d32ca466a98e4b0` (29,101,568
bytes).

L34. Review of 0.9.8 and driver fix (0.9.9). The verifier found the
CodeIntegrity half dead: the events carry `FileNameBuffer`, not the fields the
parser read, so 3001/3004/3023/3025 were skipped; 3033/3037/3077 are image
policy events, so a user DLL would have been titled "Kernel driver blocked";
and the PnP 212 begin event produced a "loaded" finding for a failed start. The
parser now reads 213 (end load) with its `Status` and emits `driver-load` or
`driver-load-failed`; CodeIntegrity reads `FileNameBuffer` and only accepts
`.sys`, so user-mode images are ignored; `\DosDevices\` is normalized. The rule
titles are loaded/attempted/failed signature policy and require `.sys`. A
PowerShell harness feeds synthetic events through the real parser
(FileNameBuffer, user-mode DLL ignored, kernel `.sys` policy, status), and the
behavior test covers the three titles and the `.sys` gate. Live probe after the
fix: 43.7 s, one `driver-load-failed` with the %TEMP% path and the findings
"Kernel driver dropped" and "Kernel driver load attempted from a user folder",
no ETW error. 256 core tests (2 ignored), 2 jail + 3 SNI + 1 parser integration
tests, 9 app tests, fmt and clippy clean. Released as v0.9.9 (tag `v0.9.9`,
commit f61ee78), CI run 48260063406 passed; `vcd.exe` SHA-256
`9b2750cbf6854442091981d38c3c41bc771f433371a0050b83dd1197880d37f8` (18,853,888
bytes) and `virus-check-desktop.exe` SHA-256
`963059dda7193dd649748293248bd60e9eb25932ba82a7550a971a1906f34a32` (29,102,592
bytes).

L35. T14, ADS and reparse points (0.9.10). Both file snapshots now walk the tree
without following reparse points and record a created or modified reparse point
with its target. Created or modified regular files have every named stream
recorded as path|name|size; the rule reports a named stream other than
Zone.Identifier and a created reparse point as T1564.004. The guest walker and
the box diff skip the reparse traversal, and the host never reads or copies
through one. Live Windows Sandbox probe (`probes/ads-reparse-probe.cmd`):
40.9 s, streams=vcd-ads.txt|secret|9, reparse=vcd-junction|C:\Windows, both
findings. Sandboxie: 37.9 s, the box paths for the same stream and a junction
whose target is virtualized inside the box, both findings, no collection
errors. 259 core tests (2 ignored), 1 ETW parser + 2 jail + 3 SNI integration
tests, 9 app tests, fmt and clippy clean. Released as v0.9.10 (tag `v0.9.10`,
commit 888a5db), CI run 48263558229 passed; `vcd.exe` SHA-256
`758d20501d2bf6e3ed223a07ad6a8544178dbf7b6c9ca30f225c8d7f0fdccb33` (18,882,560
bytes) and `virus-check-desktop.exe` SHA-256
`a9e19cf5632b8992ca2d47ef7176f7daab0f00787232b578eb099ac7512e5258` (29,132,288
bytes).

L36. Review of 0.9.10 and ADS/reparse fix (0.9.11). The verifier found two
blockers: stream names containing `|` were misparsed (a stream named
`Zone.Identifier|hidden` was skipped as the MOTW exemption), and a reparse point
retargeted at a path that already existed was considered unchanged because both
snapshots stored only the literal `reparse`. The rule now takes the name between
the first and last `|`, and both snapshots store `reparse|<target>` so a retarget
is a modification; the `out`/`payload` exclusion now matches the exact directory
instead of any sibling with that prefix. Tests add the `|` stream cases, the
malformed streams/reparse host counts, and a walker harness that retargets a
junction and asserts the value changes. The Sandboxie/guest caveats and the
timeline doc are corrected: reparse points are recorded but never followed, and
directory streams are not enumerated. Live re-run after the fix: Windows Sandbox
47.2 s and Sandboxie 52.2 s, the stream, the reparse target and both findings in
each, no collection errors. 261 core tests (2 ignored), 1 walker + 1 ETW parser
+ 2 jail + 3 SNI integration tests, 9 app tests, fmt and clippy clean. The
v0.9.11 tag CI failed on the new walker test: its target substring check used
the runner's 8.3 temp path. The test now asserts the reparse value changes
without matching the target path. The v0.9.12 tag CI failed again because the
runner could not create the junction; the walker now skips entries that vanish
between enumeration and the property read, and the test skips when the runner
cannot create a junction, with stdout on failure. The v0.9.13 tag CI failed
again because the runner's walker could not see the fixture key; the test now
canonicalizes the fixture, finds the junction key in the map and reports a skip
when the runner cannot see it. Released as v0.9.14 (tag `v0.9.14`, commit
382a68a), CI run 48271296042 passed; `vcd.exe` SHA-256
`245b9c3e4f598f727c0716aabfec22c07e9c9ac931fc45d9e264c5b69bd5e64b` (18,882,560
bytes) and `virus-check-desktop.exe` SHA-256
`a8276fa618ec8e16aaa0bf4797d0ec80f9cd151944722caebd9c5f2340e7804f` (29,132,800
bytes).

L37. Review of the T14 fixes (0.9.11-0.9.14). The independent verifier found no
blockers: a stream name with `|` is parsed between the first and last
separator, only the exact Zone.Identifier is exempt, a retargeted reparse is a
modification in both snapshots, the walkers skip vanished entries, and the live
artifacts match the reported stream and target. The walker test now seeds a
control file: a runner that cannot see the fixture skips, but a missing reparse
entry after the control is visible fails; it also checks that `out.txt` and
`output` survive the exact-directory exclusion and the `out`/`payload` children
do not. Same-target delete/recreate, the 200-entry/10-finding caps and the
silent per-entry skip stay documented. No binary change.

L38. T15, box RegHive read-only (0.9.15). The watcher copies RegHive before the
sample when it exists and after the box is terminated; the host parses the copy
with nt-hive (GPL-2.0-or-later, matching the project), never mounts it, caps it
at 16 MB and keeps it in the workspace with a sensitivity caveat. The box hive
root has `user\current` and `machine\software` wrappers with original case, so
the key lookup is case-insensitive. The parser reads only the Run/RunOnce/
RunServices keys and the AppInit/Load/Run and Winlogon values, hashes the data
and diffs the before/after copies into registry_changed as HKCU/HKLM paths.
Live probe (`probes/hive-probe.cmd`): 48.3 s, registry_changed contains
HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VcdHiveProbe and the finding
"Run/RunOnce registry key ... (snapshot)"; the ETW was in polling mode, so the
hive was the only source; the after hive is 32 KB and the before is absent when
the box hive is first created by a write. 264 core tests (3 ignored: two manual
ClamAV and the live hive), 1 walker + 1 ETW parser + 2 jail + 3 SNI integration
tests, 9 app tests, fmt and clippy clean. Released as v0.9.15 (tag `v0.9.15`,
commit ea18d29), CI run 48283622992 passed; `vcd.exe` SHA-256
`f0f924d75c8dc72aedfc95f04bf50e082ac7ac2db47b9f037fa0208b370c25e6` (18,913,280
bytes) and `virus-check-desktop.exe` SHA-256
`828966874e4661925d422a7f5684cbe43baf2325f43c82df30b8f426846b6aef` (29,157,376
bytes).

L39. T15 review fixes (0.9.16). Native assess: medium/under_budget, review_due=false;
the native relay was unavailable, so an independent verifier read 20c71c6..31077de
plus manual checks. The verifier found three blockers, all fixed:
1. nt-hive panics on a hostile hive (zeroed bytes) inside `offset_of_field`; an
   unprotected parse exits 101 in the CLI and kills the GUI worker. `persistence_values`
   now wraps the parse in `catch_unwind` and returns an error; tests cover zeroed,
   truncated and over-16 MB files.
2. A missing after-hive (the normal no-registry-write case) produced a false
   "could not be parsed" caveat. `hive_changes` now returns no changes and no caveat
   for `NotFound`, and warns when the before copy failed because every value then
   counts as changed.
3. The parser read RunServices/RunServicesOnce, which the reviewed rule L7 keeps out
   of T1547.001 (Windows 9x legacy keys), and read Policies Run, Windows Load/Run and
   Winlogon AppSetup without a rule. The legacy keys were removed from the parser; the
   other three now map to snapshot findings, and the mapping test covers them.
Advisories also fixed: ETW and snapshot duplicates share one dedupe key (`source_key`
strips pid/snapshot suffixes), and the caveat states the 500-value/512-name caps. The
32 KB fixture was anonymized (`pablo_iqlx` -> `fixturebox`) and its base-block checksum
recomputed. Live evidence: the probe ran 47.8 s and reports the Run value as a
`(snapshot)` finding; a benign run took 52.4 s, created a 64 KB hive with zero
persistence values, produced zero registry_changed entries and no parse-error caveat
(overlay baseline not triggered). Both runs used ETW polling. 274 core tests
(3 ignored: manual ClamAV, Sandboxie installer download and the live hive),
1 walker + 1 ETW parser + 2 jail + 3 SNI integration tests, 9 app tests, fmt and
clippy clean. Released as v0.9.16 (tag `v0.9.16`, commit 24014bf), CI run
48293643146 passed; `vcd.exe` SHA-256
`79c0f9d3d7b04e4e89d3f4fac6c5287056f0c776804a60425291ff2069e260ce` (18,917,888
bytes) and `virus-check-desktop.exe` SHA-256
`aefe70ce7ec66bf135d7d09cb0381b50e5de3cd50bb98cde3795c153e86511bf` (29,164,544
bytes).
