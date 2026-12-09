# Leftover behavior rules (phase 5)

Objective: close the rule gaps that the current evidence can support without new
telemetry: proxy-execution binaries that were missing, SMB/RPC service discovery
from the connection snapshot, and DLL sideloading candidates from image-load
events. Branch: `main`. Delivery: work-unit commits on `main` plus a release.
Runner: `cargo test --workspace`.

## Specs

S1. Proxy execution (LOTL) additions, all scoped to evidence that names the
attacker content rather than the binary alone:
- `cmstp.exe` with `/s` or `/ni` and a user-writable path or URL is T1218.003
  "CMSTP proxy execution".
- `odbcconf.exe` with `/a` and a user-writable path or `regsvr` is T1218.008
  "Odbcconf proxy execution".
- `mmc.exe` with a user-writable `.msc` is T1218.012 "MMC proxy execution".
- `msbuild.exe` with a user-writable project path is T1127.001 "MSBuild proxy
  execution".
A bare system binary without those arguments is not evidence; the report states
observations, not a verdict.

S2. SMB/RPC service discovery: when the sample tree has TCP connections to
three or more distinct non-loopback hosts on ports 135, 139 or 445, the report
adds T1046 "SMB/RPC service discovery" with the count and up to three examples.
One host is a normal service connection, not a scan; repeated connections to the
same host count once. The evidence is the connection snapshot, so a blocked
scan that never establishes a connection is not claimed. The rule runs even when
ETW/DNS telemetry is unavailable.

S3. DLL sideloading candidates: an image-load of a DLL from a user-writable
folder whose file name is a known system-DLL hijack target (`version.dll`,
`winmm.dll`, `dbghelp.dll`, `cryptbase.dll`, `profapi.dll`, `uxtheme.dll`,
`dwmapi.dll`, `wtsapi32.dll`, `secur32.dll`, `netapi32.dll`) is T1574.002
"DLL sideloading candidate" instead of the generic T1129. Any other DLL from a
user-writable folder stays T1129. The rule needs image-load ETW; without it the
report keeps the existing ETW caveat and makes no claim.

S4. Tests, docs and probe: unit tests for every new rule, including the
threshold and the negative cases (one host, repeated host, out-of-scope PID,
system path). A `probes/leftover-rules-probe.cmd` exercises MSBuild, the
`version.dll` sideload loaded through a helper script written to the temp folder
(a `LoadLibrary` P/Invoke run with `-File`, no dialog, no crash, no encoded
command), and the SMB/RPC attempts; CMSTP, Odbcconf and MMC stay unit-tested
because a live attempt can open a modal or needs a valid payload and could hang
the run. The live run states whether image-load or connection evidence was
available. README behavior list and this document are updated. Version 0.11.0,
review, release and hashes in the log.

S5. Keep the existing caps and caveats unchanged. A new rule never turns a
generic connection or DNS lookup into a technique by itself, and the behavior
note stays "observations, not a verdict".

## Tasks

- T1 Rules: behavior.rs additions and unit tests. S1-S3, S5. Done (0.11.0): CMSTP/Odbcconf/MMC (T1218.003/.008/.012), MSBuild (T1127.001), SMB/RPC discovery (T1046) and DLL sideloading candidates (T1574.002); four new tests.
- T2 Probe and docs: leftover-rules probe, README and this document. S4. Done (0.11.0): `probes/leftover-rules-probe.cmd`, probes/README and the README behavior list.
- T3 Live and review: run the probe on Sandboxie, record what was observable, independent review. S4. Live done: Windows Sandbox (ETW active, 38.3 s with the loader script) reported T1127.001 and T1574.002 for `version.dll`; Sandboxie (polling, 55.4 s with the first probe) reported T1127.001 and T1218.011. T1046 was not observed live because the TEST-NET attempts never appeared in the connection snapshot; its threshold, SynSent exclusion and attribution are covered by unit tests and S2 says failed scans are not claimed. Review pending.
- T4 Release: version 0.11.0, tag, CI, assets and hashes. S4. Done (0.11.0): tag `v0.11.0`, CI 48318175733, assets recorded in L4.

## Log

L1. User request: "Procedamos con las reglas que quedaron afuera". Scope chosen
from the documented gaps: LOTL proxy execution that was missing (cmstp,
odbcconf, mmc, msbuild), SMB/RPC service discovery from the connection snapshot,
and DLL sideloading candidates from image-load events. Process injection,
HTTP/HTTPS C2 beaconing, bootkits/firmware, file-infecting viruses and USB
propagation are explicitly out: they need telemetry the harness does not
collect (kernel Threat-Intelligence, packet timing, device class, file
infection proof). A rule that cannot be supported by evidence is not added.

L2. Live evidence. Windows Sandbox, 50.3 s, ETW active: MSBuild
`C:\Users\WDAGUtilityAccount\AppData\Local\Temp\vcd-leftover\vcd.proj` ->
T1127.001; `version.dll` copied to the same temp folder and loaded by
rundll32 -> T1574.002 plus the existing T1218.011; no T1046 because the three
TEST-NET connection attempts never appeared. Sandboxie, 55.4 s, ETW polling:
T1127.001 and T1218.011. The SMB/RPC threshold (three distinct non-loopback
hosts on 135/139/445) is covered by unit tests; a blocked scan that does not
connect is not claimed. 288 core tests (3 ignored), 10 app, 1 CLI, integration
green after the rule changes.

L3. Probe hardening and review fixes. The first Sandboxie run showed SBIE2224:
the probe's rundll32 call crashed because `version.dll` has no
rundll32-compatible export. The crash is expected but the popup is noise. The
probe now writes a PowerShell `LoadLibrary` helper to the temp folder and runs
it with `-File` (no dialog, no crash, no encoded command); CMSTP, Odbcconf and
MMC stay unit-tested to avoid modal UI. Windows Sandbox re-run: 38.3 s, ETW
active, T1127.001 and T1574.002 for `version.dll`. The probe also leaves
incidental T1105 findings for its own files (MSBuild exec wrapper, version.dll,
load.ps1 and the Add-Type temp DLL); those are probe artifacts, not target
behavior. The delayed UAC explains the Sandboxie polling-only run: when the
prompt is not accepted in time, the run continues without ETW and the report
says so. Review fixes: the scan rule ignores SynSent and requires an attributed
process; bracketed IPv6 and mapped-loopback addresses are handled; the new
i18n categories/descriptions are covered; unit tests add the proxy, one-host,
IPv6, blocked-scan and System32 negatives. 294 core tests (3 ignored), 11 app,
1 CLI, integration green, fmt and clippy clean.

L4. Release. v0.11.0 (tag `v0.11.0`, commit 4f04477), CI run 48318175733 passed;
`vcd.exe` SHA-256
`f28e3dad76298a95e9c8ca16341117796a059a36e013531b047d41b0b27e6b61` (18,966,016
bytes) and `virus-check-desktop.exe` SHA-256
`652c4e3b44264f01802b8b3a9f877689944046f8f25c93bb9280d14fa60fe4e0` (29,219,328
bytes).
