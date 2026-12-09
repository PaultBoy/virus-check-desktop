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
system path). A `probes/leftover-rules-probe.cmd` exercises the command-line
rules that do not need elevation (msbuild, odbcconf/cmstp command lines) and the
sideload copy/rundll32 path; the live run states whether image-load or
connection evidence was available. README behavior list and this document are
updated. Version 0.11.0, review, release and hashes in the log.

S5. Keep the existing caps and caveats unchanged. A new rule never turns a
generic connection or DNS lookup into a technique by itself, and the behavior
note stays "observations, not a verdict".

## Tasks

- T1 Rules: behavior.rs additions and unit tests. S1-S3, S5. Done (0.11.0): CMSTP/Odbcconf/MMC (T1218.003/.008/.012), MSBuild (T1127.001), SMB/RPC discovery (T1046) and DLL sideloading candidates (T1574.002); four new tests.
- T2 Probe and docs: leftover-rules probe, README and this document. S4. Done (0.11.0): `probes/leftover-rules-probe.cmd`, probes/README and the README behavior list.
- T3 Live and review: run the probe on Sandboxie, record what was observable, independent review. S4. Live done: Windows Sandbox (ETW active, 50.3 s) reported T1127.001, T1574.002 for `version.dll` and T1218.011; Sandboxie (polling, 55.4 s) reported T1127.001 and T1218.011. T1046 was not observed live because the TEST-NET attempts never appeared in the connection snapshot; its threshold is covered by unit tests and S2 says failed scans are not claimed. Review pending.
- T4 Release: version 0.11.0, tag, CI, assets and hashes. S4. Pending.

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
