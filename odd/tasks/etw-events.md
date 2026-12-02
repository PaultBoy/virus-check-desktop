# ETW events in the Windows Sandbox guest

Collect real event-trace data inside the disposable guest with the built-in providers, so the report gets process start/stop, file creation/deletion and registry writes with their own timestamps instead of only the 250 ms polling snapshot. The Sandboxie backend gets the same evidence from the host: an elevated helper starts one kernel session per run, so the sample itself never runs elevated.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. Use only built-in Windows tools (`logman`, `tracerpt`); no new dependency, no download, no admin beyond the guest's normal account.

S2. Providers and keywords verified on Windows 11 26100:
   - `Microsoft-Windows-Kernel-Process` (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`), `0x10` PROCESS: start/stop.
   - `Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`), `0x1C10`: create-new, delete, rename. Event 12 (every open) is excluded on purpose: on a real desktop its opens flood the trace and hide the sample's own events.
   - `Microsoft-Windows-Kernel-Registry` (`{70EB4F03-C1DE-4F73-A051-33D13D5413BD}`), `0x5100`: create key, set value, delete key.

S3. Timestamps are milliseconds after the sample start, from the ETW `TimeCreated` converted to UTC. Filter events to the sample process tree: ETW process start/stop, file and registry events whose PID descends from the started sample/interpreter.

S4. Bound the collection: ETL in circular mode with a size cap, event list capped (e.g. 2,000), a truncation fact, and an `etw_error` caveat when `logman`/`tracerpt` fail. Polling remains, so a failed ETW does not lose the existing report.

S5. Additive report schema: `etw_events` (tolerant list), `etw_error`, `etw_truncated`; CLI and GUI show an "ETW" section with time, kind, pid and detail. No ETW data is copied out; the ETL/XML stay in the guest workspace and are deleted after parsing.

S6. No false clean: ETW failure is visible; "no ETW events" is not "nothing happened". Sandboxie keeps polling whenever the session cannot start, and its report says why.

S7. Sandboxie host ETW: the watcher stays unelevated; a helper launched with `Start-Process -Verb RunAs` and `-EncodedCommand` starts one kernel session and waits for a stop file. One UAC prompt per run, declined or ignored is not a failure. The helper writes only under `%WINDIR%\System32\LogFiles\VCD-<token>` (administrator-only), never into a user-writable path; the stop/clean signals are read from the workspace. Sessions are named `VCDEtw_<token>`, the ETL stays in circular mode with a size cap, and the XML is parsed with a size guard.

## Tasks

- T1 guest script: start/stop the ETW session, parse the XML with the real schemas, filter the sample tree, emit `etw_events`. S1-S4.
- T2 core: `SandboxEtwEvent`, tolerant report fields, counts/caveats, tests. S5.
- T3 CLI/GUI: ETW section and i18n. S5.
- T4 verification: real Windows Sandbox sample writing a file and a registry value; check process/file/registry ETW events and the PID tree. S4-S6.
- T5 docs, version, release. S1-S6.
- T6 Sandboxie host ETW: elevated helper, bounded UAC wait, unique session and admin-only output, late-approval handling, XML guard, watcher tests. S6-S7.
- T7 verification: Sandboxie sample writing a file and a registry value with the prompt accepted; check ETW events, polling fallback on decline, exit code and cache inventory. S7.
- T8 docs, version, release for the Sandboxie extension. S7.

## Log

L1. User request, verbatim: "Procede con ETW. Haz lo que tengas que hacer para que funcione correctamente, incluido reversiones y cambios de características antes implementadas si lo consideras".

L2. Research on the host and a Windows Sandbox probe: `logman create trace` rejects multiple `-p`; a provider file (`-pf`) with lines "{GUID} keywords level" works. `tracerpt -of XML` gives structured `EventData`; CSV packs it into `User Data`. Kernel-File create carries `FileName` and `Execution.ProcessID`; Kernel-Registry `SetValueKey` resolves its path through the `KeyObject` map from `CreateKey`; Kernel-Process start/stop carries PID, parent, image and exit code. Probe ETL: 1.1 MB / 3,272 events for a 2 s run; XML 4.7 MB.

L3. Implemented. `run.ps1` starts a `logman` session from a provider file (Kernel-Process `0x10`, Kernel-File `0x1C90`, Kernel-Registry `0x5100`), runs the sample, stops it, converts the ETL to XML with `tracerpt`, filters to the sample process tree and writes `etw_events` into `result.json`. Times use `DateTimeOffset` and, when present, the sample's own ETW process start as reference, so a guest clock jump cannot shift the section. File paths are converted from `\Device\HarddiskVolumeN`; VM shared-folder paths and malformed registry paths are skipped. Event list capped at 2,000 with `etw_truncated`; failures set `etw_error` and leave polling intact.

Verified in Windows Sandbox with a `.bat` that writes `%USERPROFILE%\vcd-etw-file.txt` and `HKCU\Software\VCDETW\mark`: the ETW section shows `process-start` for `reg.exe`, `file-create` for the written file and `registry-create`/`registry-set` for `Software\VCDETW\mark`, all with the sample tree PID. The sample's own process start can fall outside the session activation window; polling still reports it.

154 tests (151 + 3, 2 ignored), fmt, clippy, script parses. Released as v0.1.28.

L4. Sandboxie extension. The watcher stays unelevated so the sample keeps its normal token; an unelevated bootstrap shows the UAC prompt and the elevated helper starts `VCDEtw_<token>`, writes `ready.txt` and waits for a stop file. The helper is embedded as `-EncodedCommand`, so no writable script sits between the write and the elevated read. All elevated writes go to `%WINDIR%\System32\LogFiles\VCD-<token>` (Users can read, only administrators can create or replace), and the ETL is deleted right after `tracerpt`. The watcher waits 30 s for the session before launching the sample, dismisses an unanswered prompt instead of holding the desktop, and accepts approval that lands mid-run. A sample that ends before the 250 ms poll is recovered from its ETW `process-start` image instead of yielding an empty tree. XML is parsed only under 256 MB; failures set `etw_error` and polling continues. Timeout is `duration + 150 s` to cover the prompt, the conversion and the parse.

L5. First host run exposed two defects, both fixed and re-verified. (1) The re-exec'd `Start.exe` has an unreadable `ExecutablePath` (null), so the filter took it as the sample root through its command line; `Start.exe` is now also excluded by its command line carrying the exact `Start.exe` path, never by name. (2) `Kernel-File` event 12 is every file open, and 30 seconds of opens on a real desktop produced 40,343 events and 160,936 registry rows; the 2,000-event cap was consumed by .NET opens and the sample's registry events never appeared. The keyword is now `0x1C10` (no `CREATE`, keeps filename/create-new/delete/rename) and only event 30 `CreateNewFile` is a `file-create`. (3) Sandboxie writes the registry into `\REGISTRY\USER\Sandbox_<user>_<box>\user\current\...`; that path starts with a backslash and was dropped as malformed. The watcher now derives the hive prefix from the real box root and maps it to `HKCU\...` (and the machine hive to `HKLM`), so the trace names the key the sample used.

L6. Verified in Sandboxie with a `.bat` that writes `%USERPROFILE%\vcd-sbie-etw2.txt`, sets `HKCU\Software\VCDETWSBIE2\mark` and waits 4 s. The ETW section shows `process-start` for cmd, reg and choice, `file-create` for the written file, `registry-create`/`registry-set` for `HKCU\Software\VCDETWSBIE2`/`mark`, 11 events, no truncation; the report no longer lists `Start.exe` or calls the hive undecoded. Cleanup left no `VCD-*` folder under LogFiles. Re-verified the guest with the same sample and the new keywords: `file-create` and both registry events still appear with the sample tree PID. 156 tests (154 + 2), fmt, clippy, script parses.

L7. Released as v0.1.29 (commit 8645ecb); the downloaded release asset reports `vcd 0.1.29` (SHA-256 d6925bbfe3c29f2480d15866536a3b9cce388abeda795b4a030eddb9074aa56d) and repeated the Sandboxie run: 11 ETW events with `HKCU\Software\VCDETWSBIE2\mark`, the written file and the reg/choice process starts, no leftover LogFiles folder.

L8. Manual review (risk, resilience, reliability plus a refuter) found an elevation-path defect in the new code and the same pattern in the installer. The watcher and the elevated scripts resolved `powershell.exe`, `logman`, `tracerpt` and the install directory through `%WINDIR%`/`%SystemRoot%`/`%ProgramFiles%`, and a user can set those in HKCU\Environment; a poisoned value hands the UAC-elevated child an attacker binary or a user-writable install directory (the digest check then has a user-writable TOCTOU window). Fixed: the watcher resolves the system directory with `[Environment]::SystemDirectory` and passes every elevated path as a literal; `download::system32` uses `GetSystemDirectoryW`; the elevated installer uses `[Environment]::SystemDirectory` and `[Environment+SpecialFolder]::ProgramFiles`; Windows Sandbox detection reuses `system32`. A unit test asserts the API path and the watcher test rejects any `$env:WINDIR`. Re-verified `vcd sandbox status` and a Sandboxie run (11 ETW events, `HKCU\Software\VCDETWSBIE2\mark`, no leftovers). 157 tests (155 + 2), fmt, clippy. Released as v0.1.30 (commit 2e2456d); asset `vcd 0.1.30` SHA-256 f8109e30ceeb911ccf59c35978133d7a4a67711882b3cce4d5197fdea48c796d.

L9. Decline path exercised end to end with a rejected UAC prompt: the sample still ran and was reported by polling (13 timeline events, dropped file kept and scanned), the ETW section was absent, the caveat said `ETW tracing failed: the administrator prompt was declined: …`, no `VCD-*` folder remained, and the command returned in 29 s instead of waiting out a timeout. The run exposed a decoding defect: the bootstrap writes the exception as UTF-8 and the watcher read it with the ANSI default, so the report showed `operaciÃ³n`; `Read-Text` now uses `-Encoding UTF8`, with a test. 158 tests (156 + 2), fmt, clippy. Released as v0.1.31 (commit f4dc705); asset `vcd 0.1.31` SHA-256 2faf0566aa2cbe5d71d298db60ddc6ae03d128bf52c49605541628ec8a1e8cfe.

L10. The registry path join now applies only when RelativeName is a single segment; a multi-segment RelativeName is already the path. The behavior-rule verification found that joining a full name with a reused BaseObject grew a 1,300-character path for WMI keys. Both scripts carry the guard, with tests. Released as v0.3.0.

L11. ETW events now have per-type budgets: 2,000 for process/file/registry and 1,000 for dns-query, capped separately and combined before the final sort; `etw_truncated` and the caveat say the list was capped per type. A guest sample with 1,100 DNS queries kept 1,000 DNS events plus the file and process evidence (2,251 events total, 10 file events, 2 process events) and the report said truncated per type. Static tests pin the caps in both scripts. 176 tests (174 + 2 ignored), fmt, clippy. Released as v0.3.3 (commit dadf526); asset `vcd 0.3.3` SHA-256 c12bcc3bba30ade72fd3bc7ed50b8b6976dab00f635b87f20c58f2710825120e.

L12. Review of v0.3.2/v0.3.3 found that the per-type cap was applied after building the whole list, so a huge DNS flood could still allocate every event before being cut. Both parsers now bound the list while appending (keep the first N, set tw_truncated), and the final cap remains as a guard. The flood was re-run: 1,100 queries produced 2,254 kept events (1,000 dns-query, 10 file, 2 process) with the per-type truncation caveat and zero collection errors. 176 tests (174 + 2 ignored), fmt, clippy. Released as v0.3.4 (commit 52bec6e); asset `vcd 0.3.4` SHA-256 627710ad062eeef82626631c90b26189f96e2e74eec58ae00d7f5cabb16c6d96.
