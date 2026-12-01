# ETW events in the Windows Sandbox guest

Collect real event-trace data inside the disposable guest with the built-in providers, so the report gets process start/stop, file creation/deletion and registry writes with their own timestamps instead of only the 250 ms polling snapshot. Sandboxie keeps polling: its host-side kernel session would need elevation.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. Use only built-in Windows tools (`logman`, `tracerpt`); no new dependency, no download, no admin beyond the guest's normal account.

S2. Providers and keywords verified on Windows 11 26100:
   - `Microsoft-Windows-Kernel-Process` (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`), `0x10` PROCESS: start/stop.
   - `Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`), `0x1C90`: create, create-new, delete, rename.
   - `Microsoft-Windows-Kernel-Registry` (`{70EB4F03-C1DE-4F73-A051-33D13D5413BD}`), `0x5100`: create key, set value, delete key.

S3. Timestamps are milliseconds after the sample start, from the ETW `TimeCreated` converted to UTC. Filter events to the sample process tree: ETW process start/stop, file and registry events whose PID descends from the started sample/interpreter.

S4. Bound the collection: ETL in circular mode with a size cap, event list capped (e.g. 2,000), a truncation fact, and an `etw_error` caveat when `logman`/`tracerpt` fail. Polling remains, so a failed ETW does not lose the existing report.

S5. Additive report schema: `etw_events` (tolerant list), `etw_error`, `etw_truncated`; CLI and GUI show an "ETW" section with time, kind, pid and detail. No ETW data is copied out; the ETL/XML stay in the guest workspace and are deleted after parsing.

S6. No false clean: ETW failure is visible; "no ETW events" is not "nothing happened". Sandboxie says ETW is unavailable there.

## Tasks

- T1 guest script: start/stop the ETW session, parse the XML with the real schemas, filter the sample tree, emit `etw_events`. S1-S4.
- T2 core: `SandboxEtwEvent`, tolerant report fields, counts/caveats, tests. S5.
- T3 CLI/GUI: ETW section and i18n. S5.
- T4 verification: real Windows Sandbox sample writing a file and a registry value; check process/file/registry ETW events and the PID tree. S4-S6.
- T5 docs, version, release. S1-S6.

## Log

L1. User request, verbatim: "Procede con ETW. Haz lo que tengas que hacer para que funcione correctamente, incluido reversiones y cambios de características antes implementadas si lo consideras".

L2. Research on the host and a Windows Sandbox probe: `logman create trace` rejects multiple `-p`; a provider file (`-pf`) with lines "{GUID} keywords level" works. `tracerpt -of XML` gives structured `EventData`; CSV packs it into `User Data`. Kernel-File create carries `FileName` and `Execution.ProcessID`; Kernel-Registry `SetValueKey` resolves its path through the `KeyObject` map from `CreateKey`; Kernel-Process start/stop carries PID, parent, image and exit code. Probe ETL: 1.1 MB / 3,272 events for a 2 s run; XML 4.7 MB.

L3. Implemented. `run.ps1` starts a `logman` session from a provider file (Kernel-Process `0x10`, Kernel-File `0x1C90`, Kernel-Registry `0x5100`), runs the sample, stops it, converts the ETL to XML with `tracerpt`, filters to the sample process tree and writes `etw_events` into `result.json`. Times use `DateTimeOffset` and, when present, the sample's own ETW process start as reference, so a guest clock jump cannot shift the section. File paths are converted from `\Device\HarddiskVolumeN`; VM shared-folder paths and malformed registry paths are skipped. Event list capped at 2,000 with `etw_truncated`; failures set `etw_error` and leave polling intact.

Verified in Windows Sandbox with a `.bat` that writes `%USERPROFILE%\vcd-etw-file.txt` and `HKCU\Software\VCDETW\mark`: the ETW section shows `process-start` for `reg.exe`, `file-create` for the written file and `registry-create`/`registry-set` for `Software\VCDETW\mark`, all with the sample tree PID. The sample's own process start can fall outside the session activation window; polling still reports it. Sandboxie keeps polling and says ETW is unavailable there.

154 tests (151 + 3, 2 ignored), fmt, clippy, script parses. Released as v0.1.28.
