# Detonation timeline

Show what the sample did, not just lists of what was observed: process tree with command lines, a timeline, per-process connections, file details with hashes, and an automatic scan of the files the sample left behind.

Branch: `main`. Delivery: `single-pr` equivalent (work-unit commits on main, tag release). Runner: `cargo test --workspace`.

## Specs

S1. User request, verbatim: "¿Cómo se analiza o muestra lo que hace el malware dentro del contenedor? No veo que sea capaz de hacerlo, una vez detectado el proceso. ¿Sería posible implementar eso?" The report must answer "what did it do", not only "what was observed".

S2. Show what is already captured, without new privileges:
   - process tree with parent/child indentation, image name, pid and command line;
   - timeline ordered by time (process starts, connections, file creation/modification, sample exit, end-of-run registry and DNS snapshots);
   - connections shown with their owning pid;
   - file events with size, relative time and SHA-256 when the guest could hash them.

S3. Automatically scan the files the sample dropped (the `dropped` folder) with the existing engines after the detonation, and show each verdict, detection detail and hash next to the file. No new dependency, no network, no administrator.

S4. Both backends (Windows Sandbox and Sandboxie-Plus) and both interfaces (GUI and CLI) show the same information.

S5. Honesty constraints, stated in the report:
   - files are detected by snapshot and are not attributable to a process;
   - DNS is the system cache at the end of the run, not per-process;
   - Sandboxie registry writes are not decoded;
   - telemetry is sampled every 250 ms and short-lived events can be missed;
   - the guest writes its own telemetry in Windows Sandbox.
   None of these may be papered over by the new view.

S6. Additive only: existing JSON fields keep their shape (`files_created` and `files_modified` stay string lists); new data lives in new `serde(default)` fields, so an old `result.json` or an existing CLI consumer does not break.

## Tasks

- T1 core model: `first_seen_ms` on processes and connections; `SandboxFileEvent`; `file_events`; `dropped_scan`/`dropped_scan_error`; additive serde defaults. S2, S6. done.
- T2 guest telemetry: `run.ps1` and `sandboxie_watch.ps1` record relative timestamps, file size/mtime and SHA-256 for created files (bounded), while keeping the old string lists. S2, S5. done.
- T3 core views: `Detonation::process_tree`, `Detonation::timeline`, dropped scan helper; unit tests for ordering, orphans, cycles and fallback to the old lists. S2, S3. done.
- T4 CLI: tree, timeline, file details, dropped verdicts. S4. done.
- T5 GUI and i18n: tree with command lines, timeline, dropped verdicts/hashes, Spain Spanish strings. S4. done.
- T6 docs, README, checks, version bump and release. S1-S6. done → 1113aac, v0.1.17.

## Log

L1. User asked how the tool analyzes or shows what the malware does inside the container, noted that it does not seem able to do it once the process is detected, and asked whether it could be implemented. Read-only exploration answered: telemetry exists (processes with command lines, TCP, DNS cache, file snapshots, Run-key registry, dropped files) but there is no timeline, no tree, the GUI hides command lines, dropped files are not rescanned, and files are not attributable to a process.

L2. User: "Adelante". Authorized the level 0 plan: show and correlate what is already captured, plus automatic rescan of dropped files, without changing the isolation boundary.

L3. Design decision: additive fields only. `files_created`/`files_modified` remain string lists for JSON compatibility; the richer `file_events` is new. Dropped files are not duplicated in a new struct: the post-run `DirectoryReport` already carries size, SHA-256, verdict and detections per file, so the UI matches by path.

L4. Evidence. Windows Sandbox with a `.bat` that writes a file, starts a child and sleeps: process tree `cmd → cmd.exe → PING.EXE` plus the child `cmd → PING.EXE`, timeline at +0/+59/+110/+1265/+5364 ms, file event with `sha256 BD5187E3…`, dropped file scanned automatically and reported `UNDETECTED` with the same hash. Sandboxie with the same sample: the launch window now records the interpreter (it used to be lost when the sample was short), 3 processes, file event with hash, dropped scan `UNDETECTED`. The dropped scan initially assumed `workspace/dropped`; Windows Sandbox keeps them under `out/dropped`, so the scan now uses the parent of the kept files, with a regression test. The GUI renders the tree with command lines, the timeline header and the detonation panel; captured with the existing smoke hook.

Checks: `cargo fmt`, `cargo clippy --workspace --all-targets -D warnings`, **133 tests** (130 + 3, 2 ignored), release build, both PowerShell scripts parsed with `[scriptblock]::Create`. Two YARA tests were flaky because Defender blocks a real EICAR file on read (os error 225); the rule tests now scan the bytes in memory while the production path still uses `scan_file`, and the rest of the engine tests keep using a real temp file.

L6. Shipped as v0.1.17. Commits: 362af49 (backend model, guest telemetry, views, dropped scan, Sandboxie launch-window fix, in-memory YARA rule tests) and 1113aac (CLI, GUI, i18n, README, this document). Release assets verified by hash and by running `vcd version`: vcd.exe sha256 e244a3af1f459f3eb9b3ae6f997f97179aec38d91f0ffe08e113e6e0753122ee, GUI 351b3e36dac0237a14d2b2f92f3353c031064390a9bb15955ee049c3c757f1ee.

L7. Review and correction batch. Native Gentle AI review could not run in this runtime: `gentle-ai review status` returned `immutable_review_transport_unsupported` (`mutation_outcome: not_started`, no authority; cause: OpenCode 2.4.1 does not return completed foreground reviewer Tasks). The project's manual substitute was used: risk, resilience and reliability lenses plus a refuter over `95f38f6..1113aac`.

Confirmed and fixed:
- The post-run scan walked `out/dropped`, which the guest can write directly, with no count/size cap and under the detonation mutex. `dropped_files` now keeps at most 10 regular, non-reparse files of at most 5 MiB from at most 256 entries, and `scan_dropped` revalidates the list and scans exactly it with `Scanner::scan_paths`, never the folder. Adversarial evidence: a sample wrote 15 small files plus a 6 MiB file into `out/dropped`; the host kept and scanned 10 and rejected the 6 MiB file.
- The report did not state the snapshot/DNS/sampling limits. Both backends now carry "files are found by a snapshot and are not attributed to a process" and "DNS is the system cache at the end of the run, not per-process"; both carry the 250 ms sampling caveat, and Windows adds that files are collected while the sample may still be running.
- `process_tree` recursed once per level over a hostile report. It is iterative now, with a 10,000-deep chain test.
- The timeline used `file_events` exclusively and hid the old-list remainder, and a backdated mtime produced negative times. It merges the old lists without duplicates and treats a negative mtime as unknown; `None` for a process/connection renders "unknown", not "end".
- A fresh dropped scan could adopt the session's `clamd` and stop it on drop. `ClamDaemon` now stops only a daemon it started.
- Per-file dropped-scan errors are shown; the GUI shows all 10 kept verdicts and labels the mixed list as "file events".

Refuted or deferred: a direct-only ClamAV engine for the dropped scan (wrong layer; it would lose clamd coverage), an `at_end` flag (the old-report path is not loaded; kind-based rendering is enough), and the malformed `file_events` element as a blocker (advisory; the scripts always write the fields and the report is guest-hostile input by contract).

Checks: fmt, clippy `-D warnings`, **139 tests** (136 + 3, 2 ignored), release build, both backends end-to-end, GUI smoke capture, adversarial dropped-folder probe. Released as v0.1.18.

L8. Pending items closed after the user asked how to review them.

- Sandboxie exit code: the watcher now keeps the sample `Process` handle while it is alive and reads `GetExitCodeProcess` after it ends. `Process.ExitCode` is empty for an object obtained with `GetProcessById` in Windows PowerShell 5.1, so the Win32 call is the reliable path. Verified with a `.bat` that sleeps and does `exit /b 7`: the report says `exit code 7` and the timeline shows it.
- Junctions: the watcher now walks the box with `Get-BoxFile`, which skips reparse points instead of `Get-ChildItem -Recurse`. The old command did not follow a junction used as a child on this host (PowerShell 5.1.26100), but it did return a file symlink and `Copy-Item` followed it to the outside target; the walker now skips both. Verified with a sample that creates `%USERPROFILE%\vcd-junction` to an outside target: the junction exists in `C:\Sandbox\...` with the `ReparsePoint` attribute and does not appear in `files_created`, and the outside marker is not copied. The report said that reparse points and hidden entries inside the box were not enumerated; since T14 they are recorded but still never followed (see behavior-coverage S14).
- The manual ClamAV test was hard-coded to `C:\Program Files\ClamAV`, which on this machine has no `libclamav.dll`. It now picks `VCD_CLAMAV_ROOT`, the system install, or the portable tree, and passes against the portable install (10.5 s).
- Still open, by design: the 250 ms polling can miss a sample that lives under ~2 s (a short `.bat` did); the report already states it. The timeline per-frame recompute and the malformed `file_events` element remain deferred.

Checks: fmt, clippy `-D warnings`, **141 tests** (138 + 3, 2 ignored), both manual ignored tests pass when run, release build. Released as v0.1.19.

L9. Closed the two remaining review items.

- The GUI computed `timeline()` and `process_tree()` on every repaint. It now computes both once when `Event::Detonation` arrives: the timeline is owned and the tree is stored as `(depth, index into processes)` so it does not borrow the detonation. The render path only reads the cache.
- `file_events` is parsed element by element: one malformed entry, or a value that is not an array, is counted and reported as a caveat instead of making `read_report` return `None` and turning a real run into an empty timeout. `Detonation` carries `malformed_file_events`.
- Verified: the malformed-entry and non-array tests, a real Windows Sandbox detonation through the CLI, and a GUI smoke capture showing the tree and timeline from the cached view. 144 tests (141 + 3, 2 ignored), fmt and clippy clean. Released as v0.1.20.
- Still a stated limitation, not a defect: the 250 ms polling can miss a sample that lives less than ~2 s; the report says so.

L10. Regression review of v0.1.19/v0.1.20. Native Gentle AI review stayed blocked (`immutable_review_transport_unsupported`, no authority); the manual risk/resilience/reliability lenses plus a refuter ran over `e4c9636..HEAD`. No BLOCKER or CRITICAL; the three fixes hold.

Confirmed and fixed:
- `process_tree_indices` mapped pid→first index while the tree could visit a later duplicate entry. Both now come from one index-based traversal; a hostile report with a repeated pid renders the entry the tree actually visited. Test added.
- `file_events: null` was counted as one malformed event; it now means absent. Test added.
- The L8 junction rationale was wrong for this host: PowerShell 5.1 did not follow a child junction, but it did return a file symlink and `Copy-Item` followed it outside. The log now says that; the walker still skips every reparse point. Call-site test added (two `Get-BoxFile $BoxRoot`, no `-Recurse`).
- The detonation panel now prints its sample path, so a late report cannot be read under another selected file without showing which sample ran.
- The Sandboxie caveat named reparse points and hidden entries that were not enumerated; since T14 they are recorded but not followed.
- `VCD_CLAMAV_ROOT` set but invalid now fails the manual test with the path instead of silently falling back.

Residual, stated: PID reuse can still lose an exit code if the sample dies before the handle is captured; the 250 ms polling can miss a <2 s sample; malformed `processes`/`connections` elements still void the Windows report (pre-existing, follow-up); copy/hash failures remain silent (pre-existing).

Checks: fmt, clippy `-D warnings`, **147 tests** (144 + 3, 2 ignored), release build. Released as v0.1.21.

L11. Tolerant lists for processes and connections. The per-element guest-list parser is now generic (`TolerantList<T>`) and covers `processes` and `connections`, not only `file_events`: one malformed element is skipped and counted, the rest of the report is kept, and `Detonation` carries `malformed_processes`/`malformed_connections` so both backends add a caveat. No `pid 0` or default parent is invented, so the process tree and the sample lineage keep their invariants. This closes the known list-shaped way for a guest-written report to turn a completed Windows Sandbox run into a 120 s timeout with an empty report. It is hardening, not a boundary: other scalar fields can still void the report, and `{"finished":true}` always parses.

Verified: malformed process and connection tests, a real Windows Sandbox detonation (4 processes, timeline, dropped scan, no malformed caveat on a valid report), **149 tests** (146 + 3, 2 ignored), fmt and clippy clean. Released as v0.1.22.

L12. Sandboxie collection gaps. Copy and hash failures are now recorded in the report (`copy_errors`/`hash_errors`) and rendered as caveats, instead of silently dropping a payload from the copied set; a failed copy removes its partial destination, only successful copies consume the 10-file budget, and 20 attempts bound the work. The Sandboxie walker now enumerates hidden entries with `-Force` and sorts candidates by mtime, so a drop in `%APPDATA%` is captured; verified with a hidden AppData sample. The Windows guest keeps the previous hidden-entry behaviour (pre-existing, follow-up) but also reports copy/hash failures.

The sample handle is now captured in the same iteration that first sees the process and checked against the CIM `CreationDate`, so a recycled PID cannot supply someone else's exit code. `Start.exe` was first excluded by name in the launch window, the observation loop and the final filter; the regression review showed that this hides a real sample named `Start.exe`, so v0.1.26 replaces it with the launcher PID captured through `Start-Process -PassThru`.

Verified: hidden AppData sample in Sandboxie (file captured, Start.exe absent, exit code 7), **151 tests** (148 + 3, 2 ignored), fmt, clippy, both scripts parse. Released as v0.1.23.

L13. Windows hidden entries. `Snapshot-Files` now uses `-Force`, so hidden directories such as `%APPDATA%` are enumerated, and changed files are ordered by their mtime relative to the sample start, with pre-start/backdated times last. This keeps the sample's early drop ahead of the guest's own application caches in the 10-file copy budget. Verified with a hidden `%APPDATA%` drop: it is the first file event (+69 ms), `Dropped 00`, and is scanned. The guest's WebView/Packages caches still appear as guest activity in a noisy run; the report does not attribute them to the sample and the snapshot caveat stays. 151 tests, fmt, clippy, both scripts parse. Released as v0.1.24.

L14. Known guest cache exclusion list. Both the Windows guest snapshot and the Sandboxie walker now skip paths under `AppData\Local\Packages`, `AppData\Local\Microsoft\Windows`, `AppData\Local\Microsoft\Edge` and `CatRoot2`, so the guest's own application caches no longer fill the file report or the 10-file copy budget. The list is applied before the before/after snapshots, and the report carries the exact list as a caveat. A drop in `AppData\Roaming` is unaffected, but a sample that writes inside one of the excluded caches is not reported, hashed, copied or scanned; v0.1.26 anchors the matcher to the real profile roots and states that explicitly.

Verified with a hidden `%APPDATA%` drop: Windows Sandbox reports **1 file created**, **1 dropped** (the sample, copied as `00`) and the cache caveat; Sandboxie reports the same hidden file as the only dropped file and still reports exit code 7, with no `Start.exe` in the tree. 151 tests (148 + 3, 2 ignored), fmt, clippy, both scripts parse. Released as v0.1.25.

L15. Manual regression review of v0.1.21–v0.1.25 (risk, resilience, reliability plus refuter). The review found real regressions, all addressed in v0.1.26:

- The `Start.exe` name guard hid a real sample named `Start.exe`. The watcher now captures the launcher PID with `Start-Process -PassThru` and excludes only that PID; a statically linked `Start.exe` sample that writes to `%APPDATA%`, sleeps and exits 7 is tracked, its file is dropped and the report says exit code 7.
- The cache matcher used `IndexOf` anywhere. It is now anchored to the real profile roots (`$env:USERPROFILE` in the guest; `$BoxRoot\user\current` and `$BoxRoot\drive\C\Users\<profile>` plus `drive\C\WINDOWS\system32\CatRoot2` in the watcher) with `StartsWith`. Verified: `Desktop\AppData\Local\Packages\fake.txt` is reported, `%LOCALAPPDATA%\Packages\real.txt` is excluded. The caveat says drops there are not enumerated, hashed, copied or scanned.
- `TolerantList<String>` now covers `dns`, `files_created`, `files_modified`, `registry_changed`, `copy_errors` and `hash_errors`; malformed entries are counted in `malformed_list_entries` with a caveat. L11 no longer claims to close every way to void the report.
- `Track-Process` only tracks the priority PID (`Get-PriorityPid`), re-acquires when the tracked PID differs, and reads the exit code only when `$trackedForPid -eq $trackedPid`; a failed candidate is disposed.
- Copy/hash budget skips are counted (`copy_skipped`/`hash_skipped`) and reported as "not attempted" caveats. The mtime priority stays (L13); the counters make its budget binding visible.

Checks: **152 tests** (149 + 3, 2 ignored), fmt, clippy, both scripts parse, a real `Start.exe` sample and the fake/real cache pair in Sandboxie. Released as v0.1.26.


L16. Cache inventory instead of cache exclusion (user's option 3). Known guest caches are no longer filtered out of the snapshots: every changed file is recorded in `files_created`/`files_modified`/`file_events` and appears in the timeline, with a `cache` flag and a `[cache]` marker in the CLI and GUI. Cache files are skipped only by the copy/dropped scan, so the analyst sees what the sample wrote there while the 10-file budget and automatic scan stay focused on non-cache drops. Hashing is unchanged. The caveat now says cache files are recorded in the inventory but not copied out or scanned automatically.

Verification exposed another launcher case: Sandboxie's `Start.exe` re-execs itself with a new PID (`/env:...`), so the captured launcher PID alone missed it. The watcher now excludes the launcher by PID **or** by the exact Sandboxie path, never by name; a real sample named `Start.exe` (different path) is still tracked and reports exit 7. Cache sample: `%LOCALAPPDATA%\Packages\real.txt` appears as `[cache]` and is not dropped; `Desktop\AppData\Local\Packages\fake.txt` is not marked and is dropped as `00`. **153 tests** (150 + 3, 2 ignored), fmt, clippy, both scripts parse. Released as v0.1.27.
