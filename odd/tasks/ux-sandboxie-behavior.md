# Desktop UX, Sandboxie startup and behavior descriptions

Three user-facing changes: suppress Sandboxie's first-run notices (setup wizard, software compatibility check), describe every observed behavior finding in plain language instead of only showing technical ransomware-style lines, and show a dropped file immediately with a processing state.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. When Sandboxie is detected or installed, the app writes the SandMan settings that skip its first-run notices without touching unrelated settings: `WizardLevel=-3`, `AutoRunSoftCompat=0`, `SmartAppCompatibility=0`, `ScanWindowsUpdates=0` in `%LOCALAPPDATA%\Xanasoft\Sandboxie-Plus\Sandboxie-Plus.ini` `[Options]`. Existing keys and other sections survive; a missing file or section is created.
S2. The detonation UI groups every behavior finding by plain-language category (persistence, credentials, defense evasion, execution, network, impact, other) and shows a one-line description in the UI language. All findings are listed, not only the first ten and not only ransomware. The technical technique and evidence stay below each description; the observation caveat remains.
S3. A file or folder dropped for scanning appears immediately as a pending row with a spinner and a processing label, before the scanner finishes. The row is removed when its result arrives or the scan ends/fails.
S4. Tests cover the INI merge, the behavior category/description strings in both languages, and the pending state is exercised by the existing scan flow.
S5. Live verification: inspect the actual Sandboxie-Plus.ini after app startup; run the app with a scan smoke hook if available; run fmt/clippy/tests.

## Tasks

- T1 Sandboxie first-run suppression. S1. Done.
- T2 Plain-language behavior categories and descriptions. S2. Done.
- T3 Pending row for dropped files. S3. Done.
- T4 Tests, docs, version, release. S1-S5. Done.
- T5 Gentle AI review fixes and the 0.7.1 release. S1-S5. Done (0.7.1).

## Log

L1. User request: "Me gustaría que las ventanas de Sandboxie que aparecen por primera vez cuando lo abres, como la de aplicaciones compatibles, no aparecieran. Además, me gustaría que el detonador, aparte de mostrar en lenguaje sencillo el comportamiento del malware ejecutado en el contenedor/sandbox, también pudiera mostrar (y describir) el comportamiento de todo tipo de malware en el contenedor, no solo de ransomware. Sobre la interfaz, me gustaría que una vez has arrastrado un archivo para analizar, este apareciese en un estado de procesando cuando se está analizando, en lugar de esperar a que termine el análisis para que aparezca."

L2. SandBoxie first-run notices. The SandMan source confirms the switches: `Options/AutoRunSoftCompat=false` skips the software-compatibility check on startup, `Options/SmartAppCompatibility=false` skips the AppCompatibility script, `Options/ScanWindowsUpdates=0` disables the Windows Updates scan, and `WizardLevel=-3` is what SandMan writes when the setup wizard is omitted. The app now updates only those `[Options]` keys in `%LOCALAPPDATA%\Xanasoft\Sandboxie-Plus\Sandboxie-Plus.ini`, preserving other keys and sections; a missing file is created. Verified against the real file after app startup: the four keys are present and `UiLanguage` and the other sections survive. Unit tests cover merge and creation.

L3. Behavior UI. Every finding is grouped under a plain-language category (persistence, credentials, defense evasion, execution, network, impact, other) with a one-line description in the UI language; the technical technique and evidence stay below. All findings are listed (the old `take(10)` is gone), so non-ransomware persistence, credential, network and execution behavior is visible and described. i18n tests cover both languages.

L4. Dropped-file state. `App` carries a pending path separately from scan reports; `start_file`/`start_folder` set it before dispatching the worker, and the results pane renders a spinner plus the file/folder name immediately. It clears on the matching file result, a matching read error, or scan end/failure.

L5. Verified: the app startup wrote the four keys to the real `Sandboxie-Plus.ini` while preserving `UiLanguage` and the other sections; an app smoke run with a scan path exercised the startup and pending path without a crash. 202 core tests passed (2 ignored), 4 app tests, fmt, clippy. Released as v0.7.0 (commit a992540); assets `vcd 0.7.0` SHA-256 `cccbb637f5bc508e0c34375520bcd65a94a88f9dd388edf18954a171732b27e8` and GUI `0d0a894b5a986f117339b30ff96dcb2f45069bcaf31fdf951a8966ea8b3cb0a8`.

L6. Gentle AI review of v0.7.0. Fixed in the review patch: `$processId` was undefined in the launch-window loop, so the tracked PID was never creation-time verified; the watcher now passes `$process.ProcessId` and keeps the CIM `CreationDate` for the sample and the interpreter, so a recycled PID cannot supply the exit. System binaries use absolute paths (`explorer.exe`, `taskkill.exe`, `tasklist.exe`, `reg.exe`, PowerShell); `fetch_verified` pins the installers that carry a digest and the ClamAV MSI uses it. The guest disables Defender only under `WDAGUtilityAccount` and the report states whether it took effect. The Windows Sandbox harness is a read-only mapped folder. Sandboxie `Save-State` writes a temp file and renames it, and a written-but-unreadable report is distinguished from a missing one. A `.bat`/`.cmd` path containing `%` is refused before Sandboxie's cmd launcher expands it. `.hta` and `.cpl` run through `mshta.exe` and `control.exe`, not `wscript.exe`/`cmd.exe`, in both backends. The "exited before acting" caveat also checks modified files and registry changes. Accepted residuals: TLS revocation stays disabled with pinned SHA-256 because the pinned artifacts verify and ClamAV databases are validated by libclamav; the pre-existing session-teardown concurrency advisory is unchanged; the watcher polls on a 250 ms floor rather than a period, and a process-cap or short-lived-child loss remains a sampling limit already stated by the polling caveat. Verified: 206 core tests passed (2 ignored), 4 app tests, fmt, clippy. Released as v0.7.1 (tag `v0.7.1`, commit 19b682f), CI run 47406074967 passed; `vcd.exe` SHA-256 `10f2a1b521f9c39232af1d972a929f23b81ce106b7f19cd6612acc9af09af55d` (18,682,368 bytes) and `virus-check-desktop.exe` SHA-256 `5a6e3f1f8e40e8a2cc194250c65dc37449603eee93063ea13a1997a4d28acd24` (28,903,424 bytes).

L7. Live Sandboxie probe after the review patch: `vcd detonate "$env:TEMP\vcd-probe.cmd" --backend sandboxie` ran the `.cmd` sample (`executed=yes`, 27 s). The probe exposed the box's own root files (`RegHive*` and `desktop.ini`) being listed as files the sample created. The watcher now excludes only the box root's `RegHive*`, `desktop.ini` and `DONT-USE.TXT`; the same probe then reported `files_created=0`, `files_modified=0`, no behavior findings. 207 core tests passed (2 ignored). Released as v0.7.2 (tag `v0.7.2`, commit 1e4fa33), CI run 47409299976 passed; `vcd.exe` SHA-256 `462da526b703544c8b7d09ce3f8643c52b802a3c2714c96478d7bfe2c7da3094` (18,682,880 bytes) and `virus-check-desktop.exe` SHA-256 `b9256070c9a9057809f28e5d04b9e03c9c5e203b8776814c0147f63979f83e70` (28,903,424 bytes).

