# Persistence depth

Extend observed persistence beyond Run keys, services, tasks and WMI: Startup folder files, Winlogon Userinit/Shell, IFEO Debugger, COM InprocServer32 and Defender disable values. Still observations with an ATT&CK technique, never a verdict.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. A created executable, script or shortcut under `...\Start Menu\Programs\Startup\` maps to `T1547.001 Startup folder persistence`. ETW `file-create` carries the PID; the file snapshot adds `(snapshot)`.
S2. A registry set/create under `...\Winlogon\Userinit`, `...\Winlogon\Shell` or `...\Winlogon\Taskman` maps to `T1547.004 Winlogon Userinit/Shell`. ETW carries the PID; the guest snapshot adds `(snapshot)`.
S3. A registry set/create under `...\Image File Execution Options\<image>\Debugger` maps to `T1546.012 Image File Execution Options debugger`. ETW carries the PID; the guest snapshot adds `(snapshot)`.
S4. A registry set/create under `...\CLSID\<id>\InprocServer32` maps to `T1546.015 COM InprocServer32 hijack`. ETW only; the guest snapshot does not enumerate every CLSID.
S5. A registry set/create of a `Disable*` value under a `Windows Defender` key maps to `T1562.001 Defender disable key`; the value name must be a whole path segment, so `DisableAntiSpywareBackup` is not a match. ETW carries the PID; the guest snapshot adds `(snapshot)`.
S6. Every finding keeps the existing observation caveat, dedupes by technique + detail, and respects the 50-finding cap. Ransomware and mass changes stay ahead of these rules.
S7. Tests cover each source and a benign counterpart (desktop file, Winlogon value that is not Userinit/Shell/Taskman, a non-Debugger IFEO value, LocalServer32, a Defender exclusion).
S8. The ETW caveat names registry rules, not only file creation/deletion.
S9. A missing registry key is skipped; an unreadable key records a collection warning. A single technique is capped at 10 findings (the global cap stays 50), and the report says when a technique reached its cap.
S10. The guest snapshot includes HKCU RunOnce and both IFEO views (including WOW6432Node). Reflected IFEO entries are deduped by a normalized key; the evidence keeps the original path.

## Tasks

- T1 rules and unit tests. S1-S6, S8. Done.
- T2 extend the Windows guest registry snapshot for Winlogon, IFEO and Defender. S2, S3, S5. Done.
- T3 live verification: Startup folder and registry changes in Windows Sandbox; ETW registry event in Sandboxie if the UAC is approved. S1-S5, S7. Done for S1-S5; COM verified in Sandboxie with host real-time protection temporarily off and the ETW UAC approved.
- T4 docs, version, release. S1-S8. Done.
- T5 review residuals: per-technique cap and snapshot error reporting. S9. Done.
- T6 snapshot coverage: HKCU RunOnce and IFEO WOW6432Node, with reflection dedupe. S10. Done.

## Log

L1. User approved the next persistence gaps: Startup folder, Winlogon Userinit/Shell, IFEO, COM InprocServer32 and Defender keys.

L2. Rules and snapshot implemented. A live Windows Sandbox run with a synthetic `.cmd` produced 9 observations: Startup folder (ETW + snapshot), Winlogon Userinit (ETW + snapshot), IFEO Debugger (ETW + snapshot), Defender `DisableAntiSpyware` (ETW + snapshot), plus `T1105` for the dropped startup file. Defender terminated the sample at 1.3 s after the first four actions. COM `InprocServer32` could not be written live: three attempts (literal CLSID, PowerShell path construction, environment-variable expansion) were killed at 0.9–3.1 s before the write. `T1546.015` stays unit-tested; the ETW registry path is otherwise proven by the live Winlogon/IFEO/Defender events. 188 core tests (186 + 2 ignored), fmt, clippy. Released as v0.5.0 (commit 204c0c9); assets `vcd 0.5.0` SHA-256 `c7ad33076e8f8919d191f6d22c8846f3a3a22f5ad6feb5188b71dcc7186ae9a7` and GUI `2f516ff39bedc3cd47ff4b723ef6adc76ffe4b264c6795d478c4871ff77e34e6`.

L3. Manual review of `3e3a5d9..HEAD`. One false positive fixed: the Defender rule used substring matching, so `DisableAntiSpywareBackup` looked like a disable key; the value name now needs a path boundary. Coverage added for `.url` in Startup, `registry-create` for COM, and a benign `DisableAntiSpywareBackup` value. The ETW caveat now says registry keys not covered by the snapshot, which is the exact gap for COM. 188 core tests (186 + 2 ignored), fmt, clippy. Released as v0.5.1 (commit 9d767d0); assets `vcd 0.5.1` SHA-256 `1c8db0d6840b6d2dc28a9556842505efce22a419a659668a87f565d3e448bd9a` and GUI `01d67334a9deba80cf9b83203dfc36d6d9204acc17c3f571f4d430b997e63a46`. GitHub did not create a workflow run for the tag, so the release was built with `cargo build --release --locked` from the tagged commit and published manually; the release digests match the local binaries.

L4. Review residuals fixed. Findings are capped at 10 per technique (the global cap stays 50) and the report adds `a single technique reached the 10-finding cap; additional findings of that technique may be omitted` when one reaches it. A live Windows Sandbox run with 15 dropped `.exe` files produced exactly 10 `T1105` findings and the cap caveat. Registry snapshot reads now distinguish a missing key (skipped) from an unreadable one (`Add-CollectionError`); a live guest run completed with no collection warnings. The COM ETW-only limitation remains accepted: a full CLSID snapshot is too expensive and would not cover Sandboxie. 190 core tests (188 + 2 ignored), fmt, clippy. Released as v0.5.2 (commit d6982e8); assets `vcd 0.5.2` SHA-256 `ff8c00478fca719bf635ba192dbe090770239230b1db77c78493b71f1b1b6e49` and GUI `7c9eddeda566320e79ce00c28486b8df55de41e90898562388b286a385164dfc`. GitHub Actions was delayed registering the tag runs, so the release was built with `cargo build --release --locked` from the tagged commit and published manually; the release digests match the local binaries.

L5. COM live verification. With host Defender real-time temporarily off, a Sandboxie run with ETW approved produced `T1546.015` for `HKCU\_classes\CLSID\{...}\InprocServer32`. The key-create and default-value events initially produced two findings for the same key (the second with a trailing backslash); `persistence_keys` now trims trailing backslashes before dedupe, and the repeat run produced exactly one finding. 190 core tests (188 + 2 ignored), fmt, clippy. Released as v0.5.3 (commit 4ce6238); assets `vcd 0.5.3` SHA-256 `511cacbd8c604eba13deed58abf3d5119c4ef073cc8ce5dcba0a683df8f97b37` and GUI `41c7649e3844ace6991ac808f9976fe4a1643f1bd5fbe0440ad697d6399dfc64`. GitHub Actions was still delayed registering tag runs, so the release was built with `cargo build --release --locked` from the tagged commit and published manually; the release digests match the local binaries.

L6. Closed the snapshot gaps. A live Windows Sandbox run wrote HKCU RunOnce and WOW6432Node IFEO; the snapshot captured both. IFEO is reflected into both registry views, so the same key appeared twice; persistence dedupe now normalizes WOW6432Node for `T1546.012`, keeping the original evidence path, and the repeat run produced 4 observations with one `T1546.012`. 193 core tests passed (2 ignored), fmt, clippy. Released as v0.5.4 (commit 5bfd840); assets `vcd 0.5.4` SHA-256 `2feaf699d4f4e2de5eabf16380c5f8a626e5ea7bb5816db24db1a866353eeb89` and GUI `1b0e4eb22bb6b74a3b7f7345111e286cdcbbc17b700eca319bdf43649993b2db`.
