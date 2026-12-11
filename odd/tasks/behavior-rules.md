# Behavior rules: level 2

Turn the captured evidence into observed behavior mapped to ATT&CK techniques, labeled as observations. No opaque score, no automatic malware verdict, no technique invented from a weak signal: if a signal is only context (a TCP connection, a DNS lookup), it stays evidence and is not dressed as a technique.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. Additive model: `BehaviorFinding { technique, title, detail }` and `Detonation.behaviors` with a serde default, so old reports parse as an empty list and the JSON keeps its existing shapes.

S2. High-confidence rules, computed from the report after the dropped scan:
   - `T1547.001` Run/RunOnce registry key: `registry-set`/`registry-create` ETW events and `registry_changed` entries whose path contains `\CurrentVersion\Run`.
   - `T1543.003` Windows service: a `service:` persistence entry.
   - `T1053.005` Scheduled task: a `task:` persistence entry.
   - `T1546.003` WMI event subscription: a `wmi:` persistence entry.
   - `T1204.002` Office application spawned a shell: a process whose parent is an Office image and whose image is a shell/script host.
   - `T1059.001` PowerShell with an encoded command: a `powershell.exe`/`pwsh.exe` process whose command line contains `-enc` or `-encodedcommand`.
   - `T1105` Dropped executable or script: a created file event whose extension is executable or script.
   A generic TCP connection or DNS query is not a technique by itself; those stay in their evidence sections.

S3. Deterministic order, deduplication by technique + detail, and a 50-finding cap. Every rule reads only data the report already carries; no new system call and no new privilege.

S4. Honesty: the report states that these are observations for orientation, that benign software can trigger them, and that they are not a verdict. No numeric score.

S5. CLI and GUI show an "observed behavior" section with technique, title and detail, in Spain Spanish for the UI labels. JSON exposes the same list.

S6. Verified with unit tests over synthetic evidence and a real guest sample that writes a Run key, creates a service, a task and a WMI subscription, drops an executable and starts an encoded PowerShell; fmt, clippy, docs and release.

## Tasks

- T1 core: `BehaviorFinding`, `analyze`, rules, dedupe, cap, tests. S1-S4.
- T2 integration: compute after the dropped scan, central caveat, old-report parsing. S1, S4.
- T3 CLI/GUI/i18n: section and note. S5.
- T4 verification: synthetic tests plus the real guest sample. S6.
- T5 docs, version, release. S1-S6.

## Log

L1. User asked to proceed with level 2 after level 1 was completed: behavior interpreted as ATT&CK observations, not a verdict and without an opaque score.

L2. Scope decision: only rules with a direct evidence line are mapped. A generic outbound connection or a DNS lookup is not mapped to a technique by itself; the evidence sections already show them, and mapping them would overclaim. An Office-parent rule, encoded PowerShell, persistence surfaces and dropped executables are concrete observations.

L3. Implemented. The core module computes seven rules from the report after the dropped scan: Run/RunOnce keys from ETW and the snapshot, service/task/WMI persistence, Office parent spawning a shell, encoded PowerShell, and created executable/script files. Findings are deduplicated by technique + detail and capped at 50; the central caveat says they are observations for orientation, not a verdict. CLI and GUI show the section in English and Spain Spanish.

L4. Verified with a guest sample that set a Run key, created a service, a task, a WMI subscription, dropped cmd.exe as cd-drop.exe and started an encoded PowerShell. The report showed 10 observations: Run key (ETW and snapshot), service, task, three WMI pieces, encoded PowerShell and the dropped executable, with the caveat. The run exposed a real path bug: the registry parser joined a multi-segment RelativeName with a reused BaseObject, growing a 1,300-character path for WMI keys. The join now applies only to a single-segment name; the multi-segment name is already the path. Both scripts carry the guard and tests pin it. 171 tests (169 + 2 ignored), fmt, clippy.

L5. Released as v0.3.0 (commit 4cc0790); asset `vcd 0.3.0` SHA-256 941c77d45ec70889a50bbc55cfa596ae88fd84df91ff0995f8c36ca4e4fb1ab3.
L5. Mirror pending: the Engram `mem_save` for `odd/behavior-rules/tasks` was refused with `foreign-project` on 2026-12-02; this local document is the source. See the same note in `odd/tasks/telemetry-depth.md`.

L6. Sandboxie verified with the published v0.3.0 asset: a .bat set a Run key, copied cmd.exe to %USERPROFILE%\\vcd-drop.exe and started an encoded PowerShell. The report showed 4 observations: Run key create and set with clean HKCU\\...\\Run paths, T1059.001 for the encoded PowerShell (pid 25780) and T1105 for the dropped executable in the box. Sandboxie's caveat states that services, scheduled tasks and WMI are host-level and are not attributed, so those rules only appear in the guest. No corrupt registry paths.

L7. Manual review (risk, resilience, reliability plus a refuter) over the unreviewed span v0.1.31..HEAD. Fixed: T1105 read the unattributed file snapshot; it now reads attributed ETW ile-create events. The process rules (Office parent, encoded PowerShell) now scope to sample_pid and its descendants, not every process the guest started. Run-key matching is exact, so RunMRU/RunServices no longer false-positive. PowerShell's __PSScriptPolicyTest_*.ps1 is excluded as interpreter noise. Residual: persistence/UDP snapshot failures are silent; a DNS-heavy sample can hit the 2,000 ETW cap (truncation is reported); a system task/service created during the guest run could appear in the snapshot diff; the 30 s UAC prompt blocks the desktop if ignored; rules that need attribution are omitted when ETW is unavailable. Re-verified the guest (10 observations) and Sandboxie (4) with the fixes; 174 tests (172 + 2 ignored), fmt, clippy. Released as v0.3.1 (commit b08452c); asset `vcd 0.3.1` SHA-256 55ca55eb906627f68e9394ba13d0f59282d5c9952478e9c0cc1d0b619c96c2f2.

L8. Both residuals from L7 are closed. `collection_errors` in the report records UDP and persistence failures as `collection warning` caveats, and a failed snapshot skips its diff. When ETW is unavailable, the behavior section adds that the rules needing ETW attribution (file creation) were not evaluated. Verified: the normal guest run kept 10 observations and zero collection errors; a Sandboxie run with the UAC declined showed the encoded-PowerShell observation plus both caveats (attribution and ETW failure) and no collection warning. 176 tests (174 + 2 ignored), fmt, clippy. Released as v0.3.2 (commit fc2a61d); asset `vcd 0.3.2` SHA-256 4297151f075cacbfccf752398fe7c9f3a7b5fb51cee6ca5959341fb43eb4e26d.

L9. Residual 3 is closed: DNS has its own ETW budget (1,000) separate from the 2,000 for process/file/registry, so a DNS flood cannot displace the main evidence. Verified with 1,100 queries in the guest: 1,000 dns-query events kept, file and process events intact, `etw_truncated` reported per type. See etw-events L11.

L10. T1486 Data encrypted for impact: three files with a known ransomware extension or one ransom note (`@Please_Read_Me@`, `HOW_TO_DECRYPT`, ...) in the file snapshot produce an observation. Verified with a synthetic guest sample: three `.wncry` files and the note produced the T1486 entry with the note in the detail. WannaCry's dropped-file scans can stay Inconclusive because encrypted files are not engine-detectable; the behavior section now names the encryption pattern. 178 tests (176 + 2 ignored), fmt, clippy. Released as v0.3.6 (commit c744454); assets `vcd 0.3.6` SHA-256 3c065199e0f41f9e825f33ba60c43d4222284f97b85bc7232dc3d6ddbf05fdd3 and GUI 693a5ba5ca873d4ea032fa08c9e116a16f48cafc5d7f625e2cf59c4fe5fc06c1.

L11. T1486 is backend-agnostic. Verified again in Sandboxie with the published v0.3.6 asset: the synthetic note at `C:\Sandbox\...\Desktop\@Please_Read_Me@.txt` produced the observation even with ETW unavailable, because the rule reads the file snapshot. The guest run also produced it. Persistence rules (service/task/WMI) remain guest-only; T1105/T1547 need ETW attribution.

L12. Mass changes, not only signatures. Non-cache file events now produce T1486 for 30 or more modified files or 100 or more created files; attributed ETW file-delete events produce T1485 for 30 or more deletions. PowerShell `__PSScriptPolicyTest_*` files are excluded from the deletion count and example. Verified in the guest: 160 files created and 40 deleted produced T1486 (120 created) and T1485 (40 deletions, example `f1.dat`). The modification threshold is unit-tested (30 modified files; cached modifications excluded). 181 tests (179 + 2 ignored), fmt, clippy. Released as v0.3.7 (commit b965797); assets `vcd 0.3.7` SHA-256 2653df0508633658008f25ef122382f84b336575656f98e1e12cddf2ca2d8792 and GUI 7cf6118f0643ab34c803f1f8f74f92b4fbbd5533c1c9ab0adee652cf51ca9898.

L13. Review of v0.3.4..HEAD. T1105 and T1485 no longer count ETW events under the known guest caches (AppData\\Local\\Packages, AppData\\Local\\Microsoft\\Windows, AppData\\Local\\Microsoft\\Edge, CatRoot2); a browser cache cleanup or a cache DLL is not a dropped file or data destruction. The cache fragments are case-insensitive and the rules have tests. 183 tests (181 + 2 ignored), fmt, clippy. Released as v0.3.8 (commit 7eb0eaf); assets `vcd 0.3.8` SHA-256 9309729622d642d99f7a28999d093ac884317dd72242635b302373013d6ce61f and GUI 6d8c1ac388f259f9d9f6f74e9c004d6e64ff61afa134c1deddd964756352afe1.

L14. User report (2026-12-11): "En el apartado de impacto ... describe cualquier programa que cree numerosos archivos como un programa compatible con ransomware: además, no sé si es capaz de describir si el comportamiento de un programa concreto es compatible con otros tipos de malware." Volume alone is no longer impact evidence: removed the 30-modified/100-created T1486 rules and the 30-deletion T1485 rule; installers, build tools and backups cross those counts without encrypting or destroying anything. T1486 remains for a ransom note or 3+ known ransomware extensions. Added `MalwareKind`/`malware_kinds`: compatibility labels only with combined evidence (ransomware T1486/T1490; infostealer T1003/T1555/T1552/T1539; loader T1105/T1574 with T1059/T1218/T1204; worm T1046/T1210 with T1021/T1570; backdoor T1071/T1095/T1571 with T1547/T1543/T1053; wiper T1485/T1561), shown in the UI under the behavior summary. Live: a 160-file probe produced 0 behaviors; a ransom-note probe produced T1486 with the note. Unit tests cover the empty and single-signal negative cases; the independent review added probes for volume+note, two extensions and every compatibility alternative. 301 core tests (3 ignored), 15 app tests; fmt and clippy clean. See L15 for the release.

L15. Release. v0.11.9 (tag `v0.11.9`, final commit d599e36), CI run 48798445423 passed; both release assets scan clean with Defender 1.465.34.0. See the UX log L38 for the hashes.
