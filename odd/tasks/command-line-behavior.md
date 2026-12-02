# Command-line behavior

Read the command lines of the sample tree and label known proxy execution, download cradles, credential dumping, defense evasion, recovery inhibition and log clearing as ATT&CK observations. Still no score and no verdict: a legitimate administrator can run the same commands.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. Rules over `processes[].name` and `processes[].command`, scoped to `sample_pid` and its descendants:
   - `T1218.005` MSHTA with a URL or `javascript:`/`vbscript:`; `T1218.010` Regsvr32 with `/i:http`, `/i:https` or `scrobj.dll`; `T1218.011` Rundll32 with `javascript:`.
   - `T1105` Certutil `urlcache`/`verifyctl` with a URL, bitsadmin `transfer` (both `/` and `-` switches), and PowerShell `DownloadString`/`DownloadFile`/`Invoke-WebRequest`/`Invoke-RestMethod`/`Net.WebClient`/`Start-BitsTransfer`.
   - `T1140` Certutil `decode`/`encode` (both `/` and `-`); `T1197` BITS job (`create`/`addfile`); `T1047` `wmic process call create`.
   - `T1003.001` ProcDump against `lsass`, `rundll32 comsvcs.dll MiniDump`, Mimikatz/Sekurlsa; `T1003.002` `reg save` of SAM/SECURITY/SYSTEM when `save` precedes the hive; `T1003.003` `ntdsutil` IFM/create full.
   - `T1562.001` AMSI bypass, `Set-MpPreference` disabling real-time/IOAV/script scanning, `sc stop/config WinDefend`, Defender `DisableAntiSpyware`.
   - `T1490` `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit recoveryenabled no`; `T1070.001` `wevtutil cl`.
S2. Every finding includes the command snippet and PID; dedupe by technique + detail; cap 50. The polling caveat already says very short-lived processes can be missed.
S3. The caveat remains explicit: observations for orientation, not a verdict; benign software and administrators run the same commands.
S4. Unit tests per group, including a benign counterpart and a process outside the sample tree; one live guest run with a PowerShell download cradle. MSHTA proxy execution could not be exercised live because Defender detects `mshta` with script URLs (`Trojan:Win32/MshtaLolBin.B`) on the host, and the Windows Sandbox guest could not disable real-time protection (tamper protection), so that rule stays covered by unit tests.

## Tasks

- T1 rules and unit tests. S1-S3. Done.
- T2 live guest verification. S4. Done with the MSHTA limitation above.
- T3 docs, version, release. S1-S4. Done.
- T4 name the guest Defender state in the caveats. S3. Done.

## Log

L1. User asked for the command-line layer after the mass-file behavior: LOLBins, download cradles and credential-dump command lines, as the next completeness gap.

L2. Rules implemented in `behavior.rs` and scoped through the existing sample-tree set. Live verification: a Sandboxie run with a hidden PowerShell cradle produced `T1105 Ingress tool transfer` with the real command and PID. MSHTA was blocked before it could be sampled: Defender reported `Trojan:Win32/MshtaLolBin.B` on the host, and the Windows Sandbox guest kept real-time protection enabled (`defender_disabled=false`), so the guest also blocked it. Proxy-execution rules remain unit-tested only; the environment's protection is not weakened for a test. 183 tests (181 + 2 ignored), fmt, clippy.

L3. The guest Defender state exposed a missing caveat. When `defender_disabled` is false, the report now states that real-time protection could not be disabled and that the guest's Defender can block or remove the sample before it acts; when true, the existing caveat remains. A unit test pins both strings. README corrected: the guest attempts the change, and the report says whether it succeeded.

L4. Ransomware and mass changes are evaluated before every event-list rule, and a test proves 60 dropped executables, 60 Run keys and 30 deletions still leave `T1486` and `T1485` in the capped list. The Defender caveat was verified live with a trivial Windows Sandbox run: `real-time protection inside the sandbox could not be disabled, so the guest's Defender can block or remove the sample before it acts`. Released as v0.4.0 (commit e84f5a0); assets `vcd 0.4.0` SHA-256 `20fff78c771c1a3786f06040992c33f957520ab749d99e63ad10016f97887646` and GUI `0b8cf3aefde7ba95acfa1a1f1a7a8e3ce7a3897061ce3aab0d72ff8835232457`. 184 core tests (182 + 2 ignored), fmt, clippy.

L5. Manual review of `af95afc..HEAD`. Four findings fixed: (1) the cap still let 50 Run keys hide ransomware, so `T1486`/`T1485` now run before every event-list rule; (2) `certutil -urlcache * delete` (cache cleanup) produced a false `T1105`, so a certutil download now requires a URL; (3) certutil and bitsadmin accept `/` and `-` switches and only the slash form was covered; (4) `reg query HKLM\SAM /v Save` could look like a `reg save` dump, so the subcommand must precede the hive. Tests include the benign cache cleanup and registry query, and the 60-Run-key flood. 184 core tests (182 + 2 ignored), fmt, clippy. Released as v0.4.1 (commit f44b0ab); assets `vcd 0.4.1` SHA-256 `6facae2912d6dbff83b15d9a6b80f7adc9ad18cf4c1c3275563caeea6e76b64d` and GUI `3eeafcbb53ad7081a1978f3d9896794f4fb1f8fd4e65c1e68af9a04032a88e53`.
