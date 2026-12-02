# Telemetry depth: the rest of level 1

Complete the remaining level 1 telemetry before moving to interpretation (level 2): per-process DNS, UDP endpoints, persistence surfaces in the guest, and hashes for modified files. Additive fields only; both backends and both interfaces keep the same report.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. DNS per process: add `Microsoft-Windows-DNS-Client` (`{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}`), keyword `0x8000000000000000`, level `0x4`, to both ETW sessions. Parse event 3008 (`QueryName`, `QueryType`, `QueryStatus`, `QueryResults`) into `etw_events` as `dns-query`, PID from `Execution.ProcessID` filtered to the sample tree, detail `name -> answers` or `name (status N)`. No new schema field. The global DNS cache stays as a fallback and its caveat says it is not per-process.

S2. UDP endpoints: poll `Get-NetUDPEndpoint` in both backends, keep sockets owned by in-scope PIDs, dedupe by local endpoint + pid, cap at 50. New tolerant `udp` list `{local, pid, first_seen_ms}` parsed into the report and `Detonation`. CLI and GUI show it; the caveat says a bound UDP socket is not proof of traffic and has no remote peer.

S3. Persistence (Windows Sandbox guest only): diff services (`Win32_Service` name + path) and scheduled tasks (`TaskPath` + `TaskName` + action) before/after the run, and enumerate permanent WMI subscriptions (`root\subscription` filters, consumers, bindings) after it. New tolerant `persistence` string list (`service: ...`, `task: ...`, `wmi: ...`), capped at 50. Sandboxie states that host services, tasks and WMI are not attributed; its HKCU Run writes remain visible through ETW. CLI and GUI show the section.

S4. Modified-file hashes: hash modified files too, inside the existing 20-file/5 MiB hash budget; `file_events[].sha256` is populated for modified files. Copy and scan budgets stay created-only.

S5. Additive and tolerant: every new field has a serde default, old reports keep parsing, a malformed element is counted and skipped, and no existing JSON shape changes.

S6. Honesty: every new source states its limits; a failed ETW still leaves polling; the guest snapshot is not host-wide truth; absence is not proof.

S7. Verified with real detonations: a DNS lookup with networking enabled, a bound UDP socket, a guest service/task/WMI item, and a pre-existing file modified by the sample. fmt, clippy, tests, docs and release.

## Tasks

- T1 core model: `SandboxUdpEndpoint`, `udp`, tolerant parsing, `persistence`, `malformed_*`, Detonation plumbing, timeline/CLI/GUI helpers. S2, S3, S5. done.
- T2 scripts: DNS provider and parser in both; UDP polling in both; modified hashing in both; guest persistence snapshots. S1-S4. done.
- T3 CLI/GUI/i18n: UDP and persistence sections, caveats. S2, S3, S6. done.
- T4 tests: DNS provider/parse, modified hash condition, UDP parsing, persistence tolerance, caveat text. S1-S5. done.
- T5 verification: Windows Sandbox with network and a DNS/UDP/persistence sample; Sandboxie with UDP and ETW DNS; modified file. S7. done.
- T6 docs, version, release. S1-S7. done.

## Log

L1. User asked to proceed with the remaining level 1 items first: per-process DNS, UDP endpoints, services/tasks/WMI keys, and hashes of modified files. Level 2 (behavioral interpretation) stays after this.

L2. Feasibility checked on this machine: the DNS Client provider is `{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}`; event 3008 has `QueryName`, `QueryType`, `QueryOptions`, `QueryStatus`, `QueryResults`; its keyword is `0x8000000000000000`. `Get-NetUDPEndpoint` exposes local address, port, owning pid and creation time. `Get-ScheduledTask` exposes task name/path/state; `Win32_Service` exposes name and path. The guest runs as administrator, so services/tasks/WMI are observable there; Sandboxie runs the sample as the user, so host services/tasks/WMI are out of reach and must be stated.

L3. Implemented. Both ETW sessions add the DNS provider and map event 3008 to `dns-query` (`name -> answers`, or `name (status N)`), filtered to the sample tree by `Execution.ProcessID`; the global DNS cache list stays as a fallback. Both backends poll `Get-NetUDPEndpoint`, keep in-scope owners, dedupe and cap at 50; the report carries `udp`/`malformed_udp` and states that a bound socket is not traffic. The guest snapshots services, scheduled tasks and WMI filters/consumers/bindings before and after, and adds new or changed entries as `persistence` (cap 50); Sandboxie carries the caveat that host-level persistence is not attributed. Modified files are hashed inside the same 20-file/5 MiB budget.

The host verification exposed a real usability defect: the 15 s UAC window was too short, so a person reading the prompt answered after the watcher had already given up and the run fell back to polling. The window is now 30 s, still bounded; three runs that failed at 15 s succeeded at 30 s.

L4. Verified. Windows Sandbox with networking: `dns-query` at +4024 ms with the `powershell` PID and `example.com -> 2606:4700:10::6814:179a;…;::ffff:172.66.147.243`; a bound UDP socket reported as `0.0.0.0:53535` with its PID; a sample creating a service, a scheduled task and a WMI subscription produced 5 `persistence` entries (`service: VCDTest`, `task: \VCDTest`, WMI filter/consumer/binding); 17 modified files got a SHA-256 inside the budget. Sandboxie: `dns-query` for `example.com` with PID 11760, UDP `0.0.0.0:53536`, 802 ETW events, no leftovers. 162 tests (160 + 2 ignored), fmt, clippy. Released as v0.2.0 (commit b1c1c17); asset `vcd 0.2.0` SHA-256 e1ed8d9e88a69973f1c8455e154ce58e10d3b99956559091f1e23281314e73f2.L5. Mirror pending: the Engram `mem_save` for `odd/telemetry-depth/tasks` was refused with `foreign-project` on 2026-12-02 (the runtime session could not be resolved); this local document is the source. Retry the mirror after reopening the session in the project.

L5. Collection failures are no longer silent. The guest and watcher append `collection_errors` (`UDP endpoints: ...`, `persistence (services|scheduled tasks|WMI subscriptions): ...`) and the central report turns each into a `collection warning` caveat; a failed persistence snapshot returns `null` and its diff is skipped, so an unread surface cannot look like nothing changed. The hash-skip caveat now says files, not created files, because modified files use the same budget. Verified with a normal guest run (10 observations, no collection errors) and the decline run in behavior-rules L8. 176 tests (174 + 2 ignored), fmt, clippy. Released as v0.3.2 (commit fc2a61d); asset `vcd 0.3.2` SHA-256 4297151f075cacbfccf752398fe7c9f3a7b5fb51cee6ca5959341fb43eb4e26d.

L6. Review of v0.3.2/v0.3.3 closed the silent TCP gap: Get-NetTCPConnection now runs with -ErrorAction Stop and a one-shot collection_errors entry in both backends, like UDP. Add-CollectionError deduplicates the persistence messages when the before and after snapshots fail with the same text. 176 tests (174 + 2 ignored), fmt, clippy. Released as v0.3.4 (commit 52bec6e); asset `vcd 0.3.4` SHA-256 627710ad062eeef82626631c90b26189f96e2e74eec58ae00d7f5cabb16c6d96.

L7. Sandboxie launch and process identity. `/hide_window` was attempted and rejected: on the installed Sandboxie-Plus 5.74.1 it triggers `SBIE2205 Service not implemented: Console`, a Sandboxie error window, so it was removed. `/nosbiectrl` also returns exit 1 and breaks the launch. A hidden desktop attempt with `CreateProcess` failed with error 123 (invalid name); hiding arbitrary sample windows in Sandboxie needs the correct window station and is not shipped, so use Windows Sandbox for GUI malware. The watcher excludes the harness chain (watcher, CLI, shell) from sample detection and force-records the sample root and descendants; before this, the CLI command line carried the sample path and could be taken as the sample root, leaving the report empty. Verified with a long .bat: cmd -> powershell captured with ETW active. 178 tests (176 + 2 ignored), fmt, clippy. Released as v0.3.6 (commit c744454); assets `vcd 0.3.6` SHA-256 3c065199e0f41f9e825f33ba60c43d4222284f97b85bc7232dc3d6ddbf05fdd3 and GUI 693a5ba5ca873d4ea032fa08c9e116a16f48cafc5d7f625e2cf59c4fe5fc06c1.


L8. Review of v0.3.4..HEAD: the sample-scope fallback and the final process filter now exclude the harness PIDs as well. The watcher, the CLI and the shell all carry the sample path in their command lines; before this they could still be selected by the fallback even though detection already ignored them. A test pins the three harness checks. 183 tests (181 + 2 ignored), fmt, clippy. Released as v0.3.8 (commit 7eb0eaf); assets `vcd 0.3.8` SHA-256 9309729622d642d99f7a28999d093ac884317dd72242635b302373013d6ce61f and GUI 6d8c1ac388f259f9d9f6f74e9c004d6e64ff61afa134c1deddd964756352afe1.
