# Campaign runs (phase 4)

Objective: run a sample several times in fresh sandboxes, with later runs lasting
longer, and report the union of observed behavior with the run numbers where each
finding appeared. Branch: `main`. Delivery: work-unit commits on `main` plus a
release, as in the previous phases. Runner: `cargo test --workspace`.

## Specs

S1. A campaign is opt-in. `vcd detonate <path> --runs N` accepts N from 1 to 5
(default 1). With N=1 the command is the existing single run: same output shape,
same exit codes, same behavior. With N=2..5 the command runs the sample N times
sequentially and prints or serializes a campaign. `--runs 0`, `--runs 6`, a
non-numeric value and a missing value are rejected with exit 2 and a message.
The desktop app offers 1 to 3 runs in the detonation dialog; 1 keeps the current
single-run view.

S2. Every run is isolated. Each run gets a fresh timestamped workspace and a
fresh sandbox; no process, box or file state is shared. The existing
detonation mutex is held for the whole campaign, so another detonation cannot
start between the runs. The run plan escalates: run k (1-based) uses
`duration = base duration × k` capped at 300 s and
`timeout = max(base timeout × k, duration + 30 s)` capped at 900 s. The plan is
part of the campaign output and its caveat.

S3. The campaign is a new object, not a mutated single report:
`Campaign { sample, backend, plan, runs, failures, behaviors, duration_ms,
caveats }`. Each completed run keeps its full `Detonation` as
`runs: [{ run, report }]`; a failed run is recorded as
`failures: [{ run, error }]` and does not discard the other runs. `behaviors` is
the union of the runs' findings, deduplicated by technique, title and an
identity normalized without the per-run pid and `(snapshot)` suffix, with the
1-based run numbers where each was observed in order; the union keeps the first
detail (without its trailing pid) and every run's report keeps its own pid and
source. A campaign with no completed run exits 2. A campaign where every
completed run has an error, or timed out before acting, also exits 2. JSON with
`--runs N>1` serializes the campaign; the text output prints the plan, the union
findings with run numbers, one line per run, failures and caveats, and points to
the JSON for full per-run evidence.

S4. The desktop app supports the campaign without changing the single-run view.
The dialog has a runs selector (1-3). With 1 it calls the existing path. With
2-3 the worker runs `detonate_campaign`, and the report area shows the campaign
title, the union behaviors with their run numbers, one summary line per run,
failures and the campaign caveats, plus each completed run's full report in a
collapsed section. UI copy follows the existing English/Spanish i18n.

S5. Tests cover: the plan caps and timeout floor, behavior union with run
numbers and stable order, a failed run preserved next to completed ones, a
campaign with no completed run, CLI `--runs` parsing (1, 5, 0, 6, missing,
non-numeric) and the live path. A live Sandboxie campaign of 2 runs on
`probes/hive-probe.cmd` proves distinct workspaces and the same finding with
runs [1,2] in both runs.

S6. Documentation and release: README detonation options and campaign
semantics, this document, version 0.10.0, release with asset hashes in the log.
No change to the phase 3 evidence contract: a campaign is orchestration, and
every run keeps the existing per-run caveats.

## Tasks

- T1 Core campaign: plan, aggregation, campaign execution under one mutex, exports and tests. S1-S3, S5. Done (0.10.0): `Campaign`, `CampaignPlan`, `CampaignRun`, `CampaignBehavior`, `CampaignFailure`, `detonate_campaign`; one mutex for the whole campaign; six core tests.
- T2 CLI: `--runs`, campaign output and exit codes, help text and parser tests. S1, S3, S5. Done (0.10.0): `--runs 1-5`, JSON campaign, text summary, exit 2 when no usable run, `parse_runs` test.
- T3 App: runs selector, worker event, campaign view, i18n and tests/check. S4, S5. Done (0.10.0): 1-3 selector in the backend dialog, `DetonateCampaign`/`Campaign` events, union view with run badges and collapsible per-run reports, English/Spanish strings; compiles and clippy clean.
- T4 Docs, live campaign, version 0.10.0 and release. S6. Done (0.10.0): README and this document, live Sandboxie campaign of 2 runs, tag `v0.10.0` and assets recorded below.

## Log

L1. User request: "Si, arma la fase 4". The accepted proposal is multiple runs
plus anti-evasion profiles (escalating durations) reusing the existing host
orchestration, not the network C2 work or new rule families. Forecast: roughly
600-800 authored lines across core, CLI, app and docs; delivery stays on `main`
with work-unit commits and one release, as in phases 2 and 3.

L2. Design decisions. A campaign is a separate object, so the single-run report
shape and exit codes stay unchanged. The detonation mutex is acquired once by
`detonate_campaign` and the per-run body moved to `detonate_locked`, so another
process cannot interleave between runs. Run k lasts duration × k (cap 300 s)
with timeout = max(timeout × k, duration + 30 s) (cap 900 s). The union keeps
the first detail but drops the per-run pid and normalizes the key without the
pid and `(snapshot)` suffix: the first live campaign exposed that the ETW pid
made the same finding look different in each run. Each run's report keeps its
own pid and source.

L3. Live evidence. `vcd detonate probes\hive-probe.cmd --backend sandboxie
--duration 10 --timeout 120 --runs 2 --json`: 103.8 s, plan 10 s/120 s and
20 s/240 s, two completed runs, no failures, distinct workspaces, and the union
shows `T1547.001` with `runs [1,2]`. `--runs 0` exits 2. 280 core tests
(3 ignored: manual ClamAV, Sandboxie installer download and the live hive),
1 CLI parser test, 1 walker + 1 ETW parser + 2 jail + 3 SNI integration tests,
9 app tests; fmt and clippy clean.

L4. Independent review of 4237129..190afb7 found three blockers: the campaign's
per-run collapsible report passed no view, so the process tree and timeline were
empty; no test reached the timeout floor; and the release was claimed before it
existed. Fixed: `render_campaign` builds each run's `DetonationView`; tests cover
the plan floor/caps, pid plus snapshot normalization, distinct evidence and a
JSON round trip; the i18n campaign labels have a test. Advisories fixed: the
workspace path now carries a process-local sequence so two runs cannot share a
directory even if the first fails in the same millisecond; the union strips only
a trailing ` (pid N)` instead of truncating at any literal; the CLI text notes
the 40-finding display cap; the campaign title uses the planned count. No new
process spawn was added: the high-risk `process_boundary` signal came from the
app's `worker::Command` enum name, not from a shell.

L5. Recheck at 8b81a6e: the three blockers are fixed and no new blocker
appeared. Non-blocking note kept as is: each run's `DetonationView` is built
before the collapsed header opens, so it is computed on every repaint; the view
is small and capped by the run count.

L6. Release. v0.10.0 (tag `v0.10.0`, commit 8b81a6e), CI run 48304102243 passed;
`vcd.exe` SHA-256
`6c60b4d495ba7ec67db525251c0fd843ddf161a1af8a1877fcceed55264b77b6` (18,954,240
bytes) and `virus-check-desktop.exe` SHA-256
`af9a990bb9aca571bbd516eb6573f5932e22eb3c928b6d22eef3a167956cf79e` (29,206,528
bytes).

L7. Review disposition (2026-12-09): the manual independent review is accepted
as the review for phase 4. The native Gentle AI lineage
`review-c52734936f260d6f` could not collect reviewer results (the OpenCode
review transport returned `relay_unavailable`) and remains in `reviewing`; it is
not an approval and does not gate the v0.10.0 release.
