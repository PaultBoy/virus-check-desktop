# Network behavior

Turn the existing TCP and ETW DNS telemetry into two observations: a burst of unique NXDOMAIN lookups compatible with a DGA, and a public TCP connection to an IP that no observed DNS answer resolved. Still observations with an ATT&CK technique, never a verdict.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. Ten unique NXDOMAIN answers (status 9003 or 3) within a 10-second window map to `T1568.002 DGA-like NXDOMAIN burst`. Duplicate names, successful answers and fewer than ten names do not fire.
S2. A TCP connection to a public IP that does not appear in any observed ETW DNS answer maps to `T1071 Direct-IP connection without observed DNS`. One finding per IP, with the first PID.
S3. Loopback, unspecified, link-local, private and multicast addresses are ignored; only public IPs are considered. Direct-IP detection runs only when ETW was active, because without DNS telemetry every connection would look direct.
S4. The findings are observations, dedupe by technique + detail, respect the 10-per-technique cap, and state that cached DNS answers are not mapped to an IP.
S5. Tests cover the positive and negative cases for both rules; a live Windows Sandbox run uses a synthetic NXDOMAIN burst and a public TCP connection.
S6. The Windows guest report scopes the TCP and UDP lists to the sample tree, matching Sandboxie; a service connection is not listed as the sample's traffic.

## Tasks

- T1 DGA and direct-IP rules with unit tests. S1-S4. Done.
- T2 caveats and README. S4. Done.
- T3 live verification. S5. Done.
- T4 docs, version, release. S1-S5. Done.
- T5 review: scope the Windows guest TCP/UDP report to the sample tree. S6. Done.

## Log

L1. User approved the network layer: direct-IP connections without DNS and DGA-like NXDOMAIN bursts, after the persistence and command-line work.

L2. Rules implemented. A live Windows Sandbox run with networking enabled made 20 `.invalid` lookups and a `TcpClient` connection to `1.1.1.1:443`. The first run flagged `204.79.197.203` from `MpDefenderCoreService` because connections were not scoped; direct-IP now filters by the sample tree. The repeat run produced `T1568.002` (10 unique NXDOMAIN names in 10 s) and `T1071` for `1.1.1.1` only. The DNS cache was empty; the caveat states that cached lookups are not mapped to an IP. 200 core tests passed (2 ignored), fmt, clippy. Released as v0.6.0 (commit 23682ed); assets `vcd 0.6.0` SHA-256 `c554fa148017b1e420d06c5b4af11b82a24f9e219ff9df2cccc6c40cc5423ffa` and GUI `a4e591daed5052d801038de4c10085f97f27f007597ef95ecfc9eda6047bc72f`.

L3. Manual review of the network span. The Windows guest still reported TCP and UDP entries from guest services: its collection check used the full process list, unlike Sandboxie's final `inScope` filter. The final report now reduces both lists to the sample tree. A live repeat produced 2 observations (`T1568.002` and `T1071`) and only `1.1.1.1:443` in the connection list; UDP was empty. 201 core tests passed (2 ignored), fmt, clippy. Released as v0.6.2 (commit 067a5cf); assets `vcd 0.6.2` SHA-256 `f3ebd42b6234eb73bc3c75398c5801920f2075a304b4fe8a1e27695760e549a0` and GUI `c3af55b1ad7f1093b020fe471e649fc3c567dcb1b2128f91d93aee16c41aae9b`.
