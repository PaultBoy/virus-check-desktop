# Virus Check Desktop

Local malware triage for Windows. Files are analyzed on your machine: nothing is
uploaded, and the tool imposes no size cap of its own.

## Install

Download the latest release from GitHub releases and run it; there is no runtime
to install.

- `VirusCheckDesktop-Setup-<version>.exe` — per-user installer (no administrator prompt)
- `virus-check-desktop.exe` — the portable desktop app
- `vcd.exe` — the command line (`scan`, `detonate`, `sandbox`)

The installer places the app under `%LOCALAPPDATA%\Programs\Virus Check Desktop`,
creates a Start Menu shortcut, offers an optional desktop icon, ships an
uninstaller, and registers a context-menu entry for files and folders
(**Scan with Virus Check Desktop** / **Analizar con Virus Check Desktop**) so a
file or folder can be scanned without locating the executable. The context-menu
task is checked by default and can be disabled on the tasks page. Entries are
per user; uninstalling removes them.

Releases are built by GitHub Actions on every tag. See **Build and test** to
build from source.

## Updates

On startup, and whenever **Check for updates** is pressed, the app asks the
GitHub Releases API for the latest release and compares it with its own version.
The status bar shows whether the app is up to date or which version is
available; a button re-checks. When a newer release exists, a prompt opens
automatically (and again after a manual check): **Download and install** updates
on the copy's own channel. An installed copy (an Inno Setup install, recognized
by its uninstall entry or `unins000.exe`) downloads the release setup into
`%LOCALAPPDATA%\VirusCheckDesktop\updates`, verifies the `sha256` digest
reported by the GitHub API, refuses a missing or mismatched digest, and opens
the verified installer, which closes and restarts the app. A portable copy
downloads the release's `virus-check-desktop.exe`, verifies it the same way,
stages and verifies a copy next to the running executable, renames the running
file to `<name>.old`, puts the new executable in its place, starts it and
closes the old instance; the `.old` backup is removed on the next start (a
read-only folder reports the replacement error in the prompt). **Not now**
declines and leaves the available version in the status bar. No inline Download
or Install button is shown in the main window. No scan data is sent: the request
only carries the app version in its User-Agent. Automatic checks are skipped in
smoke mode.

## Status

Working end to end: static analysis (content typing, PE structure, YARA-X,
ClamAV, Defender), directory scans with a managed ClamAV daemon, optional
detonation in Windows Sandbox or Sandboxie, and the desktop app. The task log
and the decisions behind it live in `odd/tasks/virus-check-desktop.md`.

## What it does now

```
vcd scan .\invoice.pdf
vcd scan .\samples\        # whole tree, one ClamAV database load for all files
```

- Types the file from its magic bytes, not its extension.
- Computes MD5, SHA-1 and SHA-256 in one streaming pass, so memory use is
  independent of the file size.
- Flags masquerading: executable content behind a document extension, and
  double extensions such as `photo.jpg.exe`.
- Parses PE headers: entry point outside every section, writable+executable
  sections, section count, managed assemblies.
- Reads the import table and samples section bodies for entropy, within a fixed
  budget; a large native image with no imports is flagged.
- Runs ClamAV in process through `libclamav.dll` for directory scans (the
  database loads once, ~3.6 M signatures, every file after that is a function
  call) and through `clamscan` for a single file, with explicit size and time
  limits. Reports a file above ClamAV's 2 GiB cap, or content ClamAV skipped for
  its own limits, as partial coverage rather than clean. `vcd clamav install`
  sets it up without an administrator and verifies the pinned MSI digest.
- Runs Microsoft Defender's command line scanner with `-DisableRemediation`, so
  a scan never quarantines or deletes the user's files.
- Matches YARA rules in process through YARA-X: two built-in rules (EICAR and
  encoded PowerShell commands) plus every `*.yar`/`*.yara` file dropped in
  `%LOCALAPPDATA%\VirusCheckDesktop\rules`. Severity comes from the rule's
  `severity` metadata (`malicious`, `suspicious`, `info`).
- Scans a directory tree recursively (links skipped), prints one line per file
  and a summary, and lists unreadable files as errors instead of dropping them.
- Reports per-engine coverage, so a skipped range can never hide behind a
  quiet verdict.

Exit codes: `0` nothing detected, `1` malicious or suspicious, `2` an engine
failed, content was skipped, or a file could not be read.

`--json` prints the same report as machine-readable JSON.

## Requirements

- Windows 10/11
- Rust 1.95+ with the MSVC toolchain (building from source only)
- Optional: ClamAV for signature scanning. The app (or `vcd clamav install`)
  downloads the official package into `%LOCALAPPDATA%\VirusCheckDesktop\clamav`
  and updates its signatures without an administrator; a system-wide install
  also works. Without ClamAV the report says so and the verdict is
  `Inconclusive`.
- Optional: Sandboxie-Plus for detonation on Windows Home; Windows Sandbox for
  the VM backend on Pro/Enterprise/Education. The desktop app can install
  Sandboxie-Plus for you, silently; it needs administrator once because it loads
  a kernel driver and registers a service, so unlike ClamAV it cannot be portable.

## Build and test

```powershell
cargo test --workspace
cargo build --release
```

The CLI lands in `target/release/vcd.exe`.

To build the installer, install Inno Setup 6 (for example
`choco install innosetup`) and run the release build first:

```powershell
cargo build --release --locked
.\installer\build.ps1
```

The installer is written to `dist\VirusCheckDesktop-Setup-<version>.exe`.

## Known limitations

- A single-file scan still pays one `clamscan` startup (~6.6 s): starting a
  daemon or loading the library for one file costs the same or more. Directory
  scans load ClamAV's database once into the process (~7 s, ~300 MB resident)
  and then scan each file in milliseconds.
- A clean Defender answer may come from its scan cache (real-time protection
  already read the file when it was written), and paths listed in Defender's
  exclusions are invisible to us without administrator rights. The engine
  reports that caveat with every result.
- The context-menu entry is a static shell verb: selecting several files opens
  one app window per file (Explorer's multi-select limit applies), not one
  combined scan.
- The desktop updater updates the GUI executable (or the installed app); the
  CLI `vcd.exe` is not replaced by the portable GUI updater. Download it from
  the release or re-run the installer to refresh it.

## Desktop app

```powershell
cargo run -p vcd-app --release
```

or run `target/release/virus-check-desktop.exe` (single file, no runtime to
install). Both executables carry the application icon, and the window shows it
in the title bar and taskbar. Drag files or a folder onto the window, or use the buttons. The GUI executable also takes paths as arguments
(`virus-check-desktop.exe <file-or-folder>...`) and starts scanning them on
startup; the installer's context-menu entries invoke it that way. The window
never scans on the UI thread: a worker owns the engines, so they are built once.
It presents through Direct3D 12 (with software WARP when there is no GPU, so it
also runs inside a VM) and falls back to OpenGL when that is unavailable.
The file picker accepts multiple files; every selected file or folder is written
into the list immediately with a queued or processing status, the file being
processed is named on its own row above the status bar's fixed progress row, the
list scrolls to keep that row in view, and finished rows keep their verdict. Adding more files
or folders appends to the same list instead of clearing it; **Clear list** starts
over. Selecting a completed row shows the verdict, file details, engines and
each engine's facts; every engine is a card with its display name, status,
coverage and a plain-language result. The PE structure card presents its scope
and header facts as a labeled panel; the detonation's limits and caveats sit in
a warning card. A detonable file opens the detonation
pane as soon as its scan result appears; the isolated-run button lives there,
and the pane has its own Copy JSON and Open JSON for the detonation or campaign
report. The scan analysis and the detonation report are independent panes with
their own scroll, separated by a resizable divider; the scan pane has Copy JSON
and Open JSON for the scan report. For a detonable selected file, the header
also offers **Export combined JSON** once a detonation or campaign exists; the
file holds the scan under `scan` and the detonation under `detonation` (or the
campaign under `campaign`). **Export all JSON** in the header writes every
completed report as a `files` array with the same shape per entry, so a
detonated sample carries its own detonation or campaign and an undetonated one
has no such key. If
ClamAV is missing, the app opens a setup dialog that installs it into the user
profile with visible progress and no administrator prompt. The interface follows
the Windows UI language (English and Spanish are shipped; anything else falls
back to English); engine names, statuses and known labels and values are
translated, while unrecognized engine values stay in English because they are
data.

## Detonation

```powershell
vcd detonate .\sample.exe --backend sandboxie
vcd sandbox status
```

Two backends, chosen explicitly or by what the machine can run:

| Backend | Editions | Boundary |
| --- | --- | --- |
| Windows Sandbox | Pro / Enterprise / Education | virtual machine |
| Sandboxie-Plus | any, including Home | shared kernel (driver-level) |

What each backend can attribute to the sample:

| Evidence | Windows Sandbox | Sandboxie-Plus |
| --- | --- | --- |
| process tree and command lines | guest snapshot + ETW | host snapshot + ETW |
| image loaded from a user-writable folder | ETW | ETW (elevated helper) |
| files created, modified and deleted | guest snapshot + ETW | box diff + ETW |
| registry keys (Run, services, Defender, AppInit, LSA) | ETW + snapshot | ETW (box hive mapped back) + box RegHive parsed read-only |
| box registry persistence (Run/AppInit/Winlogon) | guest snapshot | box RegHive parsed read-only, never mounted |
| services, scheduled tasks, WMI subscriptions | guest snapshots | host-level, not attributed |
| kernel driver load | Kernel-PnP/CodeIntegrity ETW | shared kernel, not attributed |
| alternate data streams and reparse points | guest snapshot: named streams and targets, never followed | box diff: named streams and targets, never followed |
| memory dumps (opt-in) | guest script over the sample tree | host watcher over boxed PIDs |
| per-process DNS and connections | ETW + guest snapshot | ETW + host snapshot (network on) |

`vcd sandbox status` reports the edition and which backend is installed.
`vcd sandbox enable` offers to turn on Windows Sandbox on Pro/Enterprise
(administrator prompt, then a reboot). The desktop app opens a modal to choose the backend when a sample is detonated,
with the recommended one labelled as such; it keeps the run's progress in that
modal until the sandbox reports back.

Both backends map the payload read-only (Windows Sandbox) or run it inside a
box with network blocked by default, record processes, TCP connections, UDP
endpoints, per-process DNS queries and dropped files (copied back for
rescanning), and stop on a timeout. File and registry events come from an ETW
kernel session. In Windows Sandbox the session runs inside the guest; in
Sandboxie the watcher stays unelevated and a helper asks for administrator once
per run to start it, so the sample keeps its normal token. Sandboxie stores
registry writes in the box's hive, and the report maps that hive path back to
the HKCU key the sample used. If the prompt is declined, the run continues with
polling and the report says ETW was not captured. In the guest, services,
scheduled tasks and permanent WMI subscriptions are compared before and after
the run; Sandboxie states that host-level persistence is not attributed.

The sandbox window starts minimized: the Windows Sandbox client is minimized
again while its WinUI window initializes, and the Sandboxie watcher minimizes
the sample's own window once the process exists. The sandbox and its telemetry
are unchanged.

`--runs N` (1 to 5) repeats the sample in fresh sandboxes and prints a campaign:
the union of the runs' behavior with the run numbers where each finding
appeared, each run's own full report, and any run that failed. Run k lasts
`duration × k` seconds (capped at 300 s) with its own timeout, so a payload that
waits before acting is still observed; `--runs 1` is the existing single run.
The desktop app offers 1 to 3 runs in the same backend dialog.

The report answers what the sample did, not only what was observed: a process
tree with command lines, a timeline ordered by milliseconds after the sample
started (process starts, connections, file creation/modification, exit, and the
end-of-run registry and DNS snapshots), and the files it left with size and
SHA-256, including modified files inside the hash budget. The dropped files are
scanned automatically after the run with the same engines as a normal scan, and
each verdict and detection is shown next to the file. Files are found by
snapshot, so they are not attributed to a process; the DNS cache list is the
system cache at the end of the run, while ETW `dns-query` events are per
process; the 250 ms sampling can miss events that live less than that; and a
bound UDP socket is not proof of traffic. The desktop report lists the first 20
DNS names and answers the sample tried, including failed lookups, after the run
summary; the JSON has the full list.

Observed behavior maps direct, attributed evidence (Run keys, Startup folder,
Winlogon, IFEO, COM and Defender keys, services, scheduled tasks and WMI
subscriptions, AppInit, Netsh helpers and LSA packages, an Office application
spawning a shell, encoded PowerShell and Windows Script Host, installer and
proxy-execution command lines (including CMSTP, Odbcconf, MMC and MSBuild), DLL
sideloading candidates, SMB/RPC service discovery, discovery commands (whoami, net, nltest,
systeminfo, tasklist, netstat, ipconfig/arp), lateral movement command lines
(RDP, SMB, WinRM, remote copy), system names running outside the
system folders, direct-IP connections and DGA-like NXDOMAIN bursts, long-label
DNS queries compatible with tunneling, credential dumping, defense evasion,
recovery inhibition (including shadow copy deletion), log clearing,
ransomware extensions or notes, dropped executables or scripts, and
libraries loaded from user-writable folders) to ATT&CK techniques. File volume
is reported as activity, not as impact evidence: creating or modifying many
files does not by itself produce a ransomware finding. The summary names the
malware families the observed techniques are compatible with (ransomware,
infostealer, loader, worm, backdoor, wiper) only when the observed techniques
support that family; some families require combined evidence. It is an
observation list with a
technique for orientation, not a verdict and not a score: benign software can
trigger the same rules, and a generic connection or DNS lookup is left as
evidence instead of being dressed as a technique. Findings are capped at 50, and
a single technique at 10; the report says when a technique reached its cap.
Direct-IP and DGA observations use the ETW DNS answers from the run; the DNS
cache is not mapped to an IP, so a cached lookup can make a resolved connection
look direct. The desktop app groups every finding by plain-language category and
describes it in the UI language; all behavior families are shown, not only
ransomware. A file dropped for scanning appears with a processing state before
its result arrives.

Memory capture is opt-in: `vcd detonate --memory`, or the checkbox in the app.
While the sample is still running, the guest dumps the sample tree with full
memory, at most 64 MB per process and 128 MB per run, into the run workspace;
the host validates the file names and scans the dumps with the same engines,
YARA-X included. The dumps can contain sensitive data and stay in the workspace.
In Sandboxie the host watcher dumps the tree before the box is terminated; a
dump the sandbox blocks is reported as a collection warning.

The controlled network is opt-in too: `vcd detonate --net-jail`, or the
checkbox in the app. In Windows Sandbox the guest starts a local DNS sink that
answers every name with 127.0.0.1, points the resolver at it (adapter and NRPT
rule), and then blocks all outbound traffic; the block only goes up once the
sink is listening, so the sample resolves fast and its connections fail
immediately. If the sink does not start, the block is not raised, the run
continues without the jail, and the report says so; because every name is
answered, NXDOMAIN-based scoring cannot fire in a jailed run. A loopback TLS
listener on port 443 records the SNI names of connections that reach it; a
client that sends no SNI or uses another port is not captured. The sink listens
on 127.0.0.1 only and the guest turns off listen notifications, so Windows does
not show the firewall allow dialog. The report
lists the names the sink answered and whether the jail was confirmed; the list
can include system queries, and no host egress happens. Sandboxie has no guest:
it blocks direct traffic with its own box-scoped `NetworkAccess` rule (also by
default) and `--net-jail` adds the BlockDNS template, but its shared host
resolver still answers names, so there is no sink and the report states it.
`--network` restores direct access when the jail is not requested; if both are
passed, the jail wins.

Caveats the report states for itself: Sandboxie shares the kernel, its process
list is polling-based so very short-lived processes can be missed, and no
observed behaviour is not proof of benign behaviour. The Sandboxie ETW session
needs one UAC approval per run; the report states when it was not available.
When Sandboxie-Plus is detected or installed, the app switches off SandMan's
first-run setup and software-compatibility notices by updating only its
`[Options]` keys. The detonation box also sets `NotifyMsiInstaller=n`, which
silences Sandboxie's SBIE2194 notice for an MSI start without enabling
`MsiInstallerExemptions`; that exemption would weaken the box's token model and
stays off. In Windows Sandbox the guest tries to turn off its real-time
protection for the run; the report states whether that succeeded, and with
tamper protection it can remain on and block or remove the sample before it
acts. A sample that exits immediately is reported with its exit code and what
that code means. Delete the detonation workspace (its path is reported) when
you are done with the samples.

## Architecture

- `crates/vcd-core` — streaming hashes, content typing, PE and import analysis,
  the engines (content-type, pe-structure, defender, yara, clamav), the
  coverage/verdict model, directory scanning and both detonation backends.
- `crates/vcd-cli` — `vcd`: `scan`, `detonate`, `sandbox`, `clamav`.
- `crates/vcd-app` — the egui desktop shell. A worker thread owns the scanner so
  engines are built once and the window never blocks.

## Design rule

No report may claim more than was actually inspected. Every engine returns its
own `Coverage`:

| Coverage | Meaning |
| --- | --- |
| `Complete` | every byte the engine is responsible for was inspected |
| `Partial` | part of the file was inspected; the reason names the engine's own cap |
| `None` | nothing was inspected; the reason says why |

A verdict is `Undetected` only when no engine reported a detection *and* every
engine covered its whole range. Otherwise it is `Inconclusive` (a range was
skipped, an engine could not run, or an engine failed) or `Unknown` (nothing was
inspected at all).

## License

GNU General Public License, version 2 or (at your option) any later version.
See [LICENSE](LICENSE).

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the GNU General Public License for more details.

Unless you state otherwise, any contribution you intentionally submit for
inclusion in this project is licensed under the same terms.

## Known measurements

| File | Time | Notes |
| --- | --- | --- |
| 2 GiB, hashing only | 2.7 s | MD5+SHA-1+SHA-256, three threads over one sequential read |
| 352 KiB, with ClamAV | 6.6 s | single file: `clamscan` loads the database per process |
| Directory tree, ClamAV | ~7 s + ms per file | `libclamav` in process: one database load for the whole tree |
| EICAR inside a zip | 0.07 s | Defender detection path: exit 2 and the signature name |
| Any file, YARA-X | < 0.01 s | in-process pattern matching, no database to load |

Files above 4 MiB hash each algorithm on its own thread over shared read-only
chunks; smaller files stay on the single-threaded path, where thread setup would
cost more than it saves.
