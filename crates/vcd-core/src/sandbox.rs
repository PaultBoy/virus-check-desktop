//! Windows Sandbox detonation.
//!
//! The sample is copied into a read-only mapped folder and run inside a
//! disposable Windows Sandbox. A script inside the sandbox records processes,
//! TCP connections, DNS lookups, file drops and Run-key changes, and writes the
//! result into a writable mapped folder that the host reads back.
//!
//! Limits that are stated, not hidden:
//!
//! - Networking is **disabled** unless the caller asks for it.
//! - The report is written by the guest. A sample that targets the harness can
//!   tamper with or delete it, so "nothing observed" is not "nothing happened".
//! - Only types Windows can execute are run; anything else is reported as
//!   unsupported instead of faking a detonation.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::report::DirectoryReport;

mod behavior;
mod capabilities;
mod hive;
mod sandboxie;
mod sandboxie_install;

pub use behavior::{BehaviorFinding, MalwareKind, malware_kinds};
pub use capabilities::{Backend, Edition, SandboxSupport, detect_support, enable_windows_sandbox};
pub use sandboxie::stop_sbie_ctrl;
pub use sandboxie::suppress_startup_notices as configure_sandboxie_ui;
pub use sandboxie::suppress_startup_notices_now as configure_sandboxie_now;
pub use sandboxie_install::install as install_sandboxie;

const RUN_SCRIPT: &str = include_str!("sandbox/run.ps1");
const SANDBOX_DESKTOP: &str = r"C:\Users\WDAGUtilityAccount\Desktop";
const SESSION_IMAGES: [&str; 2] = [
    "WindowsSandboxRemoteSession.exe",
    "WindowsSandboxServer.exe",
];
/// The sandbox client creates its window, then restores it while WinUI
/// initializes, so a single early minimize is undone. Keep the window
/// minimized during the startup window, then stop: a later manual restore by
/// the user must stick.
const MINIMIZE_GRACE: Duration = Duration::from_secs(20);
const MINIMIZE_INTERVAL: Duration = Duration::from_millis(1200);

/// The guest writes `out/result.json` and `out` is mapped writable, so the
/// report is hostile input: a huge one must not take the host down with it.
const MAX_REPORT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_REPORT_ENTRIES: usize = 10_000;

/// Windows Sandbox maps `out` read-write, so the sample can write `out/dropped`
/// directly. The host never walks that folder: it keeps at most this many
/// regular files, each at most this size, and scans exactly the kept list.
const MAX_DROPPED_FILES: usize = 10;
const MAX_DROPPED_BYTES: u64 = 5 * 1024 * 1024;
const MAX_DROPPED_ENTRIES: usize = 256;
const MAX_MEMORY_DUMP_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MEMORY_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MEMORY_DUMPS: usize = 16;

pub(crate) const FILE_SNAPSHOT_CAVEAT: &str =
    "files are found by a snapshot and are not attributed to a process";
pub(crate) const DNS_CAVEAT: &str = "the DNS cache list is the system cache at the end of the run; dns-query ETW events, when present, are per process";
pub(crate) const UDP_CAVEAT: &str = "UDP endpoints are bound sockets: a bound socket is not proof of traffic, and UDP has no remote peer here";
pub(crate) const BEHAVIOR_CAVEAT: &str = "observed behavior maps evidence to ATT&CK techniques for orientation, not a malware verdict; benign software can do the same";
pub(crate) const BEHAVIOR_ETW_CAVEAT: &str = "behavior rules that need ETW attribution (file creation/deletion, registry keys not covered by the snapshot and DNS queries) were not evaluated; the ETW failure is reported separately";
pub(crate) const NETWORK_BEHAVIOR_CAVEAT: &str = "direct-IP and DGA observations use the ETW DNS answers from this run; cached lookups are not mapped to an IP and can make a resolved connection look direct";
pub(crate) const CACHE_EXCLUSION_CAVEAT: &str = "files under known guest caches (AppData\\Local\\Packages, AppData\\Local\\Microsoft\\Windows, AppData\\Local\\Microsoft\\Edge, CatRoot2) are recorded in the file inventory but are not copied out or scanned automatically";
pub(crate) const POLLING_CAVEAT: &str =
    "processes and connections are sampled every 250 ms; very short-lived ones can be missed";
const WINDOWS_COLLECTION_CAVEAT: &str = "files are collected at the end of the run while the sample may still be running; a file being written can be recorded partially";

#[derive(Debug, Clone)]
pub struct DetonateOptions {
    /// How long the sample is allowed to run inside the sandbox.
    pub duration: Duration,
    /// Wall clock for boot, run and collection. Sandboxie never waits less than
    /// `duration + 30 s`, because it still has to boot the box and drain
    /// telemetry after the sample is done.
    pub timeout: Duration,
    pub network: bool,
    /// Capture bounded full-memory dumps of the still-running sample tree.
    /// Off by default: the dumps are large and can contain sensitive data.
    pub memory: bool,
    /// Block outbound traffic while still exposing attempted DNS and
    /// connections: a guest firewall and DNS sink in Windows Sandbox,
    /// box-scoped rules in Sandboxie. Off by default.
    pub network_jail: bool,
}

impl Default for DetonateOptions {
    fn default() -> Self {
        Self {
            duration: Duration::from_secs(30),
            timeout: Duration::from_secs(120),
            network: false,
            memory: false,
            network_jail: false,
        }
    }
}

/// A campaign starts at most this many full sandbox runs.
pub const MAX_CAMPAIGN_RUNS: u32 = 5;

/// One run of a campaign. Later runs last longer so a payload that waits
/// before acting is still observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignPlan {
    pub run: u32,
    pub duration_s: u64,
    pub timeout_s: u64,
}

fn campaign_plans(base: &DetonateOptions, runs: u32) -> Vec<CampaignPlan> {
    (1..=runs)
        .map(|run| {
            let multiplier = u64::from(run);
            let duration_s = base
                .duration
                .as_secs()
                .max(1)
                .saturating_mul(multiplier)
                .min(300);
            let timeout_s = base
                .timeout
                .as_secs()
                .max(1)
                .saturating_mul(multiplier)
                .max(duration_s + 30)
                .min(900);
            CampaignPlan {
                run,
                duration_s,
                timeout_s,
            }
        })
        .collect()
}

fn options_for_plan(base: &DetonateOptions, plan: CampaignPlan) -> DetonateOptions {
    DetonateOptions {
        duration: Duration::from_secs(plan.duration_s),
        timeout: Duration::from_secs(plan.timeout_s),
        network: base.network,
        memory: base.memory,
        network_jail: base.network_jail,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("cannot prepare the sandbox: {0}")]
    Io(#[from] io::Error),
    #[error("Windows Sandbox did not start: {0}")]
    Launch(String),
    #[error("the sandbox reported no result within {0} s")]
    NoResult(u64),
    #[error("a campaign needs between 1 and 5 runs")]
    InvalidRuns,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxProcess {
    pub pid: u32,
    pub parent: u32,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    /// Milliseconds after the sample started when this process was first seen.
    #[serde(default)]
    pub first_seen_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryDump {
    pub pid: u32,
    #[serde(default)]
    pub name: Option<String>,
    pub path: PathBuf,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConnection {
    pub remote: String,
    pub pid: u32,
    #[serde(default)]
    pub state: String,
    /// Milliseconds after the sample started when this connection was first seen.
    #[serde(default)]
    pub first_seen_ms: Option<u64>,
}

/// A UDP socket a process in the sample tree had bound. UDP has no session or
/// remote peer here: a bound socket is not proof that anything was sent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxUdpEndpoint {
    pub local: String,
    pub pid: u32,
    #[serde(default)]
    pub first_seen_ms: Option<u64>,
}

/// One file the sample created or modified, with the detail the snapshot knows.
/// `files_created`/`files_modified` stay as plain path lists for compatibility;
/// this is the richer view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxFileEvent {
    pub path: String,
    pub created: bool,
    #[serde(default)]
    pub size: u64,
    /// Milliseconds after the sample started, from the file's own mtime.
    #[serde(default)]
    pub modified_ms: Option<i64>,
    #[serde(default)]
    pub sha256: Option<String>,
    /// True when the path is a known guest cache: recorded, not copied/scanned.
    #[serde(default)]
    pub cache: bool,
}

impl SandboxFileEvent {
    /// A relative time that can be shown: a backdated or timestomped mtime is
    /// not "before the sample", it is unknown.
    pub fn relative_ms(&self) -> Option<u64> {
        self.modified_ms
            .filter(|millis| *millis >= 0)
            .map(|millis| millis as u64)
    }
}

/// One event from the guest's ETW session, already filtered to the sample tree.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxEtwEvent {
    pub at_ms: i64,
    pub kind: String,
    #[serde(default)]
    pub pid: Option<u32>,
    pub detail: String,
}

/// A guest-written list parsed element by element. The report is hostile input:
/// one malformed element must not throw away every other observation.
#[derive(Debug, Clone)]
pub(crate) struct TolerantList<T> {
    pub items: Vec<T>,
    pub ignored: usize,
}

impl<T> Default for TolerantList<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            ignored: 0,
        }
    }
}

impl<T> TolerantList<T> {
    pub(crate) fn iter(&self) -> std::slice::Iter<'_, T> {
        self.items.iter()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl<T> From<Vec<T>> for TolerantList<T> {
    fn from(items: Vec<T>) -> Self {
        Self { items, ignored: 0 }
    }
}

impl<T: Serialize> Serialize for TolerantList<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.items.serialize(serializer)
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for TolerantList<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let values = match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::Null => return Ok(Self::default()),
            serde_json::Value::Array(values) => values,
            _ => {
                return Ok(Self {
                    items: Vec::new(),
                    ignored: 1,
                });
            }
        };
        let mut items = Vec::new();
        let mut ignored = 0;

        for value in values {
            match serde_json::from_value(value) {
                Ok(item) => items.push(item),
                Err(_) => ignored += 1,
            }
        }

        Ok(Self { items, ignored })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct SandboxReport {
    #[serde(default)]
    pub(crate) executed: bool,
    #[serde(default)]
    pub(crate) unsupported: Option<String>,
    #[serde(default)]
    pub(crate) error: Option<String>,
    #[serde(default)]
    pub(crate) finished: bool,
    #[serde(default)]
    pub(crate) sample: Option<String>,
    #[serde(default)]
    pub(crate) processes: TolerantList<SandboxProcess>,
    #[serde(default)]
    pub(crate) connections: TolerantList<SandboxConnection>,
    #[serde(default)]
    pub(crate) udp: TolerantList<SandboxUdpEndpoint>,
    #[serde(default)]
    pub(crate) dns: TolerantList<String>,
    #[serde(default)]
    pub(crate) files_created: TolerantList<String>,
    #[serde(default)]
    pub(crate) files_modified: TolerantList<String>,
    #[serde(default)]
    pub(crate) file_events: TolerantList<SandboxFileEvent>,
    #[serde(default)]
    pub(crate) copy_errors: TolerantList<String>,
    #[serde(default)]
    pub(crate) hash_errors: TolerantList<String>,
    #[serde(default)]
    pub(crate) copy_skipped: usize,
    #[serde(default)]
    pub(crate) hash_skipped: usize,
    #[serde(default)]
    pub(crate) registry_changed: TolerantList<String>,
    /// Services, scheduled tasks and WMI subscriptions added or changed in the
    /// guest, compared before and after the run.
    #[serde(default)]
    pub(crate) persistence: TolerantList<String>,
    /// Surfaces the collector could not read, with the reason. Absence of data
    /// must not look like absence of behaviour.
    #[serde(default)]
    pub(crate) collection_errors: TolerantList<String>,
    #[serde(default)]
    pub(crate) etw_events: TolerantList<SandboxEtwEvent>,
    #[serde(default)]
    pub(crate) etw_error: Option<String>,
    #[serde(default)]
    pub(crate) etw_truncated: bool,
    /// How the sample process ended, measured from the guest's own clock.
    #[serde(default)]
    pub(crate) sample_exit_ms: Option<u64>,
    #[serde(default)]
    pub(crate) sample_exit_code: Option<i64>,
    /// The process the run is about: the sample, or the interpreter that runs a
    /// script. Everything else in `processes` is context.
    #[serde(default)]
    pub(crate) sample_pid: Option<u32>,
    /// True only when the guest confirmed that real-time protection is off.
    #[serde(default)]
    pub(crate) defender_disabled: Option<bool>,
    #[serde(default)]
    pub(crate) memory: TolerantList<GuestMemory>,
    /// True only when the guest confirmed the outbound block rule.
    #[serde(default)]
    pub(crate) network_jailed: bool,
    #[serde(default)]
    pub(crate) network_dns: TolerantList<String>,
    #[serde(default)]
    pub(crate) network_sni: TolerantList<String>,
    #[serde(default)]
    pub(crate) streams: TolerantList<String>,
    #[serde(default)]
    pub(crate) reparse: TolerantList<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GuestMemory {
    #[serde(default)]
    pub(crate) pid: u32,
    #[serde(default)]
    pub(crate) name: Option<String>,
    /// Plain file name inside `out/memory`; the host rejects paths.
    #[serde(default)]
    pub(crate) file: String,
    #[serde(default)]
    pub(crate) size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detonation {
    pub sample: PathBuf,
    pub workspace: PathBuf,
    pub backend: Backend,
    pub network_enabled: bool,
    pub executed: bool,
    pub unsupported: Option<String>,
    pub error: Option<String>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub processes: Vec<SandboxProcess>,
    #[serde(default)]
    pub malformed_processes: usize,
    pub connections: Vec<SandboxConnection>,
    #[serde(default)]
    pub malformed_connections: usize,
    /// UDP sockets the sample tree had bound; bound does not mean traffic.
    #[serde(default)]
    pub udp: Vec<SandboxUdpEndpoint>,
    #[serde(default)]
    pub malformed_udp: usize,
    pub dns: Vec<String>,
    pub files_created: Vec<String>,
    pub files_modified: Vec<String>,
    /// Created/modified files with size, relative time and hash, when the guest
    /// could provide them.
    #[serde(default)]
    pub file_events: Vec<SandboxFileEvent>,
    /// File events the guest wrote with a shape this version could not read.
    #[serde(default)]
    pub malformed_file_events: usize,
    /// Files the watcher could not copy out, with the reason.
    #[serde(default)]
    pub copy_errors: Vec<String>,
    /// Files the guest could not hash, with the reason.
    #[serde(default)]
    pub hash_errors: Vec<String>,
    /// Created files that hit the copy budget, not a failure.
    #[serde(default)]
    pub copy_skipped: usize,
    /// Created or modified files that hit the hash budget, not a failure.
    #[serde(default)]
    pub hash_skipped: usize,
    /// Malformed entries ignored across the guest-written string lists.
    #[serde(default)]
    pub malformed_list_entries: usize,
    pub registry_changed: Vec<String>,
    /// Services, scheduled tasks and WMI subscriptions added or changed in the
    /// guest. Sandboxie does not attribute host-level persistence.
    #[serde(default)]
    pub persistence: Vec<String>,
    /// Surfaces the collector could not read, with the reason.
    #[serde(default)]
    pub collection_errors: Vec<String>,
    /// Observed behavior mapped to ATT&CK; an observation list, not a verdict.
    #[serde(default)]
    pub behaviors: Vec<BehaviorFinding>,
    /// Events captured by the guest's ETW session, filtered to the sample tree.
    #[serde(default)]
    pub etw_events: Vec<SandboxEtwEvent>,
    #[serde(default)]
    pub etw_error: Option<String>,
    #[serde(default)]
    pub etw_truncated: bool,
    /// ETW entries the guest wrote with a shape this version could not read.
    #[serde(default)]
    pub malformed_etw_events: usize,
    /// Host paths of dropped files copied out of the sandbox (max 10, 5 MiB each).
    pub dropped: Vec<PathBuf>,
    /// The post-run scan of `dropped`, with the same engines as a normal scan.
    #[serde(default)]
    pub dropped_scan: Option<DirectoryReport>,
    #[serde(default)]
    pub dropped_scan_error: Option<String>,
    /// One entry per collected memory dump. The path is host-side; the guest
    /// only supplies the file name and size.
    #[serde(default)]
    pub memory_dumps: Vec<MemoryDump>,
    /// YARA-X and the other engines over the collected dumps.
    #[serde(default)]
    pub memory_scan: Option<DirectoryReport>,
    #[serde(default)]
    pub memory_scan_error: Option<String>,
    /// True when the Windows Sandbox guest blocked outbound traffic for the run.
    #[serde(default)]
    pub network_jailed: bool,
    /// DNS names answered by the guest's local sink, in query order.
    #[serde(default)]
    pub network_dns: Vec<String>,
    /// SNI names read by the guest's loopback TLS listener on port 443.
    #[serde(default)]
    pub network_sni: Vec<String>,
    /// Alternate data streams on created or modified files: path|name|size.
    #[serde(default)]
    pub streams: Vec<String>,
    /// Reparse points created or modified: path|target.
    #[serde(default)]
    pub reparse: Vec<String>,
    #[serde(default)]
    pub sample_pid: Option<u32>,
    #[serde(default)]
    pub sample_exit_ms: Option<u64>,
    #[serde(default)]
    pub sample_exit_code: Option<i64>,
    pub caveats: Vec<String>,
}

/// One observed behavior kept once for the whole campaign, with the 1-based
/// runs where it appeared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignBehavior {
    pub technique: String,
    pub title: String,
    pub detail: String,
    pub runs: Vec<u32>,
}

/// A run that could not complete. The other runs keep their evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignFailure {
    pub run: u32,
    pub error: String,
}

/// One completed run and its full report. The workspace path inside `report`
/// is that run's own workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignRun {
    pub run: u32,
    pub report: Detonation,
}

/// Several runs of the same sample, each in a fresh sandbox. The campaign is
/// orchestration: every run keeps its own evidence and caveats.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Campaign {
    pub sample: PathBuf,
    pub backend: Backend,
    pub plan: Vec<CampaignPlan>,
    pub runs: Vec<CampaignRun>,
    #[serde(default)]
    pub failures: Vec<CampaignFailure>,
    pub behaviors: Vec<CampaignBehavior>,
    pub duration_ms: u64,
    pub caveats: Vec<String>,
}

/// One event in the run's timeline. `at_ms` is milliseconds after the sample
/// started; `None` marks an end-of-run snapshot that has no time of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineKind {
    Process,
    Connection,
    FileCreated,
    FileModified,
    SampleExit,
    Registry,
    Dns,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    pub at_ms: Option<i64>,
    pub kind: TimelineKind,
    pub pid: Option<u32>,
    pub detail: String,
    /// True for a file event under a known guest cache: inventory only.
    pub cache: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ProcessTreeLine<'a> {
    pub depth: usize,
    pub process: &'a SandboxProcess,
}

impl Detonation {
    /// The processes as a forest: the sample first, then anything whose parent is
    /// not in the report. Cycles are broken instead of hanging the view.
    pub fn process_tree(&self) -> Vec<ProcessTreeLine<'_>> {
        self.process_tree_rows()
            .into_iter()
            .map(|(depth, index)| ProcessTreeLine {
                depth,
                process: &self.processes[index],
            })
            .collect()
    }

    /// The tree as `(depth, process index)` pairs. The rows come from the same
    /// traversal as `process_tree`, so a duplicate pid cannot point at a
    /// different entry than the one the tree visited.
    pub fn process_tree_indices(&self) -> Vec<(usize, usize)> {
        self.process_tree_rows()
    }

    fn process_tree_rows(&self) -> Vec<(usize, usize)> {
        let pids: HashSet<u32> = self.processes.iter().map(|process| process.pid).collect();
        let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut roots: Vec<usize> = Vec::new();

        for (index, process) in self.processes.iter().enumerate() {
            if process.parent == process.pid || !pids.contains(&process.parent) {
                roots.push(index);
            } else {
                children.entry(process.parent).or_default().push(index);
            }
        }

        roots.sort_by_key(|&index| {
            let process = &self.processes[index];
            (
                Some(process.pid) != self.sample_pid,
                process.first_seen_ms.unwrap_or(u64::MAX),
                process.pid,
            )
        });
        for list in children.values_mut() {
            list.sort_by_key(|&index| {
                let process = &self.processes[index];
                (process.first_seen_ms.unwrap_or(u64::MAX), process.pid)
            });
        }

        fn drain(
            stack: &mut Vec<(usize, usize)>,
            children: &HashMap<u32, Vec<usize>>,
            processes: &[SandboxProcess],
            visited: &mut HashSet<u32>,
            rows: &mut Vec<(usize, usize)>,
        ) {
            while let Some((index, depth)) = stack.pop() {
                let process = &processes[index];
                if !visited.insert(process.pid) {
                    continue;
                }
                rows.push((depth, index));
                if let Some(kids) = children.get(&process.pid) {
                    for kid in kids.iter().rev() {
                        stack.push((*kid, depth + 1));
                    }
                }
            }
        }

        let mut rows = Vec::with_capacity(self.processes.len());
        let mut visited = HashSet::new();
        let mut stack: Vec<(usize, usize)> = Vec::new();
        for root in roots.iter().rev() {
            stack.push((*root, 0));
        }
        drain(
            &mut stack,
            &children,
            &self.processes,
            &mut visited,
            &mut rows,
        );
        // A pure parent cycle has no root; every node still has to appear.
        for index in 0..self.processes.len() {
            if !visited.contains(&self.processes[index].pid) {
                stack.push((index, 0));
                drain(
                    &mut stack,
                    &children,
                    &self.processes,
                    &mut visited,
                    &mut rows,
                );
            }
        }

        rows
    }

    /// Events in time order. End-of-run snapshots (registry, DNS) come last.
    pub fn timeline(&self) -> Vec<TimelineEvent> {
        let mut events = Vec::new();

        for process in &self.processes {
            let name = process.name.as_deref().unwrap_or("?");
            let detail = match process.command.as_deref().filter(|text| !text.is_empty()) {
                Some(command) => format!("{name}: {command}"),
                None => name.to_string(),
            };
            events.push(TimelineEvent {
                at_ms: process.first_seen_ms.map(|millis| millis as i64),
                kind: TimelineKind::Process,
                pid: Some(process.pid),
                detail,
                cache: false,
            });
        }

        for connection in &self.connections {
            events.push(TimelineEvent {
                at_ms: connection.first_seen_ms.map(|millis| millis as i64),
                kind: TimelineKind::Connection,
                pid: Some(connection.pid),
                detail: format!("{} ({})", connection.remote, connection.state),
                cache: false,
            });
        }

        let mut seen_paths: HashSet<&str> = HashSet::new();
        for file in &self.file_events {
            seen_paths.insert(file.path.as_str());
            events.push(TimelineEvent {
                at_ms: file.relative_ms().map(|millis| millis as i64),
                kind: if file.created {
                    TimelineKind::FileCreated
                } else {
                    TimelineKind::FileModified
                },
                pid: None,
                detail: format!("{} ({} bytes)", file.path, file.size),
                cache: file.cache,
            });
        }

        // `file_events` is capped in the guest; the old lists keep the paths it
        // could not include. They are end-of-run snapshot facts, not timed events.
        for path in &self.files_created {
            if seen_paths.insert(path.as_str()) {
                events.push(TimelineEvent {
                    at_ms: None,
                    kind: TimelineKind::FileCreated,
                    pid: None,
                    detail: path.clone(),
                    cache: false,
                });
            }
        }
        for path in &self.files_modified {
            if seen_paths.insert(path.as_str()) {
                events.push(TimelineEvent {
                    at_ms: None,
                    kind: TimelineKind::FileModified,
                    pid: None,
                    detail: path.clone(),
                    cache: false,
                });
            }
        }

        if let Some(exit_ms) = self.sample_exit_ms {
            events.push(TimelineEvent {
                at_ms: Some(exit_ms as i64),
                kind: TimelineKind::SampleExit,
                pid: self.sample_pid,
                detail: match self.sample_exit_code {
                    Some(code) => format!("exit code {code}"),
                    None => "exited".to_string(),
                },
                cache: false,
            });
        }

        for change in &self.registry_changed {
            events.push(TimelineEvent {
                at_ms: None,
                kind: TimelineKind::Registry,
                pid: None,
                detail: change.clone(),
                cache: false,
            });
        }

        for entry in &self.dns {
            events.push(TimelineEvent {
                at_ms: None,
                kind: TimelineKind::Dns,
                pid: None,
                detail: entry.clone(),
                cache: false,
            });
        }

        events.sort_by(|left, right| match (left.at_ms, right.at_ms) {
            (Some(left), Some(right)) => left.cmp(&right),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });
        events
    }

    /// The post-run scan of one dropped file, matched by path.
    pub fn dropped_report(&self, path: &Path) -> Option<&crate::report::ScanReport> {
        self.dropped_scan
            .as_ref()?
            .files
            .iter()
            .find(|report| report.target.as_path() == path)
    }

    /// Why a dropped file could not be scanned, when the scan recorded it.
    pub fn dropped_error(&self, path: &Path) -> Option<&str> {
        self.dropped_scan
            .as_ref()?
            .errors
            .iter()
            .find(|error| error.path.as_path() == path)
            .map(|error| error.error.as_str())
    }
}

pub fn detonate(sample: &Path, options: &DetonateOptions) -> Result<Detonation, SandboxError> {
    detonate_with(sample, options, Backend::WindowsSandbox)
}

/// Run the sample in the requested backend. The caller chooses; this never
/// silently downgrades a VM boundary to a shared-kernel sandbox.
pub fn detonate_with(
    sample: &Path,
    options: &DetonateOptions,
    backend: Backend,
) -> Result<Detonation, SandboxError> {
    let _lock = detonation_lock()?;
    detonate_locked(sample, options, backend)
}

/// Run the sample several times, each in a fresh sandbox, and return the union
/// of observed behavior. The lock is held for the whole campaign so another
/// detonation cannot start between runs.
pub fn detonate_campaign(
    sample: &Path,
    options: &DetonateOptions,
    backend: Backend,
    runs: u32,
) -> Result<Campaign, SandboxError> {
    if !(1..=MAX_CAMPAIGN_RUNS).contains(&runs) {
        return Err(SandboxError::InvalidRuns);
    }
    let plan = campaign_plans(options, runs);
    let _lock = detonation_lock()?;
    let mut completed = Vec::new();
    let mut failures = Vec::new();
    for entry in &plan {
        let run_options = options_for_plan(options, *entry);
        match detonate_locked(sample, &run_options, backend) {
            Ok(report) => completed.push(CampaignRun {
                run: entry.run,
                report,
            }),
            Err(error) => failures.push(CampaignFailure {
                run: entry.run,
                error: error.to_string(),
            }),
        }
    }
    Ok(campaign_from_reports(
        sample, backend, plan, completed, failures,
    ))
}

fn detonation_lock() -> Result<DetonationLock, SandboxError> {
    DetonationLock::acquire()
        .ok_or_else(|| SandboxError::Launch("another detonation is already running".to_string()))
}

/// The body of one detonation. The caller owns the detonation mutex.
fn detonate_locked(
    sample: &Path,
    options: &DetonateOptions,
    backend: Backend,
) -> Result<Detonation, SandboxError> {
    let mut detonation = match backend {
        Backend::WindowsSandbox => detonate_windows(sample, options)?,
        Backend::Sandboxie => {
            // An app started before Sandboxie was installed still has to
            // suppress its windows before the first detonation.
            let _ = sandboxie::suppress_startup_notices();
            let paths = sandboxie::discover().ok_or_else(|| {
                SandboxError::Launch(
                    "Sandboxie-Plus is not installed (Start.exe not found)".to_string(),
                )
            })?;
            sandboxie::detonate(sample, options, &paths)?
        }
    };

    scan_dropped(&mut detonation);
    scan_memory_dumps(&mut detonation);
    detonation.behaviors = behavior::analyze_with_connections(
        &detonation.processes,
        detonation.sample_pid,
        &detonation.etw_events,
        &detonation.registry_changed,
        &detonation.persistence,
        &detonation.file_events,
        &detonation.streams,
        &detonation.reparse,
        behavior::NetworkEvidence::new(&detonation.connections, detonation.etw_error.is_none()),
    );
    add_behavior_caveats(&mut detonation);
    add_collection_caveats(&mut detonation);
    detonation.caveats.push(FILE_SNAPSHOT_CAVEAT.to_string());
    if !(options.network_jail && detonation.network_jailed) {
        detonation.caveats.push(DNS_CAVEAT.to_string());
    }
    if !detonation.udp.is_empty() {
        detonation.caveats.push(UDP_CAVEAT.to_string());
    }
    detonation.caveats.push(CACHE_EXCLUSION_CAVEAT.to_string());
    if detonation.malformed_udp > 0 {
        detonation.caveats.push(format!(
            "malformed UDP entries ignored: {}",
            detonation.malformed_udp
        ));
    }
    if detonation.malformed_file_events > 0 {
        detonation.caveats.push(format!(
            "{} malformed file event(s) were ignored",
            detonation.malformed_file_events
        ));
    }
    if detonation.malformed_processes > 0 {
        detonation.caveats.push(format!(
            "malformed process entries ignored: {}",
            detonation.malformed_processes
        ));
    }
    if detonation.malformed_connections > 0 {
        detonation.caveats.push(format!(
            "malformed connection entries ignored: {}",
            detonation.malformed_connections
        ));
    }
    if detonation.malformed_list_entries > 0 {
        detonation.caveats.push(format!(
            "malformed list entries ignored: {}",
            detonation.malformed_list_entries
        ));
    }
    if let Some(error) = &detonation.etw_error {
        detonation
            .caveats
            .push(format!("ETW tracing failed: {error}"));
    }
    if detonation.etw_truncated {
        detonation.caveats.push(format!(
            "ETW events were truncated at the per-type cap; the list keeps {} events",
            detonation.etw_events.len()
        ));
    }
    if detonation.malformed_etw_events > 0 {
        detonation.caveats.push(format!(
            "malformed ETW entries ignored: {}",
            detonation.malformed_etw_events
        ));
    }
    add_transfer_caveats(&mut detonation);
    Ok(detonation)
}

fn campaign_from_reports(
    sample: &Path,
    backend: Backend,
    plan: Vec<CampaignPlan>,
    runs: Vec<CampaignRun>,
    failures: Vec<CampaignFailure>,
) -> Campaign {
    let behaviors = merge_campaign_behaviors(runs.iter().flat_map(|run| {
        run.report
            .behaviors
            .iter()
            .map(move |finding| (run.run, finding))
    }));
    let duration_ms = runs.iter().map(|run| run.report.duration_ms).sum();
    let plan_text = plan
        .iter()
        .map(|entry| format!("run {}: {} s", entry.run, entry.duration_s))
        .collect::<Vec<_>>()
        .join(", ");
    let mut caveats = vec![
        "each run used a fresh workspace and a fresh sandbox; a run's evidence stays in its own workspace"
            .to_string(),
        "behaviors are the union across the campaign; the run numbers show where each was observed, each run's report keeps its own pid and source, and a behavior absent from a run is not proof it cannot happen"
            .to_string(),
        format!("run plan: {plan_text}; later runs last longer to catch a payload that waits before acting"),
    ];
    if !failures.is_empty() {
        caveats.push(format!(
            "{} of {} runs failed; their errors are listed and they contributed no evidence",
            failures.len(),
            plan.len()
        ));
    }
    if runs.is_empty() {
        caveats.push("no run completed; the campaign has no evidence".to_string());
    }
    Campaign {
        sample: sample.to_path_buf(),
        backend,
        plan,
        runs,
        failures,
        behaviors,
        duration_ms,
        caveats,
    }
}

/// Keep one entry per technique/title/normalized detail and collect the runs
/// that saw it. The pid is per-run evidence and the source suffix is per-run
/// reporting, so the union drops both from the identity; each run's report
/// keeps its own pid and source.
fn merge_campaign_behaviors<'a>(
    entries: impl IntoIterator<Item = (u32, &'a BehaviorFinding)>,
) -> Vec<CampaignBehavior> {
    let mut merged: Vec<CampaignBehavior> = Vec::new();
    for (run, finding) in entries {
        let key = campaign_behavior_key(&finding.detail);
        if let Some(existing) = merged.iter_mut().find(|item| {
            item.technique == finding.technique
                && item.title == finding.title
                && campaign_behavior_key(&item.detail) == key
        }) {
            if !existing.runs.contains(&run) {
                existing.runs.push(run);
            }
            continue;
        }
        merged.push(CampaignBehavior {
            technique: finding.technique.clone(),
            title: finding.title.clone(),
            detail: campaign_behavior_detail(&finding.detail),
            runs: vec![run],
        });
    }
    merged
}

fn campaign_behavior_detail(detail: &str) -> String {
    if let Some(index) = detail.rfind(" (pid ") {
        let suffix = &detail[index + " (pid ".len()..];
        if let Some(digits) = suffix.strip_suffix(')')
            && !digits.is_empty()
            && digits.chars().all(|character| character.is_ascii_digit())
        {
            return detail[..index].to_string();
        }
    }
    detail.to_string()
}

fn campaign_behavior_key(detail: &str) -> String {
    campaign_behavior_detail(detail)
        .trim_end_matches(" (snapshot)")
        .to_ascii_lowercase()
}

fn defender_caveat(disabled: Option<bool>) -> Option<&'static str> {
    match disabled {
        Some(true) => Some(
            "real-time protection inside the disposable sandbox was disabled for the run, so the sample can act",
        ),
        Some(false) => Some(
            "real-time protection inside the sandbox could not be disabled, so the guest's Defender can block or remove the sample before it acts",
        ),
        None => None,
    }
}

fn add_behavior_caveats(detonation: &mut Detonation) {
    if !detonation.behaviors.is_empty() {
        detonation.caveats.push(BEHAVIOR_CAVEAT.to_string());
    }
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for finding in &detonation.behaviors {
        *counts.entry(finding.technique.as_str()).or_default() += 1;
    }
    if counts
        .values()
        .any(|count| *count >= behavior::MAX_PER_TECHNIQUE)
    {
        detonation.caveats.push(format!(
            "a single technique reached the {}-finding cap; additional findings of that technique may be omitted",
            behavior::MAX_PER_TECHNIQUE
        ));
    }
    if detonation
        .behaviors
        .iter()
        .any(|finding| matches!(finding.technique.as_str(), "T1071" | "T1568.002"))
    {
        detonation.caveats.push(NETWORK_BEHAVIOR_CAVEAT.to_string());
    }
    if detonation.etw_error.is_some() {
        detonation.caveats.push(BEHAVIOR_ETW_CAVEAT.to_string());
    }
}

fn add_collection_caveats(detonation: &mut Detonation) {
    for error in &detonation.collection_errors {
        detonation
            .caveats
            .push(format!("collection warning: {error}"));
    }
}

/// The network jail's own caveats. A sink that did not start means the block
/// was never raised, so the report must not claim sink evidence.
fn add_jail_caveats(caveats: &mut Vec<String>, network_jail: bool, network_jailed: bool) {
    if !network_jail {
        return;
    }
    if network_jailed {
        caveats.push(
            "network jailed: outbound is blocked; the report shows attempted DNS, not responses, and a blocked connection can be missed by polling"
                .to_string(),
        );
        caveats.push(
            "DNS was answered by a local sink that maps every name to 127.0.0.1; the list can include system queries, not only the sample's"
                .to_string(),
        );
        caveats.push(
            "the sink answers every name, so NXDOMAIN-based DGA scoring cannot fire in a jailed run"
                .to_string(),
        );
        caveats.push(
            "SNI names come from a loopback TLS listener on port 443; a client that sends no SNI or uses another port is not captured"
                .to_string(),
        );
    } else {
        caveats.push(
            "the guest could not confirm the outbound block; treat the network as reachable"
                .to_string(),
        );
    }
}

fn add_transfer_caveats(detonation: &mut Detonation) {
    if !detonation.copy_errors.is_empty() {
        detonation.caveats.push(format!(
            "{} dropped file(s) could not be copied: {}",
            detonation.copy_errors.len(),
            preview_errors(&detonation.copy_errors)
        ));
    }
    if !detonation.hash_errors.is_empty() {
        detonation.caveats.push(format!(
            "{} created file(s) could not be hashed: {}",
            detonation.hash_errors.len(),
            preview_errors(&detonation.hash_errors)
        ));
    }
    if detonation.copy_skipped > 0 {
        detonation.caveats.push(format!(
            "{} created file(s) were not copied because the collection cap was reached",
            detonation.copy_skipped
        ));
    }
    if detonation.hash_skipped > 0 {
        detonation.caveats.push(format!(
            "{} file(s) were not hashed because the hash budget was reached",
            detonation.hash_skipped
        ));
    }
}

fn preview_errors(errors: &[String]) -> String {
    errors
        .iter()
        .take(3)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ")
}

/// The files the sample left are scanned with the same engines as a normal scan,
/// so the report answers "what did it drop" and not only "where". Only the
/// bounded, host-validated list is scanned: the folder itself is guest-writable
/// and walking it would let the sample choose how much work the host does.
fn scan_dropped(detonation: &mut Detonation) {
    let Some(directory) = dropped_directory(&detonation.dropped).map(Path::to_path_buf) else {
        return;
    };

    let paths: Vec<PathBuf> = detonation
        .dropped
        .iter()
        .filter(|path| is_safe_dropped_file(path))
        .cloned()
        .collect();
    if paths.is_empty() {
        return;
    }

    let scanner = crate::scanner::Scanner::with_local_engines(crate::scanner::ScanScope::Tree);
    detonation.dropped_scan = Some(scanner.scan_paths(&directory, &paths));
}

/// The guest lists the dumps it wrote; the host keeps only plain file names
/// under `out/memory`, rechecks each file and enforces the caps again.
fn collect_memory(directory: &Path, entries: &[GuestMemory]) -> (Vec<MemoryDump>, Vec<String>) {
    let mut dumps: Vec<MemoryDump> = Vec::new();
    let mut errors = Vec::new();
    for entry in entries.iter().take(MAX_MEMORY_DUMPS) {
        let name = entry.file.as_str();
        let plain =
            !name.is_empty() && name != "." && name != ".." && !name.contains(['\\', '/', ':']);
        if !plain {
            errors.push(format!("memory: rejected a guest path: {}", entry.file));
            continue;
        }
        let path = directory.join(name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(format!("memory: cannot read {}: {error}", path.display()));
                continue;
            }
        };
        if !metadata.is_file() || is_reparse_point(&metadata) {
            errors.push(format!("memory: not a regular file: {}", path.display()));
            continue;
        }
        if metadata.len() > MAX_MEMORY_DUMP_BYTES {
            errors.push(format!(
                "memory: {} is over the {} MB dump cap",
                path.display(),
                MAX_MEMORY_DUMP_BYTES / (1024 * 1024)
            ));
            continue;
        }
        let total: u64 = dumps.iter().map(|dump| dump.size).sum();
        if total.saturating_add(metadata.len()) > MAX_MEMORY_TOTAL_BYTES {
            errors.push("memory: the total dump cap was reached".to_string());
            break;
        }
        dumps.push(MemoryDump {
            pid: entry.pid,
            name: entry.name.clone(),
            path,
            size: metadata.len(),
        });
    }
    (dumps, errors)
}

/// YARA-X and the other local engines over the dumps. The paths were already
/// validated by `collect_memory`; `is_safe_memory_file` rechecks at scan time.
fn scan_memory_dumps(detonation: &mut Detonation) {
    let Some(directory) = detonation
        .memory_dumps
        .first()
        .and_then(|dump| dump.path.parent())
        .map(Path::to_path_buf)
    else {
        return;
    };
    let paths: Vec<PathBuf> = detonation
        .memory_dumps
        .iter()
        .filter(|dump| is_safe_memory_file(&dump.path))
        .map(|dump| dump.path.clone())
        .collect();
    if paths.is_empty() {
        return;
    }
    let scanner = crate::scanner::Scanner::with_local_engines(crate::scanner::ScanScope::Tree);
    detonation.memory_scan = Some(scanner.scan_paths(&directory, &paths));
}

fn is_safe_memory_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| {
            metadata.is_file()
                && !is_reparse_point(&metadata)
                && metadata.len() <= MAX_MEMORY_DUMP_BYTES
        })
        .unwrap_or(false)
}

/// A file the host is willing to read: a regular file, not a reparse point, and
/// no larger than the copy limit. Rechecked at scan time, because the guest can
/// change the entry between the listing and the scan.
fn is_safe_dropped_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| {
            metadata.is_file()
                && !is_reparse_point(&metadata)
                && metadata.len() <= MAX_DROPPED_BYTES
        })
        .unwrap_or(false)
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

/// The folder the kept files came from. Windows Sandbox copies them under
/// `out/dropped`; Sandboxie uses `workspace/dropped`, so the parent of a kept
/// file is the only path both backends agree on.
fn dropped_directory(dropped: &[PathBuf]) -> Option<&Path> {
    dropped.first()?.parent()
}

fn detonate_windows(sample: &Path, options: &DetonateOptions) -> Result<Detonation, SandboxError> {
    if !sample.is_file() {
        return Err(SandboxError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("not a regular file: {}", sample.display()),
        )));
    }

    let started = Instant::now();
    let workspace = workspace_dir();
    let payload = workspace.join("payload");
    let harness = workspace.join("harness");
    let out = workspace.join("out");
    fs::create_dir_all(&payload)?;
    fs::create_dir_all(&harness)?;
    fs::create_dir_all(&out)?;

    let name = sample
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("sample.bin");
    fs::copy(sample, payload.join(sanitize(name)))?;
    fs::write(
        out.join("duration.txt"),
        options.duration.as_secs().to_string(),
    )?;
    if options.memory {
        fs::write(out.join("memory.txt"), "1")?;
    }
    if options.network_jail {
        fs::write(out.join("net-jail.txt"), "1")?;
    }
    fs::write(harness.join("run.ps1"), RUN_SCRIPT)?;

    let wsb = workspace.join("detonation.wsb");
    fs::write(
        &wsb,
        wsb_config(
            &payload,
            &harness,
            &out,
            options.network || options.network_jail,
        ),
    )?;

    let known_sessions = sandbox_processes();
    Command::new(crate::download::windows_dir("explorer.exe"))
        .arg(&wsb)
        .spawn()
        .map_err(|error| SandboxError::Launch(error.to_string()))?;

    // Only the session this run launched may be torn down: another process (or
    // another app window) can have its own Windows Sandbox running at the same
    // time. The guard covers every exit path after the session is identified.
    let session = match wait_for_session(&known_sessions) {
        Ok(session) => session,
        Err(error) => {
            // The launch was ours, but a session that appears now may belong to
            // someone else. The guest stops itself after its duration, so it is
            // left alone instead of killing another window.
            return Err(error);
        }
    };
    let guard = SessionGuard {
        session,
        known: known_sessions,
    };

    let result_path = out.join("result.json");
    let deadline = Instant::now() + options.timeout;
    let minimize_until = Instant::now() + MINIMIZE_GRACE;
    let mut next_minimize = Instant::now();
    let mut report = None;

    while Instant::now() < deadline {
        let now = Instant::now();
        if now < minimize_until && now >= next_minimize {
            minimize_windows_sandbox_once(guard.session);
            next_minimize = now + MINIMIZE_INTERVAL;
        }
        if let Some(parsed) = read_report(&result_path)
            && parsed.finished
        {
            report = Some(parsed);
            break;
        }
        std::thread::sleep(Duration::from_millis(400));
    }

    let timed_out = report.is_none();
    if timed_out {
        stop_session(&guard.session, &guard.known);
        // Whatever the guest managed to write before we pulled the plug.
        report = read_report(&result_path);
    }

    let report = report.unwrap_or_default();
    let dropped = dropped_files(&out.join("dropped"));
    let (memory_dumps, memory_errors) = collect_memory(&out.join("memory"), &report.memory.items);
    let malformed_file_events = report.file_events.ignored;
    let malformed_processes = report.processes.ignored;
    let malformed_connections = report.connections.ignored;
    let malformed_udp = report.udp.ignored;
    let malformed_list_entries = report.dns.ignored
        + report.network_dns.ignored
        + report.network_sni.ignored
        + report.streams.ignored
        + report.reparse.ignored
        + report.files_created.ignored
        + report.files_modified.ignored
        + report.registry_changed.ignored
        + report.persistence.ignored
        + report.collection_errors.ignored
        + report.copy_errors.ignored
        + report.hash_errors.ignored;
    let malformed_etw_events = report.etw_events.ignored;

    let mut caveats = vec![format!(
        "networking {}",
        if options.network || options.network_jail {
            "enabled"
        } else {
            "disabled"
        }
    )];
    add_jail_caveats(&mut caveats, options.network_jail, report.network_jailed);
    caveats.push(
        "telemetry is written from inside the sandbox; a sample that targets the harness can tamper with it".to_string(),
    );
    caveats.push(POLLING_CAVEAT.to_string());
    caveats.push(WINDOWS_COLLECTION_CAVEAT.to_string());
    if let Some(caveat) = defender_caveat(report.defender_disabled) {
        caveats.push(caveat.to_string());
    }
    caveats.push("no observed behaviour is not proof of benign behaviour".to_string());
    if timed_out {
        caveats.push(format!(
            "the sandbox was stopped after {} s without a final report",
            options.timeout.as_secs()
        ));
    }
    if let Some(exit_ms) = report.sample_exit_ms {
        caveats.push(describe_exit(exit_ms, report.sample_exit_code));
        if exited_before_acting(&report) {
            caveats.push(
                "it exited before acting: the guest's real-time protection can block a sample, and nothing observed is not proof of benign behaviour"
                    .to_string(),
            );
        }
    }
    if !memory_dumps.is_empty() {
        caveats.push(
            "memory dumps are written to the run workspace and can contain sensitive data"
                .to_string(),
        );
    } else if options.memory {
        caveats.push(
            "memory capture was requested but no dump was collected; the sample tree had exited or exceeded the caps"
                .to_string(),
        );
    }
    let mut collection_errors = report.collection_errors.items;
    collection_errors.extend(memory_errors);

    Ok(Detonation {
        sample: sample.to_path_buf(),
        workspace,
        backend: Backend::WindowsSandbox,
        network_enabled: options.network || options.network_jail,
        executed: report.executed,
        unsupported: report.unsupported.clone(),
        error: report.error.clone(),
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        processes: report.processes.items,
        malformed_processes,
        connections: report.connections.items,
        malformed_connections,
        udp: report.udp.items,
        malformed_udp,
        dns: report.dns.items,
        files_created: report.files_created.items,
        files_modified: report.files_modified.items,
        file_events: report.file_events.items,
        malformed_file_events,
        copy_errors: report.copy_errors.items,
        hash_errors: report.hash_errors.items,
        copy_skipped: report.copy_skipped,
        hash_skipped: report.hash_skipped,
        malformed_list_entries,
        registry_changed: report.registry_changed.items,
        persistence: report.persistence.items,
        collection_errors,
        behaviors: Vec::new(),
        etw_events: report.etw_events.items,
        etw_error: report.etw_error,
        etw_truncated: report.etw_truncated,
        malformed_etw_events,
        dropped,
        dropped_scan: None,
        dropped_scan_error: None,
        memory_dumps,
        memory_scan: None,
        memory_scan_error: None,
        network_jailed: report.network_jailed,
        network_dns: report.network_dns.items,
        network_sni: report.network_sni.items,
        streams: report.streams.items,
        reparse: report.reparse.items,
        sample_pid: report.sample_pid,
        sample_exit_ms: report.sample_exit_ms,
        sample_exit_code: report.sample_exit_code,
        caveats,
    })
}

pub(crate) fn workspace_dir() -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("VirusCheckDesktop")
        .join("detonations")
        .join(format!("{stamp}-{sequence}"))
}

fn sanitize(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|character| match character {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' => character,
            _ => '_',
        })
        .collect();

    if cleaned.is_empty() {
        "sample.bin".to_string()
    } else {
        cleaned
    }
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn wsb_config(payload: &Path, harness: &Path, out: &Path, network: bool) -> String {
    format!(
        r#"<Configuration>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{payload}</HostFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{harness}</HostFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{out}</HostFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <Networking>{networking}</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <LogonCommand>
    <Command>powershell -NoProfile -ExecutionPolicy Bypass -File {desktop}\harness\run.ps1</Command>
  </LogonCommand>
</Configuration>
"#,
        payload = xml_escape(&payload.display().to_string()),
        harness = xml_escape(&harness.display().to_string()),
        out = xml_escape(&out.display().to_string()),
        networking = if network { "Enable" } else { "Disable" },
        desktop = SANDBOX_DESKTOP,
    )
}

pub(crate) fn read_report(path: &Path) -> Option<SandboxReport> {
    // `out` is writable from inside the guest, so the report is hostile input:
    // an oversized one must not take the host down with it.
    let file = fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > MAX_REPORT_BYTES {
        return None;
    }

    let mut text = String::new();
    let mut handle = file.take(MAX_REPORT_BYTES);
    handle.read_to_string(&mut text).ok()?;
    // Windows PowerShell 5.1 writes UTF-8 with a BOM unless told otherwise, and
    // older builds of the guest script did exactly that.
    let text = text.trim_start_matches('\u{feff}');

    let mut report: SandboxReport = serde_json::from_str(text).ok()?;
    report.processes.items.truncate(MAX_REPORT_ENTRIES);
    report.connections.items.truncate(MAX_REPORT_ENTRIES);
    report.dns.items.truncate(MAX_REPORT_ENTRIES);
    report.files_created.items.truncate(MAX_REPORT_ENTRIES);
    report.files_modified.items.truncate(MAX_REPORT_ENTRIES);
    report.file_events.items.truncate(MAX_REPORT_ENTRIES);
    report.copy_errors.items.truncate(MAX_REPORT_ENTRIES);
    report.hash_errors.items.truncate(MAX_REPORT_ENTRIES);
    report.registry_changed.items.truncate(MAX_REPORT_ENTRIES);
    report.memory.items.truncate(MAX_REPORT_ENTRIES);
    report.network_dns.items.truncate(MAX_REPORT_ENTRIES);
    report.network_sni.items.truncate(MAX_REPORT_ENTRIES);
    report.streams.items.truncate(MAX_REPORT_ENTRIES);
    report.reparse.items.truncate(MAX_REPORT_ENTRIES);
    report.etw_events.items.truncate(MAX_REPORT_ENTRIES);
    Some(report)
}

/// The sample and everything that descends from it, by parent link. Guest noise
/// (RuntimeBroker, smartscreen, the shell) is not part of it.
pub(crate) fn sample_tree(report: &SandboxReport) -> std::collections::HashSet<u32> {
    let mut ids = std::collections::HashSet::new();
    if let Some(root) = report.sample_pid {
        ids.insert(root);
    }

    loop {
        let before = ids.len();
        for process in report.processes.iter() {
            if ids.contains(&process.parent) {
                ids.insert(process.pid);
            }
        }
        if ids.len() == before {
            break;
        }
    }

    ids
}

/// A sample that died immediately and left nothing behind is more likely to have
/// been blocked than to have done nothing. A process count is not a portable
/// test: one backend records every guest process, the other only the sample tree.
pub(crate) fn exited_before_acting(report: &SandboxReport) -> bool {
    if !report.sample_exit_ms.is_some_and(|exit_ms| exit_ms < 2_000) {
        return false;
    }

    let tree = sample_tree(report);
    let descendants = tree
        .iter()
        .filter(|pid| Some(**pid) != report.sample_pid)
        .count();

    descendants == 0
        && report.files_created.is_empty()
        && report.files_modified.is_empty()
        && report.registry_changed.is_empty()
        && !report
            .connections
            .iter()
            .any(|connection| tree.contains(&connection.pid))
}
/// Windows status values a sample most often dies with before it can act. The
/// number alone says nothing to a person; the reason is the useful part.
fn exit_code_hint(code: i64) -> Option<&'static str> {
    Some(match code as u32 {
        0xC000_0135 => "a DLL it needs is not present in the sandbox",
        0xC000_0139 => "an entry point it needs is missing",
        0xC000_007B => "the image is for another architecture or is corrupted",
        0xC000_0005 => "it crashed with an access violation",
        0xC000_0142 => "a DLL it needs could not initialize",
        0xC000_012F => "the image is not a valid Windows application",
        _ => return None,
    })
}

/// How the sample ended, in words the report can show as-is.
pub(crate) fn describe_exit(exit_ms: u64, code: Option<i64>) -> String {
    match code {
        Some(code) => {
            let hint = exit_code_hint(code)
                .map(|hint| format!(" ({hint})"))
                .unwrap_or_default();
            format!("the sample process exited after {exit_ms} ms with code {code}{hint}")
        }
        None => format!("the sample process exited after {exit_ms} ms"),
    }
}

fn dropped_files(directory: &Path) -> Vec<PathBuf> {
    // The guest can write this folder directly, so the host bounds what it keeps
    // before any engine sees it: regular files, size-capped, entry-capped.
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(directory) else {
        return files;
    };

    for entry in entries.flatten().take(MAX_DROPPED_ENTRIES) {
        let path = entry.path();
        if is_safe_dropped_file(&path) {
            files.push(path);
        }
    }

    files.sort();
    files.truncate(MAX_DROPPED_FILES);
    files
}

fn wait_for_session(known: &[(String, u32)]) -> Result<u32, SandboxError> {
    let deadline = Instant::now() + Duration::from_secs(45);

    while Instant::now() < deadline {
        let appeared = sandbox_processes().into_iter().find(|(name, pid)| {
            name.as_str() == SESSION_IMAGES[0] && !known.iter().any(|(_, known)| known == pid)
        });
        if let Some((_, pid)) = appeared {
            return Ok(pid);
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    Err(SandboxError::Launch(
        "no Windows Sandbox session appeared within 45 s".to_string(),
    ))
}

/// Tears down the one session this run launched, on every exit path.
struct SessionGuard {
    session: u32,
    known: Vec<(String, u32)>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        stop_session(&self.session, &self.known);
    }
}

/// One detonation at a time per session. Two runs would share the Sandboxie box
/// and the VM teardown cannot tell whose session it is looking at. A named
/// mutex is released by the kernel when the process dies, so a crash cannot
/// leave a stale lock behind.
struct DetonationLock {
    handle: *mut std::ffi::c_void,
}

impl DetonationLock {
    fn acquire() -> Option<Self> {
        use std::os::windows::ffi::OsStrExt;

        unsafe extern "system" {
            fn CreateMutexW(
                attributes: *mut std::ffi::c_void,
                owner: i32,
                name: *const u16,
            ) -> *mut std::ffi::c_void;
            fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }

        let name: Vec<u16> = std::ffi::OsStr::new(r"Local\VirusCheckDesktop.Detonation")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
        if handle.is_null() {
            return None;
        }

        // WAIT_OBJECT_0 = acquired; anything else means someone holds it.
        if unsafe { WaitForSingleObject(handle, 0) } == 0 {
            Some(Self { handle })
        } else {
            unsafe { CloseHandle(handle) };
            None
        }
    }
}

impl Drop for DetonationLock {
    fn drop(&mut self) {
        unsafe extern "system" {
            fn ReleaseMutex(handle: *mut std::ffi::c_void) -> i32;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }

        unsafe {
            ReleaseMutex(self.handle);
            CloseHandle(self.handle);
        }
    }
}

/// Kill our session tree, and the server behind it only when no other session is
/// running: a concurrent detonation owns its own VM.
fn stop_session(session: &u32, known: &[(String, u32)]) {
    let _ = crate::download::hidden_command(crate::download::system32("taskkill.exe"))
        .args(["/PID", &session.to_string(), "/T", "/F"])
        .output();

    let another_session = sandbox_processes()
        .iter()
        .any(|(name, _)| name.as_str() == SESSION_IMAGES[0]);

    if !another_session {
        stop_new_sessions(known);
    }
}

/// Kill every session that appeared after `known`, plus the servers behind them.
fn stop_new_sessions(known: &[(String, u32)]) {
    for (name, pid) in sandbox_processes() {
        if known
            .iter()
            .any(|(known_name, known_pid)| *known_name == name && *known_pid == pid)
        {
            continue;
        }
        let _ = crate::download::hidden_command(crate::download::system32("taskkill.exe"))
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
    }
}

fn sandbox_processes() -> Vec<(String, u32)> {
    tasklist_processes()
        .into_iter()
        .filter(|(name, _)| {
            SESSION_IMAGES
                .iter()
                .any(|image| image.eq_ignore_ascii_case(name))
        })
        .collect()
}

fn tasklist_processes() -> Vec<(String, u32)> {
    let Ok(output) = crate::download::hidden_command(crate::download::system32("tasklist.exe"))
        .args(["/FO", "CSV", "/NH"])
        .output()
    else {
        return Vec::new();
    };

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('"').collect();
            let name = fields.get(1)?.to_string();
            let pid = fields.get(3)?.trim().parse::<u32>().ok()?;
            Some((name, pid))
        })
        .collect()
}

fn minimize_windows_sandbox_once(session: u32) -> bool {
    struct State {
        session: u32,
        minimized: bool,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn EnumWindows(
            callback: unsafe extern "system" fn(*mut std::ffi::c_void, isize) -> i32,
            lparam: isize,
        ) -> i32;
        fn GetWindowThreadProcessId(window: *mut std::ffi::c_void, pid: *mut u32) -> u32;
        fn IsWindowVisible(window: *mut std::ffi::c_void) -> i32;
        fn IsIconic(window: *mut std::ffi::c_void) -> i32;
        fn ShowWindow(window: *mut std::ffi::c_void, command: i32) -> i32;
    }

    unsafe extern "system" fn minimize(window: *mut std::ffi::c_void, lparam: isize) -> i32 {
        unsafe {
            let state = &mut *(lparam as *mut State);
            let mut pid = 0;
            GetWindowThreadProcessId(window, &mut pid);
            if pid == state.session && IsWindowVisible(window) != 0 && IsIconic(window) == 0 {
                ShowWindow(window, 6);
                if IsIconic(window) != 0 {
                    state.minimized = true;
                }
            }
            1
        }
    }

    let mut state = State {
        session,
        minimized: false,
    };
    unsafe {
        EnumWindows(minimize, &mut state as *mut State as isize);
    }
    state.minimized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_maps_the_harness_and_can_disable_networking() {
        let config = wsb_config(
            Path::new(r"C:\work\payload"),
            Path::new(r"C:\work\harness"),
            Path::new(r"C:\work\out"),
            false,
        );

        assert!(config.contains(r"<HostFolder>C:\work\payload</HostFolder>"));
        assert!(config.contains(r"<HostFolder>C:\work\harness</HostFolder>"));
        assert!(config.contains(r"<HostFolder>C:\work\out</HostFolder>"));
        assert_eq!(
            config.matches("<ReadOnly>true</ReadOnly>").count(),
            2,
            "payload and harness are read-only"
        );
        assert!(config.contains("<Networking>Disable</Networking>"));
        assert!(config.contains(r"Desktop\harness\run.ps1"));
        assert!(config.contains("<ClipboardRedirection>Disable</ClipboardRedirection>"));
    }

    #[test]
    fn enabling_network_is_explicit() {
        let config = wsb_config(Path::new("p"), Path::new("h"), Path::new("o"), true);
        assert!(config.contains("<Networking>Enable</Networking>"));
    }

    #[test]
    fn names_are_sanitized() {
        assert_eq!(sanitize("evil file (1).exe"), "evil_file__1_.exe");
        assert_eq!(sanitize(""), "sample.bin");
        assert_eq!(sanitize("a.bin"), "a.bin");
    }

    #[test]
    fn xml_special_characters_are_escaped() {
        let config = wsb_config(
            Path::new(r"C:\a&b"),
            Path::new(r"C:\h"),
            Path::new(r"C:\c<d"),
            false,
        );
        assert!(config.contains("C:\\a&amp;b"));
        assert!(config.contains("C:\\c&lt;d"));
    }

    #[test]
    fn a_missing_sample_is_an_error_not_an_empty_report() {
        let error = detonate(
            Path::new(r"C:\definitely-missing\vcd-sample.bin"),
            &DetonateOptions::default(),
        )
        .expect_err("missing sample");

        assert!(matches!(error, SandboxError::Io(_)));
    }

    #[test]
    fn a_missing_dll_exit_is_explained() {
        // 0xC0000135, what a sample dies with when the sandbox lacks a runtime.
        let text = describe_exit(59, Some(-1_073_741_515));
        assert!(text.contains("exited after 59 ms"));
        assert!(text.contains("DLL"), "{text}");
    }

    #[test]
    fn every_documented_status_is_explained() {
        for (code, needle) in [
            (-1_073_741_515i64, "DLL it needs is not present"),
            (-1_073_741_511, "entry point it needs is missing"),
            (-1_073_741_701, "another architecture"),
            (-1_073_741_819, "access violation"),
            (-1_073_741_502, "could not initialize"),
            (-1_073_741_521, "not a valid Windows application"),
        ] {
            let text = describe_exit(1, Some(code));
            assert!(text.contains(needle), "{code:#x}: {text}");
        }
    }

    #[test]
    fn an_exit_without_a_code_reports_only_the_time() {
        assert_eq!(
            describe_exit(12_000, None),
            "the sample process exited after 12000 ms"
        );
    }

    fn sample_report(exit_ms: Option<u64>) -> SandboxReport {
        SandboxReport {
            sample_pid: Some(10),
            sample_exit_ms: exit_ms,
            processes: TolerantList::from(vec![
                SandboxProcess {
                    pid: 10,
                    parent: 1,
                    name: Some("sample.exe".to_string()),
                    path: None,
                    command: None,
                    first_seen_ms: Some(0),
                },
                SandboxProcess {
                    pid: 11,
                    parent: 10,
                    name: None,
                    path: None,
                    command: None,
                    first_seen_ms: Some(100),
                },
                SandboxProcess {
                    pid: 20,
                    parent: 5,
                    name: None,
                    path: None,
                    command: None,
                    first_seen_ms: Some(50),
                },
            ]),
            ..Default::default()
        }
    }

    #[test]
    fn the_sample_tree_follows_parent_links_only() {
        let tree = sample_tree(&sample_report(Some(10)));
        assert!(tree.contains(&10));
        assert!(tree.contains(&11));
        assert!(!tree.contains(&20), "guest noise is not part of the sample");
    }

    #[test]
    fn an_immediate_exit_without_descendants_is_flagged() {
        let mut report = sample_report(Some(59));
        report.processes.items.truncate(1);
        assert!(exited_before_acting(&report));

        report.files_created.items.push("a file".to_string());
        assert!(!exited_before_acting(&report), "a file proves it acted");

        let mut modified = sample_report(Some(59));
        modified.processes.items.truncate(1);
        modified.files_modified.items.push("a file".to_string());
        assert!(!exited_before_acting(&modified), "a change proves it acted");

        let mut registry = sample_report(Some(59));
        registry.processes.items.truncate(1);
        registry.registry_changed.items.push("a key".to_string());
        assert!(!exited_before_acting(&registry), "a key proves it acted");
    }

    #[test]
    fn a_late_exit_is_not_flagged() {
        assert!(!exited_before_acting(&sample_report(Some(20_000))));
        assert!(!exited_before_acting(&sample_report(None)));
    }

    #[test]
    fn the_guest_launches_each_type_through_its_own_host() {
        assert!(RUN_SCRIPT.contains("System32\\control.exe"));
        assert!(RUN_SCRIPT.contains("System32\\mshta.exe"));
        assert!(RUN_SCRIPT.contains("System32\\wscript.exe"));
    }

    #[test]
    fn the_guest_writes_state_before_the_defender_call() {
        let save = RUN_SCRIPT.find("Save-State").expect("state write");
        let defender = RUN_SCRIPT.find("Set-MpPreference").expect("defender call");
        assert!(save < defender);
    }

    fn report_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "vcd-report-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ))
    }

    #[test]
    fn memory_capture_is_off_by_default() {
        assert!(!DetonateOptions::default().memory);
        assert!(!DetonateOptions::default().network_jail);
    }

    #[test]
    fn the_guest_script_jails_the_network_when_asked() {
        assert!(RUN_SCRIPT.contains("net-jail.txt"));
        assert!(RUN_SCRIPT.contains("VCD-NetJail"));
        assert!(RUN_SCRIPT.contains("Add-DnsClientNrptRule"));
        assert!(RUN_SCRIPT.contains("NotifyOnListen"));
        assert!(RUN_SCRIPT.contains("IPAddress]::Loopback"));
        assert!(RUN_SCRIPT.contains("sink-bind"));
        assert!(RUN_SCRIPT.contains("network_jailed"));
        assert!(
            RUN_SCRIPT.contains("if ($null -ne $sinkProcess)"),
            "a sink that did not bind must not raise the jail"
        );
        assert!(RUN_SCRIPT.contains("$resp[8] = 0"));
        assert!(RUN_SCRIPT.contains("$resp[10] = 0"));
        assert!(RUN_SCRIPT.contains("Start-SniListener"));
        assert!(RUN_SCRIPT.contains("$sniProcess = Start-SniListener"));
        assert!(RUN_SCRIPT.contains("$deadline = (Get-Date).AddSeconds(5)"));
        assert!(RUN_SCRIPT.contains("(Get-Date) -gt $deadline"));
        assert!(RUN_SCRIPT.contains("sni-bind"));
        assert!(RUN_SCRIPT.contains("network_sni"));
    }

    #[test]
    fn the_guest_script_records_streams_and_reparse_points() {
        assert!(RUN_SCRIPT.contains("$entry.Attributes -band [IO.FileAttributes]::ReparsePoint"));
        assert!(RUN_SCRIPT.contains("streams"));
        assert!(RUN_SCRIPT.contains("reparse"));
        assert!(RUN_SCRIPT.contains("-Stream *"));
    }

    #[test]
    fn the_guest_script_reports_driver_loads_and_blocks() {
        assert!(RUN_SCRIPT.contains("9C205A39-1250-487D-ABD7-E831C6290539"));
        assert!(RUN_SCRIPT.contains("4EE76BD8-3CF4-44A0-A0AC-3937643E37A3"));
        assert!(RUN_SCRIPT.contains("driver-load"));
        assert!(RUN_SCRIPT.contains("driver-load-failed"));
        assert!(RUN_SCRIPT.contains("driver-policy"));
        assert!(RUN_SCRIPT.contains("FileNameBuffer"));
        assert!(RUN_SCRIPT.contains("Resolve-DriverImage"));
        assert!(
            RUN_SCRIPT.contains("$kind -notlike 'driver-*'"),
            "driver events carry no process and must bypass the tree filter"
        );
    }

    #[test]
    fn the_sink_is_loopback_only_and_silences_listen_prompts_before_binding() {
        assert!(!RUN_SCRIPT.contains("UdpClient 53"));
        let notify = RUN_SCRIPT
            .find("NotifyOnListen")
            .expect("listen notifications");
        let start = RUN_SCRIPT
            .find("$sinkProcess = Start-DnsSink")
            .expect("sink start");
        assert!(notify < start);
    }

    #[test]
    fn a_failed_sink_does_not_claim_sink_evidence() {
        let mut failed = Vec::new();
        add_jail_caveats(&mut failed, true, false);
        assert!(
            failed
                .iter()
                .any(|c| c.contains("could not confirm the outbound block"))
        );
        assert!(
            !failed
                .iter()
                .any(|c| c.contains("DNS was answered by a local sink"))
        );

        let mut jailed = Vec::new();
        add_jail_caveats(&mut jailed, true, true);
        assert!(
            jailed
                .iter()
                .any(|c| c.contains("DNS was answered by a local sink"))
        );
        assert!(jailed.iter().any(|c| c.contains("NXDOMAIN")));
    }

    #[test]
    fn memory_collection_rejects_guest_paths() {
        let dir = crate::test_support::TempDir::new("memory-collect");
        let root = dir.path();
        fs::create_dir_all(root).expect("create root");
        fs::write(root.join("123_sample.dmp"), b"dump").expect("write dump");
        let entries = vec![
            GuestMemory {
                pid: 123,
                name: Some("sample".to_string()),
                file: "123_sample.dmp".to_string(),
                size: 4,
            },
            GuestMemory {
                pid: 124,
                name: None,
                file: r"..\evil.dmp".to_string(),
                size: 4,
            },
            GuestMemory {
                pid: 125,
                name: None,
                file: "missing.dmp".to_string(),
                size: 0,
            },
        ];

        let (dumps, errors) = collect_memory(root, &entries);

        assert_eq!(dumps.len(), 1, "{errors:?}");
        assert_eq!(dumps[0].pid, 123);
        assert_eq!(dumps[0].size, 4);
        assert_eq!(errors.len(), 2);
    }

    #[test]
    fn the_guest_script_captures_memory_only_when_asked() {
        assert!(RUN_SCRIPT.contains("memory.txt"));
        assert!(RUN_SCRIPT.contains("Save-MemoryDumps"));
        assert!(RUN_SCRIPT.contains("memoryPerProcessCap"));
        assert!(RUN_SCRIPT.contains("$memoryPerProcessCap = 64MB"));
        assert!(RUN_SCRIPT.contains("memoryTotalCap"));
    }

    #[test]
    fn a_complete_report_round_trips() {
        let path = report_path("ok");
        fs::write(&path, r#"{"executed":true,"finished":true,"processes":[]}"#)
            .expect("write report");

        let report = read_report(&path).expect("parse report");
        assert!(report.executed);
        assert!(report.finished);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_etw_event_is_skipped_not_fatal() {
        let path = report_path("malformed-etw");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"etw_events":[{"at_ms":1,"kind":"process-start","detail":"x"},{"at_ms":2}]}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.etw_events.items.len(), 1);
        assert_eq!(report.etw_events.ignored, 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_files_created_entry_is_skipped_not_fatal() {
        let path = report_path("malformed-files-created");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"files_created":["ok",1,null]}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.files_created.items, vec!["ok".to_string()]);
        assert_eq!(report.files_created.ignored, 2);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_process_entry_is_skipped_not_fatal() {
        let path = report_path("malformed-processes");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"processes":[{"pid":10,"parent":1},{"pid":"x"},{}]}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.processes.items.len(), 1);
        assert_eq!(report.processes.ignored, 2);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_connection_entry_is_skipped_not_fatal() {
        let path = report_path("malformed-connections");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"connections":[{"remote":"1.2.3.4:443","pid":10},{"pid":10}]}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.connections.items.len(), 1);
        assert_eq!(report.connections.ignored, 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_network_dns_entry_is_skipped_not_fatal() {
        let path = report_path("malformed-network-dns");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"network_dns":[1,"ok"]}"#,
        )
        .expect("write report");
        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.network_dns.items, vec!["ok".to_string()]);
        assert_eq!(report.network_dns.ignored, 1);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn malformed_stream_and_reparse_entries_are_counted() {
        let path = report_path("malformed-streams-reparse");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"streams":["ok|secret|3",1,null],"reparse":["C:\\j|C:\\Windows",false]}"#,
        )
        .expect("write report");
        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.streams.items, vec!["ok|secret|3".to_string()]);
        assert_eq!(report.streams.ignored, 2);
        assert_eq!(report.reparse.items, vec![r"C:\j|C:\Windows".to_string()]);
        assert_eq!(report.reparse.ignored, 1);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn a_malformed_network_sni_entry_is_skipped_not_fatal() {
        let path = report_path("malformed-network-sni");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"network_sni":[1,"ok"]}"#,
        )
        .expect("write report");
        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.network_sni.items, vec!["ok".to_string()]);
        assert_eq!(report.network_sni.ignored, 1);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn a_malformed_file_event_is_ignored_instead_of_voiding_the_report() {
        let path = report_path("malformed-events");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"file_events":[{"path":"C:\\ok.bin","created":true,"size":1},{"size":2}]}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.file_events.items.len(), 1);
        assert_eq!(report.file_events.ignored, 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_null_file_events_field_is_absent_not_malformed() {
        let path = report_path("file-events-null");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"file_events":null}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert!(report.file_events.items.is_empty());
        assert_eq!(report.file_events.ignored, 0);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_non_array_file_events_field_is_ignored() {
        let path = report_path("file-events-object");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"file_events":{}}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert!(report.file_events.items.is_empty());
        assert_eq!(report.file_events.ignored, 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn an_oversized_report_is_rejected_instead_of_parsed() {
        let path = report_path("huge");
        let padding = "a".repeat(MAX_REPORT_BYTES as usize + 1);
        fs::write(&path, format!(r#"{{"error":"{padding}"}}"#)).expect("write report");

        assert!(read_report(&path).is_none());

        let _ = fs::remove_file(&path);
    }

    fn process(pid: u32, parent: u32, first_seen_ms: Option<u64>) -> SandboxProcess {
        SandboxProcess {
            pid,
            parent,
            name: Some(format!("p{pid}.exe")),
            path: None,
            command: None,
            first_seen_ms,
        }
    }

    fn detonation(
        processes: Vec<SandboxProcess>,
        connections: Vec<SandboxConnection>,
    ) -> Detonation {
        Detonation {
            sample: PathBuf::from(r"C:\samples\sample.exe"),
            workspace: PathBuf::from(r"C:\work"),
            backend: Backend::WindowsSandbox,
            network_enabled: false,
            executed: true,
            unsupported: None,
            error: None,
            timed_out: false,
            duration_ms: 0,
            processes,
            malformed_processes: 0,
            connections,
            malformed_connections: 0,
            udp: Vec::new(),
            malformed_udp: 0,
            malformed_list_entries: 0,
            dns: Vec::new(),
            files_created: Vec::new(),
            files_modified: Vec::new(),
            file_events: Vec::new(),
            malformed_file_events: 0,
            copy_errors: Vec::new(),
            hash_errors: Vec::new(),
            copy_skipped: 0,
            hash_skipped: 0,
            registry_changed: Vec::new(),
            persistence: Vec::new(),
            collection_errors: Vec::new(),
            behaviors: Vec::new(),
            etw_events: Vec::new(),
            etw_error: None,
            etw_truncated: false,
            malformed_etw_events: 0,
            dropped: Vec::new(),
            dropped_scan: None,
            dropped_scan_error: None,
            memory_dumps: Vec::new(),
            memory_scan: None,
            memory_scan_error: None,
            network_jailed: false,
            network_dns: Vec::new(),
            network_sni: Vec::new(),
            streams: Vec::new(),
            reparse: Vec::new(),
            sample_pid: None,
            sample_exit_ms: None,
            sample_exit_code: None,
            caveats: Vec::new(),
        }
    }

    #[test]
    fn the_campaign_plan_escalates_and_caps() {
        let base = DetonateOptions {
            duration: Duration::from_secs(30),
            timeout: Duration::from_secs(120),
            ..DetonateOptions::default()
        };
        let plan = campaign_plans(&base, 5);
        assert_eq!(
            plan.iter()
                .map(|entry| entry.duration_s)
                .collect::<Vec<_>>(),
            vec![30, 60, 90, 120, 150]
        );
        assert_eq!(
            plan.iter().map(|entry| entry.timeout_s).collect::<Vec<_>>(),
            vec![120, 240, 360, 480, 600]
        );

        let capped = DetonateOptions {
            duration: Duration::from_secs(250),
            timeout: Duration::from_secs(400),
            ..DetonateOptions::default()
        };
        let plan = campaign_plans(&capped, 4);
        assert_eq!(plan[2].duration_s, 300);
        assert_eq!(plan[3].duration_s, 300);
        assert_eq!(plan[2].timeout_s, 900);
    }

    #[test]
    fn every_campaign_plan_caps_and_keeps_the_timeout_above_the_duration() {
        for (duration, timeout) in [(1u64, 31u64), (30, 31), (30, 120), (250, 400), (300, 900)] {
            let base = DetonateOptions {
                duration: Duration::from_secs(duration),
                timeout: Duration::from_secs(timeout),
                network: true,
                memory: true,
                network_jail: true,
            };
            for entry in campaign_plans(&base, 5) {
                assert!((1..=300).contains(&entry.duration_s), "{entry:?}");
                assert!(entry.timeout_s <= 900, "{entry:?}");
                assert!(entry.timeout_s >= entry.duration_s + 30, "{entry:?}");
                let run = options_for_plan(&base, entry);
                assert_eq!(run.duration, Duration::from_secs(entry.duration_s));
                assert_eq!(run.timeout, Duration::from_secs(entry.timeout_s));
                assert!(run.network && run.memory && run.network_jail);
            }
        }
    }

    #[test]
    fn workspace_directories_are_unique() {
        assert_ne!(workspace_dir(), workspace_dir());
    }

    #[test]
    fn a_campaign_normalizes_pid_and_snapshot_and_keeps_distinct_evidence() {
        let finding = |detail: &str| BehaviorFinding {
            technique: "T1547.001".to_string(),
            title: "Run/RunOnce registry key".to_string(),
            detail: detail.to_string(),
        };
        let mut first = detonation(Vec::new(), Vec::new());
        first.behaviors = vec![finding(r"HKCU\Software\Run\VCD (pid 11)")];
        let mut second = detonation(Vec::new(), Vec::new());
        second.behaviors = vec![
            finding(r"HKCU\Software\Run\VCD (snapshot)"),
            finding(r"HKCU\Software\Run\Other (snapshot)"),
            finding(r"HKCU\Software\Run\VCD (snapshot)"),
        ];
        let mut third = detonation(Vec::new(), Vec::new());
        third.behaviors = vec![finding(r"HKCU\Software\Run\VCD (pid 33)")];
        let campaign = campaign_from_reports(
            Path::new(r"C:\samples\sample.exe"),
            Backend::Sandboxie,
            campaign_plans(&DetonateOptions::default(), 3),
            vec![
                CampaignRun {
                    run: 1,
                    report: first,
                },
                CampaignRun {
                    run: 2,
                    report: second,
                },
                CampaignRun {
                    run: 3,
                    report: third,
                },
            ],
            Vec::new(),
        );

        assert_eq!(
            campaign.behaviors.len(),
            2,
            "one entry per normalized detail"
        );
        assert_eq!(campaign.behaviors[0].runs, vec![1, 2, 3]);
        assert_eq!(campaign.behaviors[0].detail, r"HKCU\Software\Run\VCD");
        assert_eq!(campaign.behaviors[1].runs, vec![2]);
        assert_eq!(
            campaign.behaviors[1].detail,
            r"HKCU\Software\Run\Other (snapshot)"
        );
        assert_eq!(
            campaign_behavior_detail(r"cmd.exe /c echo (pid 4) hello"),
            r"cmd.exe /c echo (pid 4) hello"
        );
    }

    #[test]
    fn a_campaign_round_trips_through_json() {
        let mut report = detonation(Vec::new(), Vec::new());
        report.workspace = PathBuf::from(r"C:\work\run-1");
        report.duration_ms = 1_000;
        report.behaviors = vec![BehaviorFinding {
            technique: "T1547.001".to_string(),
            title: "Run/RunOnce registry key".to_string(),
            detail: r"HKCU\Software\Run\VCD (pid 7)".to_string(),
        }];
        let campaign = campaign_from_reports(
            Path::new(r"C:\samples\sample.exe"),
            Backend::Sandboxie,
            campaign_plans(&DetonateOptions::default(), 2),
            vec![CampaignRun { run: 1, report }],
            vec![CampaignFailure {
                run: 2,
                error: "the sandbox did not start".to_string(),
            }],
        );

        let text = serde_json::to_string(&campaign).expect("campaign serializes");
        let back: Campaign = serde_json::from_str(&text).expect("campaign deserializes");
        assert_eq!(back.sample, campaign.sample);
        assert_eq!(back.backend, campaign.backend);
        assert_eq!(back.plan, campaign.plan);
        assert_eq!(back.behaviors, campaign.behaviors);
        assert_eq!(back.failures, campaign.failures);
        assert_eq!(back.duration_ms, campaign.duration_ms);
        assert_eq!(
            back.runs[0].report.workspace,
            campaign.runs[0].report.workspace
        );
    }

    #[test]
    fn a_campaign_keeps_one_behavior_with_its_runs() {
        let finding = BehaviorFinding {
            technique: "T1547.001".to_string(),
            title: "Run/RunOnce registry key".to_string(),
            detail: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VCD".to_string(),
        };
        let mut first = detonation(Vec::new(), Vec::new());
        first.duration_ms = 1_000;
        first.behaviors = vec![finding.clone()];
        let mut second = detonation(Vec::new(), Vec::new());
        second.duration_ms = 2_000;
        second.behaviors = vec![
            finding.clone(),
            BehaviorFinding {
                technique: "T1053.005".to_string(),
                title: "Scheduled task".to_string(),
                detail: "task: \\VCD".to_string(),
            },
        ];
        let campaign = campaign_from_reports(
            Path::new(r"C:\samples\sample.exe"),
            Backend::Sandboxie,
            campaign_plans(&DetonateOptions::default(), 2),
            vec![
                CampaignRun {
                    run: 1,
                    report: first,
                },
                CampaignRun {
                    run: 2,
                    report: second,
                },
            ],
            Vec::new(),
        );

        assert_eq!(campaign.behaviors.len(), 2);
        assert_eq!(campaign.behaviors[0].runs, vec![1, 2]);
        assert_eq!(campaign.behaviors[1].runs, vec![2]);
        assert_eq!(campaign.duration_ms, 3_000);
        assert!(
            campaign
                .caveats
                .iter()
                .any(|caveat| caveat.contains("union"))
        );
    }

    #[test]
    fn a_campaign_merges_the_same_finding_with_different_pids() {
        let finding = |pid: u32| BehaviorFinding {
            technique: "T1547.001".to_string(),
            title: "Run/RunOnce registry key".to_string(),
            detail: format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VCD (pid {pid})"),
        };
        let mut first = detonation(Vec::new(), Vec::new());
        first.behaviors = vec![finding(4244)];
        let mut second = detonation(Vec::new(), Vec::new());
        second.behaviors = vec![finding(2224)];
        let campaign = campaign_from_reports(
            Path::new(r"C:\samples\sample.exe"),
            Backend::Sandboxie,
            campaign_plans(&DetonateOptions::default(), 2),
            vec![
                CampaignRun {
                    run: 1,
                    report: first,
                },
                CampaignRun {
                    run: 2,
                    report: second,
                },
            ],
            Vec::new(),
        );

        assert_eq!(campaign.behaviors.len(), 1);
        assert_eq!(campaign.behaviors[0].runs, vec![1, 2]);
        assert!(!campaign.behaviors[0].detail.contains("pid"));
    }

    #[test]
    fn a_failed_campaign_run_does_not_discard_the_others() {
        let mut report = detonation(Vec::new(), Vec::new());
        report.behaviors = vec![BehaviorFinding {
            technique: "T1547.001".to_string(),
            title: "Run/RunOnce registry key".to_string(),
            detail: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VCD".to_string(),
        }];
        let campaign = campaign_from_reports(
            Path::new(r"C:\samples\sample.exe"),
            Backend::Sandboxie,
            campaign_plans(&DetonateOptions::default(), 2),
            vec![CampaignRun { run: 2, report }],
            vec![CampaignFailure {
                run: 1,
                error: "the sandbox did not start".to_string(),
            }],
        );

        assert_eq!(campaign.behaviors[0].runs, vec![2]);
        assert_eq!(campaign.failures.len(), 1);
        assert!(
            campaign
                .caveats
                .iter()
                .any(|caveat| caveat.contains("1 of 2 runs failed"))
        );
    }

    #[test]
    fn a_campaign_without_completed_runs_has_no_evidence() {
        let campaign = campaign_from_reports(
            Path::new(r"C:\samples\sample.exe"),
            Backend::Sandboxie,
            campaign_plans(&DetonateOptions::default(), 2),
            Vec::new(),
            vec![
                CampaignFailure {
                    run: 1,
                    error: "failed".to_string(),
                },
                CampaignFailure {
                    run: 2,
                    error: "failed".to_string(),
                },
            ],
        );

        assert!(campaign.runs.is_empty());
        assert!(campaign.behaviors.is_empty());
        assert!(
            campaign
                .caveats
                .iter()
                .any(|caveat| caveat.contains("no run completed"))
        );
    }

    #[test]
    fn a_campaign_rejects_an_out_of_range_run_count() {
        let options = DetonateOptions::default();
        for runs in [0, MAX_CAMPAIGN_RUNS + 1] {
            assert!(matches!(
                detonate_campaign(
                    Path::new(r"C:\samples\sample.exe"),
                    &options,
                    Backend::Sandboxie,
                    runs
                ),
                Err(SandboxError::InvalidRuns)
            ));
        }
    }

    #[test]
    fn the_process_tree_puts_children_under_their_parent() {
        let mut run = detonation(
            vec![
                process(10, 1, Some(0)),
                process(11, 10, Some(100)),
                process(12, 11, Some(200)),
                process(20, 5, Some(50)),
            ],
            Vec::new(),
        );
        run.sample_pid = Some(10);

        let shape: Vec<(usize, u32)> = run
            .process_tree()
            .iter()
            .map(|line| (line.depth, line.process.pid))
            .collect();
        assert_eq!(shape, vec![(0, 10), (1, 11), (2, 12), (0, 20)]);
    }

    #[test]
    fn the_process_tree_indices_match_the_tree() {
        let mut run = detonation(
            vec![
                process(10, 1, Some(0)),
                process(11, 10, Some(100)),
                process(12, 11, Some(200)),
                process(20, 5, Some(50)),
            ],
            Vec::new(),
        );
        run.sample_pid = Some(10);

        let lines = run.process_tree();
        let indices = run.process_tree_indices();
        assert_eq!(lines.len(), indices.len());
        for (line, (depth, index)) in lines.iter().zip(&indices) {
            assert_eq!(line.depth, *depth);
            assert_eq!(line.process.pid, run.processes[*index].pid);
        }
    }

    #[test]
    fn a_duplicate_pid_renders_the_entry_the_tree_visited() {
        let mut run = detonation(
            vec![
                process(10, 1, Some(0)),
                process(20, 1, Some(5)),
                process(20, 10, Some(900)),
            ],
            Vec::new(),
        );
        run.sample_pid = Some(10);

        let indices = run.process_tree_indices();
        assert_eq!(indices, vec![(0, 0), (1, 2)]);
        assert_eq!(run.processes[indices[1].1].first_seen_ms, Some(900));
    }

    #[test]
    fn a_parent_cycle_still_lists_every_process_once() {
        let run = detonation(
            vec![process(1, 2, Some(0)), process(2, 1, Some(10))],
            Vec::new(),
        );

        let mut pids: Vec<u32> = run
            .process_tree()
            .iter()
            .map(|line| line.process.pid)
            .collect();
        pids.sort_unstable();
        assert_eq!(pids, vec![1, 2]);
    }

    #[test]
    fn the_timeline_orders_events_and_puts_snapshots_last() {
        let mut run = detonation(
            vec![process(10, 1, Some(0)), process(11, 10, Some(500))],
            vec![SandboxConnection {
                remote: "1.2.3.4:443".to_string(),
                pid: 11,
                state: "Established".to_string(),
                first_seen_ms: Some(250),
            }],
        );
        run.sample_pid = Some(10);
        run.sample_exit_ms = Some(1000);
        run.sample_exit_code = Some(0);
        run.file_events = vec![SandboxFileEvent {
            path: r"C:\created.bin".to_string(),
            created: true,
            size: 3,
            modified_ms: Some(300),
            sha256: None,
            cache: false,
        }];
        run.registry_changed = vec![r"HKCU\...\Run\x = y".to_string()];
        run.dns = vec!["example.com".to_string()];

        let timeline = run.timeline();
        let times: Vec<Option<i64>> = timeline.iter().map(|event| event.at_ms).collect();
        assert_eq!(
            times,
            vec![
                Some(0),
                Some(250),
                Some(300),
                Some(500),
                Some(1000),
                None,
                None
            ]
        );
        assert_eq!(timeline[1].kind, TimelineKind::Connection);
        assert_eq!(timeline[4].kind, TimelineKind::SampleExit);
        assert_eq!(timeline[5].kind, TimelineKind::Registry);
        assert_eq!(timeline[6].kind, TimelineKind::Dns);
    }

    #[test]
    fn the_timeline_falls_back_to_the_old_file_lists() {
        let mut run = detonation(Vec::new(), Vec::new());
        run.files_created = vec![r"C:\created.bin".to_string()];
        run.files_modified = vec![r"C:\modified.txt".to_string()];

        let timeline = run.timeline();
        assert_eq!(timeline.len(), 2);
        assert!(timeline.iter().all(|event| event.at_ms.is_none()));
        assert_eq!(timeline[0].kind, TimelineKind::FileCreated);
        assert_eq!(timeline[1].kind, TimelineKind::FileModified);
    }

    #[test]
    fn old_file_lists_merge_without_duplicates() {
        let mut run = detonation(Vec::new(), Vec::new());
        run.file_events = vec![SandboxFileEvent {
            path: "A".to_string(),
            created: true,
            size: 1,
            modified_ms: Some(5),
            sha256: None,
            cache: false,
        }];
        run.files_created = vec!["A".to_string(), "B".to_string()];

        let files: Vec<_> = run
            .timeline()
            .into_iter()
            .filter(|event| {
                matches!(
                    event.kind,
                    TimelineKind::FileCreated | TimelineKind::FileModified
                )
            })
            .collect();

        assert_eq!(files.len(), 2, "A is timed, B is the untimed remainder");
        assert_eq!(
            files
                .iter()
                .filter(|event| event.detail.starts_with('A'))
                .count(),
            1
        );
        assert!(
            files
                .iter()
                .any(|event| event.detail.starts_with('B') && event.at_ms.is_none())
        );
    }

    #[test]
    fn a_cache_file_event_is_marked_in_the_timeline() {
        let mut run = detonation(Vec::new(), Vec::new());
        run.file_events = vec![SandboxFileEvent {
            path: r"C:\cache\payload.bin".to_string(),
            created: true,
            size: 1,
            modified_ms: Some(5),
            sha256: None,
            cache: true,
        }];

        let event = run
            .timeline()
            .into_iter()
            .find(|event| event.kind == TimelineKind::FileCreated)
            .expect("file event");
        assert!(event.cache);
    }

    #[test]
    fn a_negative_file_time_is_unknown() {
        let mut run = detonation(Vec::new(), Vec::new());
        run.file_events = vec![SandboxFileEvent {
            path: r"C:\backdated.bin".to_string(),
            created: true,
            size: 1,
            modified_ms: Some(-5),
            sha256: None,
            cache: false,
        }];

        assert_eq!(run.file_events[0].relative_ms(), None);
        let event = run
            .timeline()
            .into_iter()
            .find(|event| event.kind == TimelineKind::FileCreated)
            .expect("file event");
        assert_eq!(event.at_ms, None);
    }

    #[test]
    fn a_deep_process_chain_is_listed_without_recursion() {
        let processes: Vec<SandboxProcess> = (0..10_000)
            .map(|pid| SandboxProcess {
                pid,
                parent: pid.saturating_sub(1),
                name: None,
                path: None,
                command: None,
                first_seen_ms: Some(pid as u64),
            })
            .collect();
        let mut run = detonation(processes, Vec::new());
        run.sample_pid = Some(0);

        let lines = run.process_tree();
        assert_eq!(lines.len(), 10_000);
        assert_eq!(lines[0].depth, 0);
        assert_eq!(lines[9_999].depth, 9_999);
    }

    #[test]
    fn the_dropped_list_is_bounded_to_small_regular_files() {
        let root = report_path("dropped");
        fs::create_dir_all(&root).expect("root");
        let dropped = root.join("dropped");
        fs::create_dir_all(&dropped).expect("dropped dir");
        fs::write(dropped.join("00_small.txt"), b"x").expect("small file");
        fs::create_dir_all(dropped.join("01_dir")).expect("directory");
        let large = fs::File::create(dropped.join("02_large.bin")).expect("large file");
        large
            .set_len(MAX_DROPPED_BYTES + 1)
            .expect("grow large file");
        for index in 0..12 {
            fs::write(dropped.join(format!("{:02}_f.txt", index + 10)), b"x").expect("extra file");
        }

        let files = dropped_files(&dropped);
        assert!(files.iter().all(|path| path.is_file()));
        assert_eq!(files.len(), MAX_DROPPED_FILES);
        assert!(!files.iter().any(|path| path.ends_with("02_large.bin")));
        assert!(!files.iter().any(|path| path.ends_with("01_dir")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_malformed_udp_endpoint_is_skipped_not_fatal() {
        let path = report_path("malformed-udp");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"udp":[{"local":"0.0.0.0:5353","pid":42,"first_seen_ms":5},{"pid":7}]}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.udp.items.len(), 1);
        assert_eq!(report.udp.ignored, 1);
        assert_eq!(report.udp.items[0].local, "0.0.0.0:5353");

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_persistence_entry_is_skipped_not_fatal() {
        let path = report_path("malformed-persistence");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"persistence":["service: x -> y",7]}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.persistence.items.len(), 1);
        assert_eq!(report.persistence.ignored, 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_collection_error_is_skipped_not_fatal() {
        let path = report_path("malformed-collection");
        fs::write(
            &path,
            r#"{"executed":true,"finished":true,"collection_errors":["UDP endpoints: denied",7]}"#,
        )
        .expect("write report");

        let report = read_report(&path).expect("the report still parses");
        assert_eq!(report.collection_errors.items.len(), 1);
        assert_eq!(report.collection_errors.ignored, 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn collection_and_behavior_attribution_caveats_are_added() {
        let mut run = detonation(Vec::new(), Vec::new());
        run.collection_errors = vec!["UDP endpoints: denied".to_string()];
        run.etw_error = Some("declined".to_string());

        add_collection_caveats(&mut run);
        add_behavior_caveats(&mut run);

        assert!(
            run.caveats
                .iter()
                .any(|caveat| caveat.contains("UDP endpoints: denied"))
        );
        assert!(
            run.caveats
                .iter()
                .any(|caveat| caveat.contains("ETW attribution"))
        );
    }

    #[test]
    fn the_defender_state_is_named_in_the_caveats() {
        assert!(
            defender_caveat(Some(true))
                .expect("disabled caveat")
                .contains("was disabled")
        );
        assert!(
            defender_caveat(Some(false))
                .expect("enabled caveat")
                .contains("could not be disabled")
        );
        assert_eq!(defender_caveat(None), None);
    }

    #[test]
    fn a_capped_technique_is_named_in_the_caveats() {
        let mut run = detonation(Vec::new(), Vec::new());
        run.behaviors = (0..behavior::MAX_PER_TECHNIQUE)
            .map(|index| BehaviorFinding {
                technique: "T1105".to_string(),
                title: "Ingress tool transfer".to_string(),
                detail: format!("drop{index}.exe"),
            })
            .collect();

        add_behavior_caveats(&mut run);

        assert!(
            run.caveats
                .iter()
                .any(|caveat| caveat.contains("finding cap"))
        );
    }

    #[test]
    fn network_findings_add_the_dns_cache_caveat() {
        let mut run = detonation(Vec::new(), Vec::new());
        run.behaviors = vec![BehaviorFinding {
            technique: "T1071".to_string(),
            title: "Direct-IP connection without observed DNS".to_string(),
            detail: "8.8.8.8 (pid 1)".to_string(),
        }];

        add_behavior_caveats(&mut run);

        assert!(
            run.caveats
                .iter()
                .any(|caveat| caveat.contains("cached lookups"))
        );
    }

    #[test]
    fn the_report_states_the_snapshot_dns_and_sampling_limits() {
        assert!(FILE_SNAPSHOT_CAVEAT.contains("not attributed"));
        assert!(DNS_CAVEAT.contains("system cache"));
        assert!(UDP_CAVEAT.contains("not proof of traffic"));
        assert!(POLLING_CAVEAT.contains("250 ms"));
        assert!(CACHE_EXCLUSION_CAVEAT.contains("Packages"));
        assert!(CACHE_EXCLUSION_CAVEAT.contains("CatRoot2"));
    }

    #[test]
    fn transfer_failures_are_reported_as_caveats() {
        let mut run = detonation(Vec::new(), Vec::new());
        run.copy_errors = vec![r"C:\a.exe: denied".to_string()];
        run.hash_errors = vec![r"C:\b.bin: locked".to_string()];
        run.copy_skipped = 3;
        run.hash_skipped = 2;

        add_transfer_caveats(&mut run);
        assert!(
            run.caveats
                .iter()
                .any(|caveat| caveat.contains("could not be copied"))
        );
        assert!(
            run.caveats
                .iter()
                .any(|caveat| caveat.contains("could not be hashed"))
        );
        assert!(
            run.caveats
                .iter()
                .any(|caveat| caveat.contains("were not copied because"))
        );
        assert!(
            run.caveats
                .iter()
                .any(|caveat| caveat.contains("were not hashed because"))
        );
    }

    #[test]
    fn dropped_scan_uses_the_folder_the_kept_files_came_from() {
        let dropped = vec![PathBuf::from(r"C:\work\out\dropped\00_a.txt")];
        assert_eq!(
            dropped_directory(&dropped),
            Some(Path::new(r"C:\work\out\dropped"))
        );
        assert_eq!(dropped_directory(&[]), None);
    }

    #[test]
    fn the_guest_script_reports_relative_times_and_file_details() {
        assert!(RUN_SCRIPT.contains("0x5100"));
        assert!(!RUN_SCRIPT.contains("0x7100"));
        assert!(RUN_SCRIPT.contains("registry-set-unmapped"));
        assert!(RUN_SCRIPT.contains("first_seen_ms"));
        assert!(RUN_SCRIPT.contains("file_events"));
        assert!(RUN_SCRIPT.contains("sha256"));
        assert!(RUN_SCRIPT.contains("-Force"));
        assert!(RUN_SCRIPT.contains("Is-CachePath"));
        assert!(RUN_SCRIPT.contains(r"AppData\Local\Packages"));
        assert!(RUN_SCRIPT.contains("copy_errors"));
        assert!(RUN_SCRIPT.contains("hash_errors"));
        assert!(RUN_SCRIPT.contains("copy_skipped"));
        assert!(RUN_SCRIPT.contains("hash_skipped"));
        assert!(RUN_SCRIPT.contains("cache       = $isCache"));
        assert!(RUN_SCRIPT.contains("-and -not $isCache"));
        assert!(RUN_SCRIPT.contains("Start-EtwTrace"));
        assert!(RUN_SCRIPT.contains("tracerpt"));
        assert!(RUN_SCRIPT.contains("etw_events"));
        assert!(RUN_SCRIPT.contains("22FB2CD6"));
    }

    #[test]
    fn the_guest_registry_snapshot_covers_persistence_keys() {
        assert!(RUN_SCRIPT.contains("Winlogon"));
        assert!(RUN_SCRIPT.contains("Userinit"));
        assert!(RUN_SCRIPT.contains("Image File Execution Options"));
        assert!(RUN_SCRIPT.contains("Debugger"));
        assert!(RUN_SCRIPT.contains("Windows Defender"));
        assert!(RUN_SCRIPT.contains("Disable*"));
        assert!(RUN_SCRIPT.contains(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"));
        assert!(RUN_SCRIPT.contains("WOW6432Node"));
        assert!(RUN_SCRIPT.contains("ItemNotFoundException"));
        assert!(RUN_SCRIPT.contains("persistence (registry"));
    }

    #[test]
    fn the_guest_script_reports_dns_and_hashes_modified_files() {
        assert!(RUN_SCRIPT.contains("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D"));
        assert!(RUN_SCRIPT.contains("dns-query"));
        assert!(RUN_SCRIPT.contains("QueryName"));
        assert!(RUN_SCRIPT.contains("Get-NetUDPEndpoint"));
        assert!(RUN_SCRIPT.contains("collection_errors"));
        assert!(RUN_SCRIPT.contains("Get-NetUDPEndpoint -ErrorAction Stop"));
        assert!(RUN_SCRIPT.contains("Get-NetTCPConnection -ErrorAction Stop"));
        assert!(RUN_SCRIPT.contains("$sampleTree"));
        assert!(RUN_SCRIPT.contains("$state.connections = @("));
        assert!(RUN_SCRIPT.contains("$state.udp = @("));
        assert!(RUN_SCRIPT.contains("Test-InitialProcess"));
        assert!(RUN_SCRIPT.contains("Add-CollectionError"));
        assert!(RUN_SCRIPT.contains("$etwDnsCap = 1000"));
        assert!(RUN_SCRIPT.contains("$dnsEvents += $entry"));
        assert!(RUN_SCRIPT.contains(r"-not ([string]$path).Contains('\')"));
        assert!(RUN_SCRIPT.contains("Get-ScheduledTask"));
        assert!(RUN_SCRIPT.contains("root\\subscription"));
        assert!(RUN_SCRIPT.contains("persistence"));
        assert!(RUN_SCRIPT.contains("if ($null -ne $info -and $info.Length -le 5MB)"));
        assert!(
            !RUN_SCRIPT.contains("if (-not $known -and $null -ne $info -and $info.Length -le 5MB)"),
            "modified files are hashed too"
        );
    }
}
