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

use super::{SandboxEtwEvent, SandboxFileEvent, SandboxProcess};

/// One observed behavior. `technique` is the ATT&CK ID it maps to; `detail` is
/// the evidence that made the rule fire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorFinding {
    pub technique: String,
    pub title: String,
    pub detail: String,
}

const MAX_FINDINGS: usize = 50;

/// Compute the observed behavior from the report's evidence.
pub(super) fn analyze(
    processes: &[SandboxProcess],
    etw_events: &[SandboxEtwEvent],
    registry_changed: &[String],
    persistence: &[String],
    file_events: &[SandboxFileEvent],
) -> Vec<BehaviorFinding> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    run_keys(&mut findings, &mut seen, etw_events, registry_changed);
    persistence_entries(&mut findings, &mut seen, persistence);
    office_children(&mut findings, &mut seen, processes);
    encoded_powershell(&mut findings, &mut seen, processes);
    dropped_executables(&mut findings, &mut seen, file_events);

    findings
}

fn run_keys(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    etw_events: &[SandboxEtwEvent],
    registry_changed: &[String],
) {
    for event in etw_events {
        if !matches!(event.kind.as_str(), "registry-set" | "registry-create") {
            continue;
        }
        if !is_run_key(&event.detail) {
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
            "Run/RunOnce registry key",
            format!("{}{pid}", event.detail),
        );
    }
    for change in registry_changed {
        if is_run_key(change) {
            push(
                findings,
                seen,
                "T1547.001",
                "Run/RunOnce registry key",
                format!("{change} (snapshot)"),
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

fn office_children(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    processes: &[SandboxProcess],
) {
    let by_pid: HashMap<u32, &SandboxProcess> = processes.iter().map(|p| (p.pid, p)).collect();
    for child in processes {
        let child_name = child.name.as_deref().unwrap_or("").to_ascii_lowercase();
        if !is_shell(&child_name) {
            continue;
        }
        let Some(parent) = by_pid.get(&child.parent) else {
            continue;
        };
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
) {
    for process in processes {
        let name = process.name.as_deref().unwrap_or("").to_ascii_lowercase();
        if name != "powershell.exe" && name != "pwsh.exe" {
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

fn dropped_executables(
    findings: &mut Vec<BehaviorFinding>,
    seen: &mut HashSet<String>,
    file_events: &[SandboxFileEvent],
) {
    for file in file_events {
        if !file.created || file.cache || !has_executable_extension(&file.path) {
            continue;
        }
        push(
            findings,
            seen,
            "T1105",
            "Dropped executable or script",
            file.path.clone(),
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
    if findings.len() >= MAX_FINDINGS {
        return;
    }
    let key = format!("{technique}\u{1f}{detail}");
    if !seen.insert(key) {
        return;
    }
    findings.push(BehaviorFinding {
        technique: technique.to_string(),
        title: title.to_string(),
        detail,
    });
}

fn is_run_key(path: &str) -> bool {
    path.to_ascii_lowercase().contains("\\currentversion\\run")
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
        SandboxEtwEvent {
            at_ms: 0,
            kind: kind.to_string(),
            pid: Some(pid),
            detail: detail.to_string(),
        }
    }

    fn file(path: &str, created: bool) -> SandboxFileEvent {
        SandboxFileEvent {
            path: path.to_string(),
            created,
            ..SandboxFileEvent::default()
        }
    }

    fn cached_file(path: &str) -> SandboxFileEvent {
        SandboxFileEvent {
            path: path.to_string(),
            created: true,
            cache: true,
            ..SandboxFileEvent::default()
        }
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

        let findings = analyze(&[], &[], &[], &persistence, &[]);

        assert_eq!(
            techniques(&findings),
            vec!["T1543.003", "T1053.005", "T1546.003"]
        );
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

        let findings = analyze(&[], &events, &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1547.001"]);
        assert!(findings[0].detail.contains("pid 42"));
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

        let findings = analyze(&processes, &[], &[], &[], &[]);

        assert_eq!(techniques(&findings), vec!["T1204.002", "T1059.001"]);
        assert!(findings[1].detail.contains("EncodedCommand"));
    }

    #[test]
    fn a_dropped_executable_is_observed_and_a_text_file_is_not() {
        let files = vec![
            file("C:\\Sandbox\\evil.exe", true),
            file("C:\\Sandbox\\notes.txt", true),
            file("C:\\Sandbox\\old.ps1", false),
            cached_file("C:\\Sandbox\\cache\\setup.msi"),
        ];

        let findings = analyze(&[], &[], &[], &[], &files);

        assert_eq!(techniques(&findings), vec!["T1105"]);
        assert!(findings[0].detail.ends_with("evil.exe"));
    }

    #[test]
    fn the_finding_list_is_capped() {
        let files: Vec<SandboxFileEvent> = (0..60)
            .map(|index| file(&format!("C:\\Sandbox\\drop{index}.exe"), true))
            .collect();

        let findings = analyze(&[], &[], &[], &[], &files);

        assert_eq!(findings.len(), MAX_FINDINGS);
    }
}
