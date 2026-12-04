//! Sandboxie backend.
//!
//! Sandboxie runs the sample under a kernel-level sandbox on the same machine,
//! so it works where Windows Sandbox does not (Home). That is also its limit: a
//! driver flaw is an escape, and it is not a VM. The report says so.
//!
//! The host runs a watcher script while the sample executes inside the box:
//! process lineage, TCP connections, files redirected into the box root, and a
//! copy of dropped files. An elevated helper supplies a kernel ETW session, so
//! file and registry events also carry their own timestamps; registry writes are
//! virtualized into the box's `RegHive`, and the trace's hive path is mapped
//! back to the HKCU key the sample used.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use super::{Backend, DetonateOptions, Detonation, SandboxError, read_report, workspace_dir};

const WATCH_SCRIPT: &str = include_str!("sandboxie_watch.ps1");
pub(crate) const BOX: &str = "VCDDetonate";

/// SandMan's own user settings. `WizardLevel=-3` is the value SandMan itself
/// writes when the setup wizard is omitted; the other three turn off the
/// software-compatibility checks that pop up on first start.
const UI_SETTINGS: [(&str, &str); 4] = [
    ("WizardLevel", "-3"),
    ("AutoRunSoftCompat", "0"),
    ("SmartAppCompatibility", "0"),
    ("ScanWindowsUpdates", "0"),
];

/// Suppress Sandboxie-Plus first-run notices for the current user. The file is
/// SandMan's, not the driver's; only the `[Options]` keys above are touched.
pub fn suppress_startup_notices() -> io::Result<()> {
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return Ok(());
    };
    let path = PathBuf::from(local)
        .join("Xanasoft")
        .join("Sandboxie-Plus")
        .join("Sandboxie-Plus.ini");
    suppress_startup_notices_at(&path)
}

fn suppress_startup_notices_at(path: &Path) -> io::Result<()> {
    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    let newline = if existing.contains("\r\n") || (!existing.contains('\n') && cfg!(windows)) {
        "\r\n"
    } else {
        "\n"
    };
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    let options = lines.iter().position(|line| {
        line.trim_start_matches('\u{feff}')
            .trim()
            .eq_ignore_ascii_case("[Options]")
    });

    if let Some(start) = options {
        let mut end = lines[start + 1..]
            .iter()
            .position(|line| line.trim().starts_with('['))
            .map(|offset| start + 1 + offset)
            .unwrap_or(lines.len());
        for (key, value) in UI_SETTINGS {
            let mut found = false;
            for line in &mut lines[start + 1..end] {
                let Some((name, _)) = line.split_once('=') else {
                    continue;
                };
                if name.trim().eq_ignore_ascii_case(key) {
                    *line = format!("{key}={value}");
                    found = true;
                }
            }
            if !found {
                lines.insert(end, format!("{key}={value}"));
                end += 1;
            }
        }
    } else {
        if !lines.is_empty() && !lines.last().is_some_and(|line| line.is_empty()) {
            lines.push(String::new());
        }
        lines.push("[Options]".to_string());
        for (key, value) in UI_SETTINGS {
            lines.push(format!("{key}={value}"));
        }
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut output = lines.join(newline);
    output.push_str(newline);
    fs::write(path, output)
}

pub(crate) struct Sandboxie {
    pub start: PathBuf,
    pub sbieini: PathBuf,
    pub box_root: PathBuf,
}

pub(crate) fn discover() -> Option<Sandboxie> {
    let start = [
        r"C:\Program Files\Sandboxie-Plus\Start.exe",
        r"C:\Program Files\Sandboxie\Start.exe",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|candidate| candidate.is_file())?;

    let sbieini = start.with_file_name("SbieIni.exe");
    if !sbieini.is_file() {
        return None;
    }

    let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
    let box_root = PathBuf::from(r"C:\Sandbox").join(user).join(BOX);

    Some(Sandboxie {
        start,
        sbieini,
        box_root,
    })
}

/// Sandboxie without its service cannot sandbox anything: the driver is the
/// sandbox. The files alone are not an installation.
pub(crate) fn service_running() -> bool {
    let output = crate::download::hidden_command(crate::download::system32("sc.exe"))
        .args(["query", "SbieSvc"])
        .output();

    match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).contains("RUNNING"),
        Err(_) => false,
    }
}

pub(crate) fn detonate(
    sample: &Path,
    options: &DetonateOptions,
    paths: &Sandboxie,
) -> Result<Detonation, SandboxError> {
    if cmd_launcher_would_expand(sample) {
        return Err(SandboxError::Launch(
            "the sample path contains '%', which Sandboxie's cmd launcher would expand; rename the file or use Windows Sandbox"
                .to_string(),
        ));
    }

    let started = Instant::now();
    let workspace = workspace_dir();
    fs::create_dir_all(&workspace)?;

    let result = workspace.join("result.json");
    let dropped_dir = workspace.join("dropped");
    configure_box(paths, options.network)?;

    let script = workspace.join("watch.ps1");
    fs::write(&script, WATCH_SCRIPT)?;

    let status = crate::download::hidden_command(crate::download::powershell())
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .arg("-StartExe")
        .arg(&paths.start)
        .arg("-Box")
        .arg(BOX)
        .arg("-Sample")
        .arg(sample)
        .arg("-Seconds")
        .arg(options.duration.as_secs().to_string())
        .arg("-Out")
        .arg(&result)
        .arg("-BoxRoot")
        .arg(&paths.box_root)
        .arg("-CopyTo")
        .arg(&dropped_dir)
        .spawn()?;

    let mut child = status;
    let deadline = Instant::now()
        + options
            .timeout
            .max(options.duration + std::time::Duration::from_secs(150));
    let mut timed_out = false;
    let mut exit = None;

    loop {
        match child.try_wait()? {
            Some(status) => {
                exit = Some(status);
                break;
            }
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = Command::new(&paths.start)
                    .args([format!("/box:{BOX}"), "/terminate".to_string()])
                    .status();
                timed_out = true;
                break;
            }
            None => std::thread::sleep(std::time::Duration::from_millis(200)),
        }
    }

    if !timed_out && !exit.map(|status| status.success()).unwrap_or(false) {
        return Err(SandboxError::Launch(
            "the Sandboxie watcher exited with a failure".to_string(),
        ));
    }

    // A watcher that never wrote a report tells us nothing: returning an empty
    // detonation as success would look like a clean run with no evidence.
    let Some(report) = read_report(&result) else {
        let written = result.exists();
        return Err(SandboxError::Launch(if written {
            if timed_out {
                "the Sandboxie watcher was stopped with a report that could not be read (malformed or too large)"
                    .to_string()
            } else {
                "the Sandboxie watcher wrote a report that could not be read (malformed or too large)"
                    .to_string()
            }
        } else if timed_out {
            "the Sandboxie watcher was stopped before it wrote a report".to_string()
        } else {
            "the Sandboxie watcher finished without writing a report".to_string()
        }));
    };
    let dropped = super::dropped_files(&dropped_dir);
    let malformed_file_events = report.file_events.ignored;
    let malformed_processes = report.processes.ignored;
    let malformed_connections = report.connections.ignored;
    let malformed_udp = report.udp.ignored;
    let malformed_list_entries = report.dns.ignored
        + report.files_created.ignored
        + report.files_modified.ignored
        + report.registry_changed.ignored
        + report.persistence.ignored
        + report.collection_errors.ignored
        + report.copy_errors.ignored
        + report.hash_errors.ignored;
    let malformed_etw_events = report.etw_events.ignored;

    let mut caveats = vec![
        "Sandboxie shares the Windows kernel: it is a sandbox, not a virtual machine".to_string(),
        format!(
            "network {} for the sandbox (AllowNetworkAccess)",
            if options.network {
                "allowed"
            } else {
                "blocked"
            }
        ),
        "registry writes are virtualized into the box's RegHive; the report names the HKCU keys and values the trace saw".to_string(),
        "services, scheduled tasks and WMI subscriptions are host-level and are not attributed by this backend".to_string(),
        "reparse points inside the box are not enumerated; a file behind one is not reported or copied".to_string(),
        super::POLLING_CAVEAT.to_string(),
        format!(
            "the box is kept at {} until it is deleted",
            paths.box_root.display()
        ),
    ];
    if report.processes.is_empty() {
        caveats.push(
            "no process could be tied to the sample; absence of behaviour is not proof of safety"
                .to_string(),
        );
    }
    if let Some(exit_ms) = report.sample_exit_ms {
        caveats.push(super::describe_exit(exit_ms, report.sample_exit_code));
        if super::exited_before_acting(&report) {
            caveats.push(
                "it exited before acting: the host's real-time protection can block a sample, and nothing observed is not proof of benign behaviour"
                    .to_string(),
            );
        }
    }

    Ok(Detonation {
        sample: sample.to_path_buf(),
        workspace,
        backend: Backend::Sandboxie,
        network_enabled: options.network,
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
        collection_errors: report.collection_errors.items,
        behaviors: Vec::new(),
        etw_events: report.etw_events.items,
        etw_error: report.etw_error,
        etw_truncated: report.etw_truncated,
        malformed_etw_events,
        dropped,
        dropped_scan: None,
        dropped_scan_error: None,
        sample_pid: report.sample_pid,
        sample_exit_ms: report.sample_exit_ms,
        sample_exit_code: report.sample_exit_code,
        caveats,
    })
}

/// Create or update the box, set network policy, and empty it before the run.
fn configure_box(paths: &Sandboxie, network: bool) -> Result<(), SandboxError> {
    for (key, value) in [
        ("Enabled", "y"),
        ("AllowNetworkAccess", if network { "y" } else { "n" }),
    ] {
        let output = crate::download::hidden_command(&paths.sbieini)
            .args(["set", BOX, key, value])
            .output()?;
        if !output.status.success() {
            return Err(SandboxError::Io(io::Error::other(format!(
                "SbieIni could not set {key}"
            ))));
        }
    }

    let _ = Command::new(&paths.start).arg("/reload").status();
    let _ = Command::new(&paths.start)
        .args([format!("/box:{BOX}"), "delete_sandbox_silent".to_string()])
        .status();

    Ok(())
}

/// `cmd.exe` expands `%NAME%` even inside a quoted argument. A batch sample
/// whose path contains `%` would run a different path while the report still
/// matched the requested one, so it is refused before launch.
fn cmd_launcher_would_expand(sample: &Path) -> bool {
    let extension = sample
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(extension.as_str(), "bat" | "cmd") && sample.to_string_lossy().contains('%')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_watcher_launches_each_type_through_its_own_host() {
        assert!(WATCH_SCRIPT.contains("'control.exe'"));
        assert!(WATCH_SCRIPT.contains("'mshta.exe'"));
        assert!(WATCH_SCRIPT.contains("'wscript.exe'"));
        assert!(!WATCH_SCRIPT.contains("wsf|hta"));
    }

    #[test]
    fn the_tracked_pid_is_verified_before_its_exit_is_reported() {
        assert!(
            WATCH_SCRIPT.contains("Track-Process ([int]$process.ProcessId) $process.CreationDate")
        );
        assert!(!WATCH_SCRIPT.contains("Track-Process $trackedPid $null"));
    }

    #[test]
    fn percent_in_a_batch_path_is_refused_before_launch() {
        assert!(cmd_launcher_would_expand(Path::new(r"C:\samples\100%.bat")));
        assert!(cmd_launcher_would_expand(Path::new(r"C:\samples\100%.cmd")));
        assert!(!cmd_launcher_would_expand(Path::new(
            r"C:\samples\100%.exe"
        )));
        assert!(!cmd_launcher_would_expand(Path::new(
            r"C:\samples\100%.ps1"
        )));
    }

    #[test]
    fn the_watch_script_never_takes_start_exe_for_the_sample() {
        assert!(WATCH_SCRIPT.contains("-PassThru"));
        assert!(WATCH_SCRIPT.contains("$launcherPid"));
        assert!(WATCH_SCRIPT.contains("ProcessId -eq $launcherPid"));
        assert!(WATCH_SCRIPT.contains("$path -eq $StartExe"));
        assert!(WATCH_SCRIPT.contains("$_.path -ne $StartExe"));
        assert!(WATCH_SCRIPT.contains("Test-StartExe"));
        assert!(
            WATCH_SCRIPT.contains(
                "[string]::IsNullOrEmpty($path) -and [string]$process.Name -eq 'Start.exe'"
            ),
            "the name alone never excludes a sample called Start.exe"
        );
        assert!(!WATCH_SCRIPT.contains("$process.CommandLine.Contains($StartExe)"));
        assert!(!WATCH_SCRIPT.contains("$_.command.Contains($StartExe)"));
        assert!(
            !WATCH_SCRIPT.contains("$samplePid = $interpreterPid"),
            "the launcher must never become the lifetime proxy"
        );
    }

    #[test]
    fn the_scope_filter_compares_literally() {
        assert!(!WATCH_SCRIPT.contains("-like \"*$sampleName*\""));
        assert!(WATCH_SCRIPT.contains("$process.command.Contains($Sample)"));
    }

    #[test]
    fn a_process_seen_during_launch_is_recorded() {
        let launch = WATCH_SCRIPT
            .find("Add-Process $process")
            .expect("launch window records the process");
        let observation = WATCH_SCRIPT
            .find("$deadline = (Get-Date).AddSeconds($Seconds)")
            .expect("observation loop");
        assert!(
            launch < observation,
            "the launch window must record before the observation loop"
        );
    }

    #[test]
    fn the_sample_scope_excludes_the_harness() {
        assert!(WATCH_SCRIPT.contains("$harnessPids.ContainsKey([int]$process.ProcessId)"));
        assert!(WATCH_SCRIPT.contains("$harnessPids.ContainsKey([int]$process.pid)"));
        assert!(WATCH_SCRIPT.contains("$harnessPids.ContainsKey([int]$_.pid)"));
    }

    #[test]
    fn the_watch_script_reads_the_sample_exit_code() {
        assert!(WATCH_SCRIPT.contains("GetExitCodeProcess"));
        assert!(WATCH_SCRIPT.contains("sample_exit_code"));
    }

    #[test]
    fn both_box_snapshots_use_the_reparse_safe_walker() {
        assert_eq!(WATCH_SCRIPT.matches("Get-BoxFile $BoxRoot").count(), 2);
        let walker = WATCH_SCRIPT
            .split("function Get-BoxFile")
            .nth(1)
            .and_then(|rest| rest.split("$beforeFiles").next())
            .expect("the walker source");
        assert!(!walker.contains("-Recurse"));
        assert!(WATCH_SCRIPT.contains("-Force"));
    }

    #[test]
    fn the_watch_script_ignores_the_boxes_own_root_files() {
        assert!(WATCH_SCRIPT.contains("[IO.Path]::GetDirectoryName($path) -eq $BoxRoot"));
        assert!(WATCH_SCRIPT.contains("$name -like 'RegHive*'"));
        assert!(WATCH_SCRIPT.contains("$name -eq 'desktop.ini'"));
        assert!(WATCH_SCRIPT.contains("$name -eq 'DONT-USE.TXT'"));
        assert!(!WATCH_SCRIPT.contains("$path -like '*\\RegHive'"));
    }

    #[test]
    fn the_watch_script_reports_copy_and_hash_failures() {
        assert!(WATCH_SCRIPT.contains("copy_errors"));
        assert!(WATCH_SCRIPT.contains("hash_errors"));
        assert!(WATCH_SCRIPT.contains("copy_skipped"));
        assert!(WATCH_SCRIPT.contains("hash_skipped"));
        assert!(WATCH_SCRIPT.contains("Track-Process"));
        assert!(WATCH_SCRIPT.contains("Get-PriorityPid"));
        assert!(WATCH_SCRIPT.contains("$trackedForPid -eq $trackedPid"));
        assert!(WATCH_SCRIPT.contains("CreationDate"));
        assert!(WATCH_SCRIPT.contains("Test-BeforeProcess"));
        assert!(WATCH_SCRIPT.contains("Is-CachePath"));
        assert!(WATCH_SCRIPT.contains(r"AppData\Local\Packages"));
        assert!(WATCH_SCRIPT.contains("cache       = $isCache"));
        assert!(WATCH_SCRIPT.contains("-and -not $isCache"));
    }

    #[test]
    fn the_watch_script_does_not_follow_reparse_points() {
        assert!(WATCH_SCRIPT.contains("Get-BoxFile"));
        assert!(WATCH_SCRIPT.contains("ReparsePoint"));
    }

    #[test]
    fn the_watcher_starts_etw_before_the_sample_and_stops_it_after_the_box() {
        let start = WATCH_SCRIPT
            .find("$etwActive = Start-EtwTrace")
            .expect("the watcher starts the ETW session");
        let sample = WATCH_SCRIPT
            .find("$sampleStarted = Get-Date")
            .expect("the sample window");
        let launch = WATCH_SCRIPT
            .find("$launcherProcess = Start-Process")
            .expect("the sample launch");
        let terminate = WATCH_SCRIPT
            .find("\"/box:$Box\" /terminate")
            .expect("box teardown");
        // The function definition comes first; the call is the last occurrence.
        let stop = WATCH_SCRIPT
            .rfind("Stop-EtwTrace")
            .expect("the watcher stops the session");
        assert!(
            start < sample && sample < launch,
            "the session must exist before the sample runs"
        );
        assert!(terminate < stop, "the box is closed before the conversion");
    }

    #[test]
    fn the_watcher_asks_for_elevation_once_and_never_elevates_the_sample() {
        assert_eq!(WATCH_SCRIPT.matches("-Verb RunAs").count(), 1);
        assert!(WATCH_SCRIPT.contains("-EncodedCommand"));
        // Elevated targets and output come from the Windows API, not %WINDIR%.
        assert!(!WATCH_SCRIPT.contains("$env:WINDIR"));
        assert!(WATCH_SCRIPT.contains("[Environment]::SystemDirectory"));
        // The elevated helper writes only under an admin-only folder.
        assert!(WATCH_SCRIPT.contains("LogFiles\\VCD-"));
        // ETW is optional: the sample launch is not guarded by it.
        assert!(WATCH_SCRIPT.contains("$etwActive = Start-EtwTrace"));
        assert!(!WATCH_SCRIPT.contains("if ($etwActive)"));
        assert!(WATCH_SCRIPT.contains("this run used polling only"));
    }

    #[test]
    fn the_watcher_reports_real_creations_and_maps_the_boxed_hive() {
        // Event 12 is every file open; the report wants the real creations.
        assert!(WATCH_SCRIPT.contains("0x1C10"));
        assert!(!WATCH_SCRIPT.contains("$id -eq 12 -or $id -eq 30"));
        assert!(WATCH_SCRIPT.contains("Convert-RegistryPath"));
        assert!(WATCH_SCRIPT.contains("Sandbox_${boxUser}_${boxLeaf}"));
        assert!(WATCH_SCRIPT.contains("Split-Path $BoxRoot -Leaf"));
    }

    #[test]
    fn a_declined_prompt_keeps_the_polling_report() {
        // The decline message is UTF-8 from the bootstrap; ANSI decoding
        // turned "operación" into "operaciÃ³n" in the report.
        assert!(WATCH_SCRIPT.contains("Get-Content -LiteralPath $path -Raw -Encoding UTF8"));
        assert!(WATCH_SCRIPT.contains("the administrator prompt was declined"));
        assert!(WATCH_SCRIPT.contains("this run used polling only"));
    }

    #[test]
    fn the_watcher_reports_dns_and_hashes_modified_files() {
        assert!(WATCH_SCRIPT.contains("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D"));
        assert!(WATCH_SCRIPT.contains("dns-query"));
        assert!(WATCH_SCRIPT.contains("QueryName"));
        assert!(WATCH_SCRIPT.contains("Get-NetUDPEndpoint"));
        assert!(WATCH_SCRIPT.contains("collection_errors"));
        assert!(WATCH_SCRIPT.contains("Get-NetUDPEndpoint -ErrorAction Stop"));
        assert!(WATCH_SCRIPT.contains("Get-NetTCPConnection -ErrorAction Stop"));
        assert!(WATCH_SCRIPT.contains("$etwDnsCap = 1000"));
        assert!(WATCH_SCRIPT.contains("$dnsEvents += $entry"));
        assert!(WATCH_SCRIPT.contains(r"-not ([string]$path).Contains('\')"));
        assert!(WATCH_SCRIPT.contains("if ($null -ne $info -and $info.Length -le 5MB)"));
        assert!(
            !WATCH_SCRIPT
                .contains("if (-not $known -and $null -ne $info -and $info.Length -le 5MB)"),
            "modified files are hashed too"
        );
    }

    #[test]
    fn suppresses_ui_notices_and_preserves_other_settings() {
        let dir = crate::test_support::TempDir::new("sandboxie-ui");
        let path = dir.path().join("Sandboxie-Plus.ini");
        fs::write(
            &path,
            "[Options]\nUiLanguage=es\nWizardLevel=0\n\n[Other]\nAutoRunSoftCompat=1\n",
        )
        .expect("write fixture");

        suppress_startup_notices_at(&path).expect("update settings");

        let text = fs::read_to_string(&path).expect("read settings");
        assert!(text.contains("WizardLevel=-3"));
        assert!(text.contains("AutoRunSoftCompat=0"));
        assert!(text.contains("SmartAppCompatibility=0"));
        assert!(text.contains("ScanWindowsUpdates=0"));
        assert!(text.contains("UiLanguage=es"));
        assert!(text.contains("[Other]"));
        assert_eq!(text.matches("AutoRunSoftCompat=1").count(), 1);
        assert_eq!(text.matches("AutoRunSoftCompat=0").count(), 1);
    }

    #[test]
    fn creates_ui_settings_when_the_file_is_missing() {
        let dir = crate::test_support::TempDir::new("sandboxie-ui-missing");
        let path = dir.path().join("nested").join("Sandboxie-Plus.ini");

        suppress_startup_notices_at(&path).expect("create settings");

        let text = fs::read_to_string(&path).expect("read settings");
        assert!(text.contains("[Options]"));
        assert!(text.contains("WizardLevel=-3"));
        assert!(text.contains("AutoRunSoftCompat=0"));
        assert!(text.contains("SmartAppCompatibility=0"));
        assert!(text.contains("ScanWindowsUpdates=0"));
    }
}
