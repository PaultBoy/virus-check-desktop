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

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use super::{Backend, DetonateOptions, Detonation, SandboxError, read_report, workspace_dir};

const WATCH_SCRIPT: &str = include_str!("sandboxie_watch.ps1");
pub(crate) const BOX: &str = "VCDDetonate";

/// SandMan's own user settings. `WizardLevel=-3` is the value SandMan itself
/// writes when the setup wizard is omitted; the other keys turn off the
/// software-compatibility and recovery windows that pop up on first start or
/// while a box is running.
const UI_SETTINGS: [(&str, &str); 6] = [
    ("WizardLevel", "-3"),
    ("AutoRunSoftCompat", "0"),
    ("SmartAppCompatibility", "0"),
    ("ScanWindowsUpdates", "0"),
    ("ShowRecovery", "0"),
    // Simple View does not create the "Disable File Recovery" action, so
    // DisabledRecovery alone is not enough there; queue the notification
    // instead of opening the recovery window.
    ("InstantRecovery", "0"),
];

/// The same file's `[UIConfig]` section. `DisabledRecovery` is the "Disable
/// File Recovery" toggle; the files stay in the box and the recovery log, only
/// the popup is suppressed.
const UI_CONFIG_SETTINGS: [(&str, &str); 2] = [
    ("DisabledRecovery", "true"),
    // Bump this when the managed settings change: it makes the file differ
    // once, so a running SandMan is restarted to load the new values.
    ("VcdUiRevision", "1"),
];

/// The classic SbieCtrl settings live in the driver config, not in SandMan's
/// file. Its compatibility check defaults to on, so the Plus key alone does
/// not reach SbieCtrl.
const CLASSIC_INI: &str = r"C:\Windows\Sandboxie.ini";

/// Suppress Sandboxie's first-run notices for the current user. SandMan's file
/// is per-user; SbieCtrl's key is written to its own user section when one is
/// present.
pub fn suppress_startup_notices() -> io::Result<()> {
    let Some(paths) = discover() else {
        return Ok(());
    };
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return Ok(());
    };
    let path = PathBuf::from(local)
        .join("Xanasoft")
        .join("Sandboxie-Plus")
        .join("Sandboxie-Plus.ini");
    let changed = suppress_startup_notices_at(&path)?;
    let classic_changed = suppress_classic_notices(&paths);
    if changed || classic_changed {
        if classic_changed {
            let _ = stop_sbicctrl(&paths);
        }
        // One restart for both setting families. A high-integrity SandMan is
        // left running and reads the written setting on its next start.
        restart_sandman(&paths);
    }
    Ok(())
}

/// Force the settings and restart both Sandboxie UIs. The elevated helper uses
/// this inside Windows Sandbox, where the UI can run at a higher integrity
/// level than the scanner and ignore the ordinary configuration path.
pub fn suppress_startup_notices_now() -> io::Result<()> {
    let Some(paths) = discover() else {
        return Ok(());
    };
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return Ok(());
    };
    let path = PathBuf::from(local)
        .join("Xanasoft")
        .join("Sandboxie-Plus")
        .join("Sandboxie-Plus.ini");
    let _ = suppress_startup_notices_at(&path);
    let _ = suppress_classic_notices(&paths);
    // Do not respawn from an elevated helper: the new UI would inherit the
    // elevated token. Closing the UI is enough; Start.exe and SbieSvc still
    // detonate, and the next UI launch reads the settings.
    stop_sandboxie_ui();
    Ok(())
}

fn stop_sandboxie_ui() {
    for image in ["SandMan.exe", "SbieCtrl.exe"] {
        if process_id(image).is_some() {
            let _ = crate::download::hidden_command(crate::download::system32("taskkill.exe"))
                .args(["/IM", image, "/F"])
                .output();
        }
    }
}

/// SandMan caches `Sandboxie-Plus.ini` at startup. When the app actually
/// changes the settings while SandMan is running, restart the tray process so
/// the compatibility and recovery windows stay suppressed immediately.
fn restart_sandman(paths: &Sandboxie) {
    let sandman = paths.start.with_file_name("SandMan.exe");
    if !sandman.is_file() || process_id("SandMan.exe").is_none() {
        return;
    }
    let killed = crate::download::hidden_command(crate::download::system32("taskkill.exe"))
        .args(["/IM", "SandMan.exe", "/F"])
        .output()
        .is_ok_and(|output| output.status.success());
    // A high-integrity SandMan cannot be stopped from a medium process. Do
    // not spawn a second instance against the single-instance UI: the written
    // setting is read the next time Sandboxie starts.
    if !killed || process_id("SandMan.exe").is_some() {
        return;
    }
    let _ = launch_sandman_detached(&sandman);
}

/// Launch the tray UI through the shell. `cmd /c start` and a direct spawn
/// inherit handles; a redirected CLI output file would stay open after the
/// run. ShellExecute does not pass the caller's handles to the new process.
fn launch_sandman_detached(sandman: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            window: *mut std::ffi::c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> *mut std::ffi::c_void;
    }

    fn wide(text: &str) -> Vec<u16> {
        std::ffi::OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let operation = wide("open");
    let file: Vec<u16> = sandman
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let parameters = wide("-autorun");
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            std::ptr::null(),
            1,
        )
    };
    result as isize > 32
}

fn process_id(image: &str) -> Option<u32> {
    let output = crate::download::hidden_command(crate::download::system32("tasklist.exe"))
        .args(["/FI", &format!("IMAGENAME eq {image}"), "/FO", "CSV", "/NH"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().find(|line| line.starts_with('"'))?;
    line.split("\",\"").nth(1)?.parse().ok()
}

/// Write `SbieCtrl_AutoRunSoftCompat=n` and hide the crash notification
/// `SBIE2224` in the current user's classic section. A missing file, section or
/// service is not an error: the classic control is optional and this must never
/// block a scan.
fn suppress_classic_notices(paths: &Sandboxie) -> bool {
    // Prefer the service's current user section: the file can still contain a
    // stale section from the guest image.
    let section = service_user_section(paths).or_else(|| {
        read_classic_ini(Path::new(CLASSIC_INI)).and_then(|text| classic_user_section(&text))
    });
    let Some(section) = section else {
        return false;
    };
    let compat = crate::download::hidden_command(&paths.sbieini)
        .args(["query", &section, "SbieCtrl_AutoRunSoftCompat"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    let hidden = crate::download::hidden_command(&paths.sbieini)
        .args(["query", &section, "SbieCtrl_HideMessage"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    if !classic_changes_needed(&compat, &hidden) {
        return false;
    }

    let mut changed = false;
    if !compat.trim().eq_ignore_ascii_case("n") {
        changed |= crate::download::hidden_command(&paths.sbieini)
            .args(["set", &section, "SbieCtrl_AutoRunSoftCompat", "n"])
            .output()
            .is_ok_and(|output| output.status.success());
    }
    if !hidden_message_present(&hidden, "2224") {
        // Append preserves other hidden SBIE messages the user already set.
        changed |= crate::download::hidden_command(&paths.sbieini)
            .args(["append", &section, "SbieCtrl_HideMessage", "2224"])
            .output()
            .is_ok_and(|output| output.status.success());
    }
    changed
}

/// A bare `2224` entry hides every crash. A filtered `2224,<text>` only hides
/// matching crashes, so it is not enough for the arbitrary-sample goal.
fn hidden_message_present(output: &str, id: &str) -> bool {
    output.lines().any(|line| line.trim() == id)
}

fn classic_changes_needed(compat: &str, hidden: &str) -> bool {
    !compat.trim().eq_ignore_ascii_case("n") || !hidden_message_present(hidden, "2224")
}

/// The classic control reads its compatibility key at startup. It is only the
/// tray UI; the sandbox is SbieSvc plus the driver and Start.exe, so stop it
/// instead of respawning it. The next manual launch reads the key.
fn stop_sbicctrl(paths: &Sandboxie) -> bool {
    let sbie = paths.start.with_file_name("SbieCtrl.exe");
    if !sbie.is_file() || process_id("SbieCtrl.exe").is_none() {
        return true;
    }
    crate::download::hidden_command(crate::download::system32("taskkill.exe"))
        .args(["/IM", "SbieCtrl.exe", "/F"])
        .output()
        .is_ok_and(|output| output.status.success())
}

/// Stop the classic control from the app process. Returns false when it is
/// running but cannot be stopped, which means it is above this process's
/// integrity and the elevated helper is needed.
pub fn stop_sbie_ctrl() -> bool {
    let Some(paths) = discover() else {
        return true;
    };
    stop_sbicctrl(&paths)
}

/// A fresh guest may not have the classic user section in the file yet. The
/// service knows the current user's section name, so ask it instead of
/// guessing between users.
fn service_user_section(paths: &Sandboxie) -> Option<String> {
    let output = crate::download::hidden_command(&paths.sbieini)
        .args(["query", "*"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    single_user_section(&text)
}

fn single_user_section(text: &str) -> Option<String> {
    let mut sections = text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("UserSettings_"));
    let first = sections.next()?.to_string();
    if sections.next().is_some() {
        return None;
    }
    Some(first)
}

/// Sandboxie writes its driver config as UTF-16 LE with a BOM. Reading it as
/// UTF-8 fails, so decode the BOM first and fall back to lossy UTF-8.
fn read_classic_ini(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let units = |bytes: &[u8], big_endian: bool| -> String {
        let (pairs, _) = bytes.as_chunks::<2>();
        let units: Vec<u16> = pairs
            .iter()
            .map(|pair| {
                if big_endian {
                    u16::from_be_bytes(*pair)
                } else {
                    u16::from_le_bytes(*pair)
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    if bytes.starts_with(&[0xFF, 0xFE]) {
        Some(units(&bytes[2..], false))
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        Some(units(&bytes[2..], true))
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// The classic control stores its settings in a `[UserSettings_...]` section.
/// Prefer the one that already carries the SbieCtrl agent; a single other
/// SbieCtrl section is accepted, several are not guessed between.
fn classic_user_section(text: &str) -> Option<String> {
    let mut current = None;
    let mut candidates: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            current = Some(name.to_string());
            continue;
        }
        let Some(current) = &current else {
            continue;
        };
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("sbiectrl_autostartagent=") {
            return Some(current.clone());
        }
        if lower.starts_with("sbiectrl_") && !candidates.contains(current) {
            candidates.push(current.clone());
        }
    }
    if candidates.len() == 1 {
        candidates.pop()
    } else {
        None
    }
}

fn suppress_startup_notices_at(path: &Path) -> io::Result<bool> {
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
    merge_settings(&mut lines, "[Options]", &UI_SETTINGS);
    merge_settings(&mut lines, "[UIConfig]", &UI_CONFIG_SETTINGS);

    let mut output = lines.join(newline);
    output.push_str(newline);
    if output == existing {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, output)?;
    Ok(true)
}

/// Replace the listed keys inside one section, creating the section when it is
/// absent. Other keys and sections are left untouched.
fn merge_settings(lines: &mut Vec<String>, section: &str, settings: &[(&str, &str)]) {
    let start = lines.iter().position(|line| {
        line.trim_start_matches('\u{feff}')
            .trim()
            .eq_ignore_ascii_case(section)
    });
    if let Some(start) = start {
        let mut end = lines[start + 1..]
            .iter()
            .position(|line| line.trim().starts_with('['))
            .map(|offset| start + 1 + offset)
            .unwrap_or(lines.len());
        for (key, value) in settings {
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
        lines.push(section.to_string());
        for (key, value) in settings {
            lines.push(format!("{key}={value}"));
        }
    }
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
    configure_box(paths, options.network, options.network_jail)?;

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
        .args(if options.memory {
            vec!["-Memory"]
        } else {
            vec![]
        })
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
    let (memory_dumps, memory_errors) =
        super::collect_memory(&workspace.join("memory"), &report.memory.items);
    let malformed_file_events = report.file_events.ignored;
    let malformed_processes = report.processes.ignored;
    let malformed_connections = report.connections.ignored;
    let malformed_udp = report.udp.ignored;
    let malformed_list_entries = report.dns.ignored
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

    let mut registry_changed = report.registry_changed.items.clone();
    let (hive_changed, hive_caveats) = hive_changes(
        super::hive::persistence_values(&workspace.join("reg-before.hive")),
        super::hive::persistence_values(&workspace.join("reg-after.hive")),
    );
    registry_changed.extend(hive_changed);

    let network_caveat = if options.network && !options.network_jail {
        "direct network allowed for the sandbox (AllowNetworkAccess)"
    } else {
        "direct network blocked by the sandbox's rules; name lookups still use the shared host resolver, and the block is user-mode unless WFP is enabled"
    };
    let mut caveats = vec![
        "Sandboxie shares the Windows kernel: it is a sandbox, not a virtual machine".to_string(),
        network_caveat.to_string(),
        "registry writes are virtualized into the box's RegHive; the report names the HKCU/HKLM keys and values the trace or the box hive snapshot saw".to_string(),
        "services, scheduled tasks and WMI subscriptions are host-level and are not attributed by this backend".to_string(),
        "reparse points inside the box are recorded but not followed; a file behind one is not reported or copied".to_string(),
        super::POLLING_CAVEAT.to_string(),
        format!(
            "the box is kept at {} until it is deleted",
            paths.box_root.display()
        ),
    ];
    caveats.extend(hive_caveats);
    if report.processes.is_empty() {
        caveats.push(
            "no process could be tied to the sample; absence of behaviour is not proof of safety"
                .to_string(),
        );
    }
    if options.memory {
        if memory_dumps.is_empty() {
            caveats.push(
                "memory capture was requested but no dump was collected; the host watcher could not dump a live boxed process, and the collection warnings name the reason"
                    .to_string(),
            );
        } else {
            caveats.push(
                "memory dumps are written to the run workspace and can contain sensitive data"
                    .to_string(),
            );
        }
    }
    if options.network_jail {
        caveats.push(
            "the jail adds a default-deny rule and the BlockDNS template; queried names are intent evidence, not a contained request"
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

    let mut collection_errors = report.collection_errors.items;
    collection_errors.extend(memory_errors);

    Ok(Detonation {
        sample: sample.to_path_buf(),
        workspace,
        backend: Backend::Sandboxie,
        network_enabled: options.network && !options.network_jail,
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
        registry_changed,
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
        network_jailed: false,
        network_dns: Vec::new(),
        network_sni: Vec::new(),
        streams: report.streams.items,
        reparse: report.reparse.items,
        sample_pid: report.sample_pid,
        sample_exit_ms: report.sample_exit_ms,
        sample_exit_code: report.sample_exit_code,
        caveats,
    })
}

/// Diff the box hive before/after snapshots. A missing after-hive is no
/// evidence, not an error; a missing before-hive is a box that had no hive
/// before the sample. A copy that failed before the sample is reported, because
/// every after value would then count as changed.
fn hive_changes(
    before: Result<BTreeMap<String, u64>, super::hive::HiveError>,
    after: Result<BTreeMap<String, u64>, super::hive::HiveError>,
) -> (Vec<String>, Vec<String>) {
    use super::hive::HiveError;

    let after = match after {
        Ok(after) => after,
        Err(HiveError::NotFound) => return (Vec::new(), Vec::new()),
        Err(error) => {
            return (
                Vec::new(),
                vec![format!("the box RegHive could not be parsed: {error}")],
            );
        }
    };
    let mut caveats = vec![
        "the box RegHive is copied to the run workspace and parsed read-only; it can contain sensitive data, only the first 500 values across the persistence keys are read and names longer than 512 characters are skipped"
            .to_string(),
    ];
    let before = match before {
        Ok(before) => before,
        Err(HiveError::NotFound) => BTreeMap::new(),
        Err(error) => {
            caveats.push(format!(
                "the box RegHive before the sample could not be read ({error}); every value in the snapshot counts as changed"
            ));
            BTreeMap::new()
        }
    };
    let changes = after
        .into_iter()
        .filter(|(path, hash)| before.get(path) != Some(hash))
        .map(|(path, _)| path)
        .collect();
    (changes, caveats)
}

/// Create or update the box, set network policy, and empty it before the run.
fn configure_box(paths: &Sandboxie, network: bool, network_jail: bool) -> Result<(), SandboxError> {
    for op in box_settings(network, network_jail) {
        let (verb, key, value) = match op {
            IniOp::Set(key, value) => ("set", key, value),
            IniOp::Append(key, value) => ("append", key, Some(value)),
        };
        let mut command = crate::download::hidden_command(&paths.sbieini);
        command.args([verb, BOX, key]);
        if let Some(value) = value {
            command.arg(value);
        }
        let output = command.output()?;
        if !output.status.success() {
            return Err(SandboxError::Io(io::Error::other(format!(
                "SbieIni could not {verb} {key}"
            ))));
        }
    }

    let _ = Command::new(&paths.start).arg("/reload").status();
    let _ = Command::new(&paths.start)
        .args([format!("/box:{BOX}"), "delete_sandbox_silent".to_string()])
        .status();

    Ok(())
}

/// One SbieIni update: `set` replaces or removes a value, `append` adds a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IniOp {
    Set(&'static str, Option<&'static str>),
    Append(&'static str, &'static str),
}

/// The box's own policy. `RecoverFolder` is removed on purpose: the watcher
/// copies dropped files out of the box, and leaving the default recovery
/// folders makes Sandboxie offer a recovery window for every sample that
/// writes to the Desktop or Documents. The MSI notification is silenced at the
/// source, but the exemption that weakens the token model is left off. A
/// jailed run adds an explicit default-deny rule and the UDP 53 block, so the
/// policy survives a runtime Internet-access exemption; the shared host
/// resolver is not affected.
fn box_settings(network: bool, network_jail: bool) -> Vec<IniOp> {
    let allow_network = network && !network_jail;
    let mut ops = vec![
        IniOp::Set("Enabled", Some("y")),
        IniOp::Set(
            "AllowNetworkAccess",
            Some(if allow_network { "y" } else { "n" }),
        ),
        IniOp::Set("RecoverFolder", None),
        IniOp::Set("NotifyMsiInstaller", Some("n")),
    ];
    if allow_network {
        ops.push(IniOp::Set("NetworkAccess", None));
    } else {
        ops.push(IniOp::Set("NetworkAccess", Some("*,Block")));
    }
    if network_jail {
        ops.push(IniOp::Append(
            "NetworkAccess",
            "*,Block;Port=53;Protocol=UDP",
        ));
        ops.push(IniOp::Set("Template", Some("BlockDNS")));
    } else {
        ops.push(IniOp::Set("Template", None));
    }
    ops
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
    fn the_watcher_copies_the_box_hive_before_and_after() {
        assert!(WATCH_SCRIPT.contains("Copy-RegHive"));
        assert!(WATCH_SCRIPT.contains("reg-before.hive"));
        assert!(WATCH_SCRIPT.contains("reg-after.hive"));
        assert!(WATCH_SCRIPT.contains("16MB"));
    }

    #[test]
    fn a_missing_after_hive_is_not_an_error() {
        let (changes, caveats) = hive_changes(
            Err(super::super::hive::HiveError::NotFound),
            Err(super::super::hive::HiveError::NotFound),
        );
        assert!(changes.is_empty());
        assert!(caveats.is_empty());
    }

    #[test]
    fn an_unparseable_after_hive_is_reported() {
        let (changes, caveats) = hive_changes(
            Err(super::super::hive::HiveError::NotFound),
            Err(super::super::hive::HiveError::Invalid(
                "bad hive".to_string(),
            )),
        );
        assert!(changes.is_empty());
        assert_eq!(caveats.len(), 1);
        assert!(caveats[0].contains("could not be parsed"));
    }

    #[test]
    fn the_hive_diff_reports_only_changed_values() {
        let before = BTreeMap::from([
            (r"HKCU\Run\Same".to_string(), 1),
            (r"HKCU\Run\Changed".to_string(), 2),
        ]);
        let after = BTreeMap::from([
            (r"HKCU\Run\Same".to_string(), 1),
            (r"HKCU\Run\Changed".to_string(), 3),
            (r"HKCU\Run\New".to_string(), 4),
        ]);
        let (changes, caveats) = hive_changes(Ok(before), Ok(after));
        assert_eq!(
            changes,
            vec![r"HKCU\Run\Changed".to_string(), r"HKCU\Run\New".to_string()]
        );
        assert_eq!(caveats.len(), 1);
        assert!(caveats[0].contains("sensitive data"));
    }

    #[test]
    fn a_failed_before_copy_warns_that_every_value_counts_as_changed() {
        let after = BTreeMap::from([(r"HKCU\Run\New".to_string(), 4)]);
        let (changes, caveats) =
            hive_changes(Err(super::super::hive::HiveError::TooLarge), Ok(after));
        assert_eq!(changes, vec![r"HKCU\Run\New".to_string()]);
        assert_eq!(caveats.len(), 2);
        assert!(caveats[1].contains("counts as changed"));
    }

    #[test]
    fn the_watcher_minimizes_the_sample_window() {
        assert!(WATCH_SCRIPT.contains("Minimize-SampleWindow"));
        assert!(WATCH_SCRIPT.contains("$handle = $process.MainWindowHandle"));
        assert!(WATCH_SCRIPT.contains("ShowWindow($handle, 6)"));
        assert!(WATCH_SCRIPT.contains("IsIconic($handle)"));
        assert!(WATCH_SCRIPT.contains("$minimizeUntil = (Get-Date).AddSeconds(20)"));
        assert!(WATCH_SCRIPT.contains("$nextMinimize = $now.AddMilliseconds(1200)"));
        assert!(WATCH_SCRIPT.contains("if ($now -lt $minimizeUntil -and $now -ge $nextMinimize)"));
    }

    #[test]
    fn the_watcher_records_streams_and_reparse_points() {
        assert!(WATCH_SCRIPT.contains("Reparse"));
        assert!(WATCH_SCRIPT.contains("streams"));
        assert!(WATCH_SCRIPT.contains("reparse"));
        assert!(WATCH_SCRIPT.contains("-Stream *"));
    }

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
    fn the_watch_script_captures_memory_when_asked() {
        assert!(WATCH_SCRIPT.contains("[switch]$Memory"));
        assert!(WATCH_SCRIPT.contains("Save-MemoryDumps"));
        assert!(WATCH_SCRIPT.contains("VcdWatcherDump"));
        assert!(WATCH_SCRIPT.contains("$memoryPerProcessCap = 64MB"));
    }

    #[test]
    fn the_watch_script_names_an_unresolved_appinit_set() {
        assert!(WATCH_SCRIPT.contains("0x5100"));
        assert!(WATCH_SCRIPT.contains("registry-set-unmapped"));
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

        assert!(
            suppress_startup_notices_at(&path).expect("update settings"),
            "the first pass changes the file"
        );
        assert!(
            !suppress_startup_notices_at(&path).expect("second pass"),
            "an unchanged file is not rewritten"
        );

        let text = fs::read_to_string(&path).expect("read settings");
        assert!(text.contains("WizardLevel=-3"));
        assert!(text.contains("AutoRunSoftCompat=0"));
        assert!(text.contains("SmartAppCompatibility=0"));
        assert!(text.contains("ScanWindowsUpdates=0"));
        assert!(text.contains("ShowRecovery=0"));
        assert!(text.contains("InstantRecovery=0"));
        assert!(text.contains("[UIConfig]"));
        assert!(text.contains("DisabledRecovery=true"));
        assert!(text.contains("VcdUiRevision=1"));
        assert!(text.contains("UiLanguage=es"));
        assert!(text.contains("[Other]"));
        assert_eq!(text.matches("AutoRunSoftCompat=1").count(), 1);
        assert_eq!(text.matches("AutoRunSoftCompat=0").count(), 1);
    }

    #[test]
    fn the_classic_user_section_is_found_by_its_agent_key() {
        let text = "[GlobalSettings]\n\n[UserSettings_A]\nBoxGrouping=:DefaultBox\n\n[UserSettings_B]\nSbieCtrl_AutoStartAgent=SandMan.exe -autorun\nSbieCtrl_Other=1\n";
        assert_eq!(
            classic_user_section(text).as_deref(),
            Some("UserSettings_B")
        );
    }

    #[test]
    fn the_classic_ini_is_decoded_from_utf16() {
        let dir = crate::test_support::TempDir::new("sandboxie-classic-utf16");
        let path = dir.path().join("Sandboxie.ini");
        let text = "[UserSettings_X]\nSbieCtrl_AutoStartAgent=SandMan.exe -autorun\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&path, bytes).expect("write fixture");

        let decoded = read_classic_ini(&path).expect("decode");
        assert_eq!(
            classic_user_section(&decoded).as_deref(),
            Some("UserSettings_X")
        );
    }

    #[test]
    fn a_single_service_user_section_is_used() {
        let text = "GlobalSettings\nUserSettings_ABC\nDefaultBox\n";
        assert_eq!(
            single_user_section(text).as_deref(),
            Some("UserSettings_ABC")
        );
    }

    #[test]
    fn several_service_user_sections_are_not_guessed() {
        let text = "UserSettings_A\nUserSettings_B\n";
        assert_eq!(single_user_section(text), None);
    }

    #[test]
    fn a_single_classic_user_section_needs_no_agent_key() {
        let text = "[UserSettings_A]\nSbieCtrl_ShowTray=1\n";
        assert_eq!(
            classic_user_section(text).as_deref(),
            Some("UserSettings_A")
        );
    }

    #[test]
    fn several_classic_user_sections_without_the_agent_key_are_not_guessed() {
        let text = "[UserSettings_A]\nSbieCtrl_ShowTray=1\n[UserSettings_B]\nSbieCtrl_ShowTray=0\n";
        assert_eq!(classic_user_section(text), None);
    }

    #[test]
    fn a_hidden_sbie_message_is_recognized() {
        assert!(hidden_message_present("2224", "2224"));
        assert!(hidden_message_present("2224\r\n", "2224"));
        assert!(!hidden_message_present("1101\n2224,rundll32.exe", "2224"));
        assert!(!hidden_message_present("1101", "2224"));
        assert!(!hidden_message_present("12224", "2224"));
        assert!(!hidden_message_present("2224foo", "2224"));
        assert!(!hidden_message_present("", "2224"));
    }

    #[test]
    fn classic_settings_are_written_only_when_needed() {
        assert!(!classic_changes_needed("n", "2224"));
        assert!(!classic_changes_needed("N", "2224\r\n"));
        assert!(classic_changes_needed("y", "2224"));
        assert!(classic_changes_needed("n", "1101"));
        assert!(classic_changes_needed("n", "2224,rundll32.exe"));
        assert!(classic_changes_needed("", ""));
    }

    #[test]
    fn the_box_drops_its_recover_folders() {
        let settings = box_settings(false, false);
        assert!(
            settings.contains(&IniOp::Set("RecoverFolder", None)),
            "a recovery folder makes Sandboxie offer a recovery window"
        );
        assert!(settings.contains(&IniOp::Set("AllowNetworkAccess", Some("n"))));
        assert!(
            settings.contains(&IniOp::Set("NotifyMsiInstaller", Some("n"))),
            "the MSI warning would open a Sandboxie notice"
        );
        assert!(
            !settings.iter().any(|op| matches!(
                op,
                IniOp::Set(key, _) | IniOp::Append(key, _)
                    if key.eq_ignore_ascii_case("MsiInstallerExemptions")
            )),
            "the exemption weakens the token model and stays off"
        );
    }

    #[test]
    fn the_jailed_box_denies_traffic_and_direct_dns() {
        let settings = box_settings(true, true);
        assert!(
            settings.contains(&IniOp::Set("AllowNetworkAccess", Some("n"))),
            "the jail wins over a network request"
        );
        assert!(settings.contains(&IniOp::Set("NetworkAccess", Some("*,Block"))));
        assert!(settings.contains(&IniOp::Append(
            "NetworkAccess",
            "*,Block;Port=53;Protocol=UDP"
        )));
        assert!(settings.contains(&IniOp::Set("Template", Some("BlockDNS"))));
    }

    fn op_key(op: &IniOp) -> &'static str {
        match op {
            IniOp::Set(key, _) | IniOp::Append(key, _) => key,
        }
    }

    #[test]
    fn t12c_default_policy_is_exact() {
        assert_eq!(
            box_settings(false, false),
            vec![
                IniOp::Set("Enabled", Some("y")),
                IniOp::Set("AllowNetworkAccess", Some("n")),
                IniOp::Set("RecoverFolder", None),
                IniOp::Set("NotifyMsiInstaller", Some("n")),
                IniOp::Set("NetworkAccess", Some("*,Block")),
                IniOp::Set("Template", None),
            ]
        );
    }

    #[test]
    fn t12c_network_policy_is_exact() {
        assert_eq!(
            box_settings(true, false),
            vec![
                IniOp::Set("Enabled", Some("y")),
                IniOp::Set("AllowNetworkAccess", Some("y")),
                IniOp::Set("RecoverFolder", None),
                IniOp::Set("NotifyMsiInstaller", Some("n")),
                IniOp::Set("NetworkAccess", None),
                IniOp::Set("Template", None),
            ]
        );
    }

    #[test]
    fn t12c_jail_policy_is_exact_and_wins() {
        let expected = vec![
            IniOp::Set("Enabled", Some("y")),
            IniOp::Set("AllowNetworkAccess", Some("n")),
            IniOp::Set("RecoverFolder", None),
            IniOp::Set("NotifyMsiInstaller", Some("n")),
            IniOp::Set("NetworkAccess", Some("*,Block")),
            IniOp::Append("NetworkAccess", "*,Block;Port=53;Protocol=UDP"),
            IniOp::Set("Template", Some("BlockDNS")),
        ];
        assert_eq!(box_settings(true, true), expected);
        assert_eq!(box_settings(false, true), expected);
    }

    #[test]
    fn t12c_policy_is_box_scoped_only() {
        let allowed = [
            "Enabled",
            "AllowNetworkAccess",
            "RecoverFolder",
            "NotifyMsiInstaller",
            "NetworkAccess",
            "Template",
        ];
        for ops in [
            box_settings(false, false),
            box_settings(true, false),
            box_settings(true, true),
        ] {
            for op in &ops {
                let key = op_key(op);
                assert!(allowed.contains(&key), "unexpected setting {key}");
                assert_ne!(key, "NetworkEnableWFP");
            }
        }
    }

    #[test]
    fn creates_ui_settings_when_the_file_is_missing() {
        let dir = crate::test_support::TempDir::new("sandboxie-ui-missing");
        let path = dir.path().join("nested").join("Sandboxie-Plus.ini");

        assert!(
            suppress_startup_notices_at(&path).expect("create settings"),
            "a missing file is created"
        );

        let text = fs::read_to_string(&path).expect("read settings");
        assert!(text.contains("[Options]"));
        assert!(text.contains("WizardLevel=-3"));
        assert!(text.contains("AutoRunSoftCompat=0"));
        assert!(text.contains("SmartAppCompatibility=0"));
        assert!(text.contains("ScanWindowsUpdates=0"));
        assert!(text.contains("ShowRecovery=0"));
        assert!(text.contains("InstantRecovery=0"));
        assert!(text.contains("[UIConfig]"));
        assert!(text.contains("DisabledRecovery=true"));
        assert!(text.contains("VcdUiRevision=1"));
    }
}
