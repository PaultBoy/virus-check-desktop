#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Virus Check Desktop: a window over the scan engine.
//!
//! The UI thread never scans. It sends a path to a worker thread and renders
//! the events that come back, so the window stays responsive while ClamAV loads
//! its database or a tree with thousands of files is being walked.

mod i18n;
mod worker;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};
use i18n::Strings;
use vcd_core::{
    Backend, Campaign, ClamavStatus, Coverage, DetonateOptions, Detonation, EngineReport,
    EngineStatus, InstallStep, SandboxEtwEvent, SandboxSupport, ScanReport, Severity, Summary,
    TimelineEvent, TimelineKind, Verdict, clamav_status, configure_sandboxie_now,
    configure_sandboxie_ui, detect_support, enable_windows_sandbox, malware_kinds, stop_sbie_ctrl,
};

use vcd_core::update::{
    UpdateAsset, UpdateChannel, UpdateCheck, UpdateInfo, detect_channel, portable_backup_path,
};
use worker::{Command, Event, Worker};

static APP_STARTED: AtomicBool = AtomicBool::new(false);

fn main() -> eframe::Result {
    // Elevated helper for Windows Sandbox: the guest's Sandboxie UI can run at
    // high integrity, so the normal user-level process cannot close or restart
    // it. This mode does only that and exits without opening the window.
    if std::env::args_os().any(|arg| arg == "--configure-sandboxie") {
        let _ = configure_sandboxie_now();
        for _ in 0..4 {
            let _ = close_sandboxie_notices();
            std::thread::sleep(Duration::from_millis(500));
        }
        return Ok(());
    }

    let wgpu_error = match run(eframe::Renderer::Wgpu) {
        Ok(()) => return Ok(()),
        Err(error) => error.to_string(),
    };

    // A window that already ran means `App::new` was built, and with it a worker
    // thread. Retrying with the other renderer would start a second worker (and a
    // second Sandboxie box) while the first one may still be running.
    if APP_STARTED.load(Ordering::SeqCst) {
        show_startup_error(&format!(
            "Direct3D 12 failed after the window opened:\n{wgpu_error}"
        ));
        return Ok(());
    }

    match run(eframe::Renderer::Glow) {
        Ok(()) => Ok(()),
        Err(error) => {
            show_startup_error(&format!(
                "No renderer could start.\n\nDirect3D 12: {wgpu_error}\nOpenGL: {error}"
            ));
            Ok(())
        }
    }
}

/// Ask for elevation once per app start in Windows Sandbox. The elevated
/// instance only configures Sandboxie, closes its first-run dialogs, and exits.
fn launch_elevated_sandboxie_setup() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let exe = exe.display().to_string().replace('\'', "''");
    let script = format!(
        "Start-Process -FilePath '{exe}' -ArgumentList '--configure-sandboxie' -Verb RunAs -WindowStyle Hidden"
    );
    // `SystemRoot` is an environment value a user can override; resolving the
    // interpreter through it would hand the elevated helper a binary of their
    // choosing. The system directory comes from the OS instead.
    let Some(powershell) = system_powershell() else {
        return;
    };
    let _ = std::process::Command::new(powershell)
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
        .spawn();
}

fn run(renderer: eframe::Renderer) -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/icon-256.png"))
        .expect("the application icon is a valid PNG");
    let options = eframe::NativeOptions {
        renderer,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1200.0, 780.0])
            .with_min_inner_size([900.0, 520.0])
            .with_title("Virus Check Desktop")
            .with_icon(icon),
        ..Default::default()
    };

    let startup_paths: Vec<PathBuf> = std::env::args_os()
        .skip(1)
        .filter(|arg| arg != "--configure-sandboxie")
        .map(PathBuf::from)
        .collect();

    eframe::run_native(
        concat!("Virus Check Desktop ", env!("CARGO_PKG_VERSION")),
        options,
        Box::new(move |cc| {
            APP_STARTED.store(true, Ordering::SeqCst);
            Ok(Box::new(App::new(cc, startup_paths)))
        }),
    )
}

/// A GUI process has no console: without this, a renderer failure looks like the
/// app doing nothing at all.
fn show_startup_error(message: &str) {
    use std::os::windows::ffi::OsStrExt;

    unsafe extern "system" {
        fn MessageBoxW(
            window: *mut std::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            kind: u32,
        ) -> i32;
    }

    let text: Vec<u16> = std::ffi::OsStr::new(message)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let caption: Vec<u16> = std::ffi::OsStr::new("Virus Check Desktop")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // MB_OK | MB_ICONERROR
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            0x0000_0010,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Starting,
    Scanning,
    Done,
}

enum UpdateEvent {
    Checked(Result<UpdateCheck, String>),
    Downloaded(Result<PathBuf, String>),
}

enum UpdateUi {
    Idle,
    Checking,
    UpToDate {
        current: String,
    },
    Available {
        info: UpdateInfo,
        prompt: bool,
    },
    Downloading {
        info: UpdateInfo,
    },
    Downloaded,
    Failed {
        error: String,
        retry: Option<UpdateInfo>,
    },
}

/// The derived view of a detonation, computed once when it arrives. `timeline`
/// owns its strings; `tree` holds `(depth, index into detonation.processes)` so
/// it can live next to the detonation without borrowing it.
#[derive(Debug, Clone)]
struct DetonationView {
    timeline: Vec<TimelineEvent>,
    tree: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowStatus {
    Pending,
    Done,
    Error,
    Skipped,
}

#[derive(Debug, Clone)]
struct FileRow {
    path: PathBuf,
    status: RowStatus,
    report: Option<ScanReport>,
    detonation: Option<Detonation>,
    detonation_view: Option<DetonationView>,
    campaign: Option<Campaign>,
    error: Option<String>,
    /// A dropped folder shown while the worker enumerates it; it is replaced
    /// by the planned file rows.
    container: bool,
}

fn dedupe_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    paths
        .into_iter()
        .filter(|path| seen.insert(path.clone()))
        .collect()
}

/// Append or re-plan the rows for a batch and return their indexes in batch
/// order. Row order is the list order; `scan_queue` carries the batch order so
/// re-planning an old row does not move the "processing" marker back.
fn append_planned(files: &mut Vec<FileRow>, paths: &[PathBuf]) -> Vec<usize> {
    let mut indexes = Vec::with_capacity(paths.len());
    for path in paths {
        if let Some(index) = files
            .iter()
            .position(|row| !row.container && row.path.as_path() == path.as_path())
        {
            let row = &mut files[index];
            row.status = RowStatus::Pending;
            row.report = None;
            row.detonation = None;
            row.detonation_view = None;
            row.campaign = None;
            row.error = None;
            indexes.push(index);
        } else {
            files.push(FileRow {
                path: path.clone(),
                status: RowStatus::Pending,
                report: None,
                detonation: None,
                detonation_view: None,
                campaign: None,
                error: None,
                container: false,
            });
            indexes.push(files.len() - 1);
        }
    }
    indexes
}

struct App {
    worker: Worker,
    phase: Phase,
    files: Vec<FileRow>,
    selected: Option<usize>,
    total: usize,
    finished: Option<Summary>,
    failure: Option<String>,
    root: Option<PathBuf>,
    scan_started: Option<std::time::Instant>,
    scan_elapsed: Option<Duration>,
    scan_queue: Vec<usize>,
    detonating: bool,
    support: SandboxSupport,
    clamav: ClamavStatus,
    installing_clamav: bool,
    clamav_progress: Option<InstallStep>,
    clamav_error: Option<String>,
    installing_sandboxie: bool,
    show_clamav_prompt: bool,
    show_sandbox_prompt: bool,
    sandbox_index: Option<usize>,
    sandbox_error: Option<String>,
    smoke_sandbox_prompt: bool,
    strings: Strings,
    notice: Option<String>,
    smoke_detonate: bool,
    smoke_backend: Option<Backend>,
    smoke_deadline: Option<std::time::Instant>,
    sandboxie_retry: Option<std::time::Instant>,
    notice_check: Option<std::time::Instant>,
    elevated_setup_launched: bool,
    memory_capture: bool,
    network_jail: bool,
    run_count: u32,
    update_state: UpdateUi,
    update_events: Receiver<UpdateEvent>,
    update_sender: Sender<UpdateEvent>,
    update_smoke: bool,
    update_channel: UpdateChannel,
    update_exe: Option<PathBuf>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, startup_paths: Vec<PathBuf>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());

        let smoke = std::env::var_os("VCD_SMOKE").is_some();
        let smoke_detonate = std::env::var_os("VCD_SMOKE_DETONATE").is_some();
        let smoke_backend = match std::env::var("VCD_SMOKE_BACKEND").as_deref() {
            Ok("sandboxie") => Some(Backend::Sandboxie),
            Ok("windows") => Some(Backend::WindowsSandbox),
            _ => None,
        };
        let smoke_seconds = if smoke_detonate { 130 } else { 18 };
        let update_exe = std::env::current_exe().ok();
        let update_channel = update_exe
            .as_deref()
            .map(detect_channel)
            .unwrap_or(UpdateChannel::Installed);
        if let Some(exe) = &update_exe {
            let backup = portable_backup_path(exe);
            if backup.is_file() {
                std::thread::spawn(move || {
                    for _ in 0..40 {
                        if !backup.exists() || std::fs::remove_file(&backup).is_ok() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                });
            }
        }
        let (update_sender, update_events) = mpsc::channel();
        let mut app = Self {
            worker: Worker::spawn(),
            phase: Phase::Idle,
            files: Vec::new(),
            selected: None,
            total: 0,
            finished: None,
            failure: None,
            root: None,
            scan_started: None,
            scan_elapsed: None,
            scan_queue: Vec::new(),
            detonating: false,
            support: {
                let support = detect_support();
                // Configure on install files, not on the service: Sandboxie
                // may be installed but not started yet, and the first start
                // would then show its windows before any scan.
                let _ = configure_sandboxie_ui();
                support
            },
            clamav: {
                let status = clamav_status();
                if std::env::var_os("VCD_SMOKE_NO_CLAMAV").is_some() {
                    ClamavStatus {
                        portable: None,
                        system: None,
                    }
                } else {
                    status
                }
            },
            installing_clamav: false,
            clamav_progress: None,
            clamav_error: None,
            installing_sandboxie: false,
            show_clamav_prompt: false,
            show_sandbox_prompt: false,
            sandbox_index: None,
            sandbox_error: None,
            smoke_sandbox_prompt: std::env::var_os("VCD_SMOKE_SANDBOX_PROMPT").is_some(),
            strings: Strings::system(),
            notice: None,
            smoke_detonate,
            smoke_backend,
            smoke_deadline: smoke
                .then(|| std::time::Instant::now() + Duration::from_secs(smoke_seconds)),
            sandboxie_retry: None,
            notice_check: None,
            elevated_setup_launched: false,
            memory_capture: false,
            network_jail: false,
            run_count: 1,
            update_state: UpdateUi::Idle,
            update_events,
            update_sender,
            update_smoke: false,
            update_channel,
            update_exe,
        };

        app.show_clamav_prompt = !app.clamav.available();

        // Smoke hook: render a chosen update state without the network. Never
        // set by normal use.
        if smoke && let Ok(state) = std::env::var("VCD_SMOKE_UPDATE") {
            app.update_smoke = true;
            let channel = app.update_channel;
            let fake_info = || UpdateInfo {
                tag: "v99.0.0".to_string(),
                version: "99.0.0".to_string(),
                channel,
                asset: UpdateAsset {
                    name: "VirusCheckDesktop-Setup-99.0.0.exe".to_string(),
                    url: "https://example.invalid/VirusCheckDesktop-Setup-99.0.0.exe".to_string(),
                    size: 0,
                    sha256: "0".repeat(64),
                },
            };
            app.update_state = match state.as_str() {
                "available" => UpdateUi::Available {
                    info: fake_info(),
                    prompt: true,
                },
                "declined" => UpdateUi::Available {
                    info: fake_info(),
                    prompt: false,
                },
                "downloading" => UpdateUi::Downloading { info: fake_info() },
                "download_error" => UpdateUi::Failed {
                    error: "cannot download the update installer".to_string(),
                    retry: Some(fake_info()),
                },
                "downloaded" => UpdateUi::Downloaded,
                "failed" => UpdateUi::Failed {
                    error: "cannot reach the update service".to_string(),
                    retry: None,
                },
                "checking" => UpdateUi::Checking,
                _ => app.update_state,
            };
        }

        // Smoke hook: scan a path on startup so the window can be captured with
        // real results. Never set by normal use.
        if let Some(path) = std::env::var_os("VCD_SMOKE_SCAN") {
            let path = PathBuf::from(path);
            app.start_paths(vec![path]);
        }

        // The installer's context menu passes the selected file or folder as
        // an argument, so the app opens straight into that scan.
        if !startup_paths.is_empty() {
            app.start_paths(startup_paths);
        }

        if !smoke {
            app.start_update_check(&cc.egui_ctx);
        }

        app
    }

    fn start_paths(&mut self, inputs: Vec<PathBuf>) {
        let inputs = dedupe_paths(inputs);
        if inputs.is_empty() {
            return;
        }
        let root = inputs.first().map(|path| {
            if path.is_dir() {
                path.clone()
            } else {
                path.parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| path.clone())
            }
        });
        self.begin_scan(root);

        let mut file_paths = Vec::new();
        for path in &inputs {
            if path.is_dir() {
                self.files.push(FileRow {
                    path: path.clone(),
                    status: RowStatus::Pending,
                    report: None,
                    detonation: None,
                    detonation_view: None,
                    campaign: None,
                    error: None,
                    container: true,
                });
            } else {
                file_paths.push(path.clone());
            }
        }
        let indexes = append_planned(&mut self.files, &file_paths);
        if let Some(selected) = self.selected
            && indexes.contains(&selected)
        {
            self.selected = None;
        }
        self.scan_queue = indexes;
        self.total = self.files.len();
        self.worker.send(Command::ScanPaths(inputs));
    }

    /// Start a new batch without discarding the rows already on screen. A
    /// later drop appends to the same list and is processed in order.
    fn begin_scan(&mut self, root: Option<PathBuf>) {
        self.failure = None;
        self.notice = None;
        self.finished = None;
        self.phase = Phase::Starting;
        self.scan_started = Some(std::time::Instant::now());
        self.scan_elapsed = None;
        self.scan_queue.clear();
        if self.files.is_empty() {
            self.root = root;
        }
    }

    fn clear_results(&mut self) {
        self.files.clear();
        self.selected = None;
        self.total = 0;
        self.finished = None;
        self.failure = None;
        self.notice = None;
        self.root = None;
        self.phase = Phase::Idle;
        self.scan_started = None;
        self.scan_elapsed = None;
        self.scan_queue.clear();
    }

    fn export_combined_json(&mut self) {
        let Some(row) = self.selected.and_then(|index| self.files.get(index)) else {
            return;
        };
        let Some(scan) = row.report.as_ref() else {
            return;
        };
        let Ok(scan_value) = serde_json::to_value(scan) else {
            return;
        };
        let sha = scan.hashes.sha256.clone();
        let detonation = row
            .detonation
            .as_ref()
            .filter(|detonation| sample_matches(&scan.target, Some(detonation.sample.as_path())))
            .and_then(|detonation| serde_json::to_value(detonation).ok());
        let campaign = row
            .campaign
            .as_ref()
            .filter(|campaign| sample_matches(&scan.target, Some(campaign.sample.as_path())))
            .and_then(|campaign| serde_json::to_value(campaign).ok());
        let combined = combined_entry(scan_value, detonation, campaign);
        let Ok(json) = serde_json::to_string_pretty(&combined) else {
            return;
        };
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(format!("{sha}-combined.json"))
            .add_filter("JSON", &["json"])
            .save_file()
        else {
            return;
        };
        match std::fs::write(&path, json) {
            Ok(()) => self.notice = Some(format!("{} {}", self.strings.saved_to(), path.display())),
            Err(error) => self.notice = Some(error.to_string()),
        }
    }

    /// Every report on screen in one document. Each entry carries its own scan
    /// and, when that sample was detonated, its detonation or campaign; files
    /// without one simply have no such key.
    fn export_batch_json(&mut self) {
        let mut files = Vec::new();
        for row in &self.files {
            let Some(scan) = row.report.as_ref() else {
                continue;
            };
            let Ok(scan_value) = serde_json::to_value(scan) else {
                continue;
            };
            let detonation = row
                .detonation
                .as_ref()
                .filter(|detonation| {
                    sample_matches(&scan.target, Some(detonation.sample.as_path()))
                })
                .and_then(|detonation| serde_json::to_value(detonation).ok());
            let campaign = row
                .campaign
                .as_ref()
                .filter(|campaign| sample_matches(&scan.target, Some(campaign.sample.as_path())))
                .and_then(|campaign| serde_json::to_value(campaign).ok());
            files.push(combined_entry(scan_value, detonation, campaign));
        }
        if files.is_empty() {
            return;
        }
        let document = serde_json::json!({ "files": files });
        let Ok(json) = serde_json::to_string_pretty(&document) else {
            return;
        };
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("virus-check-all.json")
            .add_filter("JSON", &["json"])
            .save_file()
        else {
            return;
        };
        match std::fs::write(&path, json) {
            Ok(()) => self.notice = Some(format!("{} {}", self.strings.saved_to(), path.display())),
            Err(error) => self.notice = Some(error.to_string()),
        }
    }

    fn busy(&self) -> bool {
        matches!(self.phase, Phase::Starting | Phase::Scanning)
            || self.detonating
            || self.installing_clamav
            || self.installing_sandboxie
    }

    fn drain_update_events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.update_events.try_recv() {
            match event {
                UpdateEvent::Checked(Ok(UpdateCheck::UpToDate { current, .. })) => {
                    self.update_state = UpdateUi::UpToDate { current };
                }
                UpdateEvent::Checked(Ok(UpdateCheck::Available(info))) => {
                    self.update_state = UpdateUi::Available { info, prompt: true };
                }
                UpdateEvent::Checked(Err(error)) => {
                    self.update_state = UpdateUi::Failed { error, retry: None };
                }
                UpdateEvent::Downloaded(Ok(path)) => {
                    let info = match &self.update_state {
                        UpdateUi::Downloading { info } => Some(info.clone()),
                        _ => None,
                    };
                    let channel = info
                        .as_ref()
                        .map(|info| info.channel)
                        .unwrap_or(self.update_channel);
                    match channel {
                        UpdateChannel::Portable => {
                            // The download thread already swapped the verified
                            // portable executable in and started it.
                            self.update_state = UpdateUi::Downloaded;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        UpdateChannel::Installed => match self.launch_update_installer(&path) {
                            Ok(()) => self.update_state = UpdateUi::Downloaded,
                            Err(error) => {
                                self.update_state = UpdateUi::Failed { error, retry: info }
                            }
                        },
                    }
                }
                UpdateEvent::Downloaded(Err(error)) => {
                    let retry = match &self.update_state {
                        UpdateUi::Downloading { info } => Some(info.clone()),
                        _ => None,
                    };
                    self.update_state = UpdateUi::Failed { error, retry };
                }
            }
        }
    }

    fn start_update_check(&mut self, ctx: &egui::Context) {
        if self.update_smoke
            || matches!(
                self.update_state,
                UpdateUi::Checking | UpdateUi::Downloading { .. }
            )
        {
            return;
        }
        self.update_state = UpdateUi::Checking;
        let sender = self.update_sender.clone();
        let ctx = ctx.clone();
        let channel = self.update_channel;
        std::thread::spawn(move || {
            let result = vcd_core::update::check_for_update(env!("CARGO_PKG_VERSION"), channel);
            let _ = sender.send(UpdateEvent::Checked(result));
            ctx.request_repaint();
        });
    }

    fn start_update_download(&mut self, info: UpdateInfo, ctx: &egui::Context) {
        if self.update_smoke || matches!(self.update_state, UpdateUi::Downloading { .. }) {
            return;
        }
        self.update_state = UpdateUi::Downloading { info: info.clone() };
        let sender = self.update_sender.clone();
        let ctx = ctx.clone();
        let running_exe = self.update_exe.clone();
        std::thread::spawn(move || {
            let result = vcd_core::update::download_update(&info.asset).and_then(|downloaded| {
                if info.channel == UpdateChannel::Portable {
                    let exe = running_exe.ok_or_else(|| {
                        "cannot locate the running executable for a portable update".to_string()
                    })?;
                    let target = vcd_core::update::replace_portable_exe(
                        &downloaded,
                        &exe,
                        &info.asset.sha256,
                    )?;
                    match std::process::Command::new(&target).spawn() {
                        Ok(_) => Ok(target),
                        Err(error) => {
                            vcd_core::update::rollback_portable_exe(&target);
                            Err(format!("cannot start the updated app: {error}"))
                        }
                    }
                } else {
                    Ok(downloaded)
                }
            });
            let _ = sender.send(UpdateEvent::Downloaded(result));
            ctx.request_repaint();
        });
    }

    fn launch_update_installer(&mut self, path: &Path) -> Result<(), String> {
        if self.update_smoke {
            return Ok(());
        }
        match std::process::Command::new(path).spawn() {
            Ok(_) => {
                self.notice = Some(self.strings.update_installer_opened().to_string());
                Ok(())
            }
            Err(error) => Err(error.to_string()),
        }
    }

    fn update_controls(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut check = false;
        match &self.update_state {
            UpdateUi::Idle => {
                if ui.button(self.strings.check_updates()).clicked() {
                    check = true;
                }
            }
            UpdateUi::Checking => {
                ui.spinner();
                ui.label(self.strings.update_checking());
            }
            UpdateUi::UpToDate { current } => {
                ui.label(
                    RichText::new(self.strings.update_up_to_date(current))
                        .color(Color32::from_rgb(130, 190, 140)),
                );
                if ui.button(self.strings.check_updates()).clicked() {
                    check = true;
                }
            }
            UpdateUi::Available { info, .. } => {
                ui.label(
                    RichText::new(self.strings.update_available(&info.version))
                        .color(Color32::from_rgb(230, 168, 70)),
                );
                if ui.button(self.strings.check_updates()).clicked() {
                    check = true;
                }
            }
            UpdateUi::Downloading { .. } => {
                ui.spinner();
                ui.label(self.strings.update_downloading());
            }
            UpdateUi::Downloaded => {
                ui.label(
                    RichText::new(self.strings.update_downloaded())
                        .color(Color32::from_rgb(130, 190, 140)),
                );
            }
            UpdateUi::Failed { error, .. } => {
                let label = self.strings.update_failed(&shorten(error, 80));
                ui.label(RichText::new(label).color(Color32::from_rgb(230, 168, 70)))
                    .on_hover_text(error.as_str());
                if ui.button(self.strings.check_updates()).clicked() {
                    check = true;
                }
            }
        }
        if check && !self.update_smoke {
            self.start_update_check(&ctx);
        }
    }

    /// One prompt for an available update: download and install it, or
    /// decline. The startup check and a manual check both land on the same
    /// `Available` state with `prompt: true`, so both open this dialog;
    /// declining leaves the status bar showing the available version and the
    /// check button reopens the prompt after checking again.
    fn update_dialog(&mut self, ctx: &egui::Context) {
        if self.show_clamav_prompt || self.show_sandbox_prompt {
            return;
        }
        let (info, downloading, error) = match &self.update_state {
            UpdateUi::Available { info, prompt: true } => (info.clone(), false, None),
            UpdateUi::Downloading { info } => (info.clone(), true, None),
            UpdateUi::Failed {
                error,
                retry: Some(info),
            } => (info.clone(), false, Some(error.clone())),
            _ => return,
        };

        let title = self.strings.update_prompt_title();
        let body = self
            .strings
            .update_prompt_body(env!("CARGO_PKG_VERSION"), &info.version);
        let accept = self.strings.update_prompt_accept();
        let decline = self.strings.not_now();
        let retry = self.strings.retry();
        let note = match info.channel {
            UpdateChannel::Installed => self.strings.update_prompt_note(),
            UpdateChannel::Portable => self.strings.update_prompt_note_portable(),
        };
        let downloading_label = self.strings.update_downloading();
        let error_label = error.map(|error| self.strings.update_failed(&shorten(&error, 160)));
        let mut accept_clicked = false;
        let mut retry_clicked = false;
        let mut decline_clicked = false;

        egui::Modal::new(egui::Id::new("update_prompt")).show(ctx, |ui| {
            ui.set_max_width(480.0);
            ui.heading(title);
            ui.add_space(8.0);
            ui.label(body);
            if let Some(error) = &error_label {
                ui.add_space(8.0);
                ui.colored_label(Color32::from_rgb(230, 168, 70), error);
            }
            ui.add_space(12.0);
            if downloading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(downloading_label);
                });
            } else if error_label.is_some() {
                ui.horizontal(|ui| {
                    if ui.button(retry).clicked() {
                        retry_clicked = true;
                    }
                    if ui.button(decline).clicked() {
                        decline_clicked = true;
                    }
                });
            } else {
                ui.label(RichText::new(note).weak());
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button(accept).clicked() {
                        accept_clicked = true;
                    }
                    if ui.button(decline).clicked() {
                        decline_clicked = true;
                    }
                });
            }
        });

        if !downloading && ctx.input(|input| input.key_pressed(egui::Key::Escape)) {
            decline_clicked = true;
        }
        if decline_clicked {
            let was_available = matches!(&self.update_state, UpdateUi::Available { .. });
            if was_available {
                if let UpdateUi::Available { prompt, .. } = &mut self.update_state {
                    *prompt = false;
                }
            } else {
                self.update_state = UpdateUi::Available {
                    info,
                    prompt: false,
                };
            }
        } else if accept_clicked || retry_clicked {
            self.start_update_download(info, ctx);
        }
    }

    fn combined_summary(&self) -> Summary {
        let mut summary = Summary {
            files: 0,
            malicious: 0,
            suspicious: 0,
            undetected: 0,
            inconclusive: 0,
            unknown: 0,
            errors: 0,
            duration_ms: 0,
        };
        for row in &self.files {
            if let Some(report) = &row.report {
                summary.files += 1;
                match report.verdict {
                    Verdict::Malicious => summary.malicious += 1,
                    Verdict::Suspicious => summary.suspicious += 1,
                    Verdict::Undetected => summary.undetected += 1,
                    Verdict::Inconclusive => summary.inconclusive += 1,
                    Verdict::Unknown => summary.unknown += 1,
                }
                summary.duration_ms += report.duration_ms;
            } else if row.status == RowStatus::Error {
                summary.errors += 1;
            }
        }
        summary
    }

    fn done_count(&self) -> usize {
        self.files
            .iter()
            .filter(|row| {
                matches!(
                    row.status,
                    RowStatus::Done | RowStatus::Error | RowStatus::Skipped
                )
            })
            .count()
    }

    fn current_pending(&self) -> Option<usize> {
        self.scan_queue
            .iter()
            .copied()
            .find(|index| {
                self.files
                    .get(*index)
                    .is_some_and(|row| row.status == RowStatus::Pending)
            })
            .or_else(|| {
                self.files
                    .iter()
                    .position(|row| row.status == RowStatus::Pending)
            })
    }

    fn drain_events(&mut self) {
        while let Some(event) = self.worker.try_recv() {
            match event {
                Event::Starting => {
                    self.phase = Phase::Starting;
                    self.failure = None;
                }
                Event::Planned { paths } => {
                    let mut index = 0;
                    while index < self.files.len() {
                        if self.files[index].container
                            && self.files[index].status == RowStatus::Pending
                        {
                            self.files.remove(index);
                            if let Some(selected) = self.selected {
                                if selected == index {
                                    self.selected = None;
                                } else if selected > index {
                                    self.selected = Some(selected - 1);
                                }
                            }
                        } else {
                            index += 1;
                        }
                    }
                    let indexes = append_planned(&mut self.files, &paths);
                    if let Some(selected) = self.selected
                        && indexes.contains(&selected)
                    {
                        self.selected = None;
                    }
                    self.scan_queue = indexes;
                    self.total = self.files.len();
                }
                Event::Started { total } => {
                    self.phase = Phase::Scanning;
                    self.total = if self.files.is_empty() {
                        total
                    } else {
                        self.files.len()
                    };
                }
                Event::File(report) => {
                    let report = *report;
                    let path = report.target.clone();
                    let index =
                        if let Some(index) = self.files.iter().position(|row| row.path == path) {
                            index
                        } else {
                            self.files.push(FileRow {
                                path,
                                status: RowStatus::Pending,
                                report: None,
                                detonation: None,
                                detonation_view: None,
                                campaign: None,
                                error: None,
                                container: false,
                            });
                            let index = self.files.len() - 1;
                            self.scan_queue.push(index);
                            index
                        };
                    let row = &mut self.files[index];
                    row.status = RowStatus::Done;
                    row.report = Some(report);
                    row.error = None;
                    if self.selected.is_none() {
                        self.selected = Some(index);
                    }
                    self.total = self.files.len();
                }
                Event::Error { path, error } => {
                    let index =
                        if let Some(index) = self.files.iter().position(|row| row.path == path) {
                            index
                        } else {
                            self.files.push(FileRow {
                                path,
                                status: RowStatus::Pending,
                                report: None,
                                detonation: None,
                                detonation_view: None,
                                campaign: None,
                                error: None,
                                container: false,
                            });
                            let index = self.files.len() - 1;
                            self.scan_queue.push(index);
                            index
                        };
                    let row = &mut self.files[index];
                    row.status = RowStatus::Error;
                    row.report = None;
                    row.error = Some(error);
                    self.total = self.files.len();
                }
                Event::Finished => {
                    let reason = self.strings.not_scanned().to_string();
                    for row in &mut self.files {
                        if row.status == RowStatus::Pending {
                            row.status = RowStatus::Skipped;
                            row.error = Some(reason.clone());
                        }
                    }
                    self.finished = Some(self.combined_summary());
                    self.phase = Phase::Done;
                    self.scan_elapsed = self.scan_started.map(|start| start.elapsed());
                    self.scan_queue.clear();
                    if self.selected.is_none() {
                        self.selected = self
                            .files
                            .iter()
                            .position(|row| row.status == RowStatus::Done);
                    }
                    if self.smoke_detonate
                        && !self.detonating
                        && let Some(index) = self.selected
                        && self.files.get(index).is_some_and(|row| {
                            row.report.as_ref().is_some_and(detonable)
                                && row.detonation.is_none()
                                && row.campaign.is_none()
                        })
                        && let Some(backend) = self.smoke_backend.or(self.support.recommended())
                    {
                        self.start_detonation(index, backend);
                    }

                    if self.smoke_sandbox_prompt
                        && let Some(index) = self.selected
                        && self
                            .files
                            .get(index)
                            .and_then(|row| row.report.as_ref())
                            .is_some_and(detonable)
                    {
                        self.sandbox_index = Some(index);
                        self.show_sandbox_prompt = true;
                    }
                }
                Event::Detonation(report) => {
                    self.detonating = false;
                    store_detonation(&mut self.files, *report);
                    self.show_sandbox_prompt = false;
                    self.sandbox_error = None;
                }
                Event::DetonationFailed(error) => {
                    self.detonating = false;
                    self.sandbox_error = Some(error.clone());
                    self.failure = Some(error);
                }
                Event::Campaign(campaign) => {
                    self.detonating = false;
                    store_campaign(&mut self.files, *campaign);
                    self.show_sandbox_prompt = false;
                    self.sandbox_error = None;
                }
                Event::CampaignFailed(error) => {
                    self.detonating = false;
                    self.sandbox_error = Some(error.clone());
                    self.failure = Some(error);
                }
                Event::SandboxieInstalled => {
                    self.installing_sandboxie = false;
                    // The install finished, so the open dialog can list the new
                    // backend on its next frame.
                    self.support = detect_support();
                    self.sandbox_error = None;
                }
                Event::SandboxieInstallFailed(error) => {
                    self.installing_sandboxie = false;
                    self.sandbox_error = Some(error.clone());
                    self.failure = Some(error);
                }
                Event::ClamavProgress(step) => {
                    self.installing_clamav = true;
                    self.clamav_progress = Some(step);
                    self.clamav_error = None;
                }
                Event::ClamavInstalled(root) => {
                    self.installing_clamav = false;
                    self.clamav_progress = None;
                    self.clamav = clamav_status();
                    self.show_clamav_prompt = false;
                    let ready = self.strings.clamav_ready();
                    self.notice = Some(format!("{ready} · {}", root.display()));
                }
                Event::ClamavFailed(error) => {
                    self.installing_clamav = false;
                    self.clamav_progress = None;
                    self.clamav_error = Some(error);
                }
            }
        }
    }

    fn handle_drops(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }

        let mut paths = Vec::new();
        ctx.input(|input| {
            for file in &input.raw.dropped_files {
                if let Some(path) = &file.path {
                    paths.push(path.clone());
                }
            }
        });
        if paths.is_empty() {
            return;
        }
        self.start_paths(paths);
    }

    fn start_detonation(&mut self, index: usize, backend: Backend) {
        let Some(path) = self
            .files
            .get(index)
            .and_then(|row| row.report.as_ref())
            .map(|report| report.target.clone())
        else {
            return;
        };
        if let Some(row) = self.files.get_mut(index) {
            row.detonation = None;
            row.detonation_view = None;
            row.campaign = None;
        }
        self.detonating = true;
        let options = DetonateOptions {
            memory: self.memory_capture,
            network_jail: self.network_jail,
            ..Default::default()
        };
        if self.run_count > 1 {
            self.worker.send(Command::DetonateCampaign(
                path,
                options,
                backend,
                self.run_count,
            ));
        } else {
            self.worker.send(Command::Detonate(path, options, backend));
        }
    }

    /// Backend choice for detonation, shown over the window when the sample is
    /// about to be loaded. The recommended backend is labelled as such.
    fn sandbox_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_sandbox_prompt {
            return;
        }

        let Some(index) = self.sandbox_index.filter(|index| {
            self.files
                .get(*index)
                .is_some_and(|row| row.report.is_some())
        }) else {
            self.show_sandbox_prompt = false;
            return;
        };

        let title = self.strings.sandbox_title();
        let body = self.strings.sandbox_body();
        let not_now = self.strings.not_now();
        let booting = self.strings.booting_sandbox();
        let recommended = if self.support.windows_sandbox {
            Some(Backend::WindowsSandbox)
        } else if self.support.sandboxie && !self.support.edition.supports_windows_sandbox() {
            // Sandboxie is the fallback, not the recommendation, when this
            // edition could enable the VM boundary.
            Some(Backend::Sandboxie)
        } else {
            None
        };
        let backends = self.support.available();
        let supports_vm = self.support.edition.supports_windows_sandbox();
        let detonating = self.detonating;
        let installing = self.installing_sandboxie;
        let error = self.sandbox_error.clone();
        let sample = self.files[index]
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("sample")
            .to_string();

        let mut chosen = None;
        let mut close = false;
        let mut enable = false;
        let mut install = false;
        let mut memory = self.memory_capture;
        let mut jail = self.network_jail;
        let mut runs = self.run_count;

        egui::Modal::new(egui::Id::new("sandbox_prompt")).show(ctx, |ui| {
            ui.set_max_width(520.0);
            ui.heading(title);
            ui.label(RichText::new(sample).monospace().weak());
            ui.add_space(8.0);
            ui.label(body);

            if let Some(error) = &error {
                ui.add_space(8.0);
                ui.colored_label(malicious_color(), error);
            }

            ui.add_space(10.0);

            if detonating {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(booting);
                });
            } else if installing {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(self.strings.installing_sandboxie());
                });
            } else {
                ui.horizontal(|ui| {
                    ui.label(self.strings.runs_label());
                    for count in 1..=3u32 {
                        ui.selectable_value(&mut runs, count, count.to_string());
                    }
                });
                ui.label(RichText::new(self.strings.runs_hint()).weak());
                ui.add_space(4.0);
                ui.checkbox(&mut memory, self.strings.memory_capture());
                ui.label(RichText::new(self.strings.memory_hint()).weak());
                ui.add_space(4.0);
                ui.checkbox(&mut jail, self.strings.network_jail_capture());
                ui.label(RichText::new(self.strings.network_jail_hint()).weak());
                ui.add_space(6.0);
                if backends.is_empty() {
                    let message = if supports_vm {
                        self.strings.no_backend_pro()
                    } else {
                        self.strings.no_backend_home()
                    };
                    ui.label(message);
                    ui.add_space(6.0);
                    if supports_vm && ui.button(self.strings.enable_sandbox()).clicked() {
                        enable = true;
                    }
                    if ui.button(self.strings.install_sandboxie()).clicked() {
                        install = true;
                    }
                    ui.label(RichText::new(self.strings.sandboxie_install_hint()).weak());
                } else {
                    for backend in backends {
                        let label = if Some(backend) == recommended {
                            format!("{} ({})", backend.as_str(), self.strings.recommended())
                        } else {
                            backend.as_str().to_string()
                        };

                        if ui.button(label).clicked() {
                            chosen = Some(backend);
                        }

                        let description = match backend {
                            Backend::WindowsSandbox => self.strings.backend_windows(),
                            Backend::Sandboxie => self.strings.backend_sandboxie(),
                        };
                        ui.label(RichText::new(description).weak());
                        ui.add_space(6.0);
                    }

                    // Windows Sandbox is a better boundary. Keep the enable
                    // action visible even when Sandboxie is already installed:
                    // otherwise installing the fallback hides the VM option.
                    if supports_vm && !self.support.windows_sandbox {
                        ui.separator();
                        ui.label(RichText::new(self.strings.windows_sandbox_missing_hint()).weak());
                        if ui.button(self.strings.enable_sandbox()).clicked() {
                            enable = true;
                        }
                    }

                    // Sandboxie works on every edition, so the offer is not
                    // limited to machines where Windows Sandbox is impossible.
                    if !self.support.sandboxie {
                        ui.separator();
                        ui.label(RichText::new(self.strings.sandboxie_missing_hint()).weak());
                        if ui.button(self.strings.install_sandboxie()).clicked() {
                            install = true;
                        }
                    }
                }

                ui.add_space(6.0);
                if ui.button(not_now).clicked() {
                    close = true;
                }
            }
        });

        self.memory_capture = memory;
        self.network_jail = jail;
        self.run_count = runs.clamp(1, 3);

        if !detonating && !installing && ctx.input(|input| input.key_pressed(egui::Key::Escape)) {
            close = true;
        }

        if close {
            self.show_sandbox_prompt = false;
            self.sandbox_error = None;
        }

        if enable {
            match enable_windows_sandbox() {
                Ok(log) => {
                    self.notice = Some(self.strings.enable_notice(&log.display().to_string()))
                }
                Err(failure) => self.sandbox_error = Some(failure),
            }
        }

        if install && !self.installing_sandboxie {
            self.installing_sandboxie = true;
            self.sandbox_error = None;
            self.worker.send(Command::InstallSandboxie);
        }

        if let Some(backend) = chosen {
            self.show_sandbox_prompt = true;
            self.start_detonation(index, backend);
        }
    }

    /// Setup prompt shown over the window when ClamAV is missing: one decision,
    /// explained, with its cost.
    fn clamav_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_clamav_prompt {
            return;
        }

        let title = self.strings.clamav_dialog_title();
        let body = self.strings.clamav_dialog_body();
        let download = if self.clamav_error.is_some() {
            self.strings.retry()
        } else {
            self.strings.download_clamav()
        };
        let not_now = self.strings.not_now();
        let preparing = self.strings.preparing_clamav();
        let installing = self.installing_clamav;
        let step = self
            .clamav_progress
            .map(|step| self.strings.install_step(step));
        let error = self.clamav_error.clone();
        let mut download_clicked = false;
        let mut close_clicked = false;

        egui::Modal::new(egui::Id::new("clamav_prompt")).show(ctx, |ui| {
            ui.set_max_width(470.0);
            ui.heading(title);
            ui.add_space(8.0);
            ui.label(body);

            if let Some(error) = &error {
                ui.add_space(8.0);
                ui.colored_label(malicious_color(), error);
            }

            ui.add_space(12.0);

            if installing {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(step.unwrap_or(preparing));
                });
            } else {
                ui.horizontal(|ui| {
                    if ui.button(download).clicked() {
                        download_clicked = true;
                    }
                    if ui.button(not_now).clicked() {
                        close_clicked = true;
                    }
                });
            }
        });

        if !installing && ctx.input(|input| input.key_pressed(egui::Key::Escape)) {
            close_clicked = true;
        }

        if close_clicked {
            self.show_clamav_prompt = false;
        }

        if download_clicked {
            self.installing_clamav = true;
            self.clamav_progress = None;
            self.clamav_error = None;
            self.worker.send(Command::InstallClamav);
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.heading("Virus Check Desktop");
            ui.separator();

            if ui
                .add_enabled(!self.busy(), egui::Button::new(self.strings.scan_file()))
                .clicked()
                && let Some(paths) = rfd::FileDialog::new().pick_files()
            {
                self.start_paths(paths);
            }

            if ui
                .add_enabled(!self.busy(), egui::Button::new(self.strings.scan_folder()))
                .clicked()
                && let Some(path) = rfd::FileDialog::new().pick_folder()
            {
                self.start_paths(vec![path]);
            }

            if !self.files.is_empty()
                && !self.busy()
                && ui.button(self.strings.clear_list()).clicked()
            {
                self.clear_results();
            }

            let selected_row = self.selected.and_then(|index| self.files.get(index));
            let selected_report = selected_row.and_then(|row| row.report.as_ref());
            let detonable_selected = selected_report.is_some_and(detonable);
            let has_detonation =
                selected_row.is_some_and(|row| row.detonation.is_some() || row.campaign.is_some());
            if detonable_selected
                && ui
                    .add_enabled(
                        has_detonation && !self.busy(),
                        egui::Button::new(self.strings.export_combined_json()),
                    )
                    .clicked()
            {
                self.export_combined_json();
            }
            if self.files.iter().any(|row| row.report.is_some())
                && ui
                    .add_enabled(
                        !self.busy(),
                        egui::Button::new(self.strings.export_all_json()),
                    )
                    .clicked()
            {
                self.export_batch_json();
            }

            if matches!(self.phase, Phase::Starting | Phase::Scanning)
                && ui.button(self.strings.cancel()).clicked()
            {
                self.worker.cancel();
            }

            if self.clamav.available() {
                ui.separator();
                ui.label(RichText::new(self.strings.clamav_ready()).weak());
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(self.strings.drop_hint()).weak());
            });
        });
        ui.add_space(4.0);
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        // The file being processed gets its own row above the progress row:
        // a long name must not push the progress bar sideways, and because the
        // status panel is anchored to the bottom the bar keeps its place.
        let scanning = self.phase == Phase::Scanning
            && !self.installing_clamav
            && !self.detonating
            && !self.installing_sandboxie;
        if scanning && let Some(index) = self.current_pending() {
            let name = self.display_path(&self.files[index].path);
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(self.strings.processing_file(&name));
            });
        }
        ui.add_space(3.0);
        ui.horizontal(|ui| {
            if self.installing_clamav {
                ui.spinner();
                let step = self
                    .clamav_progress
                    .map(|step| self.strings.install_step(step))
                    .unwrap_or_else(|| self.strings.preparing_clamav());
                ui.label(step);
            } else if self.detonating {
                ui.spinner();
                ui.label(self.strings.detonating());
            } else if self.installing_sandboxie {
                ui.spinner();
                ui.label(self.strings.installing_sandboxie());
            } else {
                match self.phase {
                    Phase::Idle => {
                        ui.label(self.strings.ready());
                    }
                    Phase::Starting => {
                        ui.spinner();
                        ui.label(self.strings.starting_engines());
                    }
                    Phase::Scanning => {
                        let done = self.done_count();
                        let total = self.files.len().max(self.total);
                        ui.label(RichText::new(self.strings.scanned(done, total)).weak());
                        let ratio = if total == 0 {
                            0.0
                        } else {
                            done as f32 / total as f32
                        };
                        // The default track is almost the panel colour, so the
                        // bar has no visible extent before it fills.
                        let track = ui.visuals().widgets.inactive.bg_fill;
                        ui.scope(|ui| {
                            ui.visuals_mut().extreme_bg_color = track;
                            ui.add(
                                egui::ProgressBar::new(ratio)
                                    .desired_width(220.0)
                                    .show_percentage(),
                            );
                        });
                    }
                    Phase::Done => {
                        if let Some(summary) = &self.finished {
                            let elapsed = self
                                .scan_elapsed
                                .map(|elapsed| elapsed.as_secs_f64())
                                .unwrap_or(summary.duration_ms as f64 / 1000.0);
                            ui.label(self.strings.summary(summary, elapsed));
                        }
                    }
                }
            }

            if let Some(failure) = &self.failure {
                ui.colored_label(malicious_color(), failure);
            }

            if let Some(notice) = &self.notice {
                ui.label(RichText::new(notice).color(Color32::from_rgb(150, 190, 230)));
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(self.strings.local_only()).weak());
                ui.separator();
                self.update_controls(ui);
            });
        });
        ui.add_space(3.0);
    }

    fn results(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);

        if self.files.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(90.0);
                ui.label(RichText::new(self.strings.drop_here()).size(22.0).weak());
                ui.label(RichText::new(self.strings.or_buttons()).weak());
            });
            return;
        }

        let row_height = (ui.text_style_height(&egui::TextStyle::Monospace)
            + 2.0 * ui.spacing().button_padding.y)
            .max(ui.spacing().interact_size.y);
        let mut clicked = None;
        let processing = self.current_pending();
        let scanning = self.phase == Phase::Scanning;
        let pitch = row_height + ui.spacing().item_spacing.y;
        let mut scroll = egui::ScrollArea::vertical().auto_shrink([false, false]);
        if scanning && let Some(index) = processing {
            // Keep the row being processed in view by following it down the
            // list; the scroll is free again as soon as the scan ends.
            let viewport = ui.available_height();
            let content = self.files.len() as f32 * pitch - ui.spacing().item_spacing.y;
            let row_center = index as f32 * pitch + pitch * 0.5;
            let target = (row_center - viewport * 0.5).clamp(0.0, (content - viewport).max(0.0));
            scroll = scroll.vertical_scroll_offset(target);
        }

        scroll.show_rows(ui, row_height, self.files.len(), |ui, range| {
            for index in range {
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), row_height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        let row = &self.files[index];
                        let path = self.display_path(&row.path);
                        match row.status {
                            RowStatus::Done => {
                                if let Some(report) = row.report.as_ref() {
                                    let line = format!(
                                        "{:<12}  {:<58}  {}",
                                        self.strings.verdict(report.verdict),
                                        path,
                                        findings(report)
                                    );
                                    let text = RichText::new(line)
                                        .monospace()
                                        .color(verdict_color(report.verdict));

                                    if ui
                                        .scope(|ui| {
                                            ui.style_mut().wrap_mode =
                                                Some(egui::TextWrapMode::Extend);
                                            ui.visuals_mut().override_text_color =
                                                Some(verdict_color(report.verdict));
                                            ui.selectable_label(self.selected == Some(index), text)
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        clicked = Some(index);
                                    }
                                }
                            }
                            RowStatus::Error => {
                                let error = row.error.as_deref().unwrap_or("");
                                ui.label(
                                    RichText::new(format!("ERROR      {path}  {error}"))
                                        .monospace()
                                        .color(Color32::from_rgb(200, 190, 90)),
                                );
                            }
                            RowStatus::Skipped => {
                                let reason = row.error.as_deref().unwrap_or("");
                                ui.label(
                                    RichText::new(format!("SKIPPED    {path}  {reason}"))
                                        .monospace()
                                        .weak(),
                                );
                            }
                            RowStatus::Pending => {
                                if scanning && processing == Some(index) {
                                    ui.horizontal(|ui| {
                                        ui.spinner();
                                        ui.label(
                                            RichText::new(self.strings.row_processing(&path))
                                                .strong(),
                                        );
                                    });
                                } else {
                                    ui.label(RichText::new(self.strings.row_queued(&path)).weak());
                                }
                            }
                        }
                    },
                );
            }
        });

        if let Some(index) = clicked {
            self.selected = Some(index);
        }
    }

    fn detail(&mut self, ui: &mut egui::Ui, index: usize) {
        let Some(file) = self.files[index].report.clone() else {
            return;
        };
        let mut request_sandbox_prompt = false;
        let mut notice: Option<String> = None;

        let detonable_file = detonable(&file);
        let row = &self.files[index];
        let matching_campaign = row
            .campaign
            .as_ref()
            .filter(|campaign| sample_matches(&file.target, Some(campaign.sample.as_path())));
        let matching_detonation = row
            .detonation
            .as_ref()
            .filter(|detonation| sample_matches(&file.target, Some(detonation.sample.as_path())));
        let detonation_view = row.detonation_view.as_ref();
        let show_detonation =
            detonable_file || matching_campaign.is_some() || matching_detonation.is_some();
        let detonation_json = if let Some(campaign) = matching_campaign {
            serde_json::to_string_pretty(campaign).ok()
        } else if let Some(detonation) = matching_detonation {
            serde_json::to_string_pretty(detonation).ok()
        } else {
            None
        };
        let campaign_title =
            matching_campaign.map(|campaign| self.strings.campaign_title(campaign.plan.len()));

        if show_detonation {
            // Keep a floor for the analysis pane: the detonation divider can
            // be dragged up, but not over the whole detail area.
            let max_height = (ui.available_height() - 140.0).max(150.0);
            egui::TopBottomPanel::bottom("detonation_detail")
                .resizable(true)
                .default_height(330.0)
                .min_height(150.0)
                .max_height(max_height)
                .frame(egui::Frame::NONE.fill(ui.visuals().panel_fill))
                .show_inside(ui, |ui| {
                    pane_divider(ui);
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(8, 4))
                        .show(ui, |ui| {
                            if let Some(title) = &campaign_title {
                                block_header(ui, title.clone());
                            } else {
                                block_header(ui, self.strings.detonation_title());
                            }
                            ui.horizontal_wrapped(|ui| {
                                if detonable_file
                                    && ui
                                        .add_enabled(
                                            !self.busy(),
                                            egui::Button::new(self.strings.detonate_action()),
                                        )
                                        .clicked()
                                {
                                    request_sandbox_prompt = true;
                                }
                                if self.detonating {
                                    ui.spinner();
                                    ui.label(self.strings.booting_sandbox());
                                }
                                if let Some(json) = &detonation_json {
                                    if ui.button(self.strings.copy_json()).clicked() {
                                        ui.ctx().copy_text(json.clone());
                                    }
                                    if ui.button(self.strings.open_json()).clicked()
                                        && let Err(error) = open_json(
                                            &format!("{}-detonation.json", file.hashes.sha256),
                                            json,
                                        )
                                    {
                                        notice = Some(error.to_string());
                                    }
                                }
                            });
                            egui::ScrollArea::vertical()
                                .id_salt("detonation_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if let Some(campaign) = matching_campaign {
                                        render_campaign(ui, campaign, &self.strings);
                                    } else if let Some(detonation) = matching_detonation {
                                        render_detonation(
                                            ui,
                                            detonation,
                                            detonation_view,
                                            &self.strings,
                                        );
                                    } else if !self.detonating {
                                        ui.label(
                                            RichText::new(self.strings.detonation_empty()).weak(),
                                        );
                                    }
                                });
                        });
                });
        }

        egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(8, 4))
            .show(ui, |ui| {
                ui.add_space(6.0);
                block_header(ui, self.strings.analysis_title());
                ui.horizontal_wrapped(|ui| {
                    if ui.button(self.strings.copy_json()).clicked()
                        && let Ok(json) = serde_json::to_string_pretty(&file)
                    {
                        ui.ctx().copy_text(json);
                    }
                    if ui.button(self.strings.open_json()).clicked()
                        && let Ok(json) = serde_json::to_string_pretty(&file)
                        && let Err(error) =
                            open_json(&format!("{}-scan.json", file.hashes.sha256), &json)
                    {
                        notice = Some(error.to_string());
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("analysis_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(self.strings.verdict(file.verdict))
                                .size(22.0)
                                .strong()
                                .color(verdict_color(file.verdict)),
                        );
                        ui.label(
                            RichText::new(file.target.display().to_string())
                                .monospace()
                                .weak(),
                        );

                        section_header(ui, self.strings.file_details_title());

                        egui::Grid::new("file_meta")
                            .num_columns(2)
                            .spacing([14.0, 4.0])
                            .show(ui, |ui| {
                                ui.label(self.strings.size());
                                ui.label(human_size(file.size));
                                ui.end_row();

                                ui.label(self.strings.kind());
                                ui.label(file.content_type.as_str());
                                ui.end_row();

                                if let Some(extension) = &file.extension {
                                    ui.label(self.strings.extension());
                                    ui.label(format!(".{extension}"));
                                    ui.end_row();
                                }

                                ui.label("SHA-256");
                                ui.label(RichText::new(&file.hashes.sha256).monospace());
                                ui.end_row();

                                ui.label("SHA-1");
                                ui.label(RichText::new(&file.hashes.sha1).monospace());
                                ui.end_row();

                                ui.label("MD5");
                                ui.label(RichText::new(&file.hashes.md5).monospace());
                                ui.end_row();
                            });

                        section_header(ui, self.strings.engines_title());

                        for engine in &file.engines {
                            engine_card(ui, engine, &self.strings);
                        }

                        if !detonable_file {
                            ui.label(RichText::new(self.strings.detonation_only()).weak());
                        }
                    });
            });

        if let Some(notice) = notice {
            self.notice = Some(notice);
        }

        if request_sandbox_prompt {
            // Re-detect here, not at startup only: the user may have installed a
            // backend since the window opened.
            self.support = detect_support();
            self.sandbox_index = Some(index);
            self.sandbox_error = None;
            self.show_sandbox_prompt = true;
        }
    }

    fn display_path(&self, path: &Path) -> String {
        match &self.root {
            Some(root) => {
                let stripped = path.strip_prefix(root).unwrap_or(path);
                if stripped.as_os_str().is_empty() {
                    path.display().to_string()
                } else {
                    stripped.display().to_string()
                }
            }
            None => path.display().to_string(),
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.drain_update_events(ctx);

        // Sandboxie can be installed or started after this app in a disposable
        // guest. Re-check and apply the settings while support is still off.
        if !self.support.sandboxie
            && self
                .sandboxie_retry
                .is_none_or(|last| last.elapsed() >= Duration::from_secs(10))
        {
            let _ = configure_sandboxie_ui();
            self.support = detect_support();
            self.sandboxie_retry = Some(std::time::Instant::now());
        }

        // Fallback for a guest where Sandboxie's own UI was already running:
        // close its first-run dialogs as they appear. The config above should
        // prevent them; this makes the current session quiet even when it did
        // not.
        if self
            .notice_check
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(1))
        {
            let stopped = stop_sbie_ctrl();
            let blocked = close_sandboxie_notices();
            if (!stopped || blocked) && !self.elevated_setup_launched && is_windows_sandbox_user() {
                launch_elevated_sandboxie_setup();
                self.elevated_setup_launched = true;
            }
            self.notice_check = Some(std::time::Instant::now());
        }

        if self.busy() {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
        if matches!(
            self.update_state,
            UpdateUi::Checking | UpdateUi::Downloading { .. }
        ) {
            ctx.request_repaint_after(Duration::from_millis(120));
        }

        if let Some(deadline) = self.smoke_deadline {
            ctx.request_repaint();
            if std::time::Instant::now() >= deadline {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        self.handle_drops(ctx);

        egui::TopBottomPanel::top("top").show(ctx, |ui| self.top_bar(ui));
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| self.status_bar(ui));

        if let Some(index) = self.selected.filter(|index| {
            self.files
                .get(*index)
                .is_some_and(|row| row.report.is_some())
        }) {
            let detail_frame =
                egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::ZERO);
            egui::SidePanel::right("detail")
                .resizable(true)
                .default_width(460.0)
                .frame(detail_frame)
                .show(ctx, |ui| self.detail(ui, index));
        }

        egui::CentralPanel::default().show(ctx, |ui| self.results(ui));

        self.clamav_dialog(ctx);
        self.sandbox_dialog(ctx);
        self.update_dialog(ctx);
    }
}

/// Keep a value readable in the panel; the JSON keeps the full text.
fn shorten(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_string();
    }

    let mut shortened: String = value.chars().take(limit.saturating_sub(3)).collect();
    shortened.push_str("...");
    shortened
}

fn detonable(file: &ScanReport) -> bool {
    matches!(
        file.extension.as_deref(),
        Some(
            "exe"
                | "scr"
                | "com"
                | "pif"
                | "cpl"
                | "msi"
                | "bat"
                | "cmd"
                | "ps1"
                | "vbs"
                | "vbe"
                | "js"
                | "jse"
                | "wsf"
                | "hta"
        )
    )
}

fn timeline_time(at_ms: Option<i64>, kind: TimelineKind) -> String {
    match at_ms {
        Some(millis) => format!("+{millis} ms"),
        None => match kind {
            TimelineKind::Process | TimelineKind::Connection => "unknown".to_string(),
            _ => "end".to_string(),
        },
    }
}

struct BehaviorLine<'a> {
    technique: &'a str,
    detail: &'a str,
    runs: &'a [u32],
}

/// The behavior findings are the part a person reads first: what the sample
/// did inside the container, in plain language. They sit in a tinted frame at
/// the top of the detonation report, before the technical evidence.
fn render_behaviors(ui: &mut egui::Ui, detonation: &Detonation, strings: &Strings) {
    let lines: Vec<BehaviorLine<'_>> = detonation
        .behaviors
        .iter()
        .map(|finding| BehaviorLine {
            technique: &finding.technique,
            detail: &finding.detail,
            runs: &[],
        })
        .collect();
    render_behavior_frame(ui, &lines, strings);
}

fn render_campaign_behaviors(ui: &mut egui::Ui, campaign: &Campaign, strings: &Strings) {
    let lines: Vec<BehaviorLine<'_>> = campaign
        .behaviors
        .iter()
        .map(|finding| BehaviorLine {
            technique: &finding.technique,
            detail: &finding.detail,
            runs: &finding.runs,
        })
        .collect();
    render_behavior_frame(ui, &lines, strings);
}

fn render_behavior_frame(ui: &mut egui::Ui, lines: &[BehaviorLine<'_>], strings: &Strings) {
    // Theme colors only: a hardcoded fill reads as a bright card on some
    // themes. The border and the small accent dot are enough to separate the
    // summary without fighting the rest of the window.
    let visuals = ui.visuals().clone();
    let accent = visuals.hyperlink_color;
    egui::Frame::new()
        .fill(visuals.faint_bg_color)
        .stroke(visuals.widgets.noninteractive.bg_stroke)
        .corner_radius(6)
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("●").color(accent).size(14.0));
                ui.label(
                    RichText::new(strings.behavior(lines.len()))
                        .strong()
                        .size(16.0),
                );
            });
            ui.label(RichText::new(strings.behavior_intro()).weak());
            ui.add_space(4.0);

            let kinds = malware_kinds(lines.iter().map(|line| line.technique));
            if !kinds.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(strings.malware_kinds_title()).strong());
                    for (index, kind) in kinds.iter().enumerate() {
                        if index > 0 {
                            ui.label("·");
                        }
                        ui.label(RichText::new(strings.malware_kind(kind.kind)))
                            .on_hover_text(kind.techniques.join(", "));
                    }
                });
                ui.label(RichText::new(strings.malware_kinds_note()).weak().italics());
                ui.add_space(2.0);
            }

            let mut categories: Vec<&str> = Vec::new();
            for line in lines {
                let category = strings.behavior_category(line.technique);
                if !categories.contains(&category) {
                    categories.push(category);
                }
            }
            for category in categories {
                ui.add_space(4.0);
                ui.label(RichText::new(category).strong());
                let mut described: Vec<&str> = Vec::new();
                for line in lines
                    .iter()
                    .filter(|line| strings.behavior_category(line.technique) == category)
                {
                    if !described.contains(&line.technique) {
                        described.push(line.technique);
                        ui.label(format!(
                            "• {}",
                            strings.behavior_description(line.technique)
                        ));
                    }
                    let runs = if line.runs.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "  [runs {}]",
                            line.runs
                                .iter()
                                .map(u32::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        )
                    };
                    ui.label(
                        RichText::new(format!(
                            "  {}  {}{runs}",
                            line.technique,
                            shorten(line.detail, 80)
                        ))
                        .monospace()
                        .weak(),
                    );
                }
            }
            ui.add_space(4.0);
            ui.label(RichText::new(strings.behavior_note()).weak().italics());
        });
    ui.add_space(6.0);
}

fn render_campaign(ui: &mut egui::Ui, campaign: &Campaign, strings: &Strings) {
    ui.label(format!(
        "{}: {}",
        strings.sample(),
        campaign.sample.display()
    ));
    if !campaign.behaviors.is_empty() {
        render_campaign_behaviors(ui, campaign, strings);
    }
    ui.label(format!(
        "{}: {}",
        strings.backend(),
        campaign.backend.as_str()
    ));
    ui.label(strings.campaign_summary(
        campaign.runs.len(),
        campaign.plan.len(),
        campaign.failures.len(),
        campaign.duration_ms as f64 / 1000.0,
    ));
    for failure in &campaign.failures {
        ui.colored_label(
            malicious_color(),
            strings.campaign_failed(failure.run, &failure.error),
        );
    }

    if !campaign.runs.is_empty() {
        ui.add_space(4.0);
        for run in &campaign.runs {
            ui.label(strings.campaign_run_line(
                run.run,
                run.report.executed,
                run.report.timed_out,
                run.report.duration_ms as f64 / 1000.0,
                run.report.behaviors.len(),
            ));
            if let Some(error) = &run.report.error {
                ui.colored_label(malicious_color(), format!("  {error}"));
            }
        }
    }

    for run in &campaign.runs {
        let view = DetonationView {
            timeline: run.report.timeline(),
            tree: run.report.process_tree_indices(),
        };
        egui::CollapsingHeader::new(strings.campaign_run_details(run.run)).show(ui, |ui| {
            render_detonation(ui, &run.report, Some(&view), strings);
        });
    }

    caveats_frame(ui, strings.caveats_title(), &campaign.caveats, strings);
    ui.add_space(6.0);
}

fn capitalize_first(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// Limits and caveats are context the reader must see before trusting the
/// report, so they get their own tinted card instead of a run of amber lines.
fn caveats_frame(ui: &mut egui::Ui, title: &str, caveats: &[String], strings: &Strings) {
    if caveats.is_empty() {
        return;
    }
    let visuals = ui.visuals().clone();
    let accent = Color32::from_rgb(200, 190, 90);
    ui.add_space(8.0);
    egui::Frame::new()
        .fill(visuals.faint_bg_color)
        .stroke(egui::Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(200, 190, 90, 90),
        ))
        .corner_radius(6)
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("●").color(accent).size(14.0));
                ui.label(RichText::new(title).strong().size(15.0));
                ui.label(RichText::new(caveats.len().to_string()).weak());
            });
            ui.add_space(4.0);
            for caveat in caveats {
                let caveat = capitalize_first(&strings.detonation_caveat(caveat));
                ui.horizontal_top(|ui| {
                    ui.label(RichText::new("•").color(accent).size(14.0));
                    ui.add(egui::Label::new(RichText::new(caveat).size(13.0)).wrap());
                });
                ui.add_space(2.0);
            }
        });
    ui.add_space(6.0);
}

fn section_header(ui: &mut egui::Ui, title: impl Into<String>) {
    ui.add_space(8.0);
    let visuals = ui.visuals().clone();
    egui::Frame::new()
        .fill(visuals.faint_bg_color)
        .stroke(visuals.widgets.noninteractive.bg_stroke)
        .corner_radius(4)
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title.into()).strong());
        });
    ui.add_space(4.0);
}

/// Top-level block heading: one level above the section bars, so the scan
/// analysis and the sandbox report read as two separate blocks.
fn block_header(ui: &mut egui::Ui, title: impl Into<String>) {
    ui.add_space(8.0);
    let visuals = ui.visuals().clone();
    let accent = visuals.selection.bg_fill;
    egui::Frame::new()
        .fill(visuals.widgets.active.weak_bg_fill)
        .stroke(visuals.widgets.noninteractive.bg_stroke)
        .corner_radius(6)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(4.0, 18.0), egui::Sense::hover());
                ui.painter()
                    .rect_filled(rect, egui::CornerRadius::same(2), accent);
                ui.add_space(6.0);
                ui.label(RichText::new(title.into()).size(17.0).strong());
            });
        });
    ui.add_space(4.0);
}

/// A full-width spacer at the top of the detonation pane. It uses the panel
/// background, so the split is marked by the panel separator and the gap, not
/// by a colored bar.
fn pane_divider(ui: &mut egui::Ui) {
    let fill = ui.visuals().panel_fill;
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 8.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::ZERO, fill);
}

fn render_run_summary(ui: &mut egui::Ui, detonation: &Detonation, strings: &Strings) {
    let files = detonation.files_created.len() + detonation.files_modified.len();
    let mut summary = strings.run_summary(
        detonation.processes.len(),
        detonation.connections.len(),
        files,
        detonation.registry_changed.len(),
    );
    if !detonation.dropped.is_empty() {
        summary.push(' ');
        summary.push_str(&strings.run_summary_dropped(detonation.dropped.len()));
    }
    ui.label(RichText::new(summary).strong());
    if detonation.behaviors.is_empty() {
        ui.label(
            RichText::new(strings.run_summary_no_behavior())
                .weak()
                .italics(),
        );
    }

    let mut names: Vec<&str> = Vec::new();
    for process in &detonation.processes {
        if let Some(name) = process.name.as_deref()
            && !names.contains(&name)
        {
            names.push(name);
            if names.len() == 6 {
                break;
            }
        }
    }
    if !names.is_empty() {
        ui.label(RichText::new(strings.run_summary_processes(&names.join(", "))).weak());
    }

    let mut remotes: Vec<&str> = Vec::new();
    for connection in &detonation.connections {
        if !remotes.contains(&connection.remote.as_str()) {
            remotes.push(connection.remote.as_str());
            if remotes.len() == 6 {
                break;
            }
        }
    }
    if !remotes.is_empty() {
        ui.label(RichText::new(strings.run_summary_connections(&remotes.join(", "))).weak());
    }
}

fn stream_parts(entry: &str) -> Option<(&str, &str, &str)> {
    let (path, rest) = entry.split_once('|')?;
    let (name, size) = rest.rsplit_once('|')?;
    Some((path, name, size))
}

fn render_activity(ui: &mut egui::Ui, detonation: &Detonation, strings: &Strings) {
    let has_evidence = !detonation.processes.is_empty()
        || !detonation.connections.is_empty()
        || !detonation.udp.is_empty()
        || !detonation.dns.is_empty()
        || !detonation.files_created.is_empty()
        || !detonation.files_modified.is_empty()
        || !detonation.dropped.is_empty()
        || !detonation.registry_changed.is_empty()
        || !detonation.streams.is_empty()
        || !detonation.reparse.is_empty()
        || !detonation.persistence.is_empty()
        || !detonation.memory_dumps.is_empty();
    if !has_evidence {
        return;
    }

    section_header(ui, strings.activity_title());
    ui.label(RichText::new(strings.activity_note()).weak().italics());
    ui.add_space(4.0);

    for process in detonation.processes.iter().take(5) {
        let name = process.name.as_deref().unwrap_or("?");
        let command = process
            .command
            .as_deref()
            .map(|command| shorten(command, 80))
            .unwrap_or_default();
        ui.label(strings.activity_process(name, process.pid, &command));
    }
    if detonation.processes.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.processes.len() - 5)).weak());
    }

    for connection in detonation.connections.iter().take(5) {
        ui.label(strings.activity_connection(
            &connection.remote,
            connection.pid,
            &connection.state,
        ));
    }
    if detonation.connections.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.connections.len() - 5)).weak());
    }

    for endpoint in detonation.udp.iter().take(5) {
        ui.label(strings.activity_udp(&endpoint.local, endpoint.pid));
    }
    if detonation.udp.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.udp.len() - 5)).weak());
    }

    for name in detonation.dns.iter().take(5) {
        ui.label(strings.activity_dns(name));
    }
    if detonation.dns.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.dns.len() - 5)).weak());
    }

    for path in detonation.files_created.iter().take(5) {
        ui.label(strings.activity_created(path));
    }
    if detonation.files_created.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.files_created.len() - 5)).weak());
    }
    for path in detonation.files_modified.iter().take(5) {
        ui.label(strings.activity_modified(path));
    }
    if detonation.files_modified.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.files_modified.len() - 5)).weak());
    }
    for path in detonation.dropped.iter().take(5) {
        ui.label(strings.activity_dropped(&path.display().to_string()));
    }
    if detonation.dropped.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.dropped.len() - 5)).weak());
    }

    for path in detonation.registry_changed.iter().take(5) {
        ui.label(strings.activity_registry(path));
    }
    if detonation.registry_changed.len() > 5 {
        ui.label(
            RichText::new(strings.activity_more(detonation.registry_changed.len() - 5)).weak(),
        );
    }

    for entry in detonation.streams.iter().take(5) {
        if let Some((path, name, size)) = stream_parts(entry) {
            ui.label(strings.activity_stream(path, name, size));
        }
    }
    if detonation.streams.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.streams.len() - 5)).weak());
    }

    for entry in detonation.reparse.iter().take(5) {
        if let Some((path, target)) = entry.split_once('|') {
            ui.label(strings.activity_reparse(path, target));
        }
    }
    if detonation.reparse.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.reparse.len() - 5)).weak());
    }

    for entry in detonation.persistence.iter().take(5) {
        ui.label(strings.activity_persistence(entry));
    }
    if detonation.persistence.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.persistence.len() - 5)).weak());
    }

    for dump in detonation.memory_dumps.iter().take(5) {
        ui.label(strings.activity_memory(dump.name.as_deref().unwrap_or("?"), dump.pid, dump.size));
    }
    if detonation.memory_dumps.len() > 5 {
        ui.label(RichText::new(strings.activity_more(detonation.memory_dumps.len() - 5)).weak());
    }
}

fn unique_dns_queries(events: &[SandboxEtwEvent]) -> Vec<&str> {
    let mut queries = Vec::new();
    for event in events {
        if event.kind == "dns-query" && !queries.contains(&event.detail.as_str()) {
            queries.push(event.detail.as_str());
        }
    }
    queries
}

fn render_dns_queries(ui: &mut egui::Ui, detonation: &Detonation, strings: &Strings) {
    let dns_queries = unique_dns_queries(&detonation.etw_events);
    if dns_queries.is_empty() {
        return;
    }

    section_header(ui, strings.dns_queries(dns_queries.len()));
    ui.label(RichText::new(strings.dns_queries_note()).weak().italics());
    for detail in dns_queries.iter().take(20) {
        ui.label(
            RichText::new(format!("  {}", shorten(detail, 160)))
                .monospace()
                .weak(),
        );
    }
    if dns_queries.len() > 20 {
        ui.label(RichText::new(strings.activity_more(dns_queries.len() - 20)).weak());
    }
}

fn render_detonation(
    ui: &mut egui::Ui,
    detonation: &Detonation,
    view: Option<&DetonationView>,
    strings: &Strings,
) {
    ui.label(format!(
        "{}: {}",
        strings.sample(),
        detonation.sample.display()
    ));
    if !detonation.behaviors.is_empty() {
        render_behaviors(ui, detonation, strings);
    }
    ui.label(format!(
        "{}: {}",
        strings.backend(),
        detonation.backend.as_str()
    ));
    ui.label(strings.executed(
        detonation.executed,
        detonation.timed_out,
        detonation.duration_ms as f64 / 1000.0,
    ));
    ui.label(strings.network(detonation.network_enabled));

    if let Some(error) = &detonation.error {
        ui.colored_label(malicious_color(), error);
    }
    if let Some(extension) = &detonation.unsupported {
        ui.label(strings.not_runnable(extension));
    }

    section_header(ui, strings.run_summary_title());
    render_run_summary(ui, detonation, strings);
    render_dns_queries(ui, detonation, strings);
    render_activity(ui, detonation, strings);

    if !detonation.processes.is_empty() {
        section_header(ui, strings.process_tree(detonation.processes.len()));
        let tree = view.map(|view| view.tree.as_slice()).unwrap_or(&[]);
        for (depth, index) in tree.iter().take(20) {
            let Some(process) = detonation.processes.get(*index) else {
                continue;
            };
            let command = process
                .command
                .as_deref()
                .map(|command| format!("  {}", shorten(command, 70)))
                .unwrap_or_default();
            ui.label(
                RichText::new(format!(
                    "{}{} (pid {}){command}",
                    "    ".repeat(*depth),
                    process.name.as_deref().unwrap_or("?"),
                    process.pid
                ))
                .monospace()
                .weak(),
            );
        }
    }

    if !detonation.connections.is_empty() {
        section_header(ui, strings.connections(detonation.connections.len()));
        for connection in detonation.connections.iter().take(10) {
            ui.label(
                RichText::new(format!(
                    "  {} from pid {} ({})",
                    connection.remote, connection.pid, connection.state
                ))
                .monospace()
                .weak(),
            );
        }
    }

    if !detonation.udp.is_empty() {
        section_header(ui, strings.udp(detonation.udp.len()));
        for endpoint in detonation.udp.iter().take(8) {
            ui.label(
                RichText::new(format!("  {} from pid {}", endpoint.local, endpoint.pid))
                    .monospace()
                    .weak(),
            );
        }
    }

    let timeline = view.map(|view| view.timeline.as_slice()).unwrap_or(&[]);
    if !timeline.is_empty() {
        section_header(ui, strings.timeline(timeline.len()));
        for event in timeline.iter().take(30) {
            let at = timeline_time(event.at_ms, event.kind);
            let pid = event
                .pid
                .map(|pid| format!(" pid {pid}"))
                .unwrap_or_default();
            ui.label(
                RichText::new(format!(
                    "  {at:<9} {}{pid}  {}{}",
                    strings.timeline_kind(event.kind),
                    if event.cache { "[cache] " } else { "" },
                    shorten(&event.detail, 90)
                ))
                .monospace()
                .weak(),
            );
        }
    }

    if !detonation.etw_events.is_empty() {
        section_header(ui, strings.etw(detonation.etw_events.len()));
        for event in detonation.etw_events.iter().take(30) {
            let pid = event
                .pid
                .map(|pid| format!(" pid {pid}"))
                .unwrap_or_default();
            ui.label(
                RichText::new(format!(
                    "  {:+9} ms {:<15}{pid}  {}",
                    event.at_ms,
                    event.kind,
                    shorten(&event.detail, 90)
                ))
                .monospace()
                .weak(),
            );
        }
    }

    if !detonation.dns.is_empty()
        || !detonation.network_dns.is_empty()
        || !detonation.network_sni.is_empty()
    {
        section_header(ui, strings.dns_title());
        if !detonation.dns.is_empty() {
            ui.label(strings.dns_cache(&detonation.dns.join(", ")));
        }
        if !detonation.network_dns.is_empty() {
            ui.label(strings.dns_sink(&detonation.network_dns.join(", ")));
        }
        if !detonation.network_sni.is_empty() {
            ui.label(strings.sni(&detonation.network_sni.join(", ")));
        }
    }

    if !detonation.file_events.is_empty() {
        section_header(ui, strings.file_events(detonation.file_events.len()));
        for file in detonation.file_events.iter().take(8) {
            let at = match file.relative_ms() {
                Some(millis) => format!("+{millis} ms"),
                None => "unknown".to_string(),
            };
            let hash = file
                .sha256
                .as_deref()
                .map(|hash| format!("  {}", shorten(hash, 12)))
                .unwrap_or_default();
            ui.label(
                RichText::new(format!(
                    "  {at:<9} {} {} B{hash}  {}{}",
                    if file.created { "+" } else { "~" },
                    file.size,
                    if file.cache { "[cache] " } else { "" },
                    shorten(&file.path, 80)
                ))
                .monospace()
                .weak(),
            );
        }
    } else if !detonation.files_created.is_empty() {
        section_header(ui, strings.files_created(detonation.files_created.len()));
        for path in detonation.files_created.iter().take(8) {
            ui.label(RichText::new(format!("  + {path}")).monospace().weak());
        }
    }

    if !detonation.registry_changed.is_empty() {
        section_header(
            ui,
            strings.registry_changes(detonation.registry_changed.len()),
        );
        for change in detonation.registry_changed.iter().take(8) {
            ui.label(RichText::new(format!("  {change}")).monospace().weak());
        }
    }

    if !detonation.persistence.is_empty() {
        section_header(ui, strings.persistence(detonation.persistence.len()));
        for entry in detonation.persistence.iter().take(8) {
            ui.label(RichText::new(format!("  {entry}")).monospace().weak());
        }
    }

    if !detonation.dropped.is_empty() {
        section_header(ui, strings.dropped(detonation.dropped.len()));
        if let Some(error) = &detonation.dropped_scan_error {
            ui.colored_label(
                Color32::from_rgb(200, 190, 90),
                format!("{}: {error}", strings.dropped_scan_failed()),
            );
        }
        for path in detonation.dropped.iter().take(10) {
            match detonation.dropped_report(path) {
                Some(scan) => {
                    ui.label(
                        RichText::new(format!(
                            "  {}  {}  {}",
                            scan.verdict.label(),
                            shorten(&scan.hashes.sha256, 16),
                            path.display()
                        ))
                        .monospace()
                        .color(verdict_color(scan.verdict)),
                    );
                    for engine in &scan.engines {
                        for detection in &engine.detections {
                            ui.label(
                                RichText::new(format!(
                                    "      {}: {}",
                                    engine.engine, detection.detail
                                ))
                                .monospace()
                                .weak(),
                            );
                        }
                    }
                }
                None => {
                    let label = match detonation.dropped_error(path) {
                        Some(error) => format!("  (not scanned: {error}) {}", path.display()),
                        None => format!("  (not scanned) {}", path.display()),
                    };
                    ui.label(RichText::new(label).monospace().weak());
                }
            }
        }
    }

    if !detonation.memory_dumps.is_empty() {
        let total: u64 = detonation.memory_dumps.iter().map(|dump| dump.size).sum();
        section_header(
            ui,
            strings.memory_dumps(detonation.memory_dumps.len(), total / (1024 * 1024)),
        );
        for dump in &detonation.memory_dumps {
            let name = dump
                .name
                .clone()
                .unwrap_or_else(|| format!("pid {}", dump.pid));
            match detonation
                .memory_scan
                .as_ref()
                .and_then(|report| report.files.iter().find(|file| file.target == dump.path))
            {
                Some(scan) => {
                    ui.label(
                        RichText::new(format!(
                            "  {}  {}  {} ({} MB)",
                            scan.verdict.label(),
                            shorten(&scan.hashes.sha256, 16),
                            name,
                            dump.size / (1024 * 1024)
                        ))
                        .monospace()
                        .color(verdict_color(scan.verdict)),
                    );
                    for engine in &scan.engines {
                        for detection in &engine.detections {
                            ui.label(
                                RichText::new(format!(
                                    "      {}: {}",
                                    engine.engine, detection.detail
                                ))
                                .monospace()
                                .weak(),
                            );
                        }
                    }
                }
                None => {
                    ui.label(
                        RichText::new(format!(
                            "  (not scanned) {name} ({} MB)",
                            dump.size / (1024 * 1024)
                        ))
                        .monospace()
                        .weak(),
                    );
                }
            }
        }
    }

    caveats_frame(ui, strings.caveats_title(), &detonation.caveats, strings);
}

fn findings(file: &ScanReport) -> String {
    let mut parts = Vec::new();
    for engine in &file.engines {
        for detection in &engine.detections {
            parts.push(format!("{}: {}", engine.engine, detection.detail));
        }
    }

    let joined = parts.join("; ");
    if joined.chars().count() <= 90 {
        joined
    } else {
        let mut shortened: String = joined.chars().take(87).collect();
        shortened.push_str("...");
        shortened
    }
}

fn verdict_color(verdict: Verdict) -> Color32 {
    match verdict {
        Verdict::Malicious => malicious_color(),
        Verdict::Suspicious => Color32::from_rgb(230, 168, 70),
        Verdict::Undetected => Color32::from_rgb(130, 190, 140),
        Verdict::Inconclusive => Color32::from_rgb(200, 190, 90),
        Verdict::Unknown => Color32::from_rgb(150, 150, 150),
    }
}

fn malicious_color() -> Color32 {
    Color32::from_rgb(233, 94, 94)
}

fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Malicious => malicious_color(),
        Severity::Suspicious => Color32::from_rgb(230, 168, 70),
        Severity::Info => Color32::from_rgb(150, 170, 200),
    }
}

fn engine_card(ui: &mut egui::Ui, engine: &EngineReport, strings: &Strings) {
    let visuals = ui.visuals().clone();
    egui::Frame::new()
        .fill(visuals.faint_bg_color)
        .stroke(visuals.widgets.noninteractive.bg_stroke)
        .corner_radius(6)
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(strings.engine_name(&engine.engine))
                        .strong()
                        .size(16.0),
                );
                ui.label(
                    RichText::new(strings.engine_status(&engine.status))
                        .strong()
                        .color(engine_status_color(&engine.status)),
                );
                ui.label(RichText::new(engine_coverage(engine, strings)).weak());
                if engine.duration_ms > 0 {
                    ui.label(RichText::new(format!("{} ms", engine.duration_ms)).weak());
                }
            });
            ui.label(RichText::new(strings.engine_summary(engine)).strong());

            if !engine.facts.is_empty() {
                ui.add_space(4.0);
                if engine.engine == "pe-structure" {
                    pe_facts(ui, engine, strings);
                } else {
                    for fact in &engine.facts {
                        ui.label(
                            RichText::new(strings.engine_fact_label(&fact.name))
                                .strong()
                                .size(13.0),
                        );
                        ui.label(strings.engine_fact_value(&fact.name, &fact.value));
                        ui.add_space(2.0);
                    }
                }
            }

            if !engine.detections.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(strings.engine_findings_title()).strong());
                for detection in &engine.detections {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(strings.severity_label(detection.severity))
                                .strong()
                                .color(severity_color(detection.severity)),
                        );
                        ui.label(&detection.detail);
                    });
                }
            }
        });
    ui.add_space(6.0);
}

/// PE structure is a metadata panel, not a list of findings: the scope reads as
/// one sentence and the short properties sit in a label/value grid. The import
/// DLL list can be long, so it keeps a wrapped line of its own.
fn pe_facts(ui: &mut egui::Ui, engine: &EngineReport, strings: &Strings) {
    let mut scope = None;
    let mut dlls = None;
    let mut rows = Vec::new();
    for fact in &engine.facts {
        match fact.name.as_str() {
            "scope" => scope = Some(fact),
            "import dlls" => dlls = Some(fact),
            _ => rows.push(fact),
        }
    }

    if let Some(fact) = scope {
        ui.label(
            RichText::new(format!(
                "{}: {}",
                strings.engine_fact_label(&fact.name),
                strings.engine_fact_value(&fact.name, &fact.value)
            ))
            .weak(),
        );
        ui.add_space(4.0);
    }

    egui::Grid::new(ui.id().with("pe_structure_facts"))
        .num_columns(2)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            for fact in rows {
                ui.label(
                    RichText::new(strings.engine_fact_label(&fact.name))
                        .strong()
                        .size(12.0),
                );
                ui.label(strings.engine_fact_value(&fact.name, &fact.value));
                ui.end_row();
            }
        });

    if let Some(fact) = dlls {
        ui.add_space(2.0);
        ui.label(
            RichText::new(strings.engine_fact_label(&fact.name))
                .strong()
                .size(12.0),
        );
        ui.add(egui::Label::new(strings.engine_fact_value(&fact.name, &fact.value)).wrap());
    }
}

fn engine_coverage(engine: &EngineReport, strings: &Strings) -> String {
    match &engine.coverage {
        Coverage::Complete => strings.engine_coverage_complete().to_string(),
        Coverage::Partial {
            scanned_bytes,
            reason,
        } => strings
            .engine_coverage_partial(&human_size(*scanned_bytes), &strings.engine_reason(reason)),
        Coverage::None { reason } => strings.engine_coverage_none(&strings.engine_reason(reason)),
    }
}

fn engine_status_color(status: &EngineStatus) -> Color32 {
    match status {
        EngineStatus::Completed => verdict_color(Verdict::Undetected),
        EngineStatus::Skipped { .. } => Color32::from_rgb(150, 150, 150),
        EngineStatus::Unavailable { .. } => Color32::from_rgb(200, 190, 90),
        EngineStatus::Failed { .. } => malicious_color(),
    }
}

fn sample_matches(target: &Path, sample: Option<&Path>) -> bool {
    sample.is_some_and(|sample| sample == target)
}

/// A detonation belongs to the file it ran, so several samples can keep their
/// reports at once. A report whose row is gone is dropped, never shown on
/// another file.
fn store_detonation(files: &mut [FileRow], detonation: Detonation) {
    let view = DetonationView {
        timeline: detonation.timeline(),
        tree: detonation.process_tree_indices(),
    };
    if let Some(row) = files.iter_mut().find(|row| row.path == detonation.sample) {
        row.detonation = Some(detonation);
        row.detonation_view = Some(view);
        row.campaign = None;
    }
}

fn store_campaign(files: &mut [FileRow], campaign: Campaign) {
    if let Some(row) = files.iter_mut().find(|row| row.path == campaign.sample) {
        row.campaign = Some(campaign);
        row.detonation = None;
        row.detonation_view = None;
    }
}

/// One file's entry in a combined export: its scan plus, when that sample was
/// detonated, its detonation or campaign. A campaign carries every run, so it
/// wins when both exist.
fn combined_entry(
    scan: serde_json::Value,
    detonation: Option<serde_json::Value>,
    campaign: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut combined = serde_json::Map::new();
    combined.insert("scan".to_string(), scan);
    if let Some(campaign) = campaign {
        combined.insert("campaign".to_string(), campaign);
    } else if let Some(detonation) = detonation {
        combined.insert("detonation".to_string(), detonation);
    }
    serde_json::Value::Object(combined)
}

fn open_json(name: &str, json: &str) -> std::io::Result<()> {
    let dir = std::env::temp_dir().join("VirusCheckDesktop");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(name);
    std::fs::write(&path, json)?;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut std::ffi::c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> *mut std::ffi::c_void;
    }

    use std::os::windows::ffi::OsStrExt;
    let operation: Vec<u16> = "open\0".encode_utf16().collect();
    let file: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if result as isize > 32 {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "could not open the JSON file (ShellExecuteW returned {})",
            result as isize
        )))
    }
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;

    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {} ({bytes} bytes)", UNITS[unit])
    }
}

const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

unsafe extern "system" {
    fn EnumWindows(
        callback: unsafe extern "system" fn(*mut std::ffi::c_void, isize) -> i32,
        lparam: isize,
    ) -> i32;
    fn GetWindowTextW(window: *mut std::ffi::c_void, text: *mut u16, max: i32) -> i32;
    fn IsWindowVisible(window: *mut std::ffi::c_void) -> i32;
    fn GetWindowThreadProcessId(window: *mut std::ffi::c_void, pid: *mut u32) -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
    fn TerminateProcess(process: *mut std::ffi::c_void, exit_code: u32) -> i32;
    fn QueryFullProcessImageNameW(
        process: *mut std::ffi::c_void,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn CloseHandle(object: *mut std::ffi::c_void) -> i32;
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn GetUserNameW(buffer: *mut u16, size: *mut u32) -> i32;
}

/// Resolve `powershell.exe` through the OS system directory. `SystemRoot` is a
/// user-overridable environment value; the API path cannot be redirected.
fn system_powershell() -> Option<PathBuf> {
    let mut buffer = [0u16; 260];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 || length as usize >= buffer.len() {
        return None;
    }
    let system = String::from_utf16_lossy(&buffer[..length as usize]);
    Some(PathBuf::from(system).join(r"WindowsPowerShell\v1.0\powershell.exe"))
}

/// Sandboxie's own UI can already be open before this app configures it. Close
/// its first-run compatibility and recovery dialogs while the app runs. Returns
/// true when a matching dialog exists but could not be reached: that happens
/// when the Sandboxie UI runs at a higher integrity level, and the caller then
/// asks for elevation once.
fn close_sandboxie_notices() -> bool {
    let mut blocked = false;
    unsafe {
        EnumWindows(close_notice_window, &mut blocked as *mut bool as isize);
    }
    blocked
}

unsafe extern "system" fn close_notice_window(window: *mut std::ffi::c_void, lparam: isize) -> i32 {
    let blocked = unsafe { &mut *(lparam as *mut bool) };
    if unsafe { IsWindowVisible(window) } == 0 {
        return 1;
    }
    let mut text = [0u16; 256];
    let length = unsafe { GetWindowTextW(window, text.as_mut_ptr(), text.len() as i32) };
    if length <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&text[..length as usize]).to_ascii_lowercase();
    if !is_sandboxie_notice(&title) {
        return 1;
    }
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(window, &mut pid) };
    if terminate_sandboxie_process(pid).is_none() {
        *blocked = true;
    }
    1
}

fn is_sandboxie_notice(title: &str) -> bool {
    const NOTICES: [&str; 5] = [
        "compatibility",
        "compatibilidad",
        "recovery",
        "recuperación",
        "recuperacion",
    ];
    NOTICES.iter().any(|notice| title.contains(notice))
}

fn is_sandboxie_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    path.ends_with("sandman.exe") || path.ends_with("sbiectrl.exe")
}

/// `Some(false)` means the window belongs to another process; `None` means the
/// process could not be opened or terminated, so the caller may try elevation.
fn terminate_sandboxie_process(pid: u32) -> Option<bool> {
    let mut buffer = [0u16; 1024];
    let mut size = buffer.len() as u32;
    unsafe {
        let process = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            0,
            pid,
        );
        if process.is_null() {
            return None;
        }
        let ok = QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size);
        if ok == 0 {
            CloseHandle(process);
            return Some(false);
        }
        let path = String::from_utf16_lossy(&buffer[..size as usize]);
        if !is_sandboxie_path(&path) {
            CloseHandle(process);
            return Some(false);
        }
        let terminated = TerminateProcess(process, 1) != 0;
        CloseHandle(process);
        if terminated { Some(true) } else { None }
    }
}

fn is_windows_sandbox_user() -> bool {
    let mut buffer = [0u16; 257];
    let mut length = buffer.len() as u32;
    let ok = unsafe { GetUserNameW(buffer.as_mut_ptr(), &mut length) };
    if ok == 0 || length == 0 {
        return false;
    }
    let name = String::from_utf16_lossy(&buffer[..length.saturating_sub(1) as usize]);
    name.eq_ignore_ascii_case("WDAGUtilityAccount")
}

#[cfg(test)]
mod notice_tests {
    use std::path::PathBuf;

    use super::{
        FileRow, RowStatus, append_planned, capitalize_first, combined_entry, dedupe_paths,
        is_sandboxie_notice, is_sandboxie_path, sample_matches, store_detonation, stream_parts,
        system_powershell, unique_dns_queries,
    };
    use vcd_core::{Detonation, SandboxEtwEvent};

    #[test]
    fn caveat_bullets_start_with_a_capital() {
        assert_eq!(
            capitalize_first("los archivos se encuentran"),
            "Los archivos se encuentran"
        );
        assert_eq!(capitalize_first("éxito"), "Éxito");
        assert_eq!(capitalize_first("3 de 4 ejecuciones"), "3 de 4 ejecuciones");
        assert_eq!(capitalize_first(""), "");
    }

    #[test]
    fn a_detonation_lands_on_its_own_row() {
        let a = PathBuf::from(r"C:\samples\a.exe");
        let b = PathBuf::from(r"C:\samples\b.exe");
        let row = |path: PathBuf| FileRow {
            path,
            status: RowStatus::Done,
            report: None,
            detonation: None,
            detonation_view: None,
            campaign: None,
            error: None,
            container: false,
        };
        let mut files = vec![row(a), row(b.clone())];
        let detonation: Detonation = serde_json::from_value(serde_json::json!({
            "sample": b,
            "workspace": r"C:\ws",
            "backend": "windows_sandbox",
            "network_enabled": false,
            "executed": true,
            "unsupported": null,
            "error": null,
            "timed_out": false,
            "duration_ms": 10,
            "processes": [],
            "connections": [],
            "dns": [],
            "files_created": [],
            "files_modified": [],
            "registry_changed": [],
            "dropped": [],
            "caveats": []
        }))
        .expect("a minimal detonation");

        store_detonation(&mut files, detonation);

        assert!(files[0].detonation.is_none());
        assert!(files[1].detonation.is_some());
    }

    #[test]
    fn a_batch_entry_carries_its_own_detonation() {
        let scan = serde_json::json!({ "target": "a.exe" });

        let without = combined_entry(scan.clone(), None, None);
        assert!(without.get("scan").is_some());
        assert!(without.get("detonation").is_none());
        assert!(without.get("campaign").is_none());

        let with_detonation = combined_entry(
            scan.clone(),
            Some(serde_json::json!({ "sample": "a.exe" })),
            None,
        );
        assert!(with_detonation.get("detonation").is_some());
        assert!(with_detonation.get("campaign").is_none());

        let with_both = combined_entry(
            scan,
            Some(serde_json::json!({ "sample": "a.exe" })),
            Some(serde_json::json!({ "sample": "a.exe" })),
        );
        assert!(with_both.get("campaign").is_some());
        assert!(with_both.get("detonation").is_none());
    }

    #[test]
    fn a_report_from_another_sample_is_not_used() {
        let selected = PathBuf::from(r"C:\samples\a.exe");
        let foreign = PathBuf::from(r"C:\samples\b.exe");
        assert!(!sample_matches(&selected, Some(&foreign)));
        assert!(sample_matches(&selected, Some(&selected)));
        assert!(!sample_matches(&selected, None));
    }

    #[test]
    fn dns_queries_are_unique_and_exclude_other_events() {
        let mut events: Vec<SandboxEtwEvent> = (0..21_i64)
            .map(|index| SandboxEtwEvent {
                at_ms: index,
                kind: "dns-query".to_string(),
                pid: Some(5),
                detail: format!("name{index}.example -> 1.2.3.{index}"),
            })
            .collect();
        events.push(SandboxEtwEvent {
            at_ms: 21,
            kind: "dns-query".to_string(),
            pid: Some(5),
            detail: "name0.example -> 1.2.3.0".to_string(),
        });
        events.push(SandboxEtwEvent {
            at_ms: 22,
            kind: "file-create".to_string(),
            pid: Some(5),
            detail: "x".to_string(),
        });

        let unique = unique_dns_queries(&events);

        assert_eq!(unique.len(), 21);
        assert!(unique.iter().all(|detail| *detail != "x"));
        assert_eq!(unique[0], "name0.example -> 1.2.3.0");
    }

    #[test]
    fn planned_rows_append_and_keep_the_batch_order() {
        let old = PathBuf::from(r"C:\samples\old.exe");
        let new = PathBuf::from(r"C:\samples\new.exe");
        let mut files = vec![FileRow {
            path: old.clone(),
            status: RowStatus::Done,
            report: None,
            detonation: None,
            detonation_view: None,
            campaign: None,
            error: None,
            container: false,
        }];

        let indexes = append_planned(&mut files, &[new.clone(), old.clone()]);

        assert_eq!(indexes, vec![1, 0]);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].status, RowStatus::Pending);
        assert_eq!(files[1].status, RowStatus::Pending);
        assert_eq!(
            dedupe_paths(vec![old.clone(), new.clone(), old]),
            vec![PathBuf::from(r"C:\samples\old.exe"), new]
        );
    }

    #[test]
    fn stream_entries_keep_pipe_characters_in_the_name() {
        assert_eq!(
            stream_parts(r"C:\file.txt|name|with|pipes|12"),
            Some((r"C:\file.txt", "name|with|pipes", "12"))
        );
        assert_eq!(stream_parts("no-separator"), None);
    }

    #[test]
    fn sandboxie_ui_paths_are_recognized() {
        assert!(is_sandboxie_path(
            r"C:\Program Files\Sandboxie-Plus\SandMan.exe"
        ));
        assert!(is_sandboxie_path(
            r"C:\Program Files\Sandboxie-Plus\SbieCtrl.exe"
        ));
        assert!(!is_sandboxie_path(r"C:\Windows\System32\notepad.exe"));
    }

    #[test]
    fn the_elevated_interpreter_is_resolved_through_the_system_directory() {
        let path = system_powershell().expect("system directory");
        assert!(path.is_absolute(), "{}", path.display());
        assert!(
            path.ends_with(r"WindowsPowerShell\v1.0\powershell.exe"),
            "{}",
            path.display()
        );
    }

    #[test]
    fn compat_and_recovery_titles_are_recognized() {
        assert!(is_sandboxie_notice("software compatibility"));
        assert!(is_sandboxie_notice("compatibilidad de software"));
        assert!(is_sandboxie_notice("quick recovery"));
        assert!(is_sandboxie_notice("recuperación rápida"));
        assert!(is_sandboxie_notice("file recovery"));
        assert!(is_sandboxie_notice("recovery"));
        assert!(is_sandboxie_notice("recuperación"));
    }

    #[test]
    fn unrelated_titles_are_ignored() {
        assert!(!is_sandboxie_notice("sandboxie-plus v1.19.1"));
        assert!(!is_sandboxie_notice("sandboxie-plus settings"));
        assert!(!is_sandboxie_notice("virus check desktop"));
    }
}
