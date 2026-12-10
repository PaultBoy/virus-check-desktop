//! Background scan thread.
//!
//! One thread owns the [`Scanner`] for the whole session, so the managed ClamAV
//! daemon stays warm between scans. Engines are built lazily on the first scan:
//! starting the daemon can take seconds and the window should appear instantly.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use vcd_core::{
    Backend, Campaign, DetonateOptions, Detonation, InstallStep, ScanControl, ScanProgress,
    ScanReport, ScanScope, Scanner, configure_sandboxie_ui, detonate_campaign,
    install_portable_clamav_with, install_sandboxie,
};

pub enum Command {
    ScanFiles(Vec<PathBuf>),
    ScanFolder(PathBuf),
    Detonate(PathBuf, DetonateOptions, Backend),
    DetonateCampaign(PathBuf, DetonateOptions, Backend, u32),
    InstallClamav,
    InstallSandboxie,
}

pub enum Event {
    /// Engines are being prepared (ClamAV database, YARA rules).
    Starting,
    Planned {
        paths: Vec<PathBuf>,
    },
    Started {
        total: usize,
    },
    File(Box<ScanReport>),
    Error {
        path: PathBuf,
        error: String,
    },
    Finished,
    Failed(String),
    Detonation(Box<Detonation>),
    DetonationFailed(String),
    Campaign(Box<Campaign>),
    CampaignFailed(String),
    SandboxieInstalled,
    SandboxieInstallFailed(String),
    ClamavProgress(InstallStep),
    ClamavInstalled(PathBuf),
    ClamavFailed(String),
}

pub struct Worker {
    commands: Sender<Command>,
    events: Receiver<Event>,
    cancel: Arc<AtomicBool>,
}

impl Worker {
    pub fn spawn() -> Self {
        let (command_tx, command_rx) = channel::<Command>();
        let (event_tx, event_rx) = channel::<Event>();
        let cancel = Arc::new(AtomicBool::new(false));

        let cancel_flag = Arc::clone(&cancel);
        thread::spawn(move || run(command_rx, event_tx, cancel_flag));

        Self {
            commands: command_tx,
            events: event_rx,
            cancel,
        }
    }

    pub fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }

    /// Set from the UI thread. Queueing a command would only be read after the
    /// scan it is meant to interrupt has already finished.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn try_recv(&self) -> Option<Event> {
        self.events.try_recv().ok()
    }
}

fn run(commands: Receiver<Command>, events: Sender<Event>, cancel: Arc<AtomicBool>) {
    let mut cached: Option<(ScanScope, Scanner)> = None;

    while let Ok(command) = commands.recv() {
        match command {
            Command::InstallClamav => {
                let mut progress = |step: InstallStep| {
                    let _ = events.send(Event::ClamavProgress(step));
                };
                match install_portable_clamav_with(&mut progress) {
                    Ok(root) => {
                        // The cached scanner was built without ClamAV; rebuild it
                        // on the next scan so the new engine is picked up.
                        cached = None;
                        let _ = events.send(Event::ClamavInstalled(root));
                    }
                    Err(error) => {
                        let _ = events.send(Event::ClamavFailed(error));
                    }
                }
            }
            Command::Detonate(path, options, backend) => {
                match vcd_core::detonate_with(&path, &options, backend) {
                    Ok(report) => {
                        let _ = events.send(Event::Detonation(Box::new(report)));
                    }
                    Err(error) => {
                        let _ = events.send(Event::DetonationFailed(error.to_string()));
                    }
                }
            }
            Command::DetonateCampaign(path, options, backend, runs) => {
                match detonate_campaign(&path, &options, backend, runs) {
                    Ok(campaign) => {
                        let _ = events.send(Event::Campaign(Box::new(campaign)));
                    }
                    Err(error) => {
                        let _ = events.send(Event::CampaignFailed(error.to_string()));
                    }
                }
            }
            Command::InstallSandboxie => match install_sandboxie() {
                Ok(()) => {
                    let _ = configure_sandboxie_ui();
                    let _ = events.send(Event::SandboxieInstalled);
                }
                Err(error) => {
                    let _ = events.send(Event::SandboxieInstallFailed(error));
                }
            },
            Command::ScanFiles(paths) => {
                cancel.store(false, Ordering::SeqCst);
                let _ = events.send(Event::Starting);
                if paths.is_empty() {
                    let _ = events.send(Event::Finished);
                    continue;
                }
                let scope = if paths.len() > 1 {
                    ScanScope::Tree
                } else {
                    ScanScope::SingleFile
                };
                let scanner = scanner_for(&mut cached, scope);
                let root = paths
                    .first()
                    .and_then(|path| path.parent())
                    .unwrap_or_else(|| Path::new(""));
                let _ = scanner.scan_paths_with(root, &paths, &mut |progress| {
                    match progress {
                        ScanProgress::Planned { paths, total } => {
                            let _ = events.send(Event::Planned {
                                paths: paths.to_vec(),
                            });
                            let _ = events.send(Event::Started { total });
                        }
                        ScanProgress::File { report, .. } => {
                            let _ = events.send(Event::File(Box::new(report.clone())));
                        }
                        ScanProgress::Failed { path, error, .. } => {
                            let _ = events.send(Event::Error {
                                path: path.to_path_buf(),
                                error: error.to_string(),
                            });
                        }
                    }

                    if cancel.load(Ordering::SeqCst) {
                        ScanControl::Stop
                    } else {
                        ScanControl::Continue
                    }
                });
                let _ = events.send(Event::Finished);
            }
            Command::ScanFolder(path) => {
                cancel.store(false, Ordering::SeqCst);
                let _ = events.send(Event::Starting);
                let scanner = scanner_for(&mut cached, ScanScope::Tree);

                let result = scanner.scan_directory_with(&path, &mut |progress| {
                    match progress {
                        ScanProgress::Planned { total, paths } => {
                            let _ = events.send(Event::Planned {
                                paths: paths.to_vec(),
                            });
                            let _ = events.send(Event::Started { total });
                        }
                        ScanProgress::File { report, .. } => {
                            let _ = events.send(Event::File(Box::new(report.clone())));
                        }
                        ScanProgress::Failed { path, error, .. } => {
                            let _ = events.send(Event::Error {
                                path: path.to_path_buf(),
                                error: error.to_string(),
                            });
                        }
                    }

                    if cancel.load(Ordering::SeqCst) {
                        ScanControl::Stop
                    } else {
                        ScanControl::Continue
                    }
                });

                match result {
                    Ok(_) => {
                        let _ = events.send(Event::Finished);
                    }
                    Err(error) => {
                        let _ = events.send(Event::Failed(error.to_string()));
                    }
                }
            }
        }
    }
}

/// One scanner per scope: switching scope drops the old one, which is what
/// stops a ClamAV daemon that the new scan does not need.
fn scanner_for(cached: &mut Option<(ScanScope, Scanner)>, scope: ScanScope) -> &Scanner {
    if cached.as_ref().is_none_or(|(current, _)| *current != scope) {
        *cached = None;
        *cached = Some((scope, Scanner::with_local_engines(scope)));
    }

    &cached.as_ref().expect("scanner just inserted").1
}
