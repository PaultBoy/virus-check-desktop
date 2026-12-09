#![cfg(windows)]

use std::process::Command;

/// The guest parser must read CodeIntegrity's FileNameBuffer, keep only .sys
/// images as driver events, and carry the PnP end-load status.
#[test]
fn the_etw_parser_reads_driver_events_and_ignores_user_mode_images() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/etw_driver_parse.ps1");
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        .output()
        .expect("run the ETW parser harness");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("failures=0"), "{text}");
}
