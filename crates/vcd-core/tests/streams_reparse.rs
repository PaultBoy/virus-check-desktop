#![cfg(windows)]

use std::process::Command;

/// A retargeted junction at a path that already existed must count as a
/// change, not as an unchanged `reparse` value. Some CI runners cannot create
/// junctions; the harness reports a skip there and the local/live runs cover
/// the check.
#[test]
fn a_retargeted_reparse_point_is_a_change() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/streams_reparse.ps1");
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        .output()
        .expect("run the walker harness");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("changed=True") || text.contains("skip=junction-unsupported"),
        "{text}"
    );
}
