#![cfg(windows)]

use std::process::Command;

/// The listener must parse the ClientHello and log the SNI name, and a dead
/// connection without bytes must not take it down.
#[test]
fn the_sni_listener_records_the_client_hello_name() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/net_sni.ps1");
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        .output()
        .expect("run the SNI harness");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("sni=True"), "{text}");
}
