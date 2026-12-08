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

/// Malformed records and a bad charset must be dropped without killing the
/// listener; a valid ClientHello after them must still be logged.
#[test]
fn the_sni_listener_survives_malformed_records() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/net_sni_robust.ps1");
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        .output()
        .expect("run the SNI robustness harness");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("a.RESULT=PASS"), "{text}");
}

/// A bind failure must return null with the collection error, and the same
/// function must still start on a free port.
#[test]
fn a_failed_sni_bind_returns_null_and_recovers() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/net_sni_bind.ps1");
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        .output()
        .expect("run the SNI bind harness");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("fail.returnedNull=True"), "{text}");
    assert!(text.contains("ok.returnedProcess=True"), "{text}");
}
