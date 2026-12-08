#![cfg(windows)]

use std::process::Command;

/// The block must not go up when the DNS sink never bound: the report would
/// claim sink evidence that does not exist and the resolver would point at a
/// dead loopback server.
#[test]
fn a_sink_that_never_bound_does_not_report_a_jailed_dns_run() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/net_jail_sink_failure.ps1"
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        .output()
        .expect("run the jail harness");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("jailed=False"), "{text}");
    assert!(
        text.contains("network jail: the DNS sink did not start"),
        "{text}"
    );
}

/// The real readiness timeout, not a stub: the function must kill a sink that
/// never logs `sink-bind`, return null and record the collection error.
#[test]
fn the_sink_timeout_returns_null_and_kills_the_process() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/net_jail_sink_timeout.ps1"
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        .output()
        .expect("run the sink timeout harness");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("result=True"), "{text}");
    assert!(
        text.contains("network jail: the DNS sink did not start"),
        "{text}"
    );
}
