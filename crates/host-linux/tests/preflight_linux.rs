//! Non-bypass verification against what a process actually holds.
//!
//! # Requires `--test-threads=1`
//!
//! Several tests here open a descriptor *without* `O_CLOEXEC` on purpose, which
//! is the condition being detected. File descriptors are process-global, so
//! under parallel execution a child spawned by one test inherits another test's
//! fixture and the clean-child control legitimately fails. That is the check
//! working, not flaking — but it means these tests must be serialised. CI runs
//! `cargo test -p host-linux -- --test-threads=1`, and the workspace job
//! excludes this crate for the same reason.

#![cfg(target_os = "linux")]

use capsec::{Cap, CapSet, Pattern, Trust, Verbs};
use host_linux::preflight::{inspect_pid, roots_from_caps, Finding};
use std::ffi::CString;
use std::fs;
use std::process::{Child, Command, Stdio};

struct Sleeper(Child);
impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawn a child that just waits, so its /proc state can be inspected.
fn spawn_sleeper(cmd: &mut Command) -> Sleeper {
    Sleeper(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sleep spawns"),
    )
}

fn grant(root: &str) -> CapSet {
    CapSet::of([Cap::new(Pattern::dir(root), Verbs::READ, Trust::Untrusted)])
}

#[test]
fn a_clean_child_is_clear() {
    // Control: preflight must not flag an ordinary process, or every launch
    // would be refused and the check would be worthless.
    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("30").env_clear();
    let child = spawn_sleeper(&mut cmd);

    let report = inspect_pid(child.0.id(), &roots_from_caps(&grant("/tmp"))).unwrap();
    assert!(
        report.is_clear(),
        "a clean child must pass:\n{}",
        report.render()
    );
}

#[test]
fn an_inherited_descriptor_outside_the_grant_is_blocking() {
    // The failure mode the whole check exists for: authority the agent holds
    // before it issues a single request, which no amount of syscall gating
    // reaches. Opened WITHOUT O_CLOEXEC so it survives exec, which is exactly
    // how this happens by accident in real deployments.
    let secret = std::env::temp_dir().join(format!("myos-leak-{}.pem", std::process::id()));
    fs::write(&secret, b"PRIVATE").unwrap();
    let c = CString::new(secret.to_string_lossy().as_bytes()).unwrap();
    let raw = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY) };
    assert!(raw >= 0, "fixture fd opens");

    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("30").env_clear();
    let child = spawn_sleeper(&mut cmd);

    let report = inspect_pid(child.0.id(), &roots_from_caps(&grant("/repo"))).unwrap();
    unsafe { libc::close(raw) };
    let _ = fs::remove_file(&secret);

    assert!(
        report.blocking.iter().any(|f| matches!(
            f,
            Finding::LeakedDescriptor { target, .. } if target.contains("myos-leak")
        )),
        "the inherited descriptor must be found:\n{}",
        report.render()
    );
}

#[test]
fn a_descriptor_inside_the_grant_is_not_a_finding() {
    // The check must distinguish authority the agent was given from authority
    // it merely has. Otherwise it would refuse every legitimate launch.
    let inside = std::env::temp_dir().join(format!("myos-ok-{}.txt", std::process::id()));
    fs::write(&inside, b"fine").unwrap();
    let c = CString::new(inside.to_string_lossy().as_bytes()).unwrap();
    let raw = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY) };

    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("30").env_clear();
    let child = spawn_sleeper(&mut cmd);

    let roots = roots_from_caps(&grant(&std::env::temp_dir().to_string_lossy()));
    let report = inspect_pid(child.0.id(), &roots).unwrap();
    unsafe { libc::close(raw) };
    let _ = fs::remove_file(&inside);

    assert!(
        !report.blocking.iter().any(|f| matches!(
            f,
            Finding::LeakedDescriptor { target, .. } if target.contains("myos-ok")
        )),
        "an in-grant descriptor must not be flagged:\n{}",
        report.render()
    );
}

#[test]
fn credentials_in_the_environment_are_blocking_on_linux() {
    // Advisory on WASM, where a guest cannot read the environment. Blocking
    // here, because a native process can just read it -- so it is ambient
    // authority in the literal sense.
    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("30")
        .env_clear()
        .env("GITHUB_TOKEN", "ghp_not_a_real_token")
        .env("HOME", "/tmp");
    let child = spawn_sleeper(&mut cmd);

    let report = inspect_pid(child.0.id(), &roots_from_caps(&grant("/tmp"))).unwrap();
    assert!(
        report.blocking.iter().any(|f| matches!(
            f,
            Finding::AmbientCredential { var } if var == "GITHUB_TOKEN"
        )),
        "the credential must be found:\n{}",
        report.render()
    );
    // The report must never carry the value.
    let rendered = report.render();
    assert!(
        !rendered.contains("ghp_not_a_real_token"),
        "preflight must not echo secrets: {rendered}"
    );
}

#[test]
fn empty_credentials_are_not_authority() {
    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("30").env_clear().env("AWS_SECRET", "");
    let child = spawn_sleeper(&mut cmd);

    let report = inspect_pid(child.0.id(), &roots_from_caps(&grant("/tmp"))).unwrap();
    assert!(
        !report
            .blocking
            .iter()
            .any(|f| matches!(f, Finding::AmbientCredential { .. })),
        "an empty value grants nothing:\n{}",
        report.render()
    );
}

#[test]
fn a_gated_child_holding_a_leaked_descriptor_never_runs() {
    // The payoff: preflight is wired to the gate's own synchronisation point.
    // The child is suspended in the kernel on its first openat, inspected
    // there, and killed without completing a single syscall.
    use host_linux::supervise::{spawn_and_verify, VerifiedSpawn};

    let secret = std::env::temp_dir().join(format!("myos-gleak-{}.pem", std::process::id()));
    fs::write(&secret, b"PRIVATE").unwrap();
    let c = CString::new(secret.to_string_lossy().as_bytes()).unwrap();
    let raw = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY) };
    assert!(raw >= 0);

    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("30")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // Only /repo is granted, so the inherited /tmp descriptor is unmediated.
    let outcome = spawn_and_verify(cmd, None, &["/repo/".to_string()]).expect("spawn");
    unsafe { libc::close(raw) };
    let _ = fs::remove_file(&secret);

    match outcome {
        VerifiedSpawn::Refused { report } => {
            assert!(
                report.blocking.iter().any(|f| matches!(
                    f,
                    Finding::LeakedDescriptor { target, .. } if target.contains("myos-gleak")
                )),
                "expected the leaked descriptor:\n{}",
                report.render()
            );
        }
        VerifiedSpawn::Clear { .. } => panic!("launch should have been refused"),
    }
}

#[test]
fn a_gated_child_with_a_clean_environment_is_released() {
    // Control for the above: verification must let a legitimate child proceed,
    // and answering the pending notification is what releases it.
    use host_linux::supervise::{run_loop_from, spawn_and_verify, VerifiedSpawn};

    let mut cmd = Command::new("/bin/true");
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let roots = [
        "/usr/".to_string(),
        "/lib/".to_string(),
        "/lib64/".to_string(),
        "/etc/".to_string(),
    ];
    match spawn_and_verify(cmd, None, &roots).expect("spawn") {
        VerifiedSpawn::Clear { mut sup, pending } => {
            // Allow everything: this test is about release, not policy.
            let events = run_loop_from(&mut sup, Some(pending), |_p, _w| Ok(())).expect("loop");
            let status = sup.child.wait().expect("child exits");
            assert!(status.success(), "released child should run to completion");
            assert!(!events.is_empty(), "the gate should have seen its opens");
        }
        VerifiedSpawn::Refused { report } => {
            panic!("a clean child must be released:\n{}", report.render())
        }
    }
}
