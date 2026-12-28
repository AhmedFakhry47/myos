//! What mediation costs.
//!
//! Three measurements, because conflating them would be the easiest way to
//! publish a misleading number:
//!
//! 1. **baseline** — `openat` with no filter at all.
//! 2. **gate, allow-all** — the same call through seccomp `USER_NOTIF` with a
//!    trivial decision. This is the *mechanism* cost: two context switches, a
//!    `process_vm_readv`, and an `ADDFD` injection.
//! 3. **gate, real policy** — the same, with `capsec` actually adjudicating.
//!    The difference from (2) is the *policy* cost.
//!
//! The split matters because the two have completely different futures: policy
//! cost is ours to optimise, mechanism cost is the kernel's and is the price of
//! admission for this design.

#![cfg(target_os = "linux")]

use capsec::{Cap, CapSet, Pattern, SourceLabels, Trust, Verbs};
use host_linux::kernel::LinuxKernel;
use host_linux::supervise::{run_loop, spawn};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const ITERATIONS: usize = 2000;

fn probe_bin() -> PathBuf {
    let mut p = std::env::current_exe().unwrap();
    p.pop();
    if p.ends_with("deps") {
        p.pop();
    }
    p.join("bench-probe")
}

#[derive(Debug, Clone, Copy)]
struct Stats {
    mean_ns: u64,
    p50_ns: u64,
    p90_ns: u64,
    p99_ns: u64,
}

fn parse(line: &str) -> Option<Stats> {
    let f = |key: &str| -> Option<u64> {
        line.split_whitespace()
            .find_map(|kv| kv.strip_prefix(key)?.parse().ok())
    };
    Some(Stats {
        mean_ns: f("mean_ns=")?,
        p50_ns: f("p50_ns=")?,
        p90_ns: f("p90_ns=")?,
        p99_ns: f("p99_ns=")?,
    })
}

fn target() -> PathBuf {
    let p = std::env::temp_dir().join(format!("myos-bench-{}.txt", std::process::id()));
    fs::write(&p, b"x").unwrap();
    p
}

fn cmd(path: &Path) -> Command {
    let mut c = Command::new(probe_bin());
    c.arg(path.to_string_lossy().to_string())
        .arg(ITERATIONS.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn run_ungated(path: &Path) -> Stats {
    let out = cmd(path).output().expect("probe runs");
    let text = String::from_utf8_lossy(&out.stdout);
    parse(&text).unwrap_or_else(|| panic!("ungated probe output not parseable: {text:?}"))
}

fn run_gated<F>(path: &Path, decide: F) -> Stats
where
    F: FnMut(&str, bool) -> Result<(), capsec::Denied>,
{
    let mut sup = spawn(cmd(path)).expect("spawn under gate");
    let events = run_loop(&mut sup, decide).expect("supervisor loop");
    let out = sup.child.wait_with_output().expect("child exits");
    let text = String::from_utf8_lossy(&out.stdout);
    parse(&text).unwrap_or_else(|| {
        panic!(
            "gated probe output not parseable: {text:?} stderr={:?} status={:?}\nlast events: {:#?}",
            String::from_utf8_lossy(&out.stderr),
            out.status,
            events.iter().rev().take(6).collect::<Vec<_>>()
        )
    })
}

#[test]
fn gate_overhead() {
    let path = target();

    let baseline = run_ungated(&path);
    let mechanism = run_gated(&path, |_p, _w| Ok(()));

    // The policy run needs the same grant any real agent needs: its own
    // runtime. Without it the measurement is of a child that dies in the
    // loader, which is how the first version of this test failed.
    let tmp = std::env::temp_dir().to_string_lossy().into_owned();
    let mut bin_dir = probe_bin();
    bin_dir.pop();
    let mut roots: Vec<String> = [
        "/usr/lib",
        "/usr/lib64",
        "/lib",
        "/lib64",
        "/etc",
        "/proc",
        "/sys",
        "/usr/share",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    roots.push(bin_dir.to_string_lossy().into_owned());
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(
            PathBuf::from(home)
                .join(".rustup")
                .to_string_lossy()
                .into_owned(),
        );
    }
    roots.push(tmp.clone());

    let caps: Vec<Cap> = roots
        .iter()
        .map(|r| {
            Cap::new(
                Pattern::dir(r),
                Verbs::READ.union(Verbs::EXEC),
                Trust::Untrusted,
            )
        })
        .collect();
    let labels: Vec<(Pattern, Trust)> = roots
        .iter()
        .map(|r| (Pattern::dir(r), Trust::System))
        .collect();
    let mut kernel = LinuxKernel::new(CapSet::of(caps), SourceLabels::of(labels));
    let policy = run_gated(&path, |p, w| kernel.decide(p, w));

    // Policy evaluation in isolation: no syscall, no context switch.
    let mut table = capsec::Table::new();
    let aid = table.root(CapSet::of([Cap::new(
        Pattern::dir("/tmp"),
        Verbs::READ,
        Trust::Untrusted,
    )]));
    let req = capsec::Request::new(Pattern::file("/tmp/x"), Verbs::READ, Trust::System);
    let t = Instant::now();
    for _ in 0..ITERATIONS {
        let _ = table.check(aid, &req);
    }
    let decision_ns = t.elapsed().as_nanos() as u64 / ITERATIONS as u64;

    let _ = fs::remove_file(&path);

    println!(
        "\nopenat mediation overhead  ({} iterations, {} {})",
        ITERATIONS,
        std::env::consts::ARCH,
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
    );
    println!("{}", "=".repeat(72));
    println!(
        "{:<26} {:>10} {:>10} {:>10} {:>10}",
        "", "mean", "p50", "p90", "p99"
    );
    for (label, s) in [
        ("baseline (no filter)", baseline),
        ("gate, allow-all", mechanism),
        ("gate, capsec policy", policy),
    ] {
        println!(
            "{:<26} {:>9}ns {:>9}ns {:>9}ns {:>9}ns",
            label, s.mean_ns, s.p50_ns, s.p90_ns, s.p99_ns
        );
    }
    println!("{}", "-".repeat(72));
    println!(
        "mechanism cost (round-trip) : {:>9}ns  ({:.1}x baseline)",
        mechanism.mean_ns.saturating_sub(baseline.mean_ns),
        mechanism.mean_ns as f64 / baseline.mean_ns.max(1) as f64
    );
    println!(
        "policy cost (capsec)        : {:>9}ns  in-process: {}ns",
        policy.mean_ns.saturating_sub(mechanism.mean_ns),
        decision_ns
    );
    println!("{}\n", "=".repeat(72));

    // Sanity: the gate must actually cost something, or we are not measuring
    // the gate.
    assert!(
        mechanism.mean_ns > baseline.mean_ns,
        "gated calls should be slower than ungated; measurement is suspect"
    );

    // Regression guard, deliberately generous: this is a correctness canary for
    // something pathological (a busy-wait, a missing warm-up, an accidental
    // O(n) scan per decision), not a performance target.
    assert!(
        policy.mean_ns < 1_000_000,
        "1ms per gated open indicates a pathology, not overhead: {policy:?}"
    );
}
