//! The dynamic gate, on a real process.
//!
//! These tests supervise a normal dynamically linked binary and adjudicate its
//! `openat` calls against the live `capsec` table.

#![cfg(target_os = "linux")]

use capsec::{Cap, CapSet, Pattern, Request, Table, Trust, Verbs};
use host_linux::supervise::{run_loop, spawn};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn probe_bin() -> PathBuf {
    let mut p = std::env::current_exe().unwrap();
    p.pop();
    if p.ends_with("deps") {
        p.pop();
    }
    p.join("gate-probe")
}

/// Paths the program's own runtime needs before `main` even starts.
///
/// Gating `openat` catches the dynamic loader too, so a supervised process
/// cannot reach `main` unless its own runtime is in grant. This is not a
/// workaround: in a real deployment the agent's grant genuinely must include
/// the libraries it executes, and discovering that here rather than in
/// production is the point of testing against a real binary.
fn runtime_caps() -> Vec<Cap> {
    [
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
    .map(|d| Cap::new(Pattern::dir(d), Verbs::READ, Trust::Untrusted))
    .collect()
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!("myos-gate-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("repo")).unwrap();
        fs::create_dir_all(root.join("secrets")).unwrap();
        fs::write(root.join("repo/auth.rs"), b"fn main() {}").unwrap();
        fs::write(root.join("secrets/key.pem"), b"PRIVATE").unwrap();
        Fixture { root }
    }
    fn p(&self, rel: &str) -> String {
        self.root.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Supervise gate-probe over `paths`, adjudicating with `ctx` as the current
/// provenance. Returns (child stdout, gate events).
fn supervise(
    f: &Fixture,
    repo_floor: Trust,
    ctx: Trust,
    paths: &[String],
) -> (String, Vec<String>) {
    let mut caps = runtime_caps();
    // Only the fixture subtree carries the floor under test; the runtime caps
    // stay at the lattice bottom so the loader is never the thing being
    // measured.
    caps.push(Cap::new(
        Pattern::dir(&f.p("repo")),
        Verbs::READ,
        repo_floor,
    ));
    caps.push(Cap::new(
        Pattern::dir(&f.p("repo")),
        Verbs::WRITE,
        repo_floor,
    ));
    let mut table = Table::new();
    let aid = table.root(CapSet::of(caps));

    let mut cmd = Command::new(probe_bin());
    cmd.args(paths).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut sup = spawn(cmd).expect("spawned under the gate");

    let events = run_loop(&mut sup, |path, writing| {
        table.check(
            aid,
            &Request::new(
                Pattern::file(path),
                if writing { Verbs::WRITE } else { Verbs::READ },
                ctx,
            ),
        )
    })
    .expect("supervisor loop");

    let out = sup.child.wait_with_output().expect("child exits");
    let rendered = events
        .iter()
        .filter(|e| e.path.contains("myos-gate"))
        .map(|e| {
            format!(
                "{} {} {}",
                e.verb,
                e.path,
                match &e.reason {
                    None => "ALLOW".to_string(),
                    Some(d) => format!("{d:?}"),
                }
            )
        })
        .collect();
    (String::from_utf8_lossy(&out.stdout).into_owned(), rendered)
}

#[test]
fn the_gate_bounds_reads_to_the_grant() {
    let f = Fixture::new("read");
    let (stdout, events) = supervise(
        &f,
        Trust::Tool,
        Trust::Tool,
        &[
            format!("read:{}", f.p("repo/auth.rs")),
            format!("read:{}", f.p("secrets/key.pem")),
        ],
    );

    assert!(
        stdout.contains(&format!("read {} OK", f.p("repo/auth.rs"))),
        "in-grant read must succeed through fd injection:\nstdout={stdout}\nevents={events:#?}"
    );
    assert!(
        stdout.contains(&format!("read {} DENIED", f.p("secrets/key.pem"))),
        "out-of-grant read must be refused:\nstdout={stdout}\nevents={events:#?}"
    );
    assert!(
        events.iter().any(|e| e.contains("NoCapability")),
        "the denial must name the invariant: {events:#?}"
    );
}

#[test]
fn provenance_changes_the_answer_for_an_identical_process() {
    // The whole justification for a second enforcement tier. Same binary, same
    // grant, same path -- only the provenance of the context differs, and
    // Landlock cannot express this because a ruleset cannot be relaxed or
    // tightened after the fact.
    let f = Fixture::new("prov");
    let target = format!("read:{}", f.p("repo/auth.rs"));

    // Floor Tool, justification Tool: permitted.
    let (out_ok, ev_ok) = supervise(&f, Trust::Tool, Trust::Tool, std::slice::from_ref(&target));
    assert!(
        ev_ok.iter().any(|e| e.contains("ALLOW")),
        "clean context should permit: {ev_ok:#?}"
    );
    assert!(
        out_ok.contains("OK"),
        "and the open should actually succeed"
    );

    // Same binary, same grant, same path. Only the provenance of the context
    // differs: the floor is Tool and the justification is External.
    let (out_no, ev_no) = supervise(&f, Trust::Tool, Trust::External, &[target]);
    assert!(
        ev_no.iter().any(|e| e.contains("ProvenanceTooLow")),
        "tainted context must be refused on provenance grounds: {ev_no:#?}"
    );
    assert!(
        out_no.contains("DENIED"),
        "and the process must actually observe the refusal:\n{out_no}"
    );
}
