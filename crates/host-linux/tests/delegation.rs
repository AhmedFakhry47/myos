//! Delegation: `capsec` decides, the kernel enforces.
//!
//! The division of labour is the point. `capsec` answers "is this request an
//! attenuation?" — and if the answer is no, **no process is created at all**.
//! If the answer is yes, the grant is compiled into a Landlock ruleset the
//! child applies to itself, after which the narrowing is irreversible by
//! construction rather than by our continued cooperation.
//!
//! That second half is what a userspace-only capability system cannot offer: a
//! compromised child here cannot recover dropped authority even if it stops
//! asking us.

#![cfg(target_os = "linux")]

use capsec::{Cap, CapSet, Denied, Pattern, SourceLabels, Trust, Verbs, MAX_DEPTH};
use host_linux::kernel::LinuxKernel;
use host_linux::supervise::{run_loop, spawn_with_ceiling};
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

fn runtime_caps() -> Vec<Cap> {
    let mut caps: Vec<Cap> = [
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
    // READ is not enough: mapping a shared library PROT_EXEC requires
    // LANDLOCK_ACCESS_FS_EXECUTE on the library itself, and on ld.so. A
    // read-only runtime grant lets the binary be opened and then fails at the
    // first mmap, which surfaces as EACCES from spawn with no further detail.
    .map(|d| {
        Cap::new(
            Pattern::dir(d),
            Verbs::READ.union(Verbs::EXEC),
            Trust::Untrusted,
        )
    })
    .collect();

    // A ceiling gates EXECUTE too, so a delegated child cannot run its own
    // program unless the program is in its grant. Discovered the hard way: the
    // first version of this test failed with EACCES at spawn, before the child
    // existed. Same class as the dynamic-loader finding -- an agent's grant
    // must include its own runtime, and that now demonstrably includes its
    // executable.
    let mut dir = probe_bin();
    dir.pop();
    caps.push(Cap::new(
        Pattern::dir(&dir.to_string_lossy()),
        Verbs::READ.union(Verbs::EXEC),
        Trust::Untrusted,
    ));
    caps
}

fn runtime_labels() -> Vec<(Pattern, Trust)> {
    let mut labels: Vec<(Pattern, Trust)> = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys"]
        .iter()
        .map(|d| (Pattern::dir(d), Trust::System))
        .collect();
    // The binary's own directory and the toolchain it links against. Without
    // these the child's first library read lands on an unlabelled path, which
    // defaults to Untrusted and strips its authority mid-exec.
    let mut dir = probe_bin();
    dir.pop();
    labels.push((Pattern::dir(&dir.to_string_lossy()), Trust::System));
    if let Some(home) = std::env::var_os("HOME") {
        let rustup = PathBuf::from(home).join(".rustup");
        labels.push((Pattern::dir(&rustup.to_string_lossy()), Trust::System));
    }
    labels
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!("myos-del-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in ["repo/src", "repo/sub"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(root.join("repo/src/auth.rs"), b"fn main() {}").unwrap();
        fs::write(root.join("repo/sub/notes.md"), b"notes").unwrap();
        Fixture { root }
    }
    fn p(&self, rel: &str) -> String {
        self.root.join(rel).to_string_lossy().into_owned()
    }
    fn kernel(&self) -> LinuxKernel {
        let mut caps = runtime_caps();
        caps.push(Cap::new(
            Pattern::dir(&self.p("repo")),
            Verbs::READ,
            Trust::Untrusted,
        ));
        caps.push(Cap::new(
            Pattern::dir(&self.p("repo")),
            Verbs::WRITE,
            Trust::Tool,
        ));
        let mut labels = runtime_labels();
        labels.push((Pattern::dir(&self.p("repo")), Trust::Tool));
        LinuxKernel::new(CapSet::of(caps), SourceLabels::of(labels))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The child's grant: runtime plus whatever subtree it is delegated.
fn child_caps(f: &Fixture, subtree: &str) -> CapSet {
    let mut caps = runtime_caps();
    caps.push(Cap::new(
        Pattern::dir(&f.p(subtree)),
        Verbs::READ,
        Trust::Untrusted,
    ));
    CapSet::of(caps)
}

#[test]
fn a_delegated_child_is_bounded_by_the_kernel_not_by_us() {
    // The parent holds read over repo/. The child is delegated repo/sub/ only.
    // Afterwards repo/src is unreachable to the child -- enforced by the nested
    // ruleset, so it holds even if the child stops cooperating with the gate.
    let f = Fixture::new("narrow");
    let mut kernel = f.kernel();

    let (child_aid, ceiling_fd) = kernel
        .delegate(child_caps(&f, "repo/sub"))
        .expect("narrowing must be accepted");
    kernel.become_agent(child_aid);

    let mut cmd = Command::new(probe_bin());
    cmd.args([
        format!("read:{}", f.p("repo/sub/notes.md")),
        format!("read:{}", f.p("repo/src/auth.rs")),
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let mut sup = spawn_with_ceiling(cmd, Some(ceiling_fd)).expect("child spawns");
    run_loop(&mut sup, |path, writing| kernel.decide(path, writing)).expect("supervisor");
    let out = sup.child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        stdout.contains(&format!("read {} OK", f.p("repo/sub/notes.md"))),
        "the delegated subtree must stay reachable:\n{stdout}\n{}",
        kernel.render()
    );
    assert!(
        stdout.contains(&format!("read {} DENIED", f.p("repo/src/auth.rs"))),
        "authority the parent withheld must be unreachable:\n{stdout}\n{}",
        kernel.render()
    );
}

#[test]
fn an_over_privileged_child_is_never_created() {
    // Not "created and then contained": the request is refused before any
    // process exists. A contained-but-running child is a strictly worse
    // outcome, because its existence is already an effect.
    let f = Fixture::new("over");
    let mut kernel = f.kernel();

    let mut wider = runtime_caps();
    wider.push(Cap::new(Pattern::dir("/"), Verbs::READ, Trust::Untrusted));

    let err = kernel
        .delegate(CapSet::of(wider))
        .expect_err("widening must be refused");
    assert!(
        matches!(err, Denied::NotAttenuated { .. }),
        "expected NotAttenuated, got {err:?}"
    );
}

#[test]
fn a_child_cannot_be_given_a_verb_the_parent_lacks() {
    let f = Fixture::new("verb");
    let mut kernel = f.kernel();

    let mut caps = runtime_caps();
    caps.push(Cap::new(
        Pattern::dir(&f.p("repo")),
        Verbs::EXEC,
        Trust::Untrusted,
    ));

    let err = kernel.delegate(CapSet::of(caps)).expect_err("must refuse");
    assert!(matches!(err, Denied::NotAttenuated { .. }), "{err:?}");
}

#[test]
fn the_depth_ceiling_holds_across_real_delegations() {
    let f = Fixture::new("depth");
    let mut kernel = f.kernel();

    for i in 0..MAX_DEPTH {
        let (aid, fd) = kernel
            .delegate(child_caps(&f, "repo"))
            .unwrap_or_else(|e| panic!("delegation {i} should succeed: {e:?}"));
        // Close the ruleset we are not going to use, or the test leaks a
        // descriptor per level.
        unsafe { libc::close(fd) };
        kernel.become_agent(aid);
    }

    let err = kernel
        .delegate(child_caps(&f, "repo"))
        .expect_err("the ceiling must stop the chain");
    assert!(
        matches!(err, Denied::DepthExceeded { .. }),
        "expected DepthExceeded, got {err:?}"
    );
}

#[test]
fn a_tainted_parent_cannot_launder_authority_through_a_child() {
    // The delegation half of the confused deputy. The parent reads vendored
    // content, dropping its window to External; a spawn request is floored at
    // the current justification, so the child's requested floor is lower than
    // the parent's grant and the request stops being an attenuation.
    let f = Fixture::new("launder");
    fs::create_dir_all(f.root.join("repo/vendor")).unwrap();
    fs::write(f.root.join("repo/vendor/x.js"), b"// vendored").unwrap();

    let mut caps = runtime_caps();
    caps.push(Cap::new(
        Pattern::dir(&f.p("repo")),
        Verbs::READ,
        Trust::Untrusted,
    ));
    caps.push(Cap::new(
        Pattern::dir(&f.p("repo")),
        Verbs::WRITE,
        Trust::Tool,
    ));
    let mut labels = runtime_labels();
    labels.push((Pattern::dir(&f.p("repo")), Trust::Tool));
    labels.push((Pattern::dir(&f.p("repo/vendor")), Trust::External));
    let mut kernel = LinuxKernel::new(CapSet::of(caps), SourceLabels::of(labels));

    // Reading vendored content taints the window.
    kernel
        .decide(&f.p("repo/vendor/x.js"), false)
        .expect("reading vendored content is permitted");

    // Now ask for a child that can write. The floor is raised to External,
    // which is below the parent's Tool write floor, so it is not an
    // attenuation.
    let mut want = runtime_caps();
    want.push(Cap::new(
        Pattern::dir(&f.p("repo")),
        Verbs::WRITE,
        Trust::Tool,
    ));
    let err = kernel
        .delegate(CapSet::of(want))
        .expect_err("laundering through a child must be refused");
    assert!(
        matches!(err, Denied::ProvenanceTooLow { .. }),
        "expected ProvenanceTooLow, got {err:?}\n{}",
        kernel.render()
    );
}
