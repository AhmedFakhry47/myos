//! Kernel-enforced attenuation, demonstrated on real processes.
//!
//! Every assertion here is about what a *process* could still do after the
//! ceiling was applied, which is the only form of evidence that means anything
//! for an enforcement claim.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn probe_bin() -> PathBuf {
    // The test binary lives next to the probe in the same target profile dir.
    let mut p = std::env::current_exe().expect("current exe");
    p.pop();
    if p.ends_with("deps") {
        p.pop();
    }
    p.join("ceiling-probe")
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!("myos-ceiling-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("repo/src")).unwrap();
        fs::create_dir_all(root.join("repo/sub")).unwrap();
        fs::create_dir_all(root.join("secrets")).unwrap();
        fs::write(root.join("repo/src/auth.rs"), b"fn main() {}").unwrap();
        fs::write(root.join("repo/sub/notes.md"), b"notes").unwrap();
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

fn run(args: &[String]) -> String {
    let out = Command::new(probe_bin())
        .args(args)
        .output()
        .expect("probe runs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        !stdout.contains("ceiling_error") && !stdout.contains("restrict_error"),
        "ceiling could not be applied: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

#[test]
fn landlock_is_available_at_a_useful_abi() {
    // Documents the floor this backend needs rather than discovering it in
    // production: path rules need ABI >= 1, network rules >= 4.
    let abi = host_linux::landlock::abi_version().expect("landlock present");
    assert!(abi >= 1, "landlock ABI too old: {abi}");
    println!("landlock ABI {abi}");
}

#[test]
fn the_ceiling_bounds_reads_to_the_grant() {
    let f = Fixture::new("read");
    let out = run(&[
        "--allow-read".into(),
        f.p("repo"),
        "--".into(),
        format!("check:read:{}", f.p("repo/src/auth.rs")),
        format!("check:read:{}", f.p("secrets/key.pem")),
    ]);

    assert!(out.contains("restricted"), "{out}");
    assert!(
        out.contains(&format!("read {} OK", f.p("repo/src/auth.rs"))),
        "in-grant read must still work:\n{out}"
    );
    // EACCES, from the kernel, not from us.
    assert!(
        out.contains(&format!("read {} DENIED", f.p("secrets/key.pem"))),
        "out-of-grant read must be refused by the kernel:\n{out}"
    );
}

#[test]
fn read_authority_does_not_imply_write_authority() {
    // The verb split must survive translation into Landlock access bits.
    let f = Fixture::new("verbs");
    let out = run(&[
        "--allow-read".into(),
        f.p("repo"),
        "--".into(),
        format!("check:read:{}", f.p("repo/src/auth.rs")),
        format!("check:write:{}", f.p("repo/src/auth.rs")),
    ]);
    assert!(out.contains("auth.rs OK"), "{out}");
    assert!(
        out.contains(&format!("write {} DENIED", f.p("repo/src/auth.rs"))),
        "read-only grant must not permit writes:\n{out}"
    );
}

#[test]
fn write_grant_permits_writes_inside_it_only() {
    let f = Fixture::new("write");
    let out = run(&[
        "--allow-read".into(),
        f.p("repo"),
        "--allow-write".into(),
        f.p("repo"),
        "--".into(),
        format!("check:write:{}", f.p("repo/src/new.rs")),
        format!("check:write:{}", f.p("secrets/implanted")),
    ]);
    assert!(
        out.contains(&format!("write {} OK", f.p("repo/src/new.rs"))),
        "{out}"
    );
    assert!(
        out.contains(&format!("write {} DENIED", f.p("secrets/implanted"))),
        "{out}"
    );
}

#[test]
fn delegation_narrows_and_the_kernel_refuses_to_widen() {
    // I1, enforced below us. The process starts with read over repo/, then
    // restricts itself to repo/sub/. Afterwards repo/src is unreachable even
    // though the first ruleset permitted it -- rulesets intersect, and there is
    // no syscall that relaxes.
    let f = Fixture::new("narrow");
    let out = run(&[
        "--allow-read".into(),
        f.p("repo"),
        "--narrow".into(),
        f.p("repo/sub"),
        "--".into(),
        format!("check:read:{}", f.p("repo/sub/notes.md")),
        format!("check:read:{}", f.p("repo/src/auth.rs")),
    ]);

    assert!(out.contains("narrowed"), "second ruleset applied: {out}");
    assert!(
        out.contains(&format!("read {} OK", f.p("repo/sub/notes.md"))),
        "the narrowed subtree stays reachable:\n{out}"
    );
    assert!(
        out.contains(&format!("read {} DENIED", f.p("repo/src/auth.rs"))),
        "authority dropped by the child must be unrecoverable:\n{out}"
    );
}

#[test]
fn capset_translation_counts_every_path_rule() {
    use capsec::{Cap, CapSet, Pattern, Trust, Verbs};
    use host_linux::landlock::Ceiling;

    let f = Fixture::new("count");
    let caps = CapSet::of([
        Cap::new(Pattern::dir(&f.p("repo")), Verbs::READ, Trust::Untrusted),
        Cap::new(
            Pattern::dir(&f.p("repo/sub")),
            Verbs::WRITE,
            Trust::Untrusted,
        ),
        // Host capabilities are deliberately NOT translated to Landlock: a DNS
        // name is not a port. They are adjudicated at L7 instead.
        Cap::new(
            Pattern::host(".example.com"),
            Verbs::CONNECT,
            Trust::Untrusted,
        ),
    ]);
    let ceiling = Ceiling::from_caps(&caps, None).expect("ruleset builds");
    assert_eq!(
        ceiling.rule_count(),
        2,
        "two path rules, and the host pattern must not become a port rule"
    );
}
