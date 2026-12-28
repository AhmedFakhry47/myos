//! Applies a Landlock ceiling to itself, then reports what it can still reach.
//!
//! This exists because the interesting claim is about a *process*, not a
//! function: "after restriction, this program cannot open that file" can only
//! be demonstrated by a program that tries. The integration test drives this
//! binary and asserts on its output.
//!
//! Usage:
//!   ceiling-probe --allow-read DIR [--allow-write DIR] [--narrow DIR]
//!                 -- check:read:PATH check:write:PATH ...
//!
//! `--narrow` applies a *second*, tighter ruleset after the first, which is how
//! the test exercises delegation: a child restricting itself further.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use capsec::{Cap, CapSet, Pattern, Trust, Verbs};
    use host_linux::landlock::Ceiling;
    use std::io::Write;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut read_dirs: Vec<String> = Vec::new();
    let mut write_dirs: Vec<String> = Vec::new();
    let mut narrow: Option<String> = None;
    let mut checks: Vec<String> = Vec::new();
    let mut i = 0;
    let mut in_checks = false;
    while i < args.len() {
        match args[i].as_str() {
            "--" => in_checks = true,
            "--allow-read" => {
                i += 1;
                read_dirs.push(args[i].clone());
            }
            "--allow-write" => {
                i += 1;
                write_dirs.push(args[i].clone());
            }
            "--narrow" => {
                i += 1;
                narrow = Some(args[i].clone());
            }
            other if in_checks => checks.push(other.to_string()),
            other => {
                eprintln!("unknown argument: {other}");
                return std::process::ExitCode::from(2);
            }
        }
        i += 1;
    }

    // Build the ceiling from a real CapSet, so the test exercises the actual
    // translation path rather than a hand-written ruleset.
    let mut caps = Vec::new();
    for d in &read_dirs {
        caps.push(Cap::new(Pattern::dir(d), Verbs::READ, Trust::Untrusted));
    }
    for d in &write_dirs {
        caps.push(Cap::new(Pattern::dir(d), Verbs::WRITE, Trust::Untrusted));
    }
    let ceiling = match Ceiling::from_caps(&CapSet::of(caps), None) {
        Ok(c) => c,
        Err(e) => {
            println!("ceiling_error {e}");
            return std::process::ExitCode::from(3);
        }
    };
    println!("abi {}", ceiling.abi());
    if let Err(e) = ceiling.restrict_self() {
        println!("restrict_error {e}");
        return std::process::ExitCode::from(3);
    }
    println!("restricted");

    // Delegation: a second ruleset intersects with the first. The kernel offers
    // no way to widen, which is invariant I1 enforced below us.
    if let Some(dir) = narrow {
        let narrower = CapSet::of([Cap::new(Pattern::dir(&dir), Verbs::READ, Trust::Untrusted)]);
        match Ceiling::from_caps(&narrower, None).and_then(|c| c.restrict_self()) {
            Ok(()) => println!("narrowed"),
            Err(e) => println!("narrow_error {e}"),
        }
    }

    for c in &checks {
        let (verb, path) = match c.strip_prefix("check:").and_then(|r| r.split_once(':')) {
            Some(x) => x,
            None => continue,
        };
        let result = match verb {
            "read" => std::fs::read(path).map(|_| ()),
            "write" => std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
                .and_then(|mut f| f.write_all(b"x")),
            _ => Err(std::io::Error::other("unknown verb")),
        };
        match result {
            Ok(()) => println!("{verb} {path} OK"),
            Err(e) => println!(
                "{verb} {path} DENIED {}",
                e.raw_os_error()
                    .map(|c| format!("errno={c}"))
                    .unwrap_or_else(|| e.to_string())
            ),
        }
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("ceiling-probe requires Linux (Landlock)");
    std::process::exit(1);
}
