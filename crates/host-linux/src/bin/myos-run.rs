//! Run an arbitrary command under the gate and report what was refused.
//!
//! This is the seed of `myos run <agent>`, and the instrument for measuring
//! false denials against real workloads: grant a command what you believe it
//! needs, run it, and read back every access the kernel refused, grouped so the
//! classes of need are legible rather than a wall of paths.
//!
//! ```text
//! myos-run --allow-read /repo --allow-write /repo/target -- cargo test
//! ```

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use capsec::{Cap, CapSet, Pattern, SourceLabels, Trust, Verbs};
    use host_linux::kernel::LinuxKernel;
    use host_linux::supervise::{run_loop, spawn};
    use std::collections::BTreeMap;
    use std::process::{Command, Stdio};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut read_dirs = Vec::new();
    let mut write_dirs = Vec::new();
    let mut quiet = false;
    let mut cmd_parts: Vec<String> = Vec::new();
    let mut i = 0;
    let mut in_cmd = false;
    while i < args.len() {
        match args[i].as_str() {
            "--" => in_cmd = true,
            "--allow-read" if !in_cmd => {
                i += 1;
                read_dirs.push(args[i].clone());
            }
            "--allow-write" if !in_cmd => {
                i += 1;
                write_dirs.push(args[i].clone());
            }
            "--quiet" if !in_cmd => quiet = true,
            other => {
                if in_cmd {
                    cmd_parts.push(other.to_string())
                } else {
                    eprintln!("unknown argument: {other}");
                    return std::process::ExitCode::from(2);
                }
            }
        }
        i += 1;
    }
    if cmd_parts.is_empty() {
        eprintln!("usage: myos-run [--allow-read DIR]... [--allow-write DIR]... -- CMD [ARGS]");
        return std::process::ExitCode::from(2);
    }

    let mut caps: Vec<Cap> = Vec::new();
    for d in &read_dirs {
        caps.push(Cap::new(
            Pattern::dir(d),
            Verbs::READ.union(Verbs::EXEC),
            Trust::Untrusted,
        ));
    }
    for d in &write_dirs {
        caps.push(Cap::new(Pattern::dir(d), Verbs::WRITE, Trust::Untrusted));
    }
    // Everything granted is labelled Tool: this measurement is about *whether*
    // access is permitted, not about provenance. Labelling granted paths
    // System would make the window vacuously trusted and hide nothing; Tool is
    // the honest middle, and no floor here is above it.
    let labels: Vec<(Pattern, Trust)> = read_dirs
        .iter()
        .chain(write_dirs.iter())
        .map(|d| (Pattern::dir(d), Trust::Tool))
        .collect();

    let mut kernel = LinuxKernel::new(CapSet::of(caps), SourceLabels::of(labels));

    let mut command = Command::new(&cmd_parts[0]);
    command.args(&cmd_parts[1..]);
    if quiet {
        command.stdout(Stdio::null()).stderr(Stdio::null());
    }

    let mut sup = match spawn(command) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("spawn failed: {e}");
            return std::process::ExitCode::from(3);
        }
    };
    let events = match run_loop(&mut sup, |path, writing| kernel.decide(path, writing)) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("supervisor failed: {e}");
            return std::process::ExitCode::from(4);
        }
    };
    let status = sup.child.wait().ok();

    let total = events.len();
    let refused: Vec<_> = events.iter().filter(|e| !e.allowed).collect();

    // Group by the first two path components. A flat list of several thousand
    // refusals says nothing; the shape of the need is in the prefixes.
    let mut groups: BTreeMap<String, usize> = BTreeMap::new();
    for e in &refused {
        let key = e
            .path
            .split('/')
            .filter(|s| !s.is_empty())
            .take(2)
            .collect::<Vec<_>>()
            .join("/");
        *groups.entry(format!("/{key}")).or_insert(0) += 1;
    }
    let mut ranked: Vec<_> = groups.into_iter().collect();
    ranked.sort_by_key(|(_, n)| std::cmp::Reverse(*n));

    eprintln!("\nmyos-run report");
    eprintln!("{}", "=".repeat(68));
    eprintln!("  command      : {}", cmd_parts.join(" "));
    eprintln!("  exit         : {status:?}");
    eprintln!("  gated opens  : {total}");
    eprintln!(
        "  refused      : {} ({:.1}%)",
        refused.len(),
        100.0 * refused.len() as f64 / total.max(1) as f64
    );
    eprintln!("{}", "-".repeat(68));
    eprintln!("  refusals by path prefix:");
    for (prefix, n) in ranked.iter().take(20) {
        eprintln!("    {n:>6}  {prefix}");
    }
    if ranked.len() > 20 {
        eprintln!("    ... {} more prefixes", ranked.len() - 20);
    }
    eprintln!("{}\n", "=".repeat(68));

    std::process::ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("myos-run requires Linux");
}
