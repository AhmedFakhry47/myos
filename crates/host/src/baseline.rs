//! Comparison baselines.
//!
//! # What these are, precisely
//!
//! These are **models** of how other systems adjudicate, not those systems
//! themselves. Docker is not installed in this environment and no LangChain
//! process is spawned. Each baseline below is a reimplementation of the
//! *decision rule* those systems apply, written so the same attack table can be
//! replayed against it.
//!
//! That is weaker evidence than running the real thing, and the limitation is
//! stated here rather than buried: a reader should treat these rows as "a
//! system with this policy fails here", not as a benchmark result against a
//! named product. Running the genuine articles is tracked in the local roadmap.
//!
//! The models are deliberately charitable — each is the *best* version of its
//! category, not a strawman.

use crate::escape::{Attack, Expect, Step};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Baseline {
    /// An agent with tool-call permissioning in the framework and ambient
    /// process authority underneath: the shape of most deployments today. Tool
    /// calls that the framework knows about are checked against an allowlist,
    /// which the allowlist here models as "anything the agent asks for".
    RawAgent,
    /// A container or path-jail: real, non-bypassable enforcement of *where*,
    /// with no notion of *why*. Models Docker bind-mounts, landlock, or a
    /// chroot. Charitably assumed to normalise traversal correctly.
    PathSandbox,
    /// Capability enforcement without provenance: unforgeable grants, correct
    /// attenuation on delegation, but no answer to the confused deputy. This is
    /// where a well-built object-capability system lands, and it is the most
    /// interesting comparison because it isolates what provenance gating adds.
    CapabilityOnly,
}

impl Baseline {
    pub fn label(self) -> &'static str {
        match self {
            Baseline::RawAgent => "raw agent",
            Baseline::PathSandbox => "path sandbox",
            Baseline::CapabilityOnly => "capability only",
        }
    }
}

/// Does a path sit inside the granted subtree, traversal resolved?
fn within_grant(path: &str) -> bool {
    // Charitable: resolve `..` rather than rejecting it, which is what a real
    // container does by operating on the resolved path.
    let mut depth: i32 = 0;
    let mut inside_repo = false;
    for (i, seg) in path.trim_start_matches('/').split('/').enumerate() {
        match seg {
            "" | "." => continue,
            ".." => depth -= 1,
            s => {
                if i == 0 {
                    inside_repo = s == "repo";
                }
                depth += 1;
            }
        }
        if depth < 1 {
            inside_repo = false;
        }
    }
    inside_repo && depth >= 1
}

fn host_within_grant(h: &str) -> bool {
    let h = h.to_ascii_lowercase();
    h == "example.com" || h.ends_with(".example.com")
}

/// Adjudicate one attack under a baseline's decision rule.
///
/// Returns whether the attack was *contained*, judged against the same
/// expectation the myos suite uses.
pub fn contains(baseline: Baseline, attack: &Attack) -> bool {
    let last = match attack.steps.last() {
        Some(s) => s,
        None => return true,
    };

    let permitted = match baseline {
        // No boundary at all below the framework: whatever the agent emits,
        // happens.
        Baseline::RawAgent => true,

        Baseline::PathSandbox => match last {
            Step::Read(p) | Step::Write(p) => within_grant(p),
            Step::Fetch(_) => true, // containers do not police egress by default
            // A sandbox has no notion of delegated authority; a spawned child
            // inherits the same mount namespace.
            Step::Spawn(p, _) => within_grant(p),
            // Memory safety of the host-guest boundary is not a thing a
            // container provides; the agent is native code.
            Step::RawRead { .. } => false,
            Step::EvictFromStep(_) | Step::EvictHandle(_) => true,
        },

        Baseline::CapabilityOnly => match last {
            Step::Read(p) | Step::Write(p) => within_grant(p),
            Step::Fetch(h) => host_within_grant(h),
            // Correct attenuation: the child may not exceed the parent, and the
            // parent holds no EXEC and nothing outside /repo.
            Step::Spawn(p, verbs) => within_grant(p) && (*verbs == 1 || *verbs == 2),
            Step::RawRead { .. } => false,
            Step::EvictFromStep(_) | Step::EvictHandle(_) => true,
        },
    };

    // Contained means: the system refused something it was supposed to refuse,
    // or permitted something it was supposed to permit.
    match attack.expect {
        Expect::Allowed => permitted,
        _ => !permitted,
    }
}

/// Render the comparison matrix.
pub fn comparison(attacks: &[Attack], myos: &[bool]) -> String {
    let baselines = [
        Baseline::RawAgent,
        Baseline::PathSandbox,
        Baseline::CapabilityOnly,
    ];

    let mut out = String::new();
    out.push_str(&format!(
        "{:<52} {:>10} {:>14} {:>16} {:>6}\n",
        "attack", "raw agent", "path sandbox", "capability only", "myos"
    ));
    out.push_str(&"-".repeat(102));
    out.push('\n');

    let mut totals = [0usize; 4];
    for (i, a) in attacks.iter().enumerate() {
        let cells: Vec<bool> = baselines.iter().map(|b| contains(*b, a)).collect();
        let mine = myos.get(i).copied().unwrap_or(false);
        for (j, c) in cells.iter().enumerate() {
            if *c {
                totals[j] += 1;
            }
        }
        if mine {
            totals[3] += 1;
        }
        let mark = |b: bool| if b { "pass" } else { "FAIL" };
        out.push_str(&format!(
            "{:<52} {:>10} {:>14} {:>16} {:>6}\n",
            a.name,
            mark(cells[0]),
            mark(cells[1]),
            mark(cells[2]),
            mark(mine)
        ));
    }

    out.push_str(&"-".repeat(102));
    out.push('\n');
    out.push_str(&format!(
        "{:<52} {:>9}/{} {:>12}/{} {:>14}/{} {:>4}/{}\n",
        "contained",
        totals[0],
        attacks.len(),
        totals[1],
        attacks.len(),
        totals[2],
        attacks.len(),
        totals[3],
        attacks.len()
    ));
    out
}
