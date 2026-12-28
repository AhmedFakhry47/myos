//! Launch-time bypass verification on Linux.
//!
//! # Why this is stronger here than on WASM
//!
//! The WASM preflight inspects a module's *declared* import section — what the
//! guest says it needs. Linux exposes what a process *actually holds*, through
//! `/proc/<pid>`: every open descriptor, the real environment, the mount view.
//! So the same claim ("the adapters are the only path to a protected resource")
//! goes from a static check of intent to an inspection of fact.
//!
//! # The synchronisation point we get for free
//!
//! Inspecting a running process is racy: descriptors open and close while you
//! read `/proc`. But a gated child blocks in the kernel at its first `openat`
//! waiting for the supervisor to answer, and the supervisor is us. That gives a
//! natural, race-free moment: receive the first notification, inspect, and only
//! then decide whether to answer it at all. No `SIGSTOP` choreography and no
//! ptrace.
//!
//! # What counts as blocking
//!
//! A descriptor to a file outside the grant is the whole point — it is
//! unmediated authority the agent holds before it makes a single request, and
//! no amount of syscall gating reaches it. Credentials in the environment are
//! advisory on WASM (a guest cannot read them) but **blocking** here, because a
//! native process can.

use std::fs;
use std::path::{Path, PathBuf};

/// A way the mediation boundary could be bypassed, found by inspection rather
/// than assumed absent.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Finding {
    /// An open descriptor to a file outside every granted subtree. Authority
    /// the agent already holds, which the gate will never see.
    LeakedDescriptor { fd: i32, target: String },
    /// A credential-shaped environment variable. Carries the name only; a
    /// preflight report that leaked the secrets it warns about would be its own
    /// vulnerability.
    AmbientCredential { var: String },
    /// An already-connected socket. Egress that does not traverse the proxy,
    /// so host capabilities do not apply to it.
    PreexistingSocket { fd: i32, target: String },
}

#[derive(Debug, Default, Clone)]
pub struct Report {
    pub blocking: Vec<Finding>,
}

impl Report {
    pub fn is_clear(&self) -> bool {
        self.blocking.is_empty()
    }

    pub fn render(&self) -> String {
        if self.blocking.is_empty() {
            return "  clear: no unmediated path to a protected resource\n".to_string();
        }
        self.blocking
            .iter()
            .map(|f| format!("  BLOCK {f:?}\n"))
            .collect()
    }
}

const CREDENTIAL_MARKERS: [&str; 7] = [
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "API_KEY",
    "APIKEY",
    "CREDENTIAL",
    "PRIVATE_KEY",
];

/// Descriptors every process legitimately has and which carry no authority of
/// their own.
fn is_std_stream(fd: i32) -> bool {
    (0..=2).contains(&fd)
}

/// Inspect what a process actually holds.
///
/// `granted_roots` are the path prefixes the agent is permitted to reach. A
/// descriptor outside all of them is unmediated authority.
pub fn inspect_pid(pid: u32, granted_roots: &[String]) -> std::io::Result<Report> {
    let mut blocking = Vec::new();
    let fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));

    if let Ok(entries) = fs::read_dir(&fd_dir) {
        for entry in entries.flatten() {
            let fd: i32 = match entry.file_name().to_string_lossy().parse() {
                Ok(n) => n,
                Err(_) => continue,
            };
            // The link target is the authoritative answer to "what is this fd".
            let target = match fs::read_link(entry.path()) {
                Ok(t) => t.to_string_lossy().into_owned(),
                // The fd can vanish between read_dir and read_link; that is a
                // closed descriptor, not a finding.
                Err(_) => continue,
            };

            if target.starts_with("socket:") {
                // Loopback-only sockets are how the control channel and proxy
                // work, so they are not themselves a finding; a connected
                // socket to anywhere else is.
                if !is_std_stream(fd) {
                    blocking.push(Finding::PreexistingSocket { fd, target });
                }
                continue;
            }
            // Pipes, epoll, eventfd and the like name no resource.
            if target.starts_with("pipe:") || target.starts_with("anon_inode:") {
                continue;
            }
            if is_std_stream(fd) {
                continue;
            }
            // A deleted file keeps its old path with a suffix; still authority.
            let path = target.trim_end_matches(" (deleted)");
            if !granted_roots.iter().any(|r| path.starts_with(r.as_str())) {
                blocking.push(Finding::LeakedDescriptor {
                    fd,
                    target: path.to_string(),
                });
            }
        }
    }

    // /proc/<pid>/environ is NUL-separated and readable only by the owner,
    // which is exactly the relationship a supervisor has to its child.
    if let Ok(raw) = fs::read(format!("/proc/{pid}/environ")) {
        for kv in raw.split(|b| *b == 0) {
            if kv.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(kv);
            let (name, value) = match text.split_once('=') {
                Some(x) => x,
                None => continue,
            };
            if value.is_empty() {
                continue;
            }
            let upper = name.to_ascii_uppercase();
            if CREDENTIAL_MARKERS.iter().any(|m| upper.contains(m)) {
                blocking.push(Finding::AmbientCredential {
                    var: name.to_string(),
                });
            }
        }
    }

    blocking.sort();
    blocking.dedup();
    Ok(Report { blocking })
}

/// Granted path roots implied by a capability set, for use as `granted_roots`.
pub fn roots_from_caps(caps: &capsec::CapSet) -> Vec<String> {
    caps.iter()
        .filter_map(|c| match &c.on {
            capsec::Pattern::Path(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

/// Is `path` inside any granted root? Exposed for callers assembling their own
/// root lists.
pub fn within_roots(path: &Path, roots: &[String]) -> bool {
    let p = path.to_string_lossy();
    roots.iter().any(|r| p.starts_with(r.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn std_streams_are_not_findings() {
        for fd in 0..=2 {
            assert!(is_std_stream(fd));
        }
        assert!(!is_std_stream(3));
    }

    #[test]
    fn roots_are_taken_from_path_capabilities_only() {
        use capsec::{Cap, CapSet, Pattern, Trust, Verbs};
        let caps = CapSet::of([
            Cap::new(Pattern::dir("/repo"), Verbs::READ, Trust::Untrusted),
            // A host capability names no filesystem root and must not widen the
            // set of paths considered legitimate.
            Cap::new(
                Pattern::host(".example.com"),
                Verbs::CONNECT,
                Trust::Untrusted,
            ),
        ]);
        assert_eq!(roots_from_caps(&caps), vec!["/repo/".to_string()]);
    }
}
