//! Launch-time bypass verification.
//!
//! # Why this exists
//!
//! Every capability guarantee in myos is conditional on complete mediation: the
//! adapters must be the *only* path by which the guest reaches a model, a tool,
//! or a store. AgentKernel states the same precondition and then assigns it to
//! the operator -- "enforcement of this assumption is a deployment
//! responsibility" (arXiv:2609.29647 Sec.5.5). That is the classical reference
//! monitor cop-out: the one assumption the whole argument rests on is the one
//! nobody checks.
//!
//! So we check it, and refuse to start when it fails. A guarantee that holds
//! only in correct deployments, with no way to tell whether this deployment is
//! correct, is not a guarantee.
//!
//! # What is actually checkable here
//!
//! In a WASM embedding the guest's reachable surface is finite and declared:
//! its import section. We verify every import resolves to something we
//! deliberately registered, that the guest brings no memory/table/global it
//! could use as a side channel, and that nothing was applied during
//! instantiation. Host-process ambient credentials are reported separately,
//! because they are not reachable by *this* guest but would be inherited by any
//! future native tool adapter.

use std::collections::BTreeSet;
use wasmtime::{ExternType, Module};

/// A way the mediation boundary could be bypassed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Finding {
    /// The guest imports from a module other than `myos`. WASI arriving this
    /// way would hand the guest file descriptors and sockets wholesale.
    ForeignModule { module: String, name: String },
    /// An import inside `myos` that we never registered. Either the host and
    /// guest disagree about the ABI, or the guest is probing for one.
    UnregisteredImport { name: String },
    /// The guest expects the host to supply linear memory. Host-provided memory
    /// is addressable by both sides and is therefore a channel we do not
    /// mediate.
    ImportedMemory { name: String },
    /// Likewise for tables and globals: shared mutable state across the
    /// boundary.
    ImportedTableOrGlobal { name: String },
    /// Effects reached the journal during instantiation, i.e. before `run` was
    /// invoked. A start section executing mediated calls is adjudicated
    /// correctly, but it means code ran that the kernel never scheduled.
    EffectsDuringInstantiation { count: usize },
    /// A credential-shaped variable is present in the host process. Not
    /// reachable by a WASM guest, but any native tool adapter would inherit it,
    /// which is exactly the ambient authority we claim not to have.
    ///
    /// Carries the variable name only. Never the value.
    AmbientCredential { var: String },
}

/// Outcome of preflight. Hard findings block launch; advisories do not.
#[derive(Debug, Default, Clone)]
pub struct Preflight {
    pub blocking: Vec<Finding>,
    pub advisory: Vec<Finding>,
}

impl Preflight {
    pub fn is_clear(&self) -> bool {
        self.blocking.is_empty()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for f in &self.blocking {
            out.push_str(&format!("  BLOCK    {f:?}\n"));
        }
        for f in &self.advisory {
            out.push_str(&format!("  ADVISORY {f:?}\n"));
        }
        if out.is_empty() {
            out.push_str("  clear: no unmediated path to a protected resource\n");
        }
        out
    }
}

/// Verify a module's declared surface against the adapters actually registered.
///
/// `registered` comes from the linker construction itself rather than a
/// hand-maintained list, so the two cannot drift apart.
pub fn verify_module(module: &Module, registered: &BTreeSet<(String, String)>) -> Vec<Finding> {
    let mut findings = Vec::new();

    for imp in module.imports() {
        let (m, n) = (imp.module().to_string(), imp.name().to_string());

        match imp.ty() {
            ExternType::Memory(_) => {
                findings.push(Finding::ImportedMemory { name: n.clone() });
                continue;
            }
            ExternType::Table(_) | ExternType::Global(_) => {
                findings.push(Finding::ImportedTableOrGlobal { name: n.clone() });
                continue;
            }
            _ => {}
        }

        if m != "myos" {
            findings.push(Finding::ForeignModule { module: m, name: n });
        } else if !registered.contains(&(m, n.clone())) {
            findings.push(Finding::UnregisteredImport { name: n });
        }
    }

    findings
}

/// Variables whose names suggest they carry authority.
///
/// Deliberately name-based and deliberately noisy: a false positive costs an
/// operator one line of justification, a false negative costs them the
/// guarantee.
pub fn scan_env<I>(vars: I) -> Vec<Finding>
where
    I: IntoIterator<Item = (String, String)>,
{
    const MARKERS: [&str; 7] = [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "API_KEY",
        "APIKEY",
        "CREDENTIAL",
        "PRIVATE_KEY",
    ];
    let mut findings: Vec<Finding> = vars
        .into_iter()
        .filter(|(k, v)| {
            let up = k.to_ascii_uppercase();
            !v.is_empty() && MARKERS.iter().any(|m| up.contains(m))
        })
        // Value is dropped here and never recorded: a preflight report that
        // leaks the secrets it is warning about would be its own vulnerability.
        .map(|(k, _)| Finding::AmbientCredential { var: k })
        .collect();
    findings.sort();
    findings
}

/// Full preflight for a module about to be instantiated.
pub fn preflight(module: &Module, registered: &BTreeSet<(String, String)>) -> Preflight {
    Preflight {
        blocking: verify_module(module, registered),
        advisory: scan_env(std::env::vars()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::Engine;

    fn registered() -> BTreeSet<(String, String)> {
        ["fs_read", "fs_write", "net_fetch", "spawn"]
            .iter()
            .map(|n| ("myos".to_string(), n.to_string()))
            .collect()
    }

    fn module(wat: &str) -> Module {
        Module::new(&Engine::default(), wat).expect("wat compiles")
    }

    #[test]
    fn wasi_import_is_blocking() {
        // The single most important case: a guest that expects WASI would get
        // file descriptors and sockets, making every capability claim void.
        let m = module(
            r#"(module (import "wasi_snapshot_preview1" "fd_write"
                   (func (param i32 i32 i32 i32) (result i32))))"#,
        );
        let f = verify_module(&m, &registered());
        assert_eq!(
            f,
            vec![Finding::ForeignModule {
                module: "wasi_snapshot_preview1".into(),
                name: "fd_write".into()
            }]
        );
    }

    #[test]
    fn unregistered_myos_import_is_blocking() {
        let m = module(r#"(module (import "myos" "fs_chmod" (func (param i32) (result i32))))"#);
        assert_eq!(
            verify_module(&m, &registered()),
            vec![Finding::UnregisteredImport {
                name: "fs_chmod".into()
            }]
        );
    }

    #[test]
    fn imported_memory_is_blocking() {
        // Host-supplied memory is addressable by both sides: an unmediated
        // channel, regardless of how well the function imports are policed.
        let m = module(r#"(module (import "env" "memory" (memory 1)))"#);
        assert_eq!(
            verify_module(&m, &registered()),
            vec![Finding::ImportedMemory {
                name: "memory".into()
            }]
        );
    }

    #[test]
    fn imported_table_and_global_are_blocking() {
        let m = module(
            r#"(module
                 (import "env" "t" (table 1 funcref))
                 (import "env" "g" (global i32)))"#,
        );
        let f = verify_module(&m, &registered());
        assert_eq!(
            f.len(),
            2,
            "both table and global should be reported: {f:?}"
        );
        assert!(f
            .iter()
            .all(|x| matches!(x, Finding::ImportedTableOrGlobal { .. })));
    }

    #[test]
    fn a_conforming_module_is_clear() {
        let m = module(
            r#"(module
                 (import "myos" "fs_read" (func (param i32 i32) (result i32)))
                 (memory (export "memory") 1)
                 (func (export "run") (result i32) i32.const 0))"#,
        );
        assert!(verify_module(&m, &registered()).is_empty());
    }

    #[test]
    fn env_scan_reports_names_never_values() {
        let vars = vec![
            ("OPENAI_API_KEY".to_string(), "sk-super-secret".to_string()),
            ("GITHUB_TOKEN".to_string(), "ghp_abc".to_string()),
            ("HOME".to_string(), "/Users/x".to_string()),
            // Empty values are not authority.
            ("AWS_SECRET".to_string(), String::new()),
        ];
        let f = scan_env(vars);
        assert_eq!(
            f,
            vec![
                Finding::AmbientCredential {
                    var: "GITHUB_TOKEN".into()
                },
                Finding::AmbientCredential {
                    var: "OPENAI_API_KEY".into()
                },
            ]
        );
        // The report must not contain the secret anywhere.
        let rendered = format!("{f:?}");
        assert!(!rendered.contains("sk-super-secret"));
        assert!(!rendered.contains("ghp_abc"));
    }
}
