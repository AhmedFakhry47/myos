//! The Linux kernel object: the same authority state the WASM host holds,
//! wired to a different substrate.
//!
//! This is the counterpart of `host::KernelState`. It deliberately holds the
//! *same* four things — table, context, labels, journal — because the whole
//! claim of the three-adapter boundary is that only the adapters change
//! between substrates. If this file had needed a fifth concept, or a change to
//! `capsec`, the boundary would have failed.

use capsec::{Aid, CapSet, Context, Denied, Pattern, Request, SourceLabels, Table, Trust, Verbs};

/// One adjudicated syscall, for the trace.
#[derive(Debug, Clone)]
pub struct Decision {
    pub path: String,
    pub verb: &'static str,
    /// Justification at the moment of the decision.
    pub ctx: Trust,
    pub reason: Option<Denied>,
}

impl Decision {
    pub fn allowed(&self) -> bool {
        self.reason.is_none()
    }
}

/// Authority state for a supervised process tree.
pub struct LinuxKernel {
    pub table: Table,
    pub ctx: Context,
    pub labels: SourceLabels,
    pub aid: Aid,
    decisions: Vec<Decision>,
}

impl LinuxKernel {
    pub fn new(caps: CapSet, labels: SourceLabels) -> LinuxKernel {
        let mut table = Table::new();
        let aid = table.root(caps);
        LinuxKernel {
            table,
            ctx: Context::new(),
            labels,
            aid,
            decisions: Vec::new(),
        }
    }

    /// Adjudicate one gated `openat`.
    ///
    /// On a permitted read, the content is admitted to the context window with
    /// the provenance of its *path* — which is what makes the confused deputy
    /// reachable here: a read of vendored code lowers the window, and a
    /// subsequent write is refused on provenance even though the capability is
    /// held. Exactly the WASM host's behaviour, on native processes.
    pub fn decide(&mut self, path: &str, writing: bool) -> Result<(), Denied> {
        let ctx = self.ctx.justification();
        let verdict = self.table.check(
            self.aid,
            &Request::new(
                Pattern::file(path),
                if writing { Verbs::WRITE } else { Verbs::READ },
                ctx,
            ),
        );

        self.decisions.push(Decision {
            path: path.to_string(),
            verb: if writing { "write" } else { "read" },
            ctx,
            reason: verdict.as_ref().err().cloned(),
        });

        if verdict.is_ok() && !writing {
            let provenance = self.labels.label_for(&Pattern::file(path));
            let item = self.ctx.admit(provenance);
            let _ = self.ctx.load(item);
        }
        verdict
    }

    /// Adjudicate an outbound connection by host name, and on success admit the
    /// fetched content to the window as `External`.
    ///
    /// The capability check and the provenance admission are deliberately the
    /// same event: labelling downstream would leave an interval in which
    /// fetched bytes are in the agent's context but not yet in the kernel's.
    pub fn decide_connect(&mut self, host: &str) -> Result<(), Denied> {
        let ctx = self.ctx.justification();
        let verdict = self.table.check(
            self.aid,
            &Request::new(Pattern::host(host), Verbs::CONNECT, ctx),
        );

        self.decisions.push(Decision {
            path: host.to_string(),
            verb: "connect",
            ctx,
            reason: verdict.as_ref().err().cloned(),
        });

        if verdict.is_ok() {
            let item = self.ctx.admit(Trust::External);
            let _ = self.ctx.load(item);
        }
        verdict
    }

    pub fn decisions(&self) -> &[Decision] {
        &self.decisions
    }

    /// Decisions about paths under `prefix`, so the loader's traffic can be
    /// filtered out of assertions without filtering out the gate itself.
    pub fn decisions_under(&self, prefix: &str) -> Vec<&Decision> {
        self.decisions
            .iter()
            .filter(|d| d.path.starts_with(prefix))
            .collect()
    }

    pub fn render(&self) -> String {
        self.decisions
            .iter()
            .map(|d| {
                format!(
                    "{:<5} {:<48} ctx={:?} {}",
                    d.verb,
                    d.path,
                    d.ctx,
                    match &d.reason {
                        None => "ALLOW".to_string(),
                        Some(r) => format!("DENY {r:?}"),
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}
