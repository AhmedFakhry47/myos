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
    /// Set when an operation failed for a reason that is not an authority
    /// decision, so the ABI layer can distinguish the two rather than reporting
    /// a policy denial for a path that does not exist.
    substrate_fault: Option<String>,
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
            substrate_fault: None,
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
            self.ctx.admit_and_load(provenance);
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
            self.ctx.admit_and_load(Trust::External);
        }
        verdict
    }

    /// Delegate a narrower capability set to a child agent.
    ///
    /// Two enforcement layers answer here, and the order is the point:
    ///
    /// 1. `capsec` decides whether the request is an attenuation at all. If it
    ///    is not, **no process is created** — an over-privileged child never
    ///    exists, rather than existing and being contained.
    /// 2. If it is, the grant is compiled into a Landlock ruleset the child
    ///    applies to itself. From then on the narrowing is irreversible by
    ///    construction: rulesets intersect and nothing widens them.
    ///
    /// The requested floor is raised to the current justification, so a tainted
    /// parent cannot launder authority by spawning a cleaner child. That is the
    /// same rule the WASM adapter applies, for the same reason.
    pub fn delegate(&mut self, requested: CapSet) -> Result<(Aid, i32), Denied> {
        let ctx = self.ctx.justification();
        // Anti-laundering rule: a parent may delegate only what it could
        // exercise *right now*. A fresh child starts with an empty window and
        // therefore a System justification, so without this check a tainted
        // parent could spawn a clean child and have it perform the very write
        // the parent was just refused.
        //
        // The earlier version instead forced every child floor to `ctx`, which
        // blocked laundering but was far too blunt: with a clean parent every
        // child floor became System, and the child's first read of an
        // unlabelled path dropped its window to Untrusted and stripped all its
        // authority. A real dynamic loader found that within milliseconds --
        // the child died unable to map libgcc. Checking at delegation time and
        // leaving the requested floors intact is both sound and survivable.
        for c in requested.iter() {
            if ctx < c.floor {
                let reason = Denied::ProvenanceTooLow {
                    required: c.floor,
                    actual: ctx,
                };
                self.decisions.push(Decision {
                    path: format!("delegate({} caps)", requested.len()),
                    verb: "spawn",
                    ctx,
                    reason: Some(reason.clone()),
                });
                return Err(reason);
            }
        }
        let floored = requested;

        let verdict = self.table.delegate(self.aid, floored.clone());
        self.decisions.push(Decision {
            path: format!("delegate({} caps)", floored.len()),
            verb: "spawn",
            ctx,
            reason: verdict.as_ref().err().cloned(),
        });
        let child = verdict?;

        // Only after capsec has agreed is a kernel ruleset built for the child.
        //
        // Failure here is NOT an authority decision: the paths may not exist on
        // this host, or the kernel may be too old for a rule type. Reporting it
        // as a denial would send an operator to debug a policy that is correct.
        // Surfaced through `last_substrate_fault` so the ABI layer can report
        // it as Fault::Substrate while this signature stays authority-typed.
        match crate::landlock::Ceiling::from_caps(&floored, None) {
            Ok(c) => Ok((child, c.into_raw_fd())),
            Err(e) => {
                self.substrate_fault = Some(format!("landlock ruleset: {e}"));
                Err(Denied::NoCapability)
            }
        }
    }

    /// The active window, for the `window` control command.
    pub fn window(&self) -> Vec<(usize, Trust)> {
        self.ctx
            .window()
            .iter()
            .filter_map(|id| self.ctx.provenance_of(*id).ok().map(|t| (id.index(), t)))
            .collect()
    }

    /// Drop one item from the window.
    ///
    /// Safe to expose to the agent because it asserts only "I am no longer
    /// holding this", which the kernel can make true unilaterally. Anything
    /// already derived from the item keeps its own label, so this is not a
    /// route to rehabilitating contaminated content. Traced, so regaining
    /// authority is always a visible event.
    pub fn evict(&mut self, item: usize) -> Result<(Trust, Trust), capsec::ContextError> {
        let before = self.ctx.justification();
        self.ctx.evict(capsec::ItemId::from_index(item))?;
        let after = self.ctx.justification();
        self.decisions.push(Decision {
            path: format!("evict(item {item}): {before:?} -> {after:?}"),
            verb: "evict",
            ctx: after,
            reason: None,
        });
        Ok((before, after))
    }

    /// Raise an item's trust under a named authority.
    ///
    /// Operator API. Deliberately absent from the control protocol: an agent
    /// that could vouch for its own context would launder taint at will.
    pub fn declassify(
        &mut self,
        item: usize,
        to: Trust,
        approver: capsec::Approver,
    ) -> Result<usize, capsec::ContextError> {
        let id = capsec::ItemId::from_index(item);
        let new = self.ctx.declassify(id, to, approver.clone())?;
        self.decisions.push(Decision {
            path: format!(
                "declassify(item {item} -> item {}, {to:?}, by {approver:?})",
                new.index()
            ),
            verb: "declass",
            ctx: self.ctx.justification(),
            reason: None,
        });
        Ok(new.index())
    }

    /// Load an item into the window. Needed after declassification, since
    /// declassify appends a new item rather than mutating the original.
    pub fn load(&mut self, item: usize) -> Result<(), capsec::ContextError> {
        self.ctx.load(capsec::ItemId::from_index(item))
    }

    /// Dispatch a control command. The kernel answers; the protocol carries no
    /// authority of its own.
    pub fn handle_control(&mut self, cmd: crate::control::Command) -> crate::control::Reply {
        use crate::control::{Command, Reply};
        match cmd {
            Command::Window => Reply::Window {
                items: self.window(),
                justification: self.ctx.justification(),
            },
            Command::Evict { item } => match self.evict(item) {
                Ok((before, after)) => Reply::Evicted { before, after },
                Err(e) => Reply::Refused {
                    reason: format!("{e:?}"),
                },
            },
        }
    }

    /// The most recent non-authority failure, if any.
    pub fn take_substrate_fault(&mut self) -> Option<String> {
        self.substrate_fault.take()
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

    /// Switch the kernel's view to a delegated child, so subsequent decisions
    /// are adjudicated against the child's grant.
    pub fn become_agent(&mut self, aid: Aid) {
        self.aid = aid;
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
