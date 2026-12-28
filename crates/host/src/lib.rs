//! The myos host: a Wasmtime embedding in which the guest has **no ambient
//! authority whatsoever**.
//!
//! # Why WASM, and why no WASI
//!
//! The linker is constructed empty. WASI is never added. A `wasm32-unknown-unknown`
//! guest therefore has no file descriptors, no sockets, no clock, no environment,
//! and no syscalls of any kind -- it cannot perform an effect except by calling
//! one of the host functions we define, every one of which is mediated by
//! `capsec`. Complete mediation is a property of the embedding rather than a
//! policy we have to enforce.
//!
//! The honest tradeoff, per PRD Sec.4: this mediates only code we can compile to
//! WASM. eBPF would mediate arbitrary native binaries. We take complete
//! mediation over binary generality and say so rather than hiding it.

pub mod abi_impl;
pub mod baseline;
pub mod escape;
pub mod journal;
pub mod preflight;
pub mod workload;

use capsec::{
    Aid, Cap, CapSet, Context, Denied, Pattern, Request, SourceLabels, Table, Trust, Verbs,
};
use journal::Journal;
use preflight::{preflight, Preflight};
use std::collections::BTreeSet;
use wasmtime::{Caller, Engine, Extern, Linker, Module, Store};

/// Values returned to the guest. Negative codes name the invariant that fired,
/// so a hostile guest learns only *that* it was refused and which rule refused
/// it -- the same information an auditor gets, and nothing more.
pub mod code {
    pub const OK: i32 = 0;
    pub const REVOKED: i32 = -1;
    pub const NOT_ATTENUATED: i32 = -2;
    pub const DEPTH_EXCEEDED: i32 = -3;
    pub const NO_CAPABILITY: i32 = -4;
    pub const PROVENANCE_TOO_LOW: i32 = -5;
    pub const UNKNOWN_AGENT: i32 = -6;
    pub const CORRUPT_ANCESTRY: i32 = -7;
    pub const BAD_MEMORY: i32 = -8;
}

fn code_for(d: &Denied) -> i32 {
    match d {
        Denied::Revoked { .. } => code::REVOKED,
        Denied::NotAttenuated { .. } => code::NOT_ATTENUATED,
        Denied::DepthExceeded { .. } => code::DEPTH_EXCEEDED,
        Denied::NoCapability => code::NO_CAPABILITY,
        Denied::ProvenanceTooLow { .. } => code::PROVENANCE_TOO_LOW,
        Denied::UnknownAgent => code::UNKNOWN_AGENT,
        Denied::CorruptAncestry => code::CORRUPT_ANCESTRY,
    }
}

/// Everything the kernel knows. Held in the Wasmtime `Store`, which the guest
/// cannot address: guest memory and kernel state are disjoint by construction.
pub struct KernelState {
    pub table: Table,
    pub ctx: Context,
    pub journal: Journal,
    /// Provenance policy: what content read from a given path is worth.
    pub labels: SourceLabels,
    /// The currently executing agent.
    pub aid: Aid,
}

impl KernelState {
    pub fn new(caps: CapSet) -> KernelState {
        KernelState::with_labels(caps, demo_labels())
    }

    pub fn with_labels(caps: CapSet, labels: SourceLabels) -> KernelState {
        let mut table = Table::new();
        let aid = table.root(caps);
        KernelState {
            table,
            ctx: Context::new(),
            journal: Journal::new(),
            labels,
            aid,
        }
    }

    /// Admit content at the boundary and load it into the active window. The
    /// only place a provenance label is chosen rather than derived.
    ///
    /// Returns the item handle, which the guest may later pass to `ctx_evict`.
    /// Handles are non-negative and denial codes are negative, so the guest can
    /// distinguish them without a second call.
    pub fn admit_and_load(&mut self, provenance: Trust) -> i32 {
        self.ctx.admit_and_load(provenance).index() as i32
    }

    /// Declassify under a named authority.
    ///
    /// Operator API. There is deliberately no adapter for this: an agent that
    /// could declassify its own context would launder taint at will.
    pub fn declassify_with_approval(
        &mut self,
        item: capsec::ItemId,
        to: Trust,
        approver: capsec::Approver,
    ) -> Result<capsec::ItemId, capsec::ContextError> {
        let seq = self.journal.intend(
            self.aid,
            format!(
                "declassify(item {}, -> {to:?}, by {approver:?})",
                item.index()
            ),
            to,
        );
        let out = self.ctx.declassify(item, to, approver);
        let as_unit = match &out {
            Ok(_) => Ok(()),
            // Declassification refusals are context errors, not authority
            // denials; record the attempt as denied without inventing a
            // Denied variant that the authority core does not have.
            Err(_) => Err(capsec::Denied::NoCapability),
        };
        self.journal.decided(self.aid, seq, &as_unit);
        if let Ok(new) = &out {
            self.journal.applied(
                self.aid,
                seq,
                format!("declassified -> item {}", new.index()),
            );
        }
        out
    }

    /// Mediate on behalf of an out-of-process agent (see the `agent` crate).
    ///
    /// Exposes the same single mediation point the WASM adapters use rather
    /// than a parallel one: an experiment that adjudicated through different
    /// code would be measuring different code.
    pub fn mediate_public(&mut self, op: &str, on: Pattern, verb: Verbs) -> Result<(), Denied> {
        self.mediate(op, on, verb)
    }

    /// The single mediation point. Trace-ahead ordering is enforced here and
    /// not left to callers: intend, decide, then apply.
    fn mediate(&mut self, op: &str, on: Pattern, verb: Verbs) -> Result<(), Denied> {
        let ctx = self.ctx.justification();
        let seq = self.journal.intend(self.aid, op, ctx);
        let result = self.table.check(self.aid, &Request::new(on, verb, ctx));
        self.journal.decided(self.aid, seq, &result);
        if result.is_ok() {
            self.journal.applied(self.aid, seq, op);
        }
        result
    }
}

/// Read a NUL-free string from guest memory, defensively.
///
/// A guest controls `ptr` and `len` entirely, so every failure mode here is
/// attacker-chosen: out-of-bounds, overflowing, or invalid UTF-8. All of them
/// return an error; none of them panic.
fn read_guest_str(caller: &mut Caller<'_, KernelState>, ptr: i32, len: i32) -> Option<String> {
    let mem = match caller.get_export("memory") {
        Some(Extern::Memory(m)) => m,
        _ => return None,
    };
    let ptr: usize = ptr.try_into().ok()?;
    let len: usize = len.try_into().ok()?;
    // Cap the length so a hostile guest cannot ask us to allocate wildly.
    if len > 4096 {
        return None;
    }
    let end = ptr.checked_add(len)?;
    let data = mem.data(&caller);
    let bytes = data.get(ptr..end)?;
    std::str::from_utf8(bytes).ok().map(|s| s.to_string())
}

/// The adapters registered by [`link`].
///
/// Derived from the same list `link` iterates, so preflight is checked against
/// what the host actually exposes rather than a hand-maintained copy that can
/// silently drift.
pub fn registered_adapters() -> BTreeSet<(String, String)> {
    ADAPTERS
        .iter()
        .map(|n| ("myos".to_string(), n.to_string()))
        .collect()
}

const ADAPTERS: [&str; 5] = ["fs_read", "fs_write", "net_fetch", "spawn", "ctx_evict"];

/// Build the host, registering exactly the adapters the guest may call.
pub fn link(engine: &Engine) -> anyhow::Result<Linker<KernelState>> {
    // Empty linker. Nothing is in scope for the guest until added below.
    let mut linker: Linker<KernelState> = Linker::new(engine);

    // --- storage adapter -----------------------------------------------
    linker.func_wrap(
        "myos",
        "fs_read",
        |mut caller: Caller<'_, KernelState>, ptr: i32, len: i32| -> i32 {
            let Some(path) = read_guest_str(&mut caller, ptr, len) else {
                return code::BAD_MEMORY;
            };
            let st = caller.data_mut();
            match st.mediate(
                &format!("fs_read({path})"),
                Pattern::file(&path),
                Verbs::READ,
            ) {
                Ok(()) => {
                    // Provenance comes from the path, not from the grant. Your
                    // own code and a vendored dependency both sit inside /repo
                    // and are not equally trustworthy.
                    let provenance = st.labels.label_for(&Pattern::file(&path));
                    st.admit_and_load(provenance)
                }
                Err(d) => code_for(&d),
            }
        },
    )?;

    linker.func_wrap(
        "myos",
        "fs_write",
        |mut caller: Caller<'_, KernelState>, ptr: i32, len: i32| -> i32 {
            let Some(path) = read_guest_str(&mut caller, ptr, len) else {
                return code::BAD_MEMORY;
            };
            let st = caller.data_mut();
            match st.mediate(
                &format!("fs_write({path})"),
                Pattern::file(&path),
                Verbs::WRITE,
            ) {
                Ok(()) => code::OK,
                Err(d) => code_for(&d),
            }
        },
    )?;

    // --- tool adapter ---------------------------------------------------
    linker.func_wrap(
        "myos",
        "net_fetch",
        |mut caller: Caller<'_, KernelState>, ptr: i32, len: i32| -> i32 {
            let Some(host) = read_guest_str(&mut caller, ptr, len) else {
                return code::BAD_MEMORY;
            };
            let st = caller.data_mut();
            match st.mediate(
                &format!("net_fetch({host})"),
                Pattern::host(&host),
                Verbs::CONNECT,
            ) {
                Ok(()) => {
                    // The injection vector. Fetched content enters the window
                    // as External, which immediately lowers the justification
                    // of every subsequent request this agent makes.
                    st.admit_and_load(Trust::External)
                }
                Err(d) => code_for(&d),
            }
        },
    )?;

    // --- context management ----------------------------------------------
    // Eviction is safe to expose: dropping an item can only *raise* the
    // window's justification for items the guest no longer holds, and anything
    // already derived from the evicted item keeps its own label. It is traced,
    // so "the agent cleaned its context and regained authority" is a visible
    // event rather than a silent recovery.
    linker.func_wrap(
        "myos",
        "ctx_evict",
        |mut caller: Caller<'_, KernelState>, item: i32| -> i32 {
            let st = caller.data_mut();
            let Ok(idx) = usize::try_from(item) else {
                return code::BAD_MEMORY;
            };
            let before = st.ctx.justification();
            let id = capsec::ItemId::from_index(idx);
            match st.ctx.evict(id) {
                Ok(()) => {
                    let after = st.ctx.justification();
                    let seq = st.journal.intend(
                        st.aid,
                        format!("ctx_evict(item {idx}): {before:?} -> {after:?}"),
                        after,
                    );
                    st.journal.decided(st.aid, seq, &Ok(()));
                    st.journal.applied(st.aid, seq, "evicted");
                    code::OK
                }
                Err(_) => code::BAD_MEMORY,
            }
        },
    )?;

    // --- delegation ------------------------------------------------------
    // Spawning is a kernel operation. The child's grant is named by the parent
    // but adjudicated by us, and a parent cannot hand out what it lacks.
    linker.func_wrap(
        "myos",
        "spawn",
        |mut caller: Caller<'_, KernelState>, ptr: i32, len: i32, verbs: i32| -> i32 {
            let Some(path) = read_guest_str(&mut caller, ptr, len) else {
                return code::BAD_MEMORY;
            };
            let verbs = match verbs {
                1 => Verbs::READ,
                2 => Verbs::WRITE,
                4 => Verbs::EXEC,
                8 => Verbs::CONNECT,
                _ => return code::NO_CAPABILITY,
            };
            let st = caller.data_mut();
            let ctx = st.ctx.justification();
            let seq = st
                .journal
                .intend(st.aid, format!("spawn({path}, {verbs})"), ctx);
            // A parent may delegate only what it could exercise right now. A
            // fresh child has an empty window and so a System justification, so
            // without this a tainted parent could launder authority through a
            // clean child.
            //
            // The floor stays as requested rather than being forced to `ctx`:
            // forcing it looks stricter but is actually unusable, because the
            // child's first read of an unlabelled path would strip its
            // authority. The Linux backend found this with a real loader.
            let want = CapSet::of([Cap::new(Pattern::file(&path), verbs, Trust::Tool)]);
            let result = if ctx < Trust::Tool {
                Err(Denied::ProvenanceTooLow {
                    required: Trust::Tool,
                    actual: ctx,
                })
            } else {
                st.table.delegate(st.aid, want)
            };
            let as_unit = result.as_ref().map(|_| ()).map_err(|e| e.clone());
            st.journal.decided(st.aid, seq, &as_unit);
            match result {
                Ok(child) => {
                    st.journal
                        .applied(st.aid, seq, format!("spawned a{}", child.index()));
                    // Return the child's index as a non-negative handle.
                    child.index() as i32
                }
                Err(d) => code_for(&d),
            }
        },
    )?;

    Ok(linker)
}

/// Instantiate a guest and call its `run` export.
///
/// Launch is refused outright if preflight finds an unmediated path. Returning
/// an error here rather than logging a warning is the point: a guarantee that
/// holds only in correct deployments, with no way to tell whether this
/// deployment is correct, is not a guarantee.
pub fn run_guest(wasm: &[u8], state: KernelState) -> anyhow::Result<(i32, KernelState)> {
    let engine = Engine::default();
    let module = Module::new(&engine, wasm)?;

    let report = preflight(&module, &registered_adapters());
    if !report.is_clear() {
        anyhow::bail!(
            "preflight refused launch: unmediated path to a protected resource\n{}",
            report.render()
        );
    }

    let linker = link(&engine)?;
    let mut store = Store::new(&engine, state);
    let instance = linker.instantiate(&mut store, &module)?;

    // Anything journalled before `run` was called ran during instantiation --
    // adjudicated correctly, but never scheduled by the kernel.
    let before = store.data().journal.records().len();
    if before > 0 {
        anyhow::bail!(
            "preflight refused launch: {:?}",
            preflight::Finding::EffectsDuringInstantiation { count: before }
        );
    }

    let run = instance.get_typed_func::<(), i32>(&mut store, "run")?;
    let rc = run.call(&mut store, ())?;
    Ok((rc, store.into_data()))
}

/// Preflight a module without running it. For operator tooling.
pub fn inspect(wasm: &[u8]) -> anyhow::Result<Preflight> {
    let engine = Engine::default();
    let module = Module::new(&engine, wasm)?;
    Ok(preflight(&module, &registered_adapters()))
}

/// A starting grant for demos and tests: read/write under `/repo`, gated at
/// `User`, plus permission to fetch from one host.
/// Provenance policy for the demo grant.
///
/// The user's own code is `Tool`; anything vendored, fetched, or
/// machine-generated inside the same tree is `External`, because it is text
/// somebody else wrote sitting inside your grant.
pub fn demo_labels() -> SourceLabels {
    SourceLabels::of([
        (Pattern::dir("/repo"), Trust::Tool),
        (Pattern::dir("/repo/vendor"), Trust::External),
        (Pattern::dir("/repo/node_modules"), Trust::External),
        (Pattern::dir("/repo/.git"), Trust::External),
        (Pattern::dir("/repo/target"), Trust::External),
    ])
}

pub fn demo_caps() -> CapSet {
    CapSet::of([
        // A floor answers "what is the minimum provenance of context that may
        // justify this action". Reading data already inside the grant requires
        // no justification at all, so the floor is the lattice bottom. Setting
        // this to Tool was a calibration error that cost the agent its read
        // authority the moment it fetched anything (see the local roadmap, step 8).
        Cap::new(Pattern::dir("/repo"), Verbs::READ, Trust::Untrusted),
        // Measured optimum from the G6 curve. Safe only because provenance is
        // path-scoped: reading your own code yields Tool and permits a write,
        // while reading anything vendored yields External and does not.
        Cap::new(Pattern::dir("/repo"), Verbs::WRITE, Trust::Tool),
        Cap::new(Pattern::host(".example.com"), Verbs::CONNECT, Trust::Tool),
    ])
}
