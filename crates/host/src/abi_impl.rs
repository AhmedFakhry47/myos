//! ABI v0 for the WASM substrate.
//!
//! Closes the gap the spec table recorded: the adapters here predate the
//! contract, so until now `host` was a substrate that did not implement the
//! interface its own project defines. That is the cost of writing bindings
//! before an ABI, and leaving it unfixed would have meant the conformance suite
//! only ever ran against one implementation — which is exactly the situation a
//! shared suite exists to prevent.
//!
//! Thin, like the Linux implementation: every method forwards to `KernelState`,
//! which forwards to `capsec`. Nothing here decides anything.

use crate::journal::Phase;
use crate::KernelState;
use abi::{ContextFault, Fault, Justification, Kernel, Record, Request, Shift};
use capsec::{Aid, Approver, CapSet, ContextError, Denied, ItemId, Trust};

fn fault(e: ContextError) -> ContextFault {
    match e {
        ContextError::UnknownItem => ContextFault::UnknownItem,
        ContextError::NotARaise { from, to } => ContextFault::NotARaise { from, to },
    }
}

impl Kernel for KernelState {
    fn authorize(&mut self, req: &Request) -> Result<(), Denied> {
        // Deliberately `table.check` rather than `mediate`: authorize answers a
        // question and must not journal an intent. An ABI caller polling "may
        // I?" should not pollute the trace with effects that never happened.
        let ctx = self.ctx.justification();
        self.table.check(
            self.aid,
            &capsec::Request::new(req.resource.clone(), req.verb, ctx),
        )
    }

    fn delegate(&mut self, caps: CapSet) -> Result<Aid, Fault> {
        // A parent may delegate only what it could exercise right now; a fresh
        // child has an empty window and so a vacuously trusted justification.
        let ctx = self.ctx.justification();
        for c in caps.iter() {
            if ctx < c.floor {
                return Err(Fault::Authority(Denied::ProvenanceTooLow {
                    required: c.floor,
                    actual: ctx,
                }));
            }
        }
        // No kernel ruleset to compile on this substrate, so there is no
        // Fault::Substrate path here. The variant still exists in the contract
        // because another substrate needs it.
        self.table
            .delegate(self.aid, caps)
            .map_err(Fault::Authority)
    }

    fn revoke(&mut self, agent: Aid) -> Result<(), Denied> {
        self.table.revoke(agent)
    }

    fn admit(&mut self, provenance: Trust, _origin: &str) -> ItemId {
        ItemId::from_index(self.admit_and_load(provenance) as usize)
    }

    fn derive(&mut self, sources: &[ItemId]) -> Result<ItemId, ContextFault> {
        self.ctx.derive(sources).map_err(fault)
    }

    fn load(&mut self, item: ItemId) -> Result<(), ContextFault> {
        self.ctx.load(item).map_err(fault)
    }

    fn evict(&mut self, item: ItemId) -> Result<Shift, ContextFault> {
        let before = self.ctx.justification();
        self.ctx.evict(item).map_err(fault)?;
        Ok(Shift {
            before,
            after: self.ctx.justification(),
        })
    }

    fn window(&self) -> (Vec<(ItemId, Trust)>, Justification) {
        let items = self
            .ctx
            .window()
            .iter()
            .filter_map(|id| self.ctx.provenance_of(*id).ok().map(|t| (*id, t)))
            .collect();
        (items, Justification(self.ctx.justification()))
    }

    fn declassify(
        &mut self,
        item: ItemId,
        to: Trust,
        approver: Approver,
    ) -> Result<ItemId, ContextFault> {
        self.declassify_with_approval(item, to, approver)
            .map_err(fault)
    }

    fn trace(&self, since: u64) -> Vec<Record> {
        // The journal records intent, decision and application as separate
        // phases; the ABI's Record is one decision, so only Decided phases are
        // projected. The intent that preceded each one stays in the journal for
        // the trace-ahead ordering properties.
        self.journal
            .records()
            .iter()
            .filter(|r| r.seq.0 >= since)
            .filter_map(|r| match &r.phase {
                Phase::Decided { allowed, reason } => Some(Record {
                    seq: r.seq.0,
                    agent: r.aid,
                    op: format!("decision(allowed={allowed})"),
                    justification: self.ctx.justification(),
                    denial: reason.clone(),
                }),
                _ => None,
            })
            .collect()
    }
}
