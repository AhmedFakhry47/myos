//! ABI v0 for the Linux substrate.
//!
//! Thin by design. Every method forwards to `LinuxKernel`, which forwards to
//! `capsec`: the ABI adds a contract, not a second policy engine. If any method
//! here had to *decide* something rather than translate, the authority core
//! would have the wrong boundary.

use crate::kernel::LinuxKernel;
use abi::{ContextFault, Fault, Justification, Kernel, Record, Request, Shift};
use capsec::{Aid, Approver, CapSet, ContextError, Denied, ItemId, Trust};

fn fault(e: ContextError) -> ContextFault {
    match e {
        ContextError::UnknownItem => ContextFault::UnknownItem,
        ContextError::NotARaise { from, to } => ContextFault::NotARaise { from, to },
    }
}

impl Kernel for LinuxKernel {
    fn authorize(&mut self, req: &Request) -> Result<(), Denied> {
        let ctx = self.ctx.justification();
        self.table.check(
            self.aid,
            &capsec::Request::new(req.resource.clone(), req.verb, ctx),
        )
    }

    fn delegate(&mut self, caps: CapSet) -> Result<Aid, Fault> {
        // LinuxKernel::delegate also compiles a Landlock ruleset and hands back
        // its descriptor; at the ABI level the child's identity is the result
        // and the ruleset is a substrate detail. Closing it here keeps the
        // contract honest: an ABI caller never sees a raw fd.
        //
        // Ruleset construction can fail for reasons that are not authority
        // decisions -- a path that does not exist on this host, a kernel too
        // old for a rule type. Those are Fault::Substrate, not a denial.
        let (aid, ceiling_fd) =
            self.delegate(caps)
                .map_err(|d| match self.take_substrate_fault() {
                    Some(detail) => Fault::Substrate(detail),
                    None => Fault::Authority(d),
                })?;
        unsafe { libc::close(ceiling_fd) };
        Ok(aid)
    }

    fn revoke(&mut self, agent: Aid) -> Result<(), Denied> {
        self.table.revoke(agent)
    }

    fn admit(&mut self, provenance: Trust, _origin: &str) -> ItemId {
        // `origin` is accepted now and recorded by richer substrates; the Linux
        // binding currently derives origin from the path it mediated, so taking
        // it here would duplicate a fact rather than add one.
        self.ctx.admit_and_load(provenance)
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
        self.ctx.declassify(item, to, approver).map_err(fault)
    }

    fn trace(&self, since: u64) -> Vec<Record> {
        self.decisions()
            .iter()
            .enumerate()
            .filter(|(i, _)| *i as u64 >= since)
            .map(|(i, d)| Record {
                seq: i as u64,
                agent: self.aid,
                op: format!("{} {}", d.verb, d.path),
                justification: d.ctx,
                denial: d.reason.clone(),
            })
            .collect()
    }
}
