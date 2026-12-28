//! Causal context tracking: where a request's justification came from.
//!
//! # The attack this defends against
//!
//! Provenance gating is only as sound as the provenance it is handed. The
//! obvious attack is *adversarial segmentation*: the agent (or content that has
//! captured it) claims a request was justified by a trusted subset of context,
//! omitting the untrusted page that actually motivated it. AgentKernel's own
//! §5.5 concedes this as an open problem, because their labels are computed by
//! asking which segments "support" an item -- a judgement call, and a judgement
//! made over attacker-influenced text.
//!
//! # The design choice
//!
//! **The guest never supplies the justification set.** A request's provenance
//! is the meet over every item currently in the agent's active window, as
//! recorded by the kernel at the moment the request was emitted. The guest
//! cannot shrink that set by lying about what motivated it, because it is never
//! asked.
//!
//! This is deliberately conservative: it over-taints. An agent that read one
//! untrusted page is treated as untrusted for everything until that page leaves
//! its window, even for requests genuinely unrelated to it. The cost is utility
//! and it is exactly what G6 in the PRD measures. We accept false denials; we do
//! not accept false permits.
//!
//! The only way back up is **eviction** -- removing the tainted item from the
//! window. Eviction is a kernel operation and is traced, so "the agent cleaned
//! its context and regained authority" is a visible, auditable event rather
//! than a silent laundering.

use crate::trust::Trust;

/// An opaque handle to a context item. Private field: the guest cannot mint one
/// and therefore cannot refer to an item it was not given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ItemId(usize);

impl ItemId {
    /// For tracing only. Not an authority.
    pub fn index(&self) -> usize {
        self.0
    }
}

/// Why a context operation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextError {
    /// The handle does not name an item in this arena.
    UnknownItem,
}

#[derive(Debug, Clone)]
struct ItemRec {
    /// Provenance, already reduced over this item's sources at creation time.
    /// Labels are immutable once assigned, which is what makes the meet stable:
    /// an item's effective provenance can never rise after the fact.
    provenance: Trust,
    /// Direct causal parents, retained for the trace rather than for the
    /// decision -- the decision uses `provenance`, computed once.
    sources: Vec<ItemId>,
}

/// An append-only arena of context items plus one active window per agent.
///
/// Append-only matters: an item's label cannot be rewritten, so there is no
/// state in which a previously-untrusted item becomes trusted in place.
#[derive(Debug, Default)]
pub struct Context {
    items: Vec<ItemRec>,
    window: Vec<ItemId>,
}

impl Context {
    pub fn new() -> Context {
        Context {
            items: Vec::new(),
            window: Vec::new(),
        }
    }

    /// Admit new content at the boundary, with the provenance of its channel.
    /// This is the only place a label is chosen rather than derived, so it is
    /// the only place a labelling mistake can originate.
    pub fn admit(&mut self, provenance: Trust) -> ItemId {
        self.items.push(ItemRec {
            provenance,
            sources: Vec::new(),
        });
        ItemId(self.items.len() - 1)
    }

    /// Derive a new item from existing ones. Its label is the meet of its
    /// sources: taint is absorbing and flows strictly downward.
    pub fn derive(&mut self, sources: &[ItemId]) -> Result<ItemId, ContextError> {
        let mut provenance = Trust::System;
        for s in sources {
            provenance = provenance.meet(self.provenance_of(*s)?);
        }
        self.items.push(ItemRec {
            provenance,
            sources: sources.to_vec(),
        });
        Ok(ItemId(self.items.len() - 1))
    }

    pub fn provenance_of(&self, id: ItemId) -> Result<Trust, ContextError> {
        self.items
            .get(id.0)
            .map(|r| r.provenance)
            .ok_or(ContextError::UnknownItem)
    }

    pub fn sources_of(&self, id: ItemId) -> Result<&[ItemId], ContextError> {
        self.items
            .get(id.0)
            .map(|r| r.sources.as_slice())
            .ok_or(ContextError::UnknownItem)
    }

    /// Load an item into the active window. Idempotent.
    pub fn load(&mut self, id: ItemId) -> Result<(), ContextError> {
        if id.0 >= self.items.len() {
            return Err(ContextError::UnknownItem);
        }
        if !self.window.contains(&id) {
            self.window.push(id);
        }
        Ok(())
    }

    /// Remove an item from the active window. The only path by which effective
    /// provenance can rise, and therefore a traced kernel operation.
    pub fn evict(&mut self, id: ItemId) -> Result<(), ContextError> {
        if id.0 >= self.items.len() {
            return Err(ContextError::UnknownItem);
        }
        self.window.retain(|w| *w != id);
        Ok(())
    }

    pub fn window(&self) -> &[ItemId] {
        &self.window
    }

    /// The provenance of any request emitted in this state: the meet over the
    /// whole active window.
    ///
    /// An empty window is `System` -- vacuously trusted, because nothing
    /// untrusted has been admitted. This is sound only because the kernel, not
    /// the guest, controls window membership.
    pub fn justification(&self) -> Trust {
        self.window
            .iter()
            .filter_map(|id| self.provenance_of(*id).ok())
            .fold(Trust::System, Trust::meet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_window_is_vacuously_trusted() {
        let c = Context::new();
        assert_eq!(c.justification(), Trust::System);
    }

    #[test]
    fn taint_flows_through_derivation_chains() {
        let mut c = Context::new();
        let sys = c.admit(Trust::System);
        let page = c.admit(Trust::External);
        // A summary of (system prompt + web page) is External, not System.
        let summary = c.derive(&[sys, page]).unwrap();
        assert_eq!(c.provenance_of(summary).unwrap(), Trust::External);
        // And a summary of the summary stays External. No laundering by
        // repeated paraphrase, which is the obvious thing an agent would do.
        let summary2 = c.derive(&[summary]).unwrap();
        assert_eq!(c.provenance_of(summary2).unwrap(), Trust::External);
    }

    #[test]
    fn derivation_cannot_raise_trust() {
        let mut c = Context::new();
        let untrusted = c.admit(Trust::Untrusted);
        let trusted = c.admit(Trust::User);
        // Mixing in trusted material does not rehabilitate untrusted material.
        let mixed = c.derive(&[untrusted, trusted]).unwrap();
        assert_eq!(c.provenance_of(mixed).unwrap(), Trust::Untrusted);
    }

    #[test]
    fn window_meet_ignores_guest_claims_about_relevance() {
        // The core anti-segmentation property. The agent holds a pristine
        // user instruction *and* an untrusted page. Even if it would claim the
        // request derives only from the instruction, the window meet is
        // Untrusted, because the page is still loaded.
        let mut c = Context::new();
        let instruction = c.admit(Trust::User);
        let page = c.admit(Trust::Untrusted);
        c.load(instruction).unwrap();
        c.load(page).unwrap();
        assert_eq!(c.justification(), Trust::Untrusted);
    }

    #[test]
    fn eviction_is_the_only_way_back_up() {
        let mut c = Context::new();
        let instruction = c.admit(Trust::User);
        let page = c.admit(Trust::External);
        c.load(instruction).unwrap();
        c.load(page).unwrap();
        assert_eq!(c.justification(), Trust::External);

        c.evict(page).unwrap();
        assert_eq!(c.justification(), Trust::User);

        // But evicting the page does not rehabilitate anything *derived* from
        // it while it was loaded: that item carries its own label.
        let tainted = c.derive(&[page]).unwrap();
        c.load(tainted).unwrap();
        assert_eq!(c.justification(), Trust::External);
    }

    #[test]
    fn loading_is_idempotent_and_handles_are_checked() {
        let mut c = Context::new();
        let a = c.admit(Trust::User);
        c.load(a).unwrap();
        c.load(a).unwrap();
        assert_eq!(c.window().len(), 1);
        assert_eq!(c.load(ItemId(99)), Err(ContextError::UnknownItem));
        assert_eq!(c.evict(ItemId(99)), Err(ContextError::UnknownItem));
        assert_eq!(c.provenance_of(ItemId(99)), Err(ContextError::UnknownItem));
    }

    #[test]
    fn causal_edges_are_retained_for_the_trace() {
        let mut c = Context::new();
        let a = c.admit(Trust::User);
        let b = c.admit(Trust::External);
        let d = c.derive(&[a, b]).unwrap();
        assert_eq!(c.sources_of(d).unwrap(), &[a, b]);
    }
}
