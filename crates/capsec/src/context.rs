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

    /// Rebuild a handle from a guest-supplied integer.
    ///
    /// Safe to expose precisely because an `ItemId` grants nothing: the only
    /// guest-reachable operation taking one is eviction, which can only
    /// *remove* an item from the window, and unknown ids are refused. Contrast
    /// `Aid`, which has no such constructor because it does name authority.
    pub fn from_index(i: usize) -> ItemId {
        ItemId(i)
    }
}

/// Why a context operation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextError {
    /// The handle does not name an item in this arena.
    UnknownItem,
    /// Declassification was asked to lower or preserve a label. Lowering is
    /// what `derive` is for; declassification exists only to raise, and
    /// conflating the two would hide a raise inside an ordinary operation.
    NotARaise { from: Trust, to: Trust },
}

/// Who authorised a label raise.
///
/// Declassification is the one operation that can increase trust, so it is the
/// one operation that must be attributable. There is deliberately no
/// `Approver::Agent`: an agent that could declassify its own context would
/// launder taint at will, which is the entire attack we are preventing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approver {
    /// A human took responsibility for this content.
    Human { id: String },
    /// A deterministic, audited transformation the operator has pre-approved
    /// (e.g. a strict schema parser that cannot carry prose through).
    Sanitiser { name: String },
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
    /// Set when this item's label exceeds the meet of its sources, naming who
    /// authorised the difference. `None` for every ordinary item, so an
    /// auditor can find every laundering event by filtering on `Some`.
    declassified_by: Option<Approver>,
}

/// An append-only arena of context items plus one active window per agent.
///
/// Append-only matters: an item's label cannot be rewritten, so there is no
/// state in which a previously-untrusted item becomes trusted in place.
#[derive(Debug)]
pub struct Context {
    items: Vec<ItemRec>,
    window: Vec<ItemId>,
    /// Running meet over `window`.
    ///
    /// Recomputing this per request is O(window), and a supervised process
    /// makes one request per `openat` while the window grows by one per
    /// permitted read — so the naive version is quadratic over a session. A
    /// microbenchmark found it as 58us per gated call against a 251ns
    /// decision, with a p99 that climbed as the window grew.
    ///
    /// Caching is safe here precisely because the lattice meet is monotone
    /// under `load`: adding an item can only lower the result, so the cache is
    /// updated in O(1). `evict` is the only operation that can raise it, and
    /// that recomputes from scratch. `cached_justification_matches_recomputed`
    /// asserts the two agree, because a stale cache in a security decision
    /// would be a silent authority escalation.
    justification: Trust,
}

/// Hand-written rather than derived: deriving would require `Trust: Default`,
/// and a default trust level is implicit authority of exactly the kind the
/// engineering rules forbid. `System` is correct *here* only because an empty
/// window is vacuously trusted, which is a property of the window and not of
/// the lattice.
impl Default for Context {
    fn default() -> Context {
        Context::new()
    }
}

impl Context {
    pub fn new() -> Context {
        Context {
            items: Vec::new(),
            window: Vec::new(),
            // Vacuously trusted: nothing untrusted has been admitted.
            justification: Trust::System,
        }
    }

    /// Admit new content at the boundary, with the provenance of its channel.
    /// This is the only place a label is chosen rather than derived, so it is
    /// the only place a labelling mistake can originate.
    pub fn admit(&mut self, provenance: Trust) -> ItemId {
        self.items.push(ItemRec {
            provenance,
            sources: Vec::new(),
            declassified_by: None,
        });
        ItemId(self.items.len() - 1)
    }

    /// Admit new content and load it in one step.
    ///
    /// `load` must check `window.contains(id)` to stay idempotent, which is a
    /// linear scan. A freshly minted id cannot already be in the window, so
    /// this skips the scan — removing the last O(window) step from the
    /// per-request path. The microbenchmark showed the remainder as ~6.7us per
    /// gated call against a 199ns decision.
    pub fn admit_and_load(&mut self, provenance: Trust) -> ItemId {
        let id = self.admit(provenance);
        self.window.push(id);
        self.justification = self.justification.meet(provenance);
        id
    }

    /// Raise trust, under a named authority.
    ///
    /// This is the escape valve for over-tainting, and it is deliberately
    /// awkward:
    ///
    /// - It **appends** rather than mutating. The tainted original keeps its
    ///   label forever, so anything already derived from it stays tainted and
    ///   the audit trail is not rewritten.
    /// - It requires an [`Approver`]. There is no path by which agent code
    ///   reaches this function: the host registers no adapter for it.
    /// - The result is a *new item* which must still be loaded, and the
    ///   original must still be evicted, for the window to actually rise.
    ///
    /// Declassification is therefore always a visible, attributable event
    /// rather than a silent recovery.
    pub fn declassify(
        &mut self,
        id: ItemId,
        to: Trust,
        approver: Approver,
    ) -> Result<ItemId, ContextError> {
        let from = self.provenance_of(id)?;
        if to <= from {
            return Err(ContextError::NotARaise { from, to });
        }
        self.items.push(ItemRec {
            provenance: to,
            sources: vec![id],
            declassified_by: Some(approver),
        });
        Ok(ItemId(self.items.len() - 1))
    }

    /// Who authorised this item's label, if it was raised.
    pub fn declassified_by(&self, id: ItemId) -> Result<Option<&Approver>, ContextError> {
        self.items
            .get(id.0)
            .map(|r| r.declassified_by.as_ref())
            .ok_or(ContextError::UnknownItem)
    }

    /// Every laundering event in this arena, for the audit report.
    pub fn declassifications(&self) -> Vec<(ItemId, &Approver)> {
        self.items
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.declassified_by.as_ref().map(|a| (ItemId(i), a)))
            .collect()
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
            declassified_by: None,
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
            let label = self.provenance_of(id)?;
            self.window.push(id);
            // Monotone: loading can only lower the meet.
            self.justification = self.justification.meet(label);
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
        // The only operation that can raise the meet, so the only one that
        // must recompute. Rare relative to load.
        self.justification = self.recompute_justification();
        Ok(())
    }

    pub fn window(&self) -> &[ItemId] {
        &self.window
    }

    fn recompute_justification(&self) -> Trust {
        self.window
            .iter()
            .filter_map(|id| self.provenance_of(*id).ok())
            .fold(Trust::System, Trust::meet)
    }

    /// The provenance of any request emitted in this state: the meet over the
    /// whole active window.
    ///
    /// An empty window is `System` -- vacuously trusted, because nothing
    /// untrusted has been admitted. This is sound only because the kernel, not
    /// the guest, controls window membership.
    pub fn justification(&self) -> Trust {
        self.justification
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
    fn declassification_appends_and_leaves_the_original_tainted() {
        let mut c = Context::new();
        let page = c.admit(Trust::External);
        let clean = c
            .declassify(page, Trust::User, Approver::Human { id: "ahmed".into() })
            .unwrap();

        // The raise applies to the new item only.
        assert_eq!(c.provenance_of(clean).unwrap(), Trust::User);
        assert_eq!(c.provenance_of(page).unwrap(), Trust::External);

        // And it is attributable.
        assert!(matches!(
            c.declassified_by(clean).unwrap(),
            Some(Approver::Human { .. })
        ));
        assert!(c.declassified_by(page).unwrap().is_none());
        assert_eq!(c.declassifications().len(), 1);
    }

    #[test]
    fn declassification_does_not_rehabilitate_prior_derivations() {
        // Anything derived from the page while it was tainted stays tainted.
        // Declassifying the page afterwards must not retroactively clean the
        // items it already contaminated.
        let mut c = Context::new();
        let page = c.admit(Trust::External);
        let earlier = c.derive(&[page]).unwrap();

        let _clean = c
            .declassify(page, Trust::User, Approver::Human { id: "ahmed".into() })
            .unwrap();

        assert_eq!(c.provenance_of(earlier).unwrap(), Trust::External);
    }

    #[test]
    fn declassification_must_actually_raise() {
        let mut c = Context::new();
        let item = c.admit(Trust::User);
        assert_eq!(
            c.declassify(item, Trust::External, Approver::Human { id: "x".into() }),
            Err(ContextError::NotARaise {
                from: Trust::User,
                to: Trust::External
            })
        );
        assert_eq!(
            c.declassify(item, Trust::User, Approver::Human { id: "x".into() }),
            Err(ContextError::NotARaise {
                from: Trust::User,
                to: Trust::User
            })
        );
    }

    #[test]
    fn window_only_rises_once_the_original_is_evicted() {
        // The whole point of appending: a declassified copy existing is not
        // enough, because the tainted original is still in the window.
        let mut c = Context::new();
        let page = c.admit(Trust::External);
        c.load(page).unwrap();
        let clean = c
            .declassify(page, Trust::User, Approver::Human { id: "ahmed".into() })
            .unwrap();
        c.load(clean).unwrap();
        assert_eq!(c.justification(), Trust::External, "original still loaded");

        c.evict(page).unwrap();
        assert_eq!(c.justification(), Trust::User);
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
    fn admit_and_load_agrees_with_the_two_step_form() {
        // The fast path must be observationally identical to admit + load, or
        // it is a correctness hole rather than an optimisation.
        let mut slow = Context::new();
        let mut fast = Context::new();
        for t in [Trust::User, Trust::External, Trust::Tool, Trust::Untrusted] {
            let id = slow.admit(t);
            slow.load(id).unwrap();
            fast.admit_and_load(t);
            assert_eq!(slow.justification(), fast.justification());
            assert_eq!(slow.window().len(), fast.window().len());
        }
        assert_eq!(fast.justification(), fast.recompute_justification());
    }

    #[test]
    fn cached_justification_matches_recomputed() {
        // The cache lives on a security decision path, so it is checked against
        // the definition rather than trusted. Exercises interleaved
        // admit/derive/load/evict, including the eviction case that is the only
        // one allowed to raise the result.
        let mut c = Context::new();
        let labels = [
            Trust::System,
            Trust::External,
            Trust::User,
            Trust::Untrusted,
            Trust::Tool,
        ];
        let mut ids = Vec::new();
        for (i, t) in labels.iter().enumerate() {
            let id = c.admit(*t);
            ids.push(id);
            c.load(id).unwrap();
            assert_eq!(
                c.justification(),
                c.recompute_justification(),
                "after loading item {i}"
            );
        }
        let derived = c.derive(&ids).unwrap();
        c.load(derived).unwrap();
        assert_eq!(c.justification(), c.recompute_justification());

        for (i, id) in ids.iter().enumerate() {
            c.evict(*id).unwrap();
            assert_eq!(
                c.justification(),
                c.recompute_justification(),
                "after evicting item {i}"
            );
        }
        c.evict(derived).unwrap();
        assert_eq!(c.justification(), Trust::System, "empty window");
        assert_eq!(c.justification(), c.recompute_justification());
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
