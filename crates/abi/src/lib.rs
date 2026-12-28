//! myos ABI v0 — the contract, as types.
//!
//! The normative document is `spec/ABI-v0.md`. This crate exists so the contract
//! is checked by the compiler rather than by prose: a substrate claiming ABI v0
//! implements [`Kernel`], and the shared conformance suite runs against it.
//!
//! Having written per-substrate adapters *before* a contract is the reason this
//! crate exists, and the WASM host's status in the spec table is the cost of
//! that ordering.
#![forbid(unsafe_code)]

pub mod conformance;

use capsec::{Aid, CapSet, Denied, ItemId, Pattern, Trust, Verbs};

/// Which callers may invoke an operation.
///
/// The class is part of an operation's identity. Where an operation's *absence*
/// from a class is the guarantee — `declassify` for agents — the operation must
/// not be nameable by that caller at all, rather than refused at runtime. A
/// check can be misconfigured; an absent verb cannot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Agent code, directly.
    Agent,
    /// The substrate binding only. Admitting content is how provenance enters
    /// the system; an agent that could label its own inputs could launder
    /// anything.
    Adapter,
    /// A human, or a pre-approved deterministic sanitiser.
    Operator,
}

/// A resource plus the verb being requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub resource: Pattern,
    pub verb: Verbs,
}

impl Request {
    pub fn new(resource: Pattern, verb: Verbs) -> Request {
        Request { resource, verb }
    }
}

/// Effective provenance of anything the agent emits in the current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Justification(pub Trust);

/// Result of an eviction: what the justification was, and what it became.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shift {
    pub before: Trust,
    pub after: Trust,
}

/// Why an operation failed, when the cause may not be an authority decision.
///
/// Added in response to the conformance suite: the Linux substrate must compile
/// a kernel ruleset to delegate, which can fail for reasons that have nothing
/// to do with authority — a path that does not exist, an unsupported ABI level.
/// With only [`Denied`] available, that surfaced as `NoCapability`, which
/// asserts the caller lacks authority when in fact the request was never
/// adjudicated. A denial that names the wrong invariant is worse than no
/// denial, because it sends an operator to debug a policy that is correct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The request was adjudicated and refused.
    Authority(Denied),
    /// The request could not be adjudicated. Not a policy outcome.
    Substrate(String),
}

impl From<Denied> for Fault {
    fn from(d: Denied) -> Fault {
        Fault::Authority(d)
    }
}

/// Why a context operation failed. Distinct from [`Denied`], which is about
/// authority: conflating "you may not" with "that item does not exist" would
/// lose information an auditor needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextFault {
    UnknownItem,
    NotARaise { from: Trust, to: Trust },
}

/// One recorded decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub agent: Aid,
    pub op: String,
    pub justification: Trust,
    /// `None` for an allow; the invariant that fired otherwise.
    pub denial: Option<Denied>,
}

/// ABI v0.
///
/// Operations are grouped by privilege class in `spec/ABI-v0.md`; the grouping
/// is documented per method here rather than encoded in the type system,
/// because a substrate may expose different subsets to different transports
/// (an in-process adapter, a socket, a syscall shim) and the transport is where
/// the class is enforced.
pub trait Kernel {
    // ---- authority -------------------------------------------------------

    /// `[AGENT]` Would this effect be permitted, right now?
    ///
    /// Pure: a function of the agent table, the request, and the current
    /// justification. No I/O, no clock, no model call.
    fn authorize(&mut self, req: &Request) -> Result<(), Denied>;

    /// `[AGENT]` Delegate a narrower capability set to a child.
    ///
    /// Must refuse unless the request is a subset of the caller's authority
    /// **and** the caller could exercise it now. The second clause is what stops
    /// a tainted parent laundering authority through a fresh child whose empty
    /// window is vacuously trusted.
    fn delegate(&mut self, caps: CapSet) -> Result<Aid, Fault>;

    /// `[AGENT]` Invalidate an agent and, structurally, its entire subtree.
    fn revoke(&mut self, agent: Aid) -> Result<(), Denied>;

    // ---- context ---------------------------------------------------------

    /// `[ADAPTER]` Admit new content with a chosen label.
    ///
    /// The only operation that chooses a label rather than deriving one, and
    /// therefore the only place a labelling mistake can originate.
    fn admit(&mut self, provenance: Trust, origin: &str) -> ItemId;

    /// `[ADAPTER]` Derive an item from existing ones, labelled with their meet.
    fn derive(&mut self, sources: &[ItemId]) -> Result<ItemId, ContextFault>;

    /// `[ADAPTER]` Place an item in the active window.
    fn load(&mut self, item: ItemId) -> Result<(), ContextFault>;

    /// `[AGENT]` Drop an item from the active window.
    ///
    /// Agent-reachable because it asserts only "I am no longer holding this",
    /// which the arbiter can make true unilaterally.
    fn evict(&mut self, item: ItemId) -> Result<Shift, ContextFault>;

    /// `[AGENT]` What is currently held, and what it adds up to.
    fn window(&self) -> (Vec<(ItemId, Trust)>, Justification);

    /// `[OPERATOR]` Raise an item's trust under a named authority.
    ///
    /// Appends rather than mutates: the tainted original keeps its label, so a
    /// declassified copy alone restores nothing until the original is evicted.
    fn declassify(
        &mut self,
        item: ItemId,
        to: Trust,
        approver: capsec::Approver,
    ) -> Result<ItemId, ContextFault>;

    // ---- trace -----------------------------------------------------------

    /// `[AGENT]` Decisions recorded at or after `since`.
    fn trace(&self, since: u64) -> Vec<Record>;
}
