//! `capsec` — the deterministic authority core of myos.
//!
//! # What this crate is
//!
//! The trusted computing base for authority decisions, and deliberately
//! nothing else. It contains no I/O, no async, no network, no model calls, and
//! no dependencies. Every decision is a pure function of the agent table and
//! the request. That is the point: the TCB must be small enough to model-check
//! and boring enough to audit.
//!
//! # The three invariants
//!
//! - **I1 — Monotonic attenuation.** Along any root-to-leaf delegation path,
//!   authority is non-increasing. No agent holds a grant its parent did not.
//! - **I2 — Structural revocation.** Revoking an agent atomically invalidates
//!   its entire subtree, with no propagation step to race against.
//! - **I3 — Provenance gating.** A grant is usable only when the provenance of
//!   the context that justified the request meets the grant's trust floor.
//!
//! I1 and I2 are classical capability properties. I3 is the contribution: it
//! answers the confused-deputy problem with a decidable rule instead of an LLM
//! judgement, which keeps the manipulable component out of the TCB.
//!
//! These invariants are specified in TLA+ under `model/` and checked by TLC.
//! The Rust here is intended to be a faithful refinement of that spec; the
//! refinement itself is not mechanically proven (see `docs/ARCHITECTURE.md`).

#![forbid(unsafe_code)]

pub mod cap;
pub mod context;
pub mod labels;
pub mod table;
pub mod trust;

pub use cap::{Cap, CapSet, Pattern, Verbs};
pub use context::{Approver, Context, ContextError, ItemId};
pub use labels::SourceLabels;
pub use table::{Aid, Denied, Request, Table, MAX_DEPTH};
pub use trust::Trust;
