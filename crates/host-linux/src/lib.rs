//! myos Linux backend.
//!
//! Two enforcement tiers, split along a constraint of the kernel's primitives
//! rather than a preference of ours:
//!
//! - [`landlock`] is the **static ceiling**. Monotonic and irrevocable, so it
//!   enforces attenuation (I1) for free but cannot express a floor that moves.
//! - the seccomp supervisor is the **dynamic gate**, where provenance is
//!   consulted per call.
//!
//! `capsec` is reused unchanged: this crate contains no authority decisions,
//! only the translation of them into kernel mechanisms.
#![cfg(target_os = "linux")]

pub mod abi_impl;
pub mod control;
pub mod kernel;
pub mod landlock;
pub mod preflight;
pub mod proxy;
pub mod seccomp;
pub mod supervise;
