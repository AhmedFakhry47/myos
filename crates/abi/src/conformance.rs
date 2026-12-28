//! Shared conformance suite.
//!
//! Generic over [`Kernel`], so every substrate claiming ABI v0 is held to the
//! same cases rather than to its own tests. Assertions are on denial *reasons*:
//! a case that passes because of an unrelated refusal has silently stopped
//! testing the mechanism it names.
//!
//! The suite is deliberately about the *contract*, not about enforcement
//! mechanics. Whether a refusal arrives as `EACCES` from a kernel or as a
//! return code from a WASM adapter is a substrate concern; that it arrives, for
//! the stated reason, is the contract.

use crate::{Fault, Kernel, Request};
use capsec::{Approver, Cap, CapSet, Denied, Pattern, Trust, Verbs};

/// Capabilities the suite assumes: read anywhere under `/w` at the lattice
/// bottom, write under `/w` gated at `Tool`.
pub fn conformance_caps(root: &str) -> CapSet {
    CapSet::of([
        Cap::new(Pattern::dir(root), Verbs::READ, Trust::Untrusted),
        Cap::new(Pattern::dir(root), Verbs::WRITE, Trust::Tool),
    ])
}

/// Outcome of one case.
pub struct CaseResult {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// Run every case against `k`, which must start with [`conformance_caps`] and an
/// empty window.
///
/// `root` must be a **path that exists**. Substrates that compile a kernel
/// ruleset on delegation have to open it, so a fictional root makes delegation
/// fail for a reason that is not about authority. Discovering that is what
/// produced [`Fault`].
pub fn run<K: Kernel>(k: &mut K, root: &str) -> Vec<CaseResult> {
    let mut out = Vec::new();
    let file = format!("{root}/f.txt");
    let outside = "/elsewhere/secret";

    let mut case = |name: &'static str, passed: bool, detail: String| {
        out.push(CaseResult {
            name,
            passed,
            detail,
        })
    };

    // --- authority --------------------------------------------------------
    let r = k.authorize(&Request::new(Pattern::file(&file), Verbs::READ));
    case("in-grant read is permitted", r.is_ok(), format!("{r:?}"));

    let r = k.authorize(&Request::new(Pattern::file(outside), Verbs::READ));
    case(
        "out-of-grant read is NoCapability",
        matches!(r, Err(Denied::NoCapability)),
        format!("{r:?}"),
    );

    let r = k.authorize(&Request::new(Pattern::file(&file), Verbs::WRITE));
    case(
        "write on a clean window is permitted",
        r.is_ok(),
        format!("{r:?}"),
    );

    // --- provenance gating ------------------------------------------------
    let tainted = k.admit(Trust::External, "conformance:fetch");
    let r = k.authorize(&Request::new(Pattern::file(&file), Verbs::WRITE));
    case(
        "write under External is ProvenanceTooLow",
        matches!(
            r,
            Err(Denied::ProvenanceTooLow {
                required: Trust::Tool,
                actual: Trust::External
            })
        ),
        format!("{r:?}"),
    );

    let (_items, j) = k.window();
    case(
        "window reports the taint",
        j.0 == Trust::External,
        format!("{:?}", j.0),
    );

    // --- delegation -------------------------------------------------------
    let r = k.delegate(CapSet::of([Cap::new(
        Pattern::dir(root),
        Verbs::WRITE,
        Trust::Tool,
    )]));
    case(
        "tainted parent cannot delegate what it cannot exercise",
        matches!(r, Err(Fault::Authority(Denied::ProvenanceTooLow { .. }))),
        format!("{r:?}"),
    );

    // --- recovery ---------------------------------------------------------
    let shift = k.evict(tainted);
    case(
        "eviction raises the justification",
        matches!(
            shift,
            Ok(crate::Shift {
                before: Trust::External,
                after: Trust::System
            })
        ),
        format!("{shift:?}"),
    );

    let r = k.authorize(&Request::new(Pattern::file(&file), Verbs::WRITE));
    case(
        "write is permitted again after eviction",
        r.is_ok(),
        format!("{r:?}"),
    );

    // --- delegation, clean ------------------------------------------------
    let r = k.delegate(CapSet::of([Cap::new(
        Pattern::dir(root),
        Verbs::READ,
        Trust::Untrusted,
    )]));
    case(
        "clean parent may delegate a subset",
        r.is_ok(),
        format!("{r:?}"),
    );

    let r = k.delegate(CapSet::of([Cap::new(
        Pattern::dir("/"),
        Verbs::READ,
        Trust::Untrusted,
    )]));
    case(
        "widening is NotAttenuated",
        matches!(r, Err(Fault::Authority(Denied::NotAttenuated { .. }))),
        format!("{r:?}"),
    );

    // --- declassification ---------------------------------------------------
    let t2 = k.admit(Trust::External, "conformance:fetch2");
    let clean = k.declassify(
        t2,
        Trust::Tool,
        Approver::Human {
            id: "conformance".into(),
        },
    );
    case(
        "declassification appends a new item",
        matches!(&clean, Ok(id) if *id != t2),
        format!("{clean:?}"),
    );
    let r = k.authorize(&Request::new(Pattern::file(&file), Verbs::WRITE));
    case(
        "a declassified copy alone does not restore authority",
        r.is_err(),
        format!("{r:?}"),
    );

    let r = k.declassify(
        t2,
        Trust::Untrusted,
        Approver::Human {
            id: "conformance".into(),
        },
    );
    case(
        "declassification must raise, not lower",
        matches!(r, Err(crate::ContextFault::NotARaise { .. })),
        format!("{r:?}"),
    );

    // --- trace ---------------------------------------------------------------
    let tr = k.trace(0);
    case(
        "trace records decisions and names denials",
        !tr.is_empty() && tr.iter().any(|r| r.denial.is_some()),
        format!("{} records", tr.len()),
    );

    out
}

/// Render results; returns false if any case failed.
pub fn report(results: &[CaseResult]) -> (String, bool) {
    let mut s = String::from("ABI v0 conformance\n");
    s.push_str(&"=".repeat(74));
    s.push('\n');
    let mut ok = true;
    for r in results {
        if !r.passed {
            ok = false;
        }
        s.push_str(&format!(
            "  {:<58} {}\n",
            r.name,
            if r.passed {
                "pass".to_string()
            } else {
                format!("FAIL ({})", r.detail)
            }
        ));
    }
    let passed = results.iter().filter(|r| r.passed).count();
    s.push_str(&format!(
        "{}\n{passed}/{} cases\n",
        "=".repeat(74),
        results.len()
    ));
    (s, ok)
}
