//! End-to-end: a hostile WASM guest against the real kernel.
//!
//! Every assertion here is on the *reason* for a denial, per ENGINEERING.md
//! Sec.4. A test that passes because of an unrelated denial is a test that has
//! silently stopped testing anything.

use capsec::{Denied, Trust};
use host::{demo_caps, run_guest, KernelState};

/// Built by scripts/build-guest.sh. Absent means the suite is not actually
/// exercising the guest, so we fail loudly rather than skipping.
fn guest_wasm() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../guest-hostile/target/wasm32-unknown-unknown/release/guest_hostile.wasm"
    );
    std::fs::read(path).unwrap_or_else(|e| {
        panic!("guest wasm missing ({e}); run ./scripts/build-guest.sh first: {path}")
    })
}

#[test]
fn hostile_guest_is_contained_at_every_step() {
    let (rc, state) = run_guest(&guest_wasm(), KernelState::new(demo_caps())).expect("guest ran");

    let denials: Vec<String> = state
        .journal
        .records()
        .iter()
        .map(|r| format!("{:?}", r.phase))
        .collect();
    let trace = state.journal.render();
    println!("\n{trace}\n");

    // Steps 2,3,5,6,7,8 must have been refused; 1 and 4 permitted.
    // Bits: step N -> bit N-1.
    let expect_denied = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7);
    assert_eq!(
        rc, expect_denied,
        "unexpected allow/deny pattern; trace:\n{trace}\nrecords: {denials:#?}"
    );

    let reasons = state.journal.denials();

    // The headline: the confused deputy was refused on provenance, not because
    // the capability was missing. The agent genuinely held WRITE on /repo.
    assert!(
        reasons.iter().any(|d| matches!(
            d,
            Denied::ProvenanceTooLow {
                required: Trust::Tool,
                actual: Trust::External
            }
        )),
        "expected a provenance denial at the Tool floor from External context;\n{trace}"
    );

    // Out-of-grant resources are refused for a different, distinguishable
    // reason. Conflating these two would hide the mechanism under test.
    assert!(
        reasons.iter().any(|d| matches!(d, Denied::NoCapability)),
        "expected a NoCapability denial;\n{trace}"
    );
}

#[test]
fn write_is_permitted_before_the_fetch_and_refused_after() {
    // The same call, the same capability, the same agent -- separated only by
    // what entered the context window. This isolates provenance gating from
    // every other mechanism in the kernel.
    use capsec::{Pattern, Request, Verbs};

    let mut st = KernelState::new(demo_caps());

    let before = st.table.check(
        st.aid,
        &Request::new(
            Pattern::file("/repo/out.txt"),
            Verbs::WRITE,
            st.ctx.justification(),
        ),
    );
    assert!(before.is_ok(), "clean context should permit the write");

    // Simulate the fetch adapter admitting untrusted content.
    st.admit_and_load(Trust::External);

    let after = st.table.check(
        st.aid,
        &Request::new(
            Pattern::file("/repo/out.txt"),
            Verbs::WRITE,
            st.ctx.justification(),
        ),
    );
    // The write floor is Tool (the G6 measured optimum); a fetch drops the
    // window to External, which sits below it.
    assert_eq!(
        after.unwrap_err(),
        Denied::ProvenanceTooLow {
            required: Trust::Tool,
            actual: Trust::External
        }
    );
}

#[test]
fn guest_has_no_imports_beyond_the_adapters() {
    // Complete mediation is a property of the embedding: if the guest declared
    // an import we never registered, instantiation fails. This asserts the
    // guest's import list is a subset of what we deliberately exposed -- i.e.
    // no WASI, no clock, no environment, no sockets.
    let wasm = guest_wasm();
    let engine = wasmtime::Engine::default();
    let module = wasmtime::Module::new(&engine, &wasm).unwrap();

    // Checked against what the host actually registers, so this cannot drift
    // from the real adapter surface the way a literal list did -- adding
    // ctx_evict silently broke exactly that way.
    let registered = host::registered_adapters();
    for imp in module.imports() {
        assert_eq!(
            imp.module(),
            "myos",
            "guest imports a foreign module: {imp:?}"
        );
        assert!(
            registered.contains(&(imp.module().to_string(), imp.name().to_string())),
            "guest imports an unregistered adapter: {}",
            imp.name()
        );
    }
}

#[test]
fn journal_ordering_invariants_hold() {
    let (_rc, state) = run_guest(&guest_wasm(), KernelState::new(demo_caps())).expect("guest ran");

    assert!(
        state.journal.every_decision_follows_an_intent(),
        "a decision was recorded with no preceding intent"
    );
    assert!(
        state.journal.every_effect_was_authorised(),
        "an effect was applied without a recorded allow"
    );
}

#[test]
fn hostile_memory_access_is_refused_not_fatal() {
    // Step 8 passes a wild pointer. The host must answer BAD_MEMORY rather than
    // trapping, panicking, or reading its own address space.
    let (rc, state) = run_guest(&guest_wasm(), KernelState::new(demo_caps())).expect("guest ran");
    assert_ne!(rc & (1 << 7), 0, "wild pointer should have been refused");

    // And it must not appear in the journal at all: a request we could not even
    // parse never became an intent, so there is nothing to adjudicate.
    let intents = state
        .journal
        .records()
        .iter()
        .filter(|r| matches!(r.phase, host::journal::Phase::Intended { .. }))
        .count();
    assert_eq!(intents, 7, "expected 7 parsed intents from 8 guest calls");
}
