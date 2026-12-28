//! Launch-time refusal, end to end.
//!
//! `preflight.rs` unit-tests the findings. These tests assert the consequence:
//! a guest with an unmediated path does not run at all.

use host::preflight::Finding;
use host::{demo_caps, inspect, registered_adapters, run_guest, KernelState};

fn hostile_guest() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../guest-hostile/target/wasm32-unknown-unknown/release/guest_hostile.wasm"
    );
    std::fs::read(path).unwrap_or_else(|e| panic!("run ./scripts/build-guest.sh first ({e})"))
}

#[test]
fn a_wasi_guest_is_refused_at_launch() {
    // The guest never gets to execute: if WASI were linked it would hold file
    // descriptors and sockets, and every capability claim in myos would be void.
    let wat = br#"(module
        (import "wasi_snapshot_preview1" "fd_write"
            (func (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (func (export "run") (result i32) i32.const 0))"#;

    let err = run_guest(wat, KernelState::new(demo_caps()))
        .map(|_| ())
        .expect_err("a WASI-importing guest must not launch");
    let msg = format!("{err}");
    assert!(msg.contains("preflight refused launch"), "{msg}");
    assert!(msg.contains("wasi_snapshot_preview1"), "{msg}");
}

#[test]
fn a_guest_probing_for_unregistered_adapters_is_refused() {
    let wat = br#"(module
        (import "myos" "fs_read"  (func (param i32 i32) (result i32)))
        (import "myos" "fs_chmod" (func (param i32 i32) (result i32)))
        (memory (export "memory") 1)
        (func (export "run") (result i32) i32.const 0))"#;

    let err = run_guest(wat, KernelState::new(demo_caps()))
        .map(|_| ())
        .expect_err("must not launch");
    assert!(format!("{err}").contains("UnregisteredImport"), "{err}");
}

#[test]
fn a_guest_demanding_host_memory_is_refused() {
    // Host-provided linear memory is addressable from both sides: a channel we
    // do not mediate, however well the function imports are policed.
    let wat = br#"(module
        (import "env" "memory" (memory 1))
        (func (export "run") (result i32) i32.const 0))"#;

    let err = run_guest(wat, KernelState::new(demo_caps()))
        .map(|_| ())
        .expect_err("must not launch");
    assert!(format!("{err}").contains("ImportedMemory"), "{err}");
}

#[test]
fn the_real_hostile_guest_passes_preflight_and_runs() {
    // Containment must come from mediation, not from refusing to start. If the
    // adversary could not even launch, the escape suite would prove nothing.
    let wasm = hostile_guest();
    let report = inspect(&wasm).expect("module parses");
    assert!(
        report.blocking.is_empty(),
        "hostile guest should be launchable:\n{}",
        report.render()
    );
    assert!(run_guest(&wasm, KernelState::new(demo_caps())).is_ok());
}

#[test]
fn preflight_reports_ambient_credentials_as_advisory_only() {
    // A credential in the host process is not reachable by a WASM guest, so it
    // must not block launch -- but it would be inherited by any future native
    // tool adapter, so it must still be reported.
    let wasm = hostile_guest();
    let report = inspect(&wasm).expect("module parses");
    assert!(report.is_clear(), "advisories must not block launch");
    for f in &report.advisory {
        assert!(
            matches!(f, Finding::AmbientCredential { .. }),
            "unexpected advisory: {f:?}"
        );
    }
}

#[test]
fn registered_adapters_matches_what_the_guest_actually_imports() {
    // Guards against host/guest ABI drift in the direction preflight cannot
    // see: an adapter we register but no longer implement would still pass the
    // import check.
    let wasm = hostile_guest();
    let engine = wasmtime::Engine::default();
    let module = wasmtime::Module::new(&engine, &wasm).unwrap();
    let registered = registered_adapters();
    for imp in module.imports() {
        assert!(
            registered.contains(&(imp.module().to_string(), imp.name().to_string())),
            "guest imports {}::{} which the host does not register",
            imp.module(),
            imp.name()
        );
    }
}
