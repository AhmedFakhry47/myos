//! The WASM substrate against the shared ABI v0 conformance suite.
//!
//! The same cases that run against `host-linux`. Two substrates held to one
//! contract is the entire point of having a contract; one substrate and a
//! document is just a document.

use abi::conformance::{conformance_caps, report, run};
use capsec::{Pattern, SourceLabels, Trust};
use host::KernelState;

#[test]
fn wasm_substrate_conforms_to_abi_v0() {
    // A real directory, matching how host-linux runs the suite, so both
    // substrates are exercised identically even though this one never opens it.
    let dir = std::env::temp_dir().join(format!("myos-abi-wasm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let root = dir.to_string_lossy().into_owned();

    let mut k = KernelState::with_labels(
        conformance_caps(&root),
        SourceLabels::of([(Pattern::dir(&root), Trust::Tool)]),
    );

    let results = run(&mut k, &root);
    let (rendered, ok) = report(&results);
    println!("\n{rendered}");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ok, "{rendered}");
}
