//! The Linux substrate against the shared ABI v0 conformance suite.

#![cfg(target_os = "linux")]

use abi::conformance::{conformance_caps, report, run};
use capsec::{Pattern, SourceLabels, Trust};
use host_linux::kernel::LinuxKernel;

#[test]
fn linux_substrate_conforms_to_abi_v0() {
    // A real directory: this substrate compiles a Landlock ruleset when
    // delegating, which means opening the granted paths. A fictional root would
    // fail for a substrate reason rather than an authority one.
    let dir = std::env::temp_dir().join(format!("myos-abi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let root_owned = dir.to_string_lossy().into_owned();
    let root = root_owned.as_str();
    let mut k = LinuxKernel::new(
        conformance_caps(root),
        SourceLabels::of([(Pattern::dir(root), Trust::Tool)]),
    );

    let results = run(&mut k, root);
    let (rendered, ok) = report(&results);
    println!("\n{rendered}");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ok, "{rendered}");
}
