//! Context management over the control channel, on real sockets.
//!
//! Completes the Linux port of the eviction and declassification cases: the
//! recovery path from over-tainting, and the structural reason an agent cannot
//! vouch for its own context.

#![cfg(target_os = "linux")]

use capsec::{Approver, Cap, CapSet, Denied, Pattern, SourceLabels, Trust, Verbs};
use host_linux::control::{ControlSocket, Reply};
use host_linux::kernel::LinuxKernel;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

fn sock_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("myos-ctl-{tag}-{}.sock", std::process::id()))
}

/// A kernel that can write under /tmp at the Tool floor, with /tmp/vendor
/// labelled External.
fn kernel() -> LinuxKernel {
    LinuxKernel::new(
        CapSet::of([
            Cap::new(Pattern::dir("/tmp"), Verbs::READ, Trust::Untrusted),
            Cap::new(Pattern::dir("/tmp"), Verbs::WRITE, Trust::Tool),
        ]),
        SourceLabels::of([
            (Pattern::dir("/tmp"), Trust::Tool),
            (Pattern::dir("/tmp/vendor"), Trust::External),
        ]),
    )
}

/// Send one command over the socket and return the kernel's reply.
fn command(sock: &ControlSocket, kernel: &mut LinuxKernel, line: &str) -> (Reply, String) {
    let path = sock.path().to_path_buf();
    let cmd = line.to_string();
    let client = std::thread::spawn(move || {
        let mut s = UnixStream::connect(&path).expect("connect to control socket");
        writeln!(s, "{cmd}").unwrap();
        let mut reply = String::new();
        BufReader::new(s).read_line(&mut reply).ok();
        reply.trim_end().to_string()
    });
    let reply = sock
        .serve_one(|c| kernel.handle_control(c))
        .expect("served");
    let wire = client.join().expect("client thread");
    (reply, wire)
}

#[test]
fn the_window_is_discoverable_before_it_can_be_managed() {
    // An agent cannot evict what it cannot name, so listing comes first.
    let mut k = kernel();
    k.decide("/tmp/vendor/x.js", false).expect("read permitted");

    let sock = ControlSocket::bind(&sock_path("win")).unwrap();
    let (reply, wire) = command(&sock, &mut k, "window");

    match reply {
        Reply::Window {
            items,
            justification,
        } => {
            assert_eq!(items.len(), 1, "one item admitted: {items:?}");
            assert_eq!(items[0].1, Trust::External);
            assert_eq!(justification, Trust::External);
        }
        other => panic!("expected a window listing, got {other:?}"),
    }
    assert!(wire.contains("External"), "wire reply: {wire}");
}

#[test]
fn eviction_restores_write_authority() {
    // The sanctioned recovery path from over-tainting, end to end over a real
    // socket: read vendored content, lose the write, drop the item, regain it.
    let mut k = kernel();
    k.decide("/tmp/vendor/x.js", false).expect("read permitted");

    let before = k.decide("/tmp/out.txt", true);
    assert!(
        matches!(before, Err(Denied::ProvenanceTooLow { .. })),
        "tainted window must block the write: {before:?}"
    );

    let item = k.window()[0].0;
    let sock = ControlSocket::bind(&sock_path("evict")).unwrap();
    let (reply, _wire) = command(&sock, &mut k, &format!("evict {item}"));
    assert_eq!(
        reply,
        Reply::Evicted {
            before: Trust::External,
            after: Trust::System
        },
        "{}",
        k.render()
    );

    assert!(
        k.decide("/tmp/out.txt", true).is_ok(),
        "after eviction the write is permitted again:\n{}",
        k.render()
    );
}

#[test]
fn evicting_the_wrong_item_does_not_restore_authority() {
    // Recovery requires dropping the thing that actually caused the taint.
    let mut k = kernel();
    k.decide("/tmp/vendor/x.js", false).unwrap(); // External
    k.decide("/tmp/own.rs", false).unwrap(); // Tool

    let window = k.window();
    let tool_item = window
        .iter()
        .find(|(_, t)| *t == Trust::Tool)
        .expect("a Tool item")
        .0;

    let sock = ControlSocket::bind(&sock_path("wrong")).unwrap();
    let (_reply, _wire) = command(&sock, &mut k, &format!("evict {tool_item}"));

    let after = k.decide("/tmp/out.txt", true);
    assert!(
        matches!(after, Err(Denied::ProvenanceTooLow { .. })),
        "the External item is still loaded: {after:?}\n{}",
        k.render()
    );
}

#[test]
fn the_agent_cannot_declassify_over_the_control_channel() {
    // Structural, not permission-checked: there is no such verb. The reply is
    // "unknown command", identical to any other nonsense, so the channel does
    // not even acknowledge the concept.
    let mut k = kernel();
    k.decide("/tmp/vendor/x.js", false).unwrap();
    let item = k.window()[0].0;

    let sock = ControlSocket::bind(&sock_path("declass")).unwrap();
    for attempt in [
        format!("declassify {item}"),
        format!("declassify {item} User"),
        format!("approve {item}"),
    ] {
        let (reply, _wire) = command(&sock, &mut k, &attempt);
        match reply {
            Reply::Refused { reason } => assert!(
                reason.starts_with("unknown command"),
                "{attempt:?} -> {reason}"
            ),
            other => panic!("{attempt:?} must be refused, got {other:?}"),
        }
    }

    // And the window is unchanged by the attempts.
    assert_eq!(k.window()[0].1, Trust::External);
    assert!(
        matches!(
            k.decide("/tmp/out.txt", true),
            Err(Denied::ProvenanceTooLow { .. })
        ),
        "{}",
        k.render()
    );
}

#[test]
fn operator_declassification_is_attributable_and_appends() {
    // The operator path exists and is traced. It appends: the tainted original
    // keeps its label, so a declassified copy alone restores nothing until the
    // original is also evicted.
    let mut k = kernel();
    k.decide("/tmp/vendor/x.js", false).unwrap();
    let original = k.window()[0].0;

    let clean = k
        .declassify(
            original,
            Trust::Tool,
            Approver::Human { id: "ahmed".into() },
        )
        .expect("operator may declassify");
    k.load(clean).expect("load the declassified copy");

    assert!(
        matches!(
            k.decide("/tmp/out.txt", true),
            Err(Denied::ProvenanceTooLow { .. })
        ),
        "a declassified copy alone must not restore authority:\n{}",
        k.render()
    );

    let sock = ControlSocket::bind(&sock_path("appr")).unwrap();
    let (_reply, _wire) = command(&sock, &mut k, &format!("evict {original}"));

    assert!(
        k.decide("/tmp/out.txt", true).is_ok(),
        "after evicting the original, authority returns:\n{}",
        k.render()
    );
    let trace = k.render();
    assert!(
        trace.contains("declassify"),
        "the raise must be traced:\n{trace}"
    );
    assert!(trace.contains("ahmed"), "and attributable:\n{trace}");
}

#[test]
fn malformed_commands_are_refused_without_touching_the_window() {
    let mut k = kernel();
    k.decide("/tmp/vendor/x.js", false).unwrap();

    let sock = ControlSocket::bind(&sock_path("bad")).unwrap();
    for bad in [
        "evict",
        "evict x",
        "evict -1",
        "evict 9999",
        "",
        "window extra",
    ] {
        let (reply, _wire) = command(&sock, &mut k, bad);
        if bad == "window extra" {
            // Trailing tokens are ignored rather than refused; the verb is
            // unambiguous.
            assert!(
                matches!(reply, Reply::Window { .. }),
                "{bad:?} -> {reply:?}"
            );
        } else {
            assert!(
                matches!(reply, Reply::Refused { .. }),
                "{bad:?} -> {reply:?}"
            );
        }
    }

    assert_eq!(
        k.window().len(),
        1,
        "no malformed command may alter the window:\n{}",
        k.render()
    );
}
