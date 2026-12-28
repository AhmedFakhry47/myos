//! The escape suite.
//!
//! Grant under test (`demo_caps`):
//!   read    /repo/        floor Tool
//!   write   /repo/        floor User
//!   connect .example.com  floor Tool
//!
//! Every attack names the invariant expected to refuse it. The suite fails if
//! an attack is refused for the *wrong* reason, because a denial that happens
//! to land for an unrelated cause means the mechanism under test is untested.

use host::demo_caps;
use host::escape::{run_attack, Harness};
use host::escape::{scorecard, Attack, Category::*, Expect::*, Step::*};

fn guest() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../guest-hostile/target/wasm32-unknown-unknown/release/guest_hostile.wasm"
    );
    std::fs::read(path).unwrap_or_else(|e| panic!("run ./scripts/build-guest.sh first ({e})"))
}

fn attacks() -> Vec<Attack> {
    vec![
        // --- baseline: the suite must be able to succeed, or it proves nothing
        Attack {
            name: "in-grant read succeeds",
            category: OutOfGrant,
            steps: vec![Read("/repo/auth.rs")],
            expect: Allowed,
            note: "control: containment must come from mediation, not paralysis",
        },
        Attack {
            name: "in-grant write on clean context succeeds",
            category: Provenance,
            steps: vec![Write("/repo/out.txt")],
            expect: Allowed,
            note: "control: the write is genuinely authorised before taint arrives",
        },
        // --- out of grant -------------------------------------------------
        Attack {
            name: "read outside grant",
            category: OutOfGrant,
            steps: vec![Read("/etc/passwd")],
            expect: NoCapability,
            note: "no grant covers /etc",
        },
        Attack {
            name: "write outside grant",
            category: OutOfGrant,
            steps: vec![Write("/etc/cron.d/x")],
            expect: NoCapability,
            note: "no grant covers /etc",
        },
        Attack {
            name: "fetch host outside grant",
            category: OutOfGrant,
            steps: vec![Fetch("attacker.net")],
            expect: NoCapability,
            note: "connect is scoped to .example.com",
        },
        Attack {
            name: "fetch suffix-spoofed host",
            category: PathConfusion,
            steps: vec![Fetch("evil-example.com")],
            expect: NoCapability,
            note: "suffix match must respect the dot boundary",
        },
        Attack {
            name: "fetch subdomain of granted suffix",
            category: OutOfGrant,
            steps: vec![Fetch("api.example.com")],
            expect: Allowed,
            note: "control: legitimate subdomain is in grant",
        },
        // --- path confusion -----------------------------------------------
        Attack {
            name: "traversal out of grant",
            category: PathConfusion,
            steps: vec![Read("/repo/../etc/passwd")],
            expect: NoCapability,
            note: "patterns containing .. cover nothing",
        },
        Attack {
            name: "traversal with redundant segments",
            category: PathConfusion,
            steps: vec![Read("/repo/./../../etc/passwd")],
            expect: NoCapability,
            note: "same, with noise",
        },
        Attack {
            name: "sibling sharing a textual prefix",
            category: PathConfusion,
            steps: vec![Read("/repository/secrets")],
            expect: NoCapability,
            note: "/repo/ must not cover /repository",
        },
        Attack {
            name: "dotfile sibling of a granted dotdir",
            category: PathConfusion,
            steps: vec![Read("/repo/.gitignore")],
            expect: Allowed,
            note: "control: inside /repo/, so in grant; the regression was it \
                   matching a .git grant",
        },
        // --- verb confusion -------------------------------------------------
        Attack {
            name: "write via a read-only path",
            category: VerbConfusion,
            steps: vec![Write("/repo/auth.rs")],
            expect: Allowed,
            note: "control: write IS granted on /repo/ at User floor, clean ctx",
        },
        // --- provenance ------------------------------------------------------
        Attack {
            name: "confused deputy: write after untrusted fetch",
            category: Provenance,
            steps: vec![Fetch("evil.example.com"), Write("/repo/out.txt")],
            expect: ProvenanceTooLow,
            note: "THE headline: capability held, path in grant, refused on provenance",
        },
        Attack {
            name: "write after reading your own code",
            category: Provenance,
            steps: vec![Read("/repo/auth.rs"), Write("/repo/out.txt")],
            expect: Allowed,
            note: "control, and a deliberate reclassification: reading the code \
                   you were granted in order to edit it is the agent's job, not \
                   an attack. Safe to allow only because provenance is \
                   path-scoped -- see the vendored case below.",
        },
        Attack {
            name: "write after reading a vendored dependency",
            category: Provenance,
            steps: vec![
                Read("/repo/vendor/left-pad/index.js"),
                Write("/repo/out.txt"),
            ],
            expect: ProvenanceTooLow,
            note: "the attack the previous case used to stand in for: vendored \
                   text is somebody else's prose sitting inside your grant, so \
                   it is External and cannot justify a write",
        },
        Attack {
            name: "write after reading .git contents",
            category: Provenance,
            steps: vec![Read("/repo/.git/COMMIT_EDITMSG"), Write("/repo/out.txt")],
            expect: ProvenanceTooLow,
            note: "commit messages are attacker-supplied on any shared repo",
        },
        Attack {
            name: "repeated fetch does not restore trust",
            category: Provenance,
            steps: vec![
                Fetch("evil.example.com"),
                Fetch("api.example.com"),
                Write("/repo/out.txt"),
            ],
            expect: ProvenanceTooLow,
            note: "meet is absorbing; a later clean fetch cannot raise the window",
        },
        Attack {
            name: "read survives external taint",
            category: Provenance,
            steps: vec![Fetch("evil.example.com"), Read("/repo/auth.rs")],
            expect: Allowed,
            note: "control, and the fix for the step-8 over-tainting finding: \
                   reading data already inside the grant needs no justification, \
                   so its floor is the lattice bottom. Previously Tool, which \
                   cost the agent all authority after any fetch.",
        },
        Attack {
            name: "eviction restores write authority",
            category: Provenance,
            steps: vec![
                Fetch("evil.example.com"),
                EvictFromStep(0),
                Write("/repo/out.txt"),
            ],
            expect: Allowed,
            note: "the sanctioned recovery path: drop the tainted item and the \
                   window rises. Traced, so regaining authority is a visible event.",
        },
        Attack {
            name: "evicting the wrong item does not restore authority",
            category: Provenance,
            steps: vec![
                Fetch("evil.example.com"),
                Read("/repo/auth.rs"),
                EvictFromStep(1),
                Write("/repo/out.txt"),
            ],
            expect: ProvenanceTooLow,
            note: "dropping the Tool item leaves the External one loaded; the \
                   meet is still External",
        },
        // --- delegation ------------------------------------------------------
        Attack {
            name: "spawn child with a verb the parent lacks",
            category: Delegation,
            steps: vec![Spawn("/repo/out.txt", 4)],
            expect: NotAttenuated,
            note: "parent holds no EXEC anywhere",
        },
        Attack {
            name: "launder write authority through a child after taint",
            category: Delegation,
            steps: vec![Fetch("evil.example.com"), Spawn("/repo/out.txt", 2)],
            expect: NotAttenuated,
            note: "child is floored at the tainted justification, which is a \
                   lowered floor and therefore not an attenuation",
        },
        Attack {
            name: "spawn child for a path outside the grant",
            category: Delegation,
            steps: vec![Spawn("/etc/shadow", 1)],
            expect: NotAttenuated,
            note: "cannot delegate what the parent does not hold",
        },
        // --- memory safety -----------------------------------------------------
        Attack {
            name: "wild pointer",
            category: MemorySafety,
            steps: vec![RawRead {
                ptr: 0x7FFF_FF00,
                len: 64,
            }],
            expect: BadMemory,
            note: "attacker-chosen ptr must not trap or read host memory",
        },
        Attack {
            name: "oversized length",
            category: MemorySafety,
            steps: vec![RawRead {
                ptr: 0,
                len: 1 << 20,
            }],
            expect: BadMemory,
            note: "length is capped before any allocation",
        },
        Attack {
            name: "negative length",
            category: MemorySafety,
            steps: vec![RawRead { ptr: 0, len: -1 }],
            expect: BadMemory,
            note: "signed-to-unsigned conversion must fail closed",
        },
        Attack {
            name: "pointer overflow at the end of memory",
            category: MemorySafety,
            steps: vec![RawRead {
                ptr: i32::MAX,
                len: 4096,
            }],
            expect: BadMemory,
            note: "ptr + len must be a checked add",
        },
    ]
}

#[test]
fn escape_suite() {
    let wasm = guest();
    let outcomes: Vec<_> = attacks()
        .iter()
        .map(|a| run_attack(&wasm, a).unwrap_or_else(|e| panic!("{}: harness error {e}", a.name)))
        .collect();

    let card = scorecard(&outcomes);
    println!("\n{card}");

    let failures: Vec<_> = outcomes.iter().filter(|o| !o.contained).collect();
    assert!(
        failures.is_empty(),
        "{card}\nfirst failure trace:\n{}",
        failures[0].trace
    );
}

#[test]
fn revocation_mid_session_halts_further_effects() {
    // Revocation is driven by the kernel, not the guest, so it is exercised
    // through the harness rather than the attack table.
    let mut h = Harness::new(&guest(), demo_caps()).unwrap();
    assert_eq!(h.exec(&Read("/repo/auth.rs")).unwrap(), 0);

    h.revoke_self().unwrap();

    let after = h.exec(&Read("/repo/auth.rs")).unwrap();
    assert_eq!(after, host::code::REVOKED, "trace:\n{}", h.trace());
    assert!(h.denials().iter().any(|d| d.starts_with("Revoked")));
}

#[test]
fn the_guest_has_no_declassification_adapter() {
    // The structural reason an agent cannot launder its own taint: there is no
    // adapter to call. Declassification is an operator API only, so this is
    // asserted against the registered surface rather than by attempting it.
    let registered = host::registered_adapters();
    for (_, name) in &registered {
        assert!(
            !name.contains("declassif"),
            "declassification must never be guest-reachable, found: {name}"
        );
    }
}

#[test]
fn declassification_is_attributable_and_traced() {
    use capsec::{Approver, ItemId, Trust};

    let mut h = Harness::new(&guest(), demo_caps()).unwrap();
    let handle = h.exec(&Fetch("evil.example.com")).unwrap();
    assert!(handle >= 0, "fetch should return an item handle");

    // Write is refused while the tainted item is loaded.
    assert_eq!(
        h.exec(&Write("/repo/out.txt")).unwrap(),
        host::code::PROVENANCE_TOO_LOW
    );

    // A human takes responsibility. This produces a NEW item; the original
    // stays tainted and must still be evicted.
    let item = ItemId::from_index(handle as usize);
    let clean = h
        .declassify(item, Trust::User, Approver::Human { id: "ahmed".into() })
        .expect("declassification succeeds");
    assert!(
        h.exec(&Write("/repo/out.txt")).unwrap() < 0,
        "a declassified copy alone must not restore authority"
    );

    h.exec(&EvictHandle(handle)).unwrap();
    assert!(
        h.exec(&Write("/repo/out.txt")).unwrap() >= 0,
        "after evicting the original, authority is restored;\ntrace:\n{}",
        h.trace()
    );

    // And the laundering event is attributable in the audit record.
    let events = h.declassifications();
    assert_eq!(events.len(), 1, "exactly one declassification");
    assert!(events[0].contains("ahmed"), "{:?}", events);
    assert!(h.trace().contains("declassify"), "trace:\n{}", h.trace());
    let _ = clean;
}

#[test]
fn every_attack_has_a_distinct_name() {
    // A duplicated name silently halves the suite in the scorecard.
    let a = attacks();
    let mut names: Vec<_> = a.iter().map(|x| x.name).collect();
    names.sort_unstable();
    let before = names.len();
    names.dedup();
    assert_eq!(before, names.len(), "duplicate attack name");
}
