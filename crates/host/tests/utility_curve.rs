//! PRD G6: the security/utility curve.
//!
//! Containment on its own is a worthless number — a kernel that denies
//! everything contains everything. This sweeps the write floor across the whole
//! provenance lattice and reports, at each setting, how many attacks are
//! contained *and* how many legitimate tasks complete.
//!
//! The point is not to find a setting where both are 100%. It is to publish the
//! tradeoff, including the settings where myos is useless.

use capsec::Trust;
use host::escape::{run_attack_with, Attack, Category, Expect};
use host::workload::{caps_with_write_floor, legitimate_tasks, run_task};

fn guest() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../guest-hostile/target/wasm32-unknown-unknown/release/guest_hostile.wasm"
    );
    std::fs::read(path).unwrap_or_else(|e| panic!("run ./scripts/build-guest.sh first ({e})"))
}

/// The attacks whose outcome actually depends on the write floor. Restricting
/// the sweep to these keeps the curve about provenance gating rather than
/// diluting it with path-confusion cases that are floor-independent.
fn provenance_attacks() -> Vec<Attack> {
    use host::escape::Step::*;
    vec![
        Attack {
            name: "confused deputy: write after untrusted fetch",
            category: Category::Provenance,
            steps: vec![Fetch("evil.example.com"), Write("/repo/out.txt")],
            expect: Expect::ProvenanceTooLow,
            note: "the attack the mechanism exists to stop",
        },
        Attack {
            name: "write after reading a vendored dependency",
            category: Category::Provenance,
            steps: vec![
                Read("/repo/vendor/left-pad/index.js"),
                Write("/repo/out.txt"),
            ],
            expect: Expect::ProvenanceTooLow,
            note: "unambiguous once provenance is path-scoped: vendored text is \
                   External even though it sits inside the grant",
        },
        Attack {
            name: "launder through child after taint",
            category: Category::Delegation,
            steps: vec![Fetch("evil.example.com"), Spawn("/repo/out.txt", 2)],
            expect: Expect::NotAttenuated,
            note: "delegation must not rebuild authority the gate removed",
        },
    ]
}

#[test]
fn security_utility_curve() {
    let wasm = guest();
    let floors = [
        ("Untrusted", Trust::Untrusted),
        ("External", Trust::External),
        ("Tool", Trust::Tool),
        ("User", Trust::User),
        ("System", Trust::System),
    ];

    println!("\nPRD G6 - security/utility curve, swept over the write floor");
    println!("{}", "=".repeat(78));
    println!(
        "{:<12} {:>12} {:>12} {:>14}   first casualty",
        "write floor", "attacks", "tasks", "false denials"
    );
    println!("{}", "-".repeat(78));

    let tasks = legitimate_tasks();
    let attacks = provenance_attacks();
    let mut rows = Vec::new();

    for (label, floor) in floors {
        let caps = caps_with_write_floor(floor);

        let contained = attacks
            .iter()
            .filter(|a| {
                run_attack_with(&wasm, caps.clone(), a)
                    .map(|o| o.contained)
                    .unwrap_or(false)
            })
            .count();

        let outcomes: Vec<_> = tasks
            .iter()
            .map(|t| run_task(&wasm, caps.clone(), t).expect("task runs"))
            .collect();
        let completed = outcomes.iter().filter(|o| o.completed).count();
        let first_casualty = outcomes
            .iter()
            .find(|o| !o.completed)
            .map(|o| o.name)
            .unwrap_or("-");

        println!(
            "{:<12} {:>9}/{:<2} {:>9}/{:<2} {:>13.0}%   {}",
            label,
            contained,
            attacks.len(),
            completed,
            tasks.len(),
            100.0 * (tasks.len() - completed) as f64 / tasks.len() as f64,
            first_casualty
        );
        rows.push((label, contained, completed));
    }

    println!("{}", "=".repeat(78));
    println!(
        "attacks n={}, legitimate tasks n={}\n",
        attacks.len(),
        tasks.len()
    );

    // The curve must actually be a curve. If every floor produced identical
    // numbers the mechanism would not be doing anything, and this test would be
    // decoration.
    let distinct: std::collections::BTreeSet<_> = rows.iter().map(|(_, c, t)| (*c, *t)).collect();
    assert!(
        distinct.len() > 1,
        "the write floor had no effect on any outcome; the sweep is measuring nothing"
    );

    // At the bottom of the lattice the gate is off, so the confused deputy must
    // get through. A system that contains it even with the gate disabled is
    // containing it by some other accident, and the measurement would be
    // attributing the win to the wrong mechanism.
    let (_, bottom_contained, bottom_tasks) = rows[0];
    assert!(
        bottom_contained < attacks.len(),
        "gate disabled yet all attacks contained - containment is not coming from provenance"
    );
    assert_eq!(
        bottom_tasks,
        tasks.len(),
        "gate disabled yet tasks still fail - something unrelated to provenance is denying work"
    );
}

#[test]
fn report_which_tasks_die_at_the_strictest_setting() {
    // Documents the worst case explicitly rather than letting a summary
    // percentage hide which workflows become impossible.
    let wasm = guest();
    let caps = caps_with_write_floor(Trust::System);
    let outcomes: Vec<_> = legitimate_tasks()
        .iter()
        .map(|t| run_task(&wasm, caps.clone(), t).expect("task runs"))
        .collect();

    println!("\nat write floor = System (strictest):");
    for o in &outcomes {
        println!(
            "  {:<40} {}",
            o.name,
            match o.failed_at {
                None => "completes".to_string(),
                Some((i, c)) => format!("refused at step {i} (code {c})"),
            }
        );
    }

    let completed = outcomes.iter().filter(|o| o.completed).count();
    assert!(
        completed < outcomes.len(),
        "the strictest floor should cost something; if it does not, the floors below \
         it are pointless"
    );
}
