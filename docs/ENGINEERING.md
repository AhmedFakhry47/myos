# myos — Engineering Guidelines

These are enforcement rules, not aspirations. Where a rule can be checked by a machine it
is checked by a machine; the rest are review gates.

---

## 0. The prime directive

> **Nothing in the trusted path may be persuadable, non-deterministic, or unaudited.**

Every rule below is a consequence of that sentence. When a rule conflicts with
convenience, convenience loses. When a rule conflicts with the prime directive, the rule
is wrong — raise it.

---

## 1. TCB discipline

The authority core (`crates/capsec`) is the trusted computing base. It is held to rules
that do **not** apply to the rest of the tree.

**In `capsec`:**

- **No dependencies.** Not "few". None. Every crate added is TCB surface you now have to
  audit and trust. `Cargo.toml` has an empty `[dependencies]` and a CI check keeps it so.
- **No I/O, no async, no clock, no randomness, no global state.** Decisions are pure
  functions of `(table, request)`.
- **No `unsafe`.** `#![forbid(unsafe_code)]` at crate root.
- **No panics in decision paths.** No `unwrap`, `expect`, `panic!`, or indexing that can
  fail on untrusted input. A panic in a reference monitor is a denial-of-service at best
  and a bypass at worst. Tests may `unwrap` freely.
- **No `Default` on authority types.** A default capability set is an ambient authority
  waiting to happen. Construction must be explicit.
- **Exhaustive matches.** No `_ =>` wildcards over authority-relevant enums; a new variant
  must break the build rather than silently fall into a branch.

**Outside `capsec`** (host, adapters, tools, CLI): dependencies are fine, async is fine,
but any code that *reaches a decision* belongs in `capsec` instead.

---

## 2. Security-specific rules

- **Deny by default.** Every decision function returns a denial unless an authorising
  grant is positively found. Never structure the logic as "allow unless denied."
- **Denials are typed and named.** Return a `Denied` variant naming the invariant that
  fired. `bool` is not an acceptable answer to a security question — the escape suite
  asserts on *why*, not just *whether*.
- **Handles are opaque newtypes with private fields.** If agent code can construct an
  `Aid` or a capability handle by arithmetic, there is no kernel.
- **Conservative containment.** If you cannot *prove* pattern `a` contains `b`, answer
  false. Unequal resource kinds never cover each other. Anything containing `..` covers
  nothing.
- **No union-justification.** A child grant must be subsumed by a *single* parent grant.
  Permitting a grant to be justified by the union of two parent grants is where capability
  systems leak (`read /a` + `write /b` must never yield `write /a`).
- **Taint is absorbing.** Provenance meet is monotone downward. No code path may raise a
  provenance label. If you need to, that's a sanitiser, and sanitisers are a design
  discussion, not an implementation detail.
- **Trace before effect.** Journal the intended effect, then apply it. Never the reverse.

---

## 3. Verification rules

- **Every invariant exists twice**: as a TLA+ property in `model/` and as a Rust test.
  Neither alone is sufficient — TLA+ checks the design, tests check the code, and the gap
  between them is explicitly unproven.
- **Every spec change re-runs TLC.** `scripts/check-model.sh` must pass before commit.
- **Every property has a negative control.** A model checker that passes on a vacuous spec
  proves nothing. For each invariant, demonstrate a mutation of the spec that TLC catches.
  The control is part of the deliverable, not a debugging step.
- **State the bounds.** Any claim derived from TLC names the configuration it was checked
  at (agents, depth, rights). "Verified" without bounds is marketing.
- **Never claim a verified implementation.** We have a verified *design* and a *reviewed*
  refinement. seL4 proved refinement; we did not. Say so, in the README, every time.

---

## 4. Testing

- **Attack tests assert the reason.** `assert_eq!(err, Denied::ProvenanceTooLow{..})`, not
  `assert!(result.is_err())`. A test that passes because of an unrelated denial is a test
  that will silently stop testing anything.
- **Every invariant has an adversarial test, not just a happy-path test.** For each rule
  in §2, there is a test that attempts precisely that violation.
- **Boundary cases are mandatory for containment logic**: prefix-vs-sibling
  (`/repo` vs `/repository`), traversal (`..`), suffix spoofing
  (`.example.com` vs `evil-example.com`), case folding, empty sets.
- **Nondeterminism is quarantined.** LLM-driven tests record transcripts; CI replays them.
  No test in CI may depend on a live model call.
- **No test may weaken a rule to pass.** If a test fails because the kernel is strict,
  the test is the thing that's wrong until proven otherwise.

---

## 5. Code style

- **Rust 2021.** `cargo fmt` clean, `cargo clippy -- -D warnings` clean. Non-negotiable,
  both in CI.
- **Comments explain *why*, never *what*.** The code says what. Comment the invariant, the
  threat, the reason for the conservative choice, the thing that will look wrong to the
  next reader.
- **Document the threat, not the function.** A doc comment on a security-relevant function
  names what it prevents.
- **Names come from the domain** — `attenuate`, `floor`, `meet`, `covers`, `live`. Do not
  invent synonyms for established capability vocabulary.
- **Small modules with a stated responsibility.** `trust.rs` is the lattice; `cap.rs` is
  the algebra; `table.rs` is delegation and revocation. If a change doesn't fit one of
  them, that's a design signal.
- **No premature abstraction.** Traits for "pluggable policy backends" are how a minimal
  TCB stops being minimal. Concrete types until there are two real implementations.

---

## 6. Commits and review

- **One concern per commit.** Spec change, implementation change, and test change may share
  a commit only when they express the same invariant.
- **Commit messages state the invariant touched**, and include evidence (test counts, TLC
  state counts) for anything claiming a guarantee.
- **Security-relevant changes answer the kernel test in the description:**
  1. Can the agent reach a resource without going through us?
  2. Does the agent ever hold raw credentials?
  3. Is enforcement in a separate trust domain from the reasoning loop?
  4. Can a compromised agent widen its own authority?
  5. Is there an effect we cannot observe?

  Required answers: no, no, yes, no, no.

---

## 7. CI gates

Merge is blocked unless all pass:

1. `cargo fmt --check`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo test --workspace`
4. `scripts/check-model.sh` — TLC green **and** negative control fires
5. `capsec` dependency count is zero
6. No `unwrap`/`expect`/`panic!` in non-test `capsec` code
7. Escape suite green (from week 3)

---

## 8. Documentation duties

- `README.md` states the claim **and the refinement gap**, in that order.
- `docs/PRD.md` is the scope contract. Changing scope means editing it, in a commit, with
  a reason.
- `FUTURE.md` absorbs every good idea that is not this month's work. Nothing is lost; it
  is just not now.
- Limitations are documented *where they are claimed*, not only in a limitations section.
