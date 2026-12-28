# FUTURE

Ideas deliberately excluded from the 4-week scope. Nothing here is rejected; it is
just not now. Adding to this file is the correct response to a good idea mid-project.

## Resolved as out-of-scope during PRD review

- **Q1 — Confidentiality axis.** The trust lattice is currently a *chain*
  (Untrusted < External < Tool < User < System), so `meet` is one comparison. It cannot
  express "trusted but secret", meaning it catches injection but not exfiltration. Making
  it a product lattice (integrity x confidentiality) is roughly a week.
- **Q2 — Floor inference.** Capability manifests are hand-written. If an operator must
  enumerate every path, nobody deploys it. Deriving a minimal grant set from a declared
  intent, with interactive escalation, is the gap between a demo and a deployable system.
- **Q5 — Aggregation.** 10,000 individually-permitted reads is exfiltration. No per-capability
  rule catches this; it needs a rate/volume accounting layer over the delegation tree.
- **Q6 — Compensating actions.** Revocation halts an agent but does not unwind its partial
  effects. Unwinding needs a per-tool compensation protocol.

## Other

- Refinement proof between the TLA+ spec and the Rust implementation (seL4-style). This is
  the honest gap in every claim we make.
- eBPF backend for mediating arbitrary native binaries, once a Linux host exists.
- Sanitiser protocol: an explicit, audited path for raising provenance, needed if the
  measured false-denial rate (G6) is high.
- Decentralised identity (threshold signatures / transparency log) instead of a central
  registry.

## Resolved: over-tainting (was the step 8 finding)

Decomposed into a calibration error and a genuine mechanism gap, fixed separately:

- **Calibration.** `demo_caps` set the read floor to `Tool`, so one fetch cost the agent
  even its read authority. A floor answers "what is the minimum provenance of context that
  may justify this action"; reading data already inside the grant requires no
  justification, so the floor is the lattice bottom. This was most of the observed cliff.
- **Mechanism.** There was no way to regain authority and no way to carry sanitised
  content forward. Added `ctx_evict` (guest-reachable, traced) and `declassify`
  (operator-only, attributable, append-only). Specified as C5/C6 in `Context.tla`.

Resolved further by path-scoped provenance (`SourceLabels`): the contested "is repo
content a threat" question dissolves once `/repo/vendor/**` is labelled `External` and
user-authored paths `Tool`. The G6 curve then has a genuine knee at `Tool`.

Still open: whether `Approver::Sanitiser` can be made trustworthy. A deterministic schema
parser that cannot carry prose through is plausible; anything LLM-based would put a
persuadable component back in the trusted path, which is the thing this project exists to
avoid.

## Observed during step 8

- **Over-tainting is severe at the demo grant.** One `net_fetch` drops the window to
  `External`, which is below even the `Tool` read floor, so a single fetch costs the agent
  *all* of its authority rather than just its write authority. Recorded in the suite as
  `read also refused under external taint`. This is the G6 measurement arriving early and
  it is the strongest argument for either a sanitiser protocol or per-item scoping of
  justification rather than a whole-window meet.
