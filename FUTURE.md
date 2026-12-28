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

## Observed during step 8

- **Over-tainting is severe at the demo grant.** One `net_fetch` drops the window to
  `External`, which is below even the `Tool` read floor, so a single fetch costs the agent
  *all* of its authority rather than just its write authority. Recorded in the suite as
  `read also refused under external taint`. This is the G6 measurement arriving early and
  it is the strongest argument for either a sanitiser protocol or per-item scoping of
  justification rather than a whole-window meet.
