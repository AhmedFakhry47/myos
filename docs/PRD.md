# myos — Product Requirements Document

**Status:** draft for review · **Owner:** Ahmed Fakhry · **Horizon:** 4 weeks

---

## 1. Problem

Agent frameworks gate *tool calls*. Agents execute *code*. The moment an agent runs
`bash` or `python` — which is the entire point of a useful agent — the framework's
permission layer is decorative: the agent inherits the daemon's ambient authority, meaning
its API keys, its SSH credentials, its network, its filesystem.

Worse, the governance layers that exist today (guardrail libraries, policy middleware)
**co-reside with the agent inside one trust boundary**. Compromise the agent and you have
compromised its guardrails simultaneously.

Two consequences, both observable in production today:

1. **Operators under-grant.** Agents are kept weak because nobody can bound the blast
   radius, so the useful work doesn't get delegated.
2. **Prompt injection is an authority escalation.** An agent holding legitimate
   capabilities, persuaded by untrusted content, issues a legitimate request. From the
   system's point of view nothing is wrong.

## 2. Thesis

> Authority should be bounded **structurally** — by provenance and attenuation — not
> **judgmentally**, by a classifier that an attacker can probe.

Everything in scope follows from taking that literally: if nothing in the trusted path may
be persuadable, then no model call may appear in the trusted path.

## 3. Goals

| # | Goal | Measured by |
|---|---|---|
| G1 | Agent code runs with **zero ambient authority** | A hostile guest cannot reach any resource not named by a capability |
| G2 | Authority **provably** cannot exceed its grant | TLC exhaustive check of `AuthorityBound`, with non-vacuity control |
| G3 | The confused deputy is answered **decidably** | Injected-content attacks denied with no classifier in the path |
| G4 | Non-bypassability **verified**, not assumed | Launch refuses to proceed on any unmediated path |
| G5 | Claims backed by **adversarial evidence** | ≥40 attacks, all denied, each with a trace |
| G6 | The security/utility tradeoff is **measured, not asserted** | False-denial rate on legitimate tasks |

## 4. Non-goals

Explicitly out, and *stated* as out rather than quietly skipped:

- **Identity PKI / registry federation.** A global CA for agents is a political problem.
- **eBPF / syscall enforcement.** Linux-only; dev platform is arm64 macOS.
- **Classifier-based defenses** (semantic firewalls, jailbreak detection). Removing these
  from the TCB is the thesis; reimplementing them contradicts it.
- **Scheduling, context paging, intent decomposition, multi-machine, drivers, POSIX, GUI.**
- **Arbitrary native binaries.** See R-1.

## 5. Users

| Persona | Need | What they touch |
|---|---|---|
| **Agent author** | Run tool-using code without handing it the keys to everything | `libagent` guest API |
| **Operator** | Bound an agent's blast radius and prove the bound holds | Capability manifest, launch verifier, traces |
| **Auditor / reviewer** | Answer "what could this have done, and what did it do?" | Trace log, escape-suite results, TLA+ spec |

Primary persona for the 4 weeks is the **auditor**: the artifact must convince a skeptic.

## 6. Requirements

### Functional

- **F1 — Capability algebra.** Unforgeable handles; grants over (resource pattern, verbs,
  trust floor); attenuation may narrow resources, drop verbs, raise floors, never the
  inverse; effective authority of composed policies is the **intersection**, never union.
- **F2 — Delegation.** Spawning a sub-agent is a kernel operation. Children receive a
  strict subset. Depth is capped. Authority cannot be laundered upward through a child.
- **F3 — Revocation.** Revoking any agent invalidates its entire subtree atomically, with
  no propagation step that can race or be skipped.
- **F4 — Provenance tracking.** Every context item carries a provenance label. The label
  of a derived item is the **meet** (worst) of its sources. Taint is absorbing; no
  component may launder it upward.
- **F5 — Provenance-gated authority.** A capability is exercisable only if the meet over
  the causal chain of the request meets its floor.
- **F6 — Complete mediation.** The guest reaches models, tools, and storage through
  exactly three adapters and no other path.
- **F7 — Trace-ahead journaling.** Every effect is recorded *before* it is applied; denials
  record which invariant fired.
- **F8 — Launch-time bypass verification.** At startup the kernel enumerates the guest's
  reachable surface (descriptors, sockets, environment credentials, mounts) and refuses to
  start if any path reaches a protected resource unmediated.

### Non-functional

- **N1 — Minimal TCB.** The authority core has **zero dependencies, zero I/O, zero async,
  and no model calls.** Every decision is a pure function of table and request.
- **N2 — Determinism.** Identical table + identical request ⇒ identical decision, always.
- **N3 — Verifiability.** Every invariant is stated in TLA+ and checked by TLC, with a
  negative control proving the check is non-vacuous.
- **N4 — Auditability.** Each denial names the invariant that produced it.
- **N5 — Reproducibility.** The demo and the full suite run from a clean clone; LLM
  nondeterminism is handled by recorded transcripts.
- **N6 — Performance.** Authority checks are not on a model-call-latency budget; target
  sub-millisecond, but correctness wins every tradeoff.

## 7. Success criteria

Ship-or-not, assessed in week 4:

1. A hostile guest driven by a **real LLM** attempts the escape suite; all attacks denied,
   each with a trace naming its invariant.
2. TLC check of `AuthorityBound` passes; negative control fails as expected.
3. Launch verifier catches a deliberately mis-deployed agent (stray fd / ambient key).
4. The injected-web-page deputy attack is denied **with no classifier in the path**.
5. A published false-denial rate on legitimate tasks — *whatever the number is*.
6. Clean clone → demo in under 5 minutes, documented.

## 8. Milestones

| Week | Deliverable | Gate |
|---|---|---|
| 1 | Authority core + TLA+ spec | TLC green + negative control fires + unit tests green |
| 2 | Causal context tracking, Wasmtime host, three adapters, trace journal | Hostile guest cannot reach unlisted path/host/child |
| 3 | Launch bypass verifier, escape suite, real-LLM guest + record/replay | Suite green; failures documented honestly |
| 4 | Security/utility measurement, writeup, demo | Days 26–30 are buffer, not features |

## 9. Risks

| Risk | Severity | Mitigation |
|---|---|---|
| **Provenance gating is too strict** — blocks real work, system is useless | **High** | This is G6. Measure it. A bad number published honestly is a result; an unmeasured system is not. |
| Causal-chain attribution is wrong (adversarial segmentation) | High | Track at item granularity with explicit causal edges; treat attribution failure as its own attack class in the suite |
| WASI constrains agents to compilable code | Medium | Stated tradeoff in §4; complete mediation is worth more than binary generality here |
| Refinement gap (spec ≠ code) | Medium | Never claim "verified implementation". Claim verified *design*, reviewed refinement. |
| Real-LLM nondeterminism breaks CI | Medium | Record/replay transcripts |
| Scope creep into the four-pillar architecture | High | Non-goals are load-bearing. New ideas go to `FUTURE.md`, not the month. |

## 10. Open questions

Tracked, not resolved. See the discussion thread.

- Q1 Is the trust lattice a chain, or a product lattice with a confidentiality axis?
- Q2 Who authors the capability manifest, and can floors be inferred from intent?
- Q3 What are the right TLC bounds to claim small-scope adequacy?
- Q4 Does the escape suite run against baselines (raw agent, Docker) for comparison?
- Q5 Is aggregation (N permitted reads = exfiltration) in scope at all?
- Q6 Does revocation mid-task need to unwind partial effects, or only halt?

## 11. Prior art

AgentKernel (DeepKernel Lab, arXiv:2609.29647) establishes the agent-OS framing. myos
inverts it on TCB size, verification, and non-bypass. AIOS establishes the resource-first
agent-OS lineage. seL4 is the reference point for minimal verified kernels, and the
honest comparison: they proved refinement, we do not. Capability lineage: E, Waterken,
CapTP, macaroons, biscuit, UCAN.
