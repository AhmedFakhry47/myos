# myos — a minimal, verified agent kernel

## Thesis

An agentic kernel is a mandatory, non-bypassable mediation layer beneath agent code that
manages the resources agents consume — inference, context, tools, memory, and **authority**
— through an interface the agent cannot circumvent.

The current state of the art in this space (notably *AgentKernel*, DeepKernel Lab,
arXiv:2609.29647) establishes the framing well but takes two positions we invert:

| | AgentKernel | myos |
|---|---|---|
| TCB | Large; includes two LLM classifiers (semantic firewall, LLM validator) | Minimal; **fully deterministic**, zero model calls |
| Authority guarantee | "Enforced by construction"; formal verification deferred | **Machine-checked in TLA+** |
| Non-bypassability | "A deployment responsibility" | **Verified at launch** |
| Confused deputy | LLM validator judges intent alignment (probeable) | **Provenance gating** (decidable) |
| Evidence | Positioning paper; no implementation | Escape suite + utility measurement |
| Scope | Four pillars, broad | One claim, deep |

Their Principle 1 states that security logic must live outside the manipulable LLM
context. Their pillars P3 and E2 then place LLM classifiers inside the TCB. We take
Principle 1 literally: **nothing in the trusted path may be persuadable.**

## The contribution: provenance-gated authority

Classical capabilities bind *what* may be touched. They say nothing about *why* a request
was made, which is why a prompt-injected agent holding legitimate capabilities is a
legitimate request from the kernel's point of view.

Rather than asking a model "is this action aligned with the user's goal?", we ask a
decidable question:

> A capability may be exercised only if every context item in the causal chain of the
> request carries a provenance label meeting that capability's trust floor.

The agent read a web page, so the page is in the causal chain, so the request is
`External`, so capabilities floored at `User` are unavailable — **regardless of how
persuasive the page was.** Authority becomes a function of provenance, not of rhetoric.
There is no classifier, hence no decision boundary for an attacker to probe.

## The three invariants

- **I1 — Monotonic attenuation.** Along any root-to-leaf delegation path, authority is
  non-increasing. Delegation is a kernel operation; a parent cannot grant what it does not
  hold, and cannot launder authority back upward through a child.
- **I2 — Structural revocation.** Liveness is an ancestor walk, not a stored flag, so
  revoking any node invalidates its entire subtree atomically — with no propagation step
  to race against or skip.
- **I3 — Provenance gating.** As above.

`AuthorityBound` conjoins all three: anything permitted anywhere in the tree is within the
root's grant, held by a live agent, and justified by context clearing the floor.

## Assurance

| Layer | Method | Status |
|---|---|---|
| Design | TLA+ spec, TLC exhaustive check over 4 agents / depth 3 | **32,328 states, no violation** |
| Non-vacuity | Negative control: attenuation deleted → TLC must fail | **Violation found in 3 states** |
| Implementation | Rust unit tests incl. pattern containment and traversal | **18/18** |
| Refinement (spec ⟷ code) | Not mechanically proven. Correspondence is by review. | Honest gap |

That last row matters: we claim the *design* is verified, not the *code*. Claiming
otherwise without a refinement proof is the thing that gets this work torn apart.

## Scope

**In:** authority algebra, provenance tracking, delegation, revocation, launch-time bypass
verification, WASM/WASI mediation, escape suite, security/utility measurement.

**Out:** GAR/PKI and identity federation (political, not technical). eBPF (Linux-only; we
are on arm64 macOS). Semantic firewalls and jailbreak classifiers (the entire point is
removing classifiers from the TCB). Scheduling, context paging, drivers, POSIX.

**Known tradeoff:** WASI mediates only code we can compile; eBPF mediates arbitrary
binaries. We take complete mediation over binary generality, and state so rather than
hiding it.

## Layout

```
crates/capsec/     authority core — no I/O, no async, no deps, pure decisions
model/             TLA+ spec + TLC config
scripts/           check-model.sh (spec + negative control)
docs/              this
```
