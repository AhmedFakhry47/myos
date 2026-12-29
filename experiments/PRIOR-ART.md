# Prior art survey (late, and it shows)

Run before building the inference arbiter, as the gate required. Sources: arXiv API,
titles and abstracts only — **no paper here has been read in full**, so every
characterisation below is provisional.

This survey should have been run in week one. It was not, and the cost is recorded here
rather than absorbed quietly.

## 1. Provenance-aware KV cache sharing — taken

**CachePrune: Privacy-Aware and Fine-Grained KV Cache Sharing for Efficient LLM Inference**
(2026-05) is substantially the idea measured in `RESULTS-kv-sharing.md`. From the
abstract: unrestricted cross-user sharing creates side channels; existing defences disable
sharing entirely, which "sacrifices substantial reuse potential, since prompts often
include large portions of privacy-irrelevant segments"; CachePrune enables "fine-grained
reuse of KV entries across requests" with token-level cache management.

That is the same shape as label-keyed prefix sharing: classify segments, share the
shareable ones, recover the reuse that blanket partitioning throws away.

**Governing the KV Cache: Preventing Timing Side-Channel Leakage in Multi-Tenant LLM
Inference** (2026-08) adds a governance layer keying cache blocks per principal via HMAC
salts, and cites three published attacks — PROMPTPEEK, EarlyBird, InputSnatch — reaching
up to 100% success against unprotected vLLM and SGLang.

### What might remain

Narrow, and unverified until the papers are read:

- **Different axis.** CachePrune's label is *privacy* — is this segment sensitive to its
  owner? Ours is *integrity* — did this content arrive through an untrusted channel, and
  does reusing it lower the borrower's authority? These disagree on the same segment:
  CachePrune names "publicly accessible materials" as safe to share, while under
  provenance gating public web content is exactly the dangerous case, because sharing it
  propagates `External` taint into an agent that never fetched anything.
- **Different remedy.** Partitioning refuses the share. Taint propagation permits it and
  requires the borrower's window — and therefore its write authority — to absorb the
  label.
- **Different setting.** Multi-user serving versus multi-agent under one principal, where
  agents share a tenant but differ in context provenance.

Whether any of that survives contact with the full text is unknown.

## 2. The fallback direction — also taken

**Compaction Laundering: Provenance Destruction in Context-Compacting Coding Agents**
(2026-10) is, by title, precisely the problem identified independently in this project:
summarising a context collapses labels, so one compaction can permanently taint an agent.

## 3. The project's core thesis sits in a crowded field

Information-flow control for LLM agents is active, recent work:

| | |
|---|---|
| **SPA: Securing Persistent LLM Agents Across Queries with Plan-First Information-Flow Control** | 2026-08 |
| **APPA: Recoverable Information-Flow Control for Real-World LLM Agents** | 2026-07 |
| **Securing LLM-Agent Long-Term Memory Against Poisoning: Non-Malleable, Origin-Bound Authority** | 2026-06 |
| **Silence Is Endorsement: Verification-Status Laundering in LLM Agent Pipelines** | 2026-07 |
| **Cross-User Poisoning: User-Task Boundary Failures in Multi-User Collaborative Language Agents** | 2025-11 |
| **Auditing Prompt Caching in Language Model APIs** | 2025-02 |

The prototype was built against a single positioning paper (AgentKernel) on the assumption
that the space around it was empty. That assumption was never tested.

## 4. What this does and does not invalidate

**Unaffected** — a working implementation is not invalidated by prior art:

- two substrates with one verified authority core, `capsec` unchanged across both
- attenuation enforced by the kernel through Landlock's monotonicity
- `ADDFD` fd-injection closing the path-resolution TOCTOU
- `/proc` preflight turning non-bypassability from assumption into a check
- 43-attack suite asserting denial *reasons*; modelled baselines
- measured overhead with the mechanism/policy split; 0.3% false denials on a real suite
- ABI v0 with two conforming substrates
- the methodology: negative controls, assert-on-reason, utility cost measured next to
  containment, predictions stated in advance

**Affected** — claims of conceptual novelty:

- provenance-gated authority as a new answer to the confused deputy
- provenance-aware KV sharing
- compaction as a provenance-destroying operation

## 5. Honest repositioning

The defensible contribution is **implementation and evaluation, not invention**: the
IFC-for-agents literature appears to be framework-level, and this work enforces it *below*
the agent — at the syscall boundary, on two substrates, with a model-checked core and
measured cost. "We built the published idea where it actually has to live, and measured
what it costs" is a real contribution. It is not the same as having had the idea.

## 6. Next action

Read, do not build. In order: *Compaction Laundering*; *CachePrune* (2026-05); *SPA*;
*APPA*; *Origin-Bound Authority*; *KVGov*. Then decide whether myos is an evaluation
platform for published mechanisms, or whether a genuinely untaken angle exists.

Building the inference arbiter now would mean reimplementing a published system with a
relabelled axis, which is the specific failure this gate existed to prevent.
