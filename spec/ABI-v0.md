# myos ABI v0

**Status: unstable.** v0 is a working contract, not a commitment. Breaking changes are
expected; the versioning rule below says which ones are breaking.

## What this is for

Every harness today reimplements authority, provenance, audit and memory management
privately, in the same process as the agent — which is why none of them can enforce
anything, by their own admission. This ABI is the narrow contract that lets a harness
**delegate** those concerns to a privileged arbiter, the way a shell delegates process and
file semantics to POSIX rather than implementing them.

The intended shape: harnesses (pi, and others) become userland clients. One policy, one
audit trail, one memory manager, many harnesses.

## What this is deliberately *not*

- **Not an I/O interface.** `openat` and a WASM `fs_read` are not the same operation and
  should not be forced into one shape. Effects stay substrate-specific; this ABI covers
  the *decisions* behind them.
- **Not kernel code.** The operations below are implemented by a privileged userspace
  arbiter that leans on existing kernel primitives (Landlock, seccomp `USER_NOTIF`,
  cgroups, pidfd) for non-bypassability. Ring 0 is a privilege level, not a safety
  property, and moving the policy engine into it would destroy the one thing that makes
  it auditable: a small, dependency-free, model-checked core.

## Privilege classes

The class is part of the operation's identity. An operation's absence from a caller's
class is a **structural** property, not a permission check that could be misconfigured.

| class | who may call | rationale |
|---|---|---|
| `AGENT` | agent code, directly | safe for an agent to request about itself |
| `ADAPTER` | the substrate binding only | admitting content is how provenance enters; an agent that could label its own inputs could launder anything |
| `OPERATOR` | human or pre-approved sanitiser | asserts a judgement about content, which an agent must not make about its own context |

## Operations

### Authority

```
authorize(resource, verb)            -> Granted | Denied(reason)          [AGENT]
delegate(caps)                       -> AgentId | Denied(reason)          [AGENT]
revoke(agent)                        -> Ok | Denied(reason)               [AGENT]
```

`authorize` answers the question every mediated effect asks. It is a pure function of the
agent table, the request, and the current justification — no I/O, no clock, no model.

`delegate` refuses unless the requested capabilities are a subset of the caller's **and**
the caller could exercise them *right now* (`justification >= floor`). The second clause
is what stops a tainted parent laundering authority through a freshly spawned child, whose
empty window would otherwise be vacuously trusted.

`revoke` invalidates the named agent and, structurally, its entire subtree: liveness is an
ancestor walk, so there is no propagation step to race against or skip.

### Context

```
admit(provenance, origin)            -> ItemId                            [ADAPTER]
derive(sources)                      -> ItemId                            [ADAPTER]
load(item)                           -> Ok | Denied                       [ADAPTER]
evict(item)                          -> Justification{before, after}      [AGENT]
window()                             -> [(ItemId, Trust)], Justification  [AGENT]
declassify(item, to, approver)       -> ItemId                            [OPERATOR]
```

`admit` is the only operation that *chooses* a label rather than deriving one, so it is
the only place a labelling mistake can originate. `derive` computes the meet over its
sources: taint is absorbing, and no amount of paraphrase launders it.

`evict` is `AGENT`-class because it asserts only "I am no longer holding this", which the
arbiter can make true unilaterally. `declassify` is `OPERATOR`-class because it asserts
"this is safe despite its origin" — a judgement. It appends rather than mutates, so the
tainted original keeps its label and a declassified copy alone restores nothing until the
original is also evicted.

### Trace

```
trace(since)                         -> [Record]                          [AGENT]
```

Every decision is recorded before the effect it authorises. Denials name the invariant
that produced them, so an auditor can distinguish "no such grant" from "grant exists,
provenance too low" without guessing.

## Error model

Denials carry a reason, never a bare boolean. A `bool` is not an acceptable answer to a
security question: a caller that cannot distinguish *why* it was refused cannot
distinguish a misconfiguration from an attack, and a test that asserts only `is_err()`
will keep passing after it has stopped testing anything.

```
Denied   = Revoked{at} | NotAttenuated{offending} | DepthExceeded{limit}
         | NoCapability | ProvenanceTooLow{required, actual}
         | UnknownAgent | CorruptAncestry

Fault    = Authority(Denied)        the request was adjudicated and refused
         | Substrate(detail)        the request was never adjudicated
```

`Fault` exists because the conformance suite found the spec wrong. The Linux substrate
compiles a kernel ruleset when delegating, which can fail for reasons unrelated to
authority — a path that does not exist on this host, a kernel too old for a rule type.
With only `Denied` available, that surfaced as `NoCapability`: a claim that the caller
lacks authority, when in fact nothing was adjudicated. **A denial naming the wrong
invariant is worse than no denial**, because it sends an operator to debug a policy that
is correct. Operations whose failure may not be an authority decision return `Fault`.

## Invariants the implementation must preserve

These are specified in TLA+ under `model/` and checked by TLC, each with a negative control
that must fail when the invariant is removed.

- **I1 monotonic attenuation** — authority is non-increasing along every root-to-leaf path.
- **I2 structural revocation** — revoking a node invalidates its subtree atomically.
- **I3 provenance gating** — a capability is exercisable only if the justification meets
  its floor.
- **C3 no laundering by omission** — if a right is exercisable then *every* item in the
  window clears its floor, so omitting the inconvenient item is not an available move.
- **C5 every raise is attributable** — anything more trusted than the meet of its sources
  has a recorded approver.

## Versioning

- Any change that **widens** authority, adds an `AGENT`-class operation, or weakens an
  invariant is **breaking**.
- Adding `ADAPTER`/`OPERATOR` operations, or new denial reasons, is **additive**.
- Implementations must reject operations from the wrong privilege class rather than
  silently ignoring them, except where an operation's *absence* from a class is the
  guarantee — in which case the operation must not be nameable at all.

## Conformance

`crates/abi` defines the contract as types plus a `Kernel` trait. A substrate claiming ABI
v0 implements that trait and passes the shared conformance suite, which asserts on denial
*reasons* rather than outcomes.

| substrate | status |
|---|---|
| `host-linux` | **implements v0**, conformance 14/14 |
| `host` (WASM) | **implements v0**, conformance 14/14 |

Both substrates run the *same* suite. One implementation plus a document is just a
document; the contract only means something once two independent bindings are held to it,
and the second one is what proves the first did not quietly define the contract around
itself.

Note that `Fault::Substrate` is unreachable in the WASM binding — it compiles no kernel
ruleset, so it has no non-authority failure mode. The variant stays in the contract
because another substrate needs it, which is the normal shape of an ABI: it is the union
of what implementations require, not the intersection.

## Proposed for v0.3: derived content must not be admittable

Evidence: `experiments/RESULTS-compaction.md`. A harness that compacts its context and
re-admits the summary at a trusted label launders provenance past every downstream
guarantee — kernel mediation included. One API choice decides it: `admit` (chooses a
label) versus `derive` (meet of sources).

> Content computed from items already in the context must not be admittable at a chosen
> label. It must enter through `derive`, or through `declassify` with an approver.

Same reasoning as keeping `declassify` out of the agent protocol, one layer up: where the
absence of a capability *is* the guarantee, the operation should not be nameable.

## Not in v0

Multi-agent scheduling, budget enforcement, inference as a managed resource, shared
copy-on-write context pages, provenance-preserving compaction, and context GC. Each is
required for the full "OS-level, memory-efficient" goal; none is implemented, and listing
them here is not a claim that they are designed.
