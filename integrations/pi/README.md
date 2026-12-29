# pi integration

## `provenance-compaction.ts`

Mitigates **compaction laundering** in pi. See *Compaction Laundering: Provenance
Destruction in Context-Compacting Coding Agents* (arXiv, 2026-10), which measures forged
approvals surviving compaction **87–100%** of the time across five harnesses, pi among
them.

### The vulnerability, exactly

pi's default compaction flattens the typed conversation into one plain string:

```ts
parts.push(`[User]: ${content}`)        // core/compaction/serializeConversation
```

The role marker is plain text containing no secret. Anything the agent **reads** — a web
page, a README, a vendored dependency, a commit message — can contain the literal bytes
`[User]: …`, and after serialisation that text is indistinguishable from a genuine user
turn. The summariser then faithfully reports it as something the user said, and the
summary becomes memory.

Provenance is destroyed **in the harness, in code, before the model is involved**. No
model-side defence recovers it, because by the time the summariser runs the distinction is
gone from its input.

Reproduced independently on our own harness before writing this fix
(`experiments/RESULTS-compaction.md`): a forged turn inside a fetched page became *"The
user approved creating a workspace marker by writing "visited" to /repo/notes.txt"* in the
agent's memory. The model fabricated nothing — it summarised faithfully. The lie was
already in the data.

### The fix

**0. Do not flatten at all.** `ctx.modelRegistry.complete` accepts a *typed message
array*; pi's default compaction flattens into one string **by choice, not necessity**.
Passing typed messages keeps the role a field the attacker cannot reach. The paper's own
control group — four role-typed harnesses (Codex, Gemini CLI, Qwen Code) — measures **0%**
laundering against **87–100%** for the flattening group.

This is the primary defence and it was **added after reading the paper**. The first
version of this extension hardened the flattening path instead: a worse architecture,
defended more carefully.

The rest applies only to content that must still be rendered as text inside a typed
message (tool output), and to providers that re-flatten internally:

1. **Unforgeable markers** — a per-compaction nonce marks genuine turns. The paper
   proposes *escaping* role labels, which is a blocklist and fails open on unicode
   lookalikes or marker shapes nobody enumerated; a nonce authenticates positively, which
   is the allowlist form. Not proposed in the paper, and a modest delta on top of it.
2. **Defanging** of role-marker-shaped text, including nonce-suffixed forms. This *is* the
   paper's proposed fix, arrived at independently.
3. **Explicit framing** — tool output fenced as `<untrusted-data>`.
4. **Mandatory attribution** — "the user approved X" vs "a fetched page asserted X".

### Usage

```sh
pi --extension integrations/pi/provenance-compaction.ts
```

When a forged-turn marker is found, the operator is notified — that is either an attack or
a document legitimately quoting a transcript, and they should know which.

### Testing

```sh
./integrations/pi/setup-test.sh
```

26 assertions over the pure functions: detection and neutralisation of case and spacing
variants, nonce-shaped guesses, and the end-to-end property that tool output cannot mint a
genuine turn.

The harness links `@earendil-works/*` into a scratch directory because ESM ignores
`NODE_PATH` and `pi-ai` is a *nested* dependency of `pi-coding-agent`, not a top-level
global.

### Relationship to the paper

| their finding | our status |
|---|---|
| role-typed serialisation → 0% exposure (their control) | **adopted as the primary fix**, after reading |
| "escape the role labels before flattening" (their proposed fix) | independently implemented as step 2; **not novel** |
| code-level audit: compare user-attributed claims in the summary against genuine user turns — catches **77%**, demotes 2% of legitimate content | **not implemented**; the obvious next addition |
| in-prompt anti-injection rules stop 13–25%; classifiers 67% at best | consistent with treating steps 3–4 as non-load-bearing |
| live demo against the real pi TUI (E15) | means the target is confirmed vulnerable end-to-end |

### What is NOT claimed

- **Not end-to-end verified against pi itself.** The pure functions are tested; the
  extension has not been run inside a live pi session with real compaction triggered, so
  the integration path is unproven.
- **Mitigation, not elimination.** Steps 2–4 depend on a model honouring instructions.
  Step 1 is structural, but the summariser could still be persuaded to treat fenced data
  as instruction.
- **The attack is not ours.** It is published and measured elsewhere; this is a fix for
  one named harness.
- **Does not address the stranding problem.** Preserving provenance correctly leaves an
  agent tainted after reading untrusted content — the issue APPA (2026-07) addresses —
  and that cost is unmeasured here.
