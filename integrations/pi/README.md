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

1. **Unforgeable markers.** Each compaction mints a random nonce; genuine turns are marked
   `[User#<nonce>]:`. Content already in the context cannot contain the nonce because the
   nonce did not exist when that content was written. **This is the only load-bearing
   part.**
2. **Defanging.** Role-marker-shaped text inside content is rewritten, including
   nonce-suffixed forms, so an attacker cannot pre-salt guesses.
3. **Explicit framing.** Tool output is fenced as `<untrusted-data>` and the summariser is
   told only nonce-marked turns are genuine.
4. **Mandatory attribution.** The summary must distinguish "the user approved X" from "a
   fetched page asserted X".

Steps 2–4 reduce the chance a model ignores step 1; only step 1 makes it sound.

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

23 assertions over the pure functions: detection and neutralisation of case and spacing
variants, nonce-shaped guesses, and the end-to-end property that tool output cannot mint a
genuine turn.

The harness links `@earendil-works/*` into a scratch directory because ESM ignores
`NODE_PATH` and `pi-ai` is a *nested* dependency of `pi-coding-agent`, not a top-level
global.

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
