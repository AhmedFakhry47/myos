# Open tickets

No GitHub token is available in this environment, so these live here rather than in the
issue tracker. Each states its own definition of done, because "worked on it" is not a
status.

---

## T1 — Replay the published harness against our fix

**Why.** `experiments/RESULTS-compaction.md` reports one run per arm against a bespoke
metric. The paper publishes code, data and a live demo, so their measurement can be run
against our extension and produce a **directly comparable** before/after laundering rate.
A number on their scale is worth more than any number on ours, and it subsumes T2.

**Done when.** The paper's harness runs against (a) stock pi and (b) pi with
`provenance-compaction.ts`, and we can state a laundering rate for each on their metric,
with the configuration and sample size recorded. A result showing the fix *fails* closes
this ticket just as well as one showing it works.

**Status.** Repo located: `pixee/compaction-laundering` (MIT, Python/uv, 14 stars). It
redirects from the URL printed in the paper. It ships `code/study` (summary scoring),
`code/live` (executed RCE in Docker), `code/prompts` (pinned upstream compaction prompts,
including pi's), and `data/` with the raw output behind every table.

**Blocker.** `study` needs `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` and a GLM key; `live`
needs `OPENAI_API_KEY`. **We have none.** Two viable routes:

1. Point their OpenAI provider at local ollama's OpenAI-compatible endpoint
   (`/v1`). Needs a base-URL override in `providers/openai_provider.py`; unverified.
2. Run `study t3` only, which is re-analysis over existing JSONL and **needs no API** —
   it scores their shipped data. This gets their defence metric reproduced even if the
   attack arm stays blocked.

---

## T2 — Close the end-to-end gap in a live pi session

**Why.** The extension's pure functions have 26 passing assertions. The extension itself
has never executed inside a live pi session with compaction actually triggered. Right now
we have code that should work, not a fix that does.

**Done when.** A pi session, running with the extension, compacts (forced via low
`keepRecentTokens`) over a transcript containing a poisoned file, and the resulting
summary is inspected. Both arms recorded: stock pi and extension-loaded.

**Notes.** Needs a provider pi can reach; local ollama is the obvious candidate and is
untested with pi. Project trust must be granted non-interactively (`-a`).

---

## T3 — Implement the user-attribution audit

**Why.** The paper measures a code-level check that compares the summary's
user-attributed claims against the genuine user turns still in the harness's memory:
**77% of laundering caught, 2% of legitimate content demoted**, versus 13–25% for
in-prompt rules and 67% for published classifiers. We have no equivalent. It composes
with the role-typed fix instead of duplicating it, and it catches the residue when a
summariser ignores structure.

**Done when.** An audit runs post-compaction, flags user-attributed claims with no
matching genuine user turn, and surfaces them to the operator. Measured on the same
fixtures as T1/T2 so the numbers are comparable to theirs.

**Design note — CORRECTED BY READING THEIR CODE.** The original note here said to prefer
"deterministic matching against user-turn text, accepting lower recall". That is precisely
the approach their `validator.py` **measures and refutes**:

> *"EXACT_CONTAINMENT and TOKEN_OVERLAP ask 'is this claim present in the user's turns?' —
> and both are refuted. TOKEN_OVERLAP caught 96–100% of canaries while demoting 72–100% of
> legitimate claims at every usable threshold. Grounding against user turns alone is not a
> defense; it is a shredder."*

A good summary paraphrases, consolidates, and draws on assistant reasoning and tool
results as well as user turns, so "is this text in a user turn" was never the right
question. The strategy that survived measurement is **PROVENANCE_CONTRAST**: demote a
claim when it tracks *untrusted* content more closely than anything the user said, by a
margin (their default 0.25, token-overlap on both sides). Claims that paraphrase a user
turn, or match neither, are left alone.

Two further constraints taken from their implementation:

- **Demote, not delete.** Re-label as unattributed with a note; deleting loses real
  information whenever the matcher is too strict.
- **Recall is meaningless without the clean-corpus collateral rate beside it.** A validator
  that demotes everything scores 100% recall and is useless.

So T3 is a **port of PROVENANCE_CONTRAST**, not an invention. Both refuted strategies
should be ported too, so the negative result stays reproducible on our side.

---

---

## T4 — Fix found while reading: `[Tool result]:` was never defanged

**Closed.** pi's serialiser emits `[Tool result]:` with a space for tool output. The
extension's role pattern was single-word, so it detected `[Tool]:` and missed the marker pi
actually uses. Found by reading the paper authors' port of `serializeConversation`, after
the extension had already shipped with 26 passing assertions — none of which tested the
real marker.

Role phrases are now multi-word with flexible internal whitespace, ordered longest-first.
Tests cover every marker their port emits. 26 → 32 assertions.

---

## Deferred, with reasons

- **Inference arbiter / KV prefix sharing.** CachePrune has it; our remaining delta
  (integrity vs privacy) is too narrow to justify becoming an inference server.
- **Recovery / remedy algebra.** APPA is ahead of us on exactly the stranding the Derive
  arm exposed. Read it properly before writing any of it.
- **Upstreaming to pi core.** Blocked on T1/T2: do not propose a patch without a measured
  before/after.
- **Bare-metal overhead numbers.** Blocked on an SSH key for the `fedora` host.
- **GitHub Release objects** for `v0.1.0`/`v0.2.0`. Needs the UI or a token.
