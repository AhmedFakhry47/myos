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

**Risks.** Their harness may require API models we have no budget for; may be pinned to
harness versions that have moved; may not be runnable at all without a key. If so,
degrade to T2 and say why.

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

**Design note.** Claim extraction is the hard part and must not become an LLM classifier
in the trusted path — that is the mistake this project was started to avoid. Prefer
deterministic matching against user-turn text, accepting lower recall, and report the
recall honestly.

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
