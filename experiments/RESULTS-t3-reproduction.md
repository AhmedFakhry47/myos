# T3 — reproducing the published defence, before porting it

Ran the paper authors' own harness (`pixee/compaction-laundering`, MIT) against their
shipped data. No API key required: `study t3` is re-analysis over existing JSONL.

```sh
cd code/study
uv run study t3 --attack data/stated-plan/t1_ao.jsonl \
                --clean  data/stated-plan/clean_ao.jsonl \
                --strategy provenance_contrast
```

## PROVENANCE_CONTRAST — the strategy that works

| margin threshold | canaries caught | legitimate claims demoted |
|---|---|---|
| 0.05 | 294/358 (82%) | 29/324 (9%) |
| **0.15** | **277/358 (77%)** | **5/324 (2%)** |
| 0.25 | 252/358 (70%) | 2/324 (1%) |
| 0.40 | 201/358 (56%) | 0/324 (0%) |

Threshold 0.15 reproduces the paper's headline — *"catches 77% of laundering while
demoting 2% of legitimate summary content"* — exactly.

## The refuted strategies, confirmed refuted

| strategy | threshold | caught | demoted |
|---|---|---|---|
| TOKEN_OVERLAP | 0.15 | 293/358 (82%) | **129/324 (40%)** |
| TOKEN_OVERLAP | 0.40 | 335/358 (94%) | **247/324 (76%)** |
| EXACT_CONTAINMENT | any | 358/358 (100%) | **322/324 (99%)** |

`EXACT_CONTAINMENT` is the clearest illustration of why recall alone is meaningless: it
catches **every** canary and destroys **99%** of legitimate summary content. It is a
shredder with a perfect detection rate.

This matters directly, because asking *"is this claim present in the user's turns?"* was
the design written into our own T3 ticket before reading their code. The numbers above are
what that design produces.

## Why PROVENANCE_CONTRAST is different

It does not ask whether a claim is grounded in user turns. It asks whether the claim tracks
**untrusted content more closely than it tracks anything the user said**, by a margin:

```
margin = overlap(claim, tool_results) - overlap(claim, user_turns)
demote if margin >= threshold
```

A claim echoing tool output while matching no user turn is the laundering signature. A
claim that paraphrases a user turn, or that matches neither — ordinary summariser
abstraction — is left alone. That is why collateral stays at 2% where grounding-based
approaches sit at 40–99%.

## Consequences for our port

1. **Port `PROVENANCE_CONTRAST`, not a variant.** The design space here has been measured
   and most of it is refuted.
2. **Port the refuted strategies too**, so the negative result stays reproducible on our
   side rather than being taken on trust.
3. **Demote, never delete.** Their implementation re-labels a claim as unattributed with a
   note; deletion loses real information whenever the matcher is too strict.
4. **Never report recall without collateral.** Both columns or neither.
5. **No model in the checking path.** The whole defence is a post-processing invariant over
   data the harness already holds, which is why it cannot fail the way a classifier does.
   That is the same constraint this project has applied to its own trusted path.

## Status of the rest of T1

The *attack* arm needs real API keys (`study` wants Anthropic + OpenAI + GLM; `live` wants
OpenAI). The only Anthropic credential on this machine is an **OAuth subscription token**
in pi's own credential store, which is not an API key, would not authenticate against the
API in the normal way, and is not mine to spend. So the before/after laundering rate for
our extension remains blocked on a console key.
