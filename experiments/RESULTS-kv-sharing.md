# KV cache sharing: measurement before design

Measured on this machine (Apple M4, 24 GiB unified memory) with real weights, by
`kv_prefix_sharing.py`. Numbers are measured, not estimated; the agent population in
`labelled_prefix_sharing.py` is modelled, with per-token cost taken from the measurement.

## 1. Where the memory is

| | |
|---|---|
| `Qwen3-1.7B-bf16` | **112 KiB / token** |
| `Qwen2.5-Coder-14B-Instruct-4bit` | **192 KiB / token** |
| myos-run, entire kernel (release) | **0.6 MiB** |
| model weights | 2.5–18 GiB |

The kernel is **0.003% of one model**. Shrinking it to zero frees nothing. Where code runs
— ring 0 or ring 3 — does not affect footprint. This settles the question that prompted
the experiment: the memory win cannot come from privilege level.

## 2. What sharing a prefix saves

8k-token shared prefix (platform prompt + repo snapshot), per-agent task suffix,
`Qwen2.5-Coder-14B-4bit`:

```
 agents     unshared       shared        saved   saving
      2       2,979MiB      1,492MiB     1,487MiB   49.9%
      4       5,958MiB      1,497MiB     4,461MiB   74.9%
      8      11,916MiB      1,508MiB    10,408MiB   87.3%
     16      23,832MiB      1,529MiB    22,303MiB   93.6%
```

**16 agents with private 8k caches need 23.8 GiB of KV alone, on a 24 GiB machine, before
the 8 GiB of weights.** They cannot run at all. Shared, the KV is 1.5 GiB. The constraint
that blocks multi-agent work on this hardware is KV duplication, and sharing removes it.

## 3. Why naive sharing is unsound across agents

Production engines — vLLM automatic prefix caching, SGLang RadixAttention, llama.cpp slot
reuse — key cached blocks on **token identity alone**. For one tenant that is correct and
optimal. Across agents it launders provenance:

> If agent B reuses KV positions that hold content A fetched from the web, **B is now
> holding that content**. Its window must drop to `External`. Token-keyed caching shares
> the bytes and leaves B's bookkeeping claiming it is clean, so the recorded provenance
> and the actual context diverge.

The sharp case is content that is byte-identical but arrived through different channels:
the same API documentation **fetched** from the web (`External`) versus **read from a
vendored copy** in the repo (`Tool`). There is, by construction, nothing in the tokens to
distinguish them.

## 4. What soundness costs

Keying blocks on `(content, label)` instead of `content` alone, over a mixed population:

```
 agents  fetched   no sharing   token-keyed   label-keyed   cost of   leaks
                                  (unsound)       (sound) soundness avoided
      8        2      12.50GiB        1.97GiB       2.19GiB     11.1%       1
      8        4      13.38GiB        1.97GiB       2.19GiB     11.1%       1
     16        4      25.01GiB        2.33GiB       2.55GiB      9.4%       1
     16        8      26.77GiB        2.33GiB       2.55GiB      9.4%       1
```

**Sharing saves ~87–94%; provenance-correct sharing gives back ~10% of that to avoid
laundering.** Soundness is nearly free, because provenance divergence usually coincides
with token divergence — the exception is the identical-content-different-channel case,
which is exactly what the label key exists to catch.

## 5. A wrong turn, recorded

The first version of §4 reported **0% cost and 0 leaks**, and that was a modelling error,
not a result:

- it keyed on token *counts* rather than content identity, so two different segments of
  equal length collided; and
- it framed the leak as a **key collision**, when the actual problem is that reuse must
  **propagate taint**. Sharing is not wrong because the wrong block is found; it is wrong
  because the right block carries provenance the borrower never incurred.

The second error mattered more. Fixing the first alone would have produced a plausible
table measuring nothing.

## 6. Limits of these numbers

- **Upper bound on savings.** Assumes a byte-identical prefix across agents. Real agents
  diverge early, and the realistic saving depends on how much prefix is genuinely common.
- **The "agents that fit" arithmetic is not achievable.** Attention cost grows with
  context and other limits bind long before 8,795 agents.
- **Nothing is implemented.** This measures KV cost and models a population. No cache is
  shared, no block is labelled, no arbiter exists.
- **Prefix caching is not ours.** vLLM, SGLang and llama.cpp implement token-keyed
  sharing; any claim here is restricted to keying it on provenance. Whether
  tenant/provenance-aware prefix caching is already published is **unchecked**, and must
  be before this is built.
- **Timing side channels are not addressed.** Shared caches leak occupancy through
  latency; that is a known attack class against prefix caching and nothing here touches
  it.
