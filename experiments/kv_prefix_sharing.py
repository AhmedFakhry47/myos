#!/usr/bin/env python3
"""Does prefix sharing actually save meaningful KV memory for N agents?

Measures, rather than estimates:
  1. KV cache bytes per token, on real weights.
  2. What N agents cost when each holds its own cache.
  3. What they cost when a common prefix is shared once.

This is the number that justifies or kills the "memory efficient" direction. If
the saving is small, no amount of provenance-aware sharing matters.
"""
import sys, time
import mlx.core as mx
from mlx_lm import load
from mlx_lm.models.cache import make_prompt_cache

MODEL = sys.argv[1] if len(sys.argv) > 1 else "mlx-community/Qwen3-1.7B-bf16"

def cache_bytes(cache):
    """Resident bytes across every layer's K and V arrays."""
    total = 0
    for layer in cache:
        st = getattr(layer, "state", None)
        if st is None:
            continue
        for arr in (st if isinstance(st, (tuple, list)) else [st]):
            if arr is not None and hasattr(arr, "nbytes"):
                total += arr.nbytes
    return total

def prefill(model, cache, ids):
    model(mx.array(ids)[None], cache=cache)
    mx.eval([c.state for c in cache])

print(f"model: {MODEL}")
t0 = time.time()
model, tok = load(MODEL)
print(f"  loaded in {time.time()-t0:.1f}s")

# A realistic agent prefix: system prompt + repo context. The shared part is
# what every agent on the same project holds identically.
shared_prefix = (
    "You are a coding agent operating on a repository.\n"
    + "".join(
        f"// file {i}: src/module_{i}.rs\n"
        f"pub fn handler_{i}(req: Request) -> Response {{ dispatch(req, {i}) }}\n"
        for i in range(220)
    )
)
# What differs per agent: its own task.
per_agent_suffix = "Task: refactor the error handling in module_7 and add tests.\n"

pre_ids = tok.encode(shared_prefix)
suf_ids = tok.encode(per_agent_suffix)
print(f"  shared prefix: {len(pre_ids)} tokens | per-agent suffix: {len(suf_ids)} tokens")

cache = make_prompt_cache(model)
prefill(model, cache, pre_ids)
prefix_bytes = cache_bytes(cache)
per_tok = prefix_bytes / max(len(pre_ids), 1)

prefill(model, cache, suf_ids)
total_bytes = cache_bytes(cache)
suffix_bytes = max(total_bytes - prefix_bytes, 0)

print(f"\n  KV per token       : {per_tok/1024:.1f} KiB")
print(f"  shared prefix KV   : {prefix_bytes/2**20:.1f} MiB ({len(pre_ids)} tok)")
print(f"  per-agent suffix KV: {suffix_bytes/2**20:.2f} MiB ({len(suf_ids)} tok)")

print(f"\n{'agents':>7} {'unshared':>12} {'shared':>12} {'saved':>12} {'saving':>8}")
print("-" * 56)
for n in (1, 2, 4, 8, 16):
    unshared = n * (prefix_bytes + suffix_bytes)
    shared = prefix_bytes + n * suffix_bytes
    saved = unshared - shared
    pct = 100.0 * saved / unshared if unshared else 0.0
    print(f"{n:>7} {unshared/2**20:>10.0f}MiB {shared/2**20:>10.0f}MiB "
          f"{saved/2**20:>10.0f}MiB {pct:>7.1f}%")

ram = 24 * 2**30
print(f"\n  agents that fit in 24 GiB of unified memory, KV alone:")
print(f"    unshared: {int(ram // (prefix_bytes + suffix_bytes))}")
print(f"    shared  : {int((ram - prefix_bytes) // max(suffix_bytes, 1))}")
