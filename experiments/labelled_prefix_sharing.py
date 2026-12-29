#!/usr/bin/env python3
"""What provenance-correct prefix sharing costs.

Production engines (vLLM automatic prefix caching, SGLang RadixAttention,
llama.cpp slot reuse) key cached KV blocks on TOKEN IDENTITY alone. For a single
tenant that is correct and optimal. Across agents it is an authority leak:

  If agent A prefilled a prefix containing web-fetched (External) content, and
  agent B's prompt shares those tokens, B reuses A's KV -- inheriting content it
  never fetched, and under a provenance model inheriting taint it never
  incurred. Token-keyed sharing therefore either leaks content across agents or
  silently launders provenance.

The fix is to key blocks on (tokens, label) instead of tokens alone, and share
only where labels agree. That is strictly less sharing. This measures how much
less, using the KV-per-token cost measured on real weights by
kv_prefix_sharing.py -- so the memory figures are grounded, and only the agent
population is modelled.
"""
import sys
from itertools import groupby

KIB_PER_TOKEN = float(sys.argv[1]) if len(sys.argv) > 1 else 192.0  # measured
SYSTEM, USER, TOOL, EXTERNAL = "System", "User", "Tool", "External"

# A segment is (content_id, tokens, provenance). content_id is what token-keyed
# caching matches on -- identical content means identical tokens means a cache
# hit. provenance is what label-keyed caching additionally requires to agree.
def agent(idx, source):
    """source: "none" | "fetched" | "vendored"

    The last two are the interesting pair: the SAME documentation, byte for
    byte, reaching the agent through different channels. Fetched from the web it
    is External; read from a vendored copy in the repo it is Tool. Token-keyed
    caching cannot tell them apart, because by construction there is nothing in
    the tokens to tell apart."""
    segs = [
        ("sysprompt", 900, SYSTEM),   # identical everywhere
        ("reposnap", 6800, TOOL),     # identical for agents on this project
    ]
    if source == "fetched":
        segs.append(("apidocs", 1200, EXTERNAL))
    elif source == "vendored":
        segs.append(("apidocs", 1200, TOOL))
    segs.append((f"task{idx}", 230 + idx, USER))
    return segs

def bytes_for(tokens):
    return tokens * KIB_PER_TOKEN * 1024

def measure(population, mode):
    """Total KV bytes under a sharing mode."""
    # A block is shareable if an identical block already exists under the rules
    # of `mode`. Prefixes only share while they agree from position 0, so walk
    # each agent's segments and stop sharing at the first divergence.
    seen = set()
    total = 0
    for segs in population:
        key = ()
        sharing = True
        for cid, tokens, label in segs:
            if mode == "none":
                total += bytes_for(tokens)
                continue
            # token-keyed: identity ignores provenance
            # label-keyed : identity includes provenance
            piece = (cid,) if mode == "token" else (cid, label)
            key = key + (piece,)
            if sharing and key in seen:
                continue          # reuse an existing block, costs nothing
            seen.add(key)
            total += bytes_for(tokens)
            # Once a segment is unique to this agent, nothing after it can be
            # shared either: prefixes are positional.
            sharing = True
    return total

def leaks(population):
    """Cross-agent shares that token-keyed caching would permit and
    label-keyed caching refuses -- i.e. provenance violations avoided."""
    token_keys, label_keys, violations = set(), set(), 0
    for segs in population:
        tk, lk = (), ()
        for cid, tokens, label in segs:
            tk, lk = tk + ((cid,),), lk + ((cid, label),)
            if tk in token_keys and lk not in label_keys:
                violations += 1
            token_keys.add(tk)
            label_keys.add(lk)
    return violations

print(f"KV cost: {KIB_PER_TOKEN:.0f} KiB/token (measured on real weights)\n")
print(f"{'agents':>7} {'fetched':>8} {'no sharing':>12} {'token-keyed':>13} "
      f"{'label-keyed':>13} {'cost of':>9} {'leaks':>7}")
print(f"{'':>7} {'':>8} {'':>12} {'(unsound)':>13} {'(sound)':>13} "
      f"{'soundness':>9} {'avoided':>7}")
print("-" * 80)

# Populations: how many agents fetched the docs from the web, and how many read
# the identical vendored copy. The mix is what exposes the difference.
for n, nfetch, nvend in ((4, 0, 0), (4, 2, 0), (8, 2, 2), (8, 4, 4),
                         (16, 4, 4), (16, 8, 8)):
    k = nfetch
    pop = [agent(i, "fetched" if i < nfetch else
                    "vendored" if i < nfetch + nvend else "none")
           for i in range(n)]
    none_b = measure(pop, "none")
    tok_b = measure(pop, "token")
    lab_b = measure(pop, "label")
    overhead = 100.0 * (lab_b - tok_b) / tok_b if tok_b else 0.0
    print(f"{n:>7} {k:>8} {none_b/2**30:>10.2f}GiB {tok_b/2**30:>11.2f}GiB "
          f"{lab_b/2**30:>11.2f}GiB {overhead:>8.1f}% {leaks(pop):>7}")

print("""
Reading this table:
  no sharing    what every agent holding a private cache costs today
  token-keyed   what production prefix caching achieves, ignoring provenance
  label-keyed   sharing only where provenance agrees
  cost of soundness  the memory label-keyed sharing gives up versus unsound
  leaks avoided      cross-agent reuses that would have handed one agent
                     another's externally-sourced context
""")
