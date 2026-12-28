#!/usr/bin/env bash
# Model-check every spec, then verify each is non-vacuous by re-checking a
# deliberately broken copy. A model checker that passes on a vacuous spec
# proves nothing, so the negative controls are part of the deliverable.
#
#   ./scripts/check-model.sh          fast bounds, gates CI (~10s)
#   ./scripts/check-model.sh --deep   5 agents / depth 4 (~11 min, 12.8M states)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
JAVA=${JAVA:-/opt/homebrew/opt/openjdk@21/bin/java}
JAR="$ROOT/tools/tla2tools.jar"

AUTH_CFG=Authority.cfg
[ "${1:-}" = "--deep" ] && AUTH_CFG=AuthorityDeep.cfg

tlc() { # tlc <dir> <cfg> <module>
  (cd "$1" && "$JAVA" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
      -workers auto -config "$2" "$3")
}

# negative_control <module> <cfg> <sed-expr> <description>
# TLC exits nonzero when it finds a violation, which is the expected outcome
# here, so the run must not sit inside a pipeline governed by `pipefail`.
negative_control() {
  local module=$1 cfg=$2 expr=$3 desc=$4
  local tmp; tmp=$(mktemp -d)
  sed "$expr" "model/$module.tla" > "$tmp/$module.tla"
  cp "model/$cfg" "$tmp/$cfg"
  if ! diff -q "model/$module.tla" "$tmp/$module.tla" >/dev/null; then
    tlc "$tmp" "$cfg" "$module" > "$tmp/out.txt" 2>&1 || true
    if grep -q "is violated" "$tmp/out.txt"; then
      echo "    OK: TLC caught it ($desc)"
    else
      echo "::error::$module spec is vacuous - passes even with: $desc" >&2
      exit 1
    fi
  else
    echo "::error::negative control for $module patched nothing; sed expr is stale" >&2
    exit 1
  fi
}

echo "==> Authority.tla ($AUTH_CFG) - delegation, revocation, the gate"
tlc model "$AUTH_CFG" Authority | tail -4

echo "==> Context.tla - provenance derivation and window justification"
tlc model Context.cfg Context | tail -4

echo
echo "==> negative controls (each MUST fail)"
negative_control Authority "$AUTH_CFG" \
  's|/\\ S \\subseteq caps\[p\]|/\\ S \\subseteq Rights|' \
  "attenuation removed from Delegate"
negative_control Context Context.cfg \
  's|!\[i\] = MeetOver(S)\]|![i] = SystemT]|' \
  "derivation launders taint to SystemT"
negative_control Context Context.cfg \
  's|/\\ approved. = approved \\cup {j}|/\\ UNCHANGED approved|' \
  "declassification raises trust without recording an approver"
