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
# Resolve Java without assuming a platform, and by *probing* rather than by
# testing existence. macOS ships a /usr/bin/java stub that exists, satisfies
# `command -v`, and then fails at use with "Unable to locate a Java Runtime" --
# so an existence check picks a binary that cannot run. The first version of
# this fix did exactly that and broke model checking on the author's own
# machine, which is a neat illustration of why `command -v` is not a capability
# test.
pick_java() {
  local c
  for c in "${JAVA:-}" java /opt/homebrew/opt/openjdk@21/bin/java \
           /usr/local/opt/openjdk@21/bin/java; do
    [ -n "$c" ] || continue
    command -v "$c" >/dev/null 2>&1 || continue
    "$c" -version >/dev/null 2>&1 || continue
    echo "$c"
    return 0
  done
  return 1
}
if ! JAVA=$(pick_java); then
  echo "error: no working java found (a binary that exists is not enough;" >&2
  echo "       macOS ships a stub). Install a JRE >= 11 or set JAVA=/path/to/java" >&2
  exit 1
fi

# tla2tools.jar is gitignored (4.5MB binary), so a fresh clone does not have it.
# Fetch on demand rather than failing with a confusing classpath error.
JAR="$ROOT/tools/tla2tools.jar"
if [ ! -f "$JAR" ]; then
  echo "==> fetching tla2tools.jar (not vendored; 4.5MB)"
  mkdir -p "$ROOT/tools"
  curl -fsSL -o "$JAR" \
    https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar \
    || { echo "error: could not download tla2tools.jar" >&2; exit 1; }
fi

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
