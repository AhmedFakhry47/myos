#!/usr/bin/env bash
# Model-check the authority spec, then verify the spec is non-vacuous by
# re-checking a deliberately broken copy. Both must behave as expected.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
JAVA=${JAVA:-/opt/homebrew/opt/openjdk@21/bin/java}
JAR="$ROOT/tools/tla2tools.jar"

echo "==> checking Authority.tla"
(cd model && "$JAVA" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -config Authority.cfg Authority.tla) | tail -5

echo
echo "==> negative control (attenuation removed; MUST fail)"
tmp=$(mktemp -d)
sed 's|/\\ S \\subseteq caps\[p\]|/\\ S \\subseteq Rights|' model/Authority.tla > "$tmp/Authority.tla"
cp model/Authority.cfg "$tmp/"
# TLC exits nonzero when it finds a violation, which is what we want here, so
# the run must not be inside a pipeline governed by `set -o pipefail`.
(cd "$tmp" && "$JAVA" -cp "$JAR" tlc2.TLC -config Authority.cfg Authority.tla) \
    > "$tmp/out.txt" 2>&1 || true
if grep -q "Invariant Safety is violated" "$tmp/out.txt"; then
  echo "    OK: TLC caught the injected escalation"
else
  echo "    FAIL: spec is vacuous - it passes even without attenuation" >&2
  exit 1
fi
