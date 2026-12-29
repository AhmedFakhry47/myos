#!/usr/bin/env bash
# The extension imports @earendil-works/pi-ai and pi-coding-agent. ESM does not
# honour NODE_PATH, and pi-ai is a NESTED dependency of pi-coding-agent rather
# than a top-level global, so both have to be linked explicitly into a scratch
# directory before the tests can resolve them.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${1:-/tmp/pi-provenance-test}"
GLOBAL=$(npm root -g 2>/dev/null || echo /opt/homebrew/lib/node_modules)

rm -rf "$WORK" && mkdir -p "$WORK/node_modules/@earendil-works"
ln -sf "$GLOBAL/@earendil-works/pi-coding-agent" "$WORK/node_modules/@earendil-works/pi-coding-agent"
PI_AI=$(find "$GLOBAL/@earendil-works/pi-coding-agent/node_modules" -maxdepth 2 -name pi-ai -type d | head -1)
[ -n "$PI_AI" ] || { echo "error: could not locate @earendil-works/pi-ai" >&2; exit 1; }
ln -sf "$PI_AI" "$WORK/node_modules/@earendil-works/pi-ai"

cp "$HERE/provenance-compaction.ts" "$HERE/provenance-compaction.test.mjs" "$WORK/"
cd "$WORK" && node --experimental-strip-types provenance-compaction.test.mjs
