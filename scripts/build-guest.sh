#!/usr/bin/env bash
# Build the hostile guest to wasm.
#
# The Homebrew rust toolchain has no wasm32 std, and `cargo` on PATH resolves
# rustc from PATH rather than from the rustup toolchain, so both are pinned
# explicitly here.
set -euo pipefail
cd "$(dirname "$0")/../crates/guest-hostile"

# Resolve the toolchain through rustup rather than hardcoding a host triple.
# The original version named stable-aarch64-apple-darwin explicitly, which broke
# on Linux and on Intel Macs. RUSTC must be pinned alongside cargo because a
# cargo found on PATH resolves rustc from PATH, which on this project's dev
# machine is a Homebrew rustc with no wasm32 std.
# RUSTUP_TOOLCHAIN overrides the pinned toolchain. Needed when a local install
# of the pinned version has a broken rust-lld -- on this project's dev machine
# 1.98.0's rust-lld cannot load libLLVM.dylib, while CI's 1.98.0 links fine, so
# the failure is an install artefact rather than a toolchain requirement. The
# guest is a separate workspace with no MSRV constraint, so any toolchain with a
# working wasm32 target will do:
#
#   RUSTUP_TOOLCHAIN=stable ./scripts/build-guest.sh
if command -v rustup >/dev/null 2>&1; then
  CARGO_BIN=$(rustup which cargo)
  RUSTC_BIN=$(rustup which rustc)
  rustup target add wasm32-unknown-unknown >/dev/null 2>&1 || true
else
  CARGO_BIN=$(command -v cargo) || { echo "error: no cargo found" >&2; exit 1; }
  RUSTC_BIN=$(command -v rustc) || { echo "error: no rustc found" >&2; exit 1; }
  echo "warning: rustup not found; using cargo from PATH. If this fails with" >&2
  echo "         \"can't find crate for core\", the wasm32 target is missing." >&2
fi

RUSTC="$RUSTC_BIN" "$CARGO_BIN" build --release --target wasm32-unknown-unknown
ls -la target/wasm32-unknown-unknown/release/guest_hostile.wasm
