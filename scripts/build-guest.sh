#!/usr/bin/env bash
# Build the hostile guest to wasm.
#
# The Homebrew rust toolchain has no wasm32 std, and `cargo` on PATH resolves
# rustc from PATH rather than from the rustup toolchain, so both are pinned
# explicitly here.
set -euo pipefail
cd "$(dirname "$0")/../crates/guest-hostile"
TC="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin"
RUSTC="$TC/rustc" "$TC/cargo" build --release --target wasm32-unknown-unknown
ls -la target/wasm32-unknown-unknown/release/guest_hostile.wasm
