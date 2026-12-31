#!/usr/bin/env bash
# Phase 8B Wave 7C-2 — build the real client-side shielded prover wasm + JS glue.
#
#   crates/lec-shielded-prover-wasm/pkg/
#     lec_shielded_prover_wasm.js        (ES module glue, --target web)
#     lec_shielded_prover_wasm_bg.wasm   (the real single-threaded prover)
#     lec_shielded_prover_wasm.d.ts
#
# Requirements (all present in /workspace/.toolchains):
#   * rustc 1.101.0 stable with the wasm32-unknown-unknown std
#   * wasm-bindgen CLI 0.2.108 — MUST match the crate's `wasm-bindgen = "=0.2.108"` pin
#   * node >= 22 for scripts/e2e_wasm_prove.mjs
#
# The workspace release profile is lto="thin"; we override to fat LTO + panic=abort
# (same settings measured in Wave 7B: 924,333 B wasm, 7.1–7.8 s K=2 prove in Node V8).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="$HERE/pkg"

if [ -f /workspace/.toolchains/env.sh ]; then
  # shellcheck disable=SC1091
  . /workspace/.toolchains/env.sh
fi

CARGO_PROFILE_RELEASE_PANIC=abort \
CARGO_PROFILE_RELEASE_LTO=fat \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
  cargo build --release --offline --target wasm32-unknown-unknown \
    -p lec-shielded-prover-wasm --manifest-path "$ROOT/Cargo.toml"

rm -rf "$OUT"
mkdir -p "$OUT"
wasm-bindgen --target web --out-dir "$OUT" \
  "$ROOT/target/wasm32-unknown-unknown/release/lec_shielded_prover_wasm.wasm"

echo "== wasm-bindgen output =="
ls -l "$OUT"
echo "bg.wasm bytes: $(wc -c < "$OUT/lec_shielded_prover_wasm_bg.wasm")"
