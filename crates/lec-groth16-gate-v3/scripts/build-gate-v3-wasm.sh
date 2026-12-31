#!/usr/bin/env bash
# Phase 14B — build the standalone MASP v3 gate (LECS3 + LECM3) for wasm32.
#
# Output (kept inside this crate so Phase 14B does not touch apps/cloud/):
#   crates/lec-groth16-gate-v3/out/lec_groth16_gate_v3.wasm
# Phase 14C copies it to apps/cloud/wasm/lec_groth16_gate_v3.wasm.
# The v1 gate `lec_groth16_gate.wasm` and v2 gate `lec_groth16_gate_v2.wasm` are NOT touched.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE_DIR="$(cd "$HERE/.." && pwd)"
REPO_DIR="$(cd "$CRATE_DIR/../.." && pwd)"
TARGET_WASM="$REPO_DIR/target/wasm32-unknown-unknown/release/lec_groth16_gate_v3.wasm"
OUT_DIR="$CRATE_DIR/out"

if [ -f /workspace/.toolchains/env.sh ]; then
  # shellcheck disable=SC1091
  . /workspace/.toolchains/env.sh
fi

cd "$REPO_DIR"
cargo build -p lec-groth16-gate-v3 --target wasm32-unknown-unknown --release --offline

mkdir -p "$OUT_DIR"
cp "$TARGET_WASM" "$OUT_DIR/lec_groth16_gate_v3.wasm"

RAW=$(stat -c%s "$OUT_DIR/lec_groth16_gate_v3.wasm")
GZ=$(gzip -9c "$OUT_DIR/lec_groth16_gate_v3.wasm" | wc -c)
SHA=$(sha256sum "$OUT_DIR/lec_groth16_gate_v3.wasm" | cut -d' ' -f1)
printf 'lec_groth16_gate_v3.wasm  raw=%s B  gzip=%s B  sha256=%s\n' "$RAW" "$GZ" "$SHA"
