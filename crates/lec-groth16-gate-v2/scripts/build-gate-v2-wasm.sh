#!/usr/bin/env bash
# Phase 9B Wave 2A — build the standalone circuit-v2 LECS2 gate for wasm32.
# Outputs: apps/cloud/wasm/lec_groth16_gate_v2.wasm (+ raw/gzip/sha lines).
# The v1 gate `apps/cloud/wasm/lec_groth16_gate.wasm` is NOT touched.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE_DIR="$(cd "$HERE/.." && pwd)"
REPO_DIR="$(cd "$CRATE_DIR/../.." && pwd)"
TARGET_WASM="$REPO_DIR/target/wasm32-unknown-unknown/release/lec_groth16_gate_v2.wasm"
OUT_DIR="$REPO_DIR/apps/cloud/wasm"

if [ -f /workspace/.toolchains/env.sh ]; then
  # shellcheck disable=SC1091
  . /workspace/.toolchains/env.sh
fi

cd "$REPO_DIR"
cargo build -p lec-groth16-gate-v2 --target wasm32-unknown-unknown --release --offline

mkdir -p "$OUT_DIR"
cp "$TARGET_WASM" "$OUT_DIR/lec_groth16_gate_v2.wasm"

RAW=$(stat -c%s "$OUT_DIR/lec_groth16_gate_v2.wasm")
GZ=$(gzip -9c "$OUT_DIR/lec_groth16_gate_v2.wasm" | wc -c)
SHA=$(sha256sum "$OUT_DIR/lec_groth16_gate_v2.wasm" | cut -d' ' -f1)
printf 'lec_groth16_gate_v2.wasm  raw=%s B  gzip=%s B  sha256=%s\n' "$RAW" "$GZ" "$SHA"
