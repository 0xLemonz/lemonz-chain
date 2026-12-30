#!/usr/bin/env bash
# Build the Cloud-LEC edge Groth16 verifier gate for wasm32 and collect size numbers.
# Outputs: apps/cloud/wasm/lec_groth16_gate.wasm (+ raw/gzip sizes printed).
#
# Usage: bash scripts/build-gate-wasm.sh   (run from apps/cloud, after sourcing the toolchain env)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLOUD_DIR="$(cd "$HERE/.." && pwd)"
REPO_DIR="$(cd "$CLOUD_DIR/../.." && pwd)"
TARGET_WASM="$REPO_DIR/target/wasm32-unknown-unknown/release/lec_groth16_gate.wasm"
OUT_DIR="$CLOUD_DIR/wasm"

cd "$REPO_DIR"
cargo build -p lec-groth16-gate --target wasm32-unknown-unknown --release --offline

mkdir -p "$OUT_DIR"
cp "$TARGET_WASM" "$OUT_DIR/lec_groth16_gate.wasm"

RAW=$(stat -c%s "$OUT_DIR/lec_groth16_gate.wasm")
GZ=$(gzip -9c "$OUT_DIR/lec_groth16_gate.wasm" | wc -c)
SHA=$(sha256sum "$OUT_DIR/lec_groth16_gate.wasm" | cut -d' ' -f1)
printf 'lec_groth16_gate.wasm  raw=%s B  gzip=%s B  sha256=%s\n' "$RAW" "$GZ" "$SHA"
