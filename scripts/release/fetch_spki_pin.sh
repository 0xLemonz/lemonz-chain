#!/usr/bin/env bash
# fetch_spki_pin.sh — print the RFC 7469 SPKI SHA-256 pin of a live TLS host.
#
# Read-only helper: opens one TLS connection to <host>:<port>, reads the leaf
# certificate, and hashes its SubjectPublicKeyInfo locally. It sends no HTTP
# request and writes nothing to the repository (only a private mktemp file that
# is removed on exit). Use it to provision the real pins required by:
#   - apps/android-cloud-miner/app/build.gradle.kts        (BOOTSTRAP_SPKI_PINS, hex)
#   - apps/android-cloud-miner/app/src/main/res/xml/network_security_config.xml
#                                                          (<pin digest="SHA-256">, base64)
#
# Usage:
#   scripts/release/fetch_spki_pin.sh <host> [port]
#   scripts/release/fetch_spki_pin.sh https://lec-edge.lemonz-chain.workers.dev
#
# Output: both encodings of the same 32-byte digest
#   base64 = openssl s_client | openssl x509 -pubkey -noout | openssl pkey -pubin
#            -outform DER | openssl dgst -sha256 -binary | openssl base64 -A
#   hex    = same 32 bytes as lowercase hex (BOOTSTRAP_SPKI_PINS format)
set -euo pipefail

usage() {
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
}

case "${1:-}" in
  "") usage; exit 2 ;;
  -h | --help) usage; exit 0 ;;
esac

HOST="${1#https://}"
HOST="${HOST#http://}"
HOST="${HOST%%/*}"
PORT="${2:-}"
# Accept an explicit host:port in the URL when no second argument was given.
case "$HOST" in
  *:*) if [ -z "$PORT" ]; then PORT="${HOST##*:}"; HOST="${HOST%:*}"; fi ;;
esac
PORT="${PORT:-443}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl not found in PATH" >&2
  exit 1
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

if ! openssl s_client -connect "${HOST}:${PORT}" -servername "${HOST}" -showcerts </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout 2>/dev/null \
  | openssl pkey -pubin -outform DER 2>/dev/null \
  | openssl dgst -sha256 -binary >"$TMP"; then
  echo "error: could not fetch/parse the TLS certificate from ${HOST}:${PORT}" >&2
  exit 1
fi
if [ ! -s "$TMP" ]; then
  echo "error: no certificate returned by ${HOST}:${PORT}" >&2
  exit 1
fi

B64="$(openssl base64 -A -in "$TMP")"
HEX="$(od -An -tx1 -v "$TMP" | tr -d ' \n')"

echo "host: ${HOST}:${PORT}"
echo "spki_sha256_base64: ${B64}   # network_security_config.xml <pin digest=\"SHA-256\">"
echo "spki_sha256_hex:    ${HEX}   # BOOTSTRAP_SPKI_PINS (comma-separated lowercase hex)"
