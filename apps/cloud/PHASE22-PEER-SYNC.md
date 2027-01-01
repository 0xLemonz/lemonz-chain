# Phase 22A — node-to-node automatic peer sync (`lec-node` ↔ `lec-edge`)

Alarm-driven pull sync inside `ChainDO` (`apps/cloud/src/chain-do.ts`) plus its
stateless guard/helper layer (``src/peer-sync.ts`). No new bindings, no KV/R2/D1, no
paid-plan feature: it runs on the existing 60 s `alarm()` of the free-plan SQLite DO.

## Optional env vars (all optional; unset ⇒ zero fetches, zero writes, `sync_state: "disabled"`)

| Var | Meaning |
| --- | --- |
| `BOOTSTRAP_PEERS` | comma-separated peer origins, strictly `https://*.workers.dev` (bare origin, no path/query/userinfo, DNS host, SSRF guard) |
| `PEER_SYNC_URLS` | alias list merged with `BOOTSTRAP_PEERS` |
| `PEERS_REGISTRY_URL` | optional self-signed PeerCard registry (`/v1/peers`); each card is verified with its Ed25519 self-signature (`validatePeerCardWithSignature`) before its `url` is used |
| `PEER_SYNC_INTERVAL_SECONDS` | attempt interval, default `300`, clamped `60..3600` |
| `PEER_SYNC_BLOCKS_PER_TICK` | max new blocks applied per alarm tick, default `5`, clamped `1..5` |
| `NODE_PUBLIC_URL` | own origin, excluded from candidates (no self-sync) |

Stored peer cards (`peer_cards`, inserted via `/internal/peers`) are also used as a
discovery source (same signature validation).

`alarm()` runs at most one attempt per interval. Errors apply exponential backoff
(`interval × 2^(failures-1)`, capped 900 s). Every attempt updates a single
`peer_sync_state` row; the 60 s alarm re-arm and the legacy archive `sync_state` are
untouched.

## What one attempt does

1. **Discover** candidates (env lists, registry, stored cards) — every origin passes
   `assertAllowedSyncPeerOrigin` (https + anti-SSRF + `*.workers.dev` only; http,
   localhost, `169.254.*`, private IPs, IP literals, credentials, paths rejected).
2. **Probe** each candidate `GET <origin>/v1/status` (timeout 4 s, 64 KiB cap,
   `redirect: 'manual'`, no credentials). Healthy ⇒ `ok === true` and
   `chain_id`/`network_id`/`genesis_hash`/`pvk_sha256` match local `chain_meta`.
   `peers` / `peer_count` in `/v1/status` is the healthy count from the last probe.
3. **Select** best peer (`height` desc, `finalized_height` desc, lowest URL) and skip
   when `peer.height <= local.height`.
4. **Fetch** at most `PEER_SYNC_BLOCKS_PER_TICK` new blocks:
   `GET <peer>/v1/sync/blocks?from=&to=` (public read-only, ≤ 64 blocks/page, 4 MiB cap).
   Peer responses are re-checked for chain identity and strict field shapes; the
   `hash` a peer claims is never trusted (PoW hash is recomputed locally).
5. **Fork or extension**:
   - `local.height === 0` or peer block at local tip matches (locally recomputed PoW
     hash) ⇒ extension;
   - mismatch ⇒ full-branch resync from genesis (`1..min(peer.height, local+5)`),
     bounded to 2048 blocks.
6. **Verify fail-closed** (nothing is trusted from the peer):
   - legacy branches go through the real `syncBranch`: canonical header, BLAKE3 PoW,
     LWMA-1 target, timestamps, state roots, shielded/MASP anchors + nullifiers, body
     root, `SHIELDED_ONLY_HEIGHT` cutover, QC/transition; public txs Ed25519 and shielded
     mints Ed25519 are re-verified in the DO; `LECS1`/`LECS2` Groth16 proofs of peer
     blocks are re-verified through the pinned gate wasm (`lec-groth16-gate*.wasm`,
     registered in the DO isolate by `src/entry.ts` via `src/gate-modules.ts`; missing
     wasm ⇒ `VERIFIER_UNAVAILABLE`, never a blind `proof_verified`);
   - a per-tick verify-weight budget (`SYNC_MAX_VERIFY_WEIGHT = 8`, mirrors `/v1/sync`)
     truncates the batch tail when exceeded;
   - `LECBLK5` MASP v3 blocks (or any extension once the local chain has MASP history)
     are admitted block-by-block through `admitBlock` after real gate-v3 Groth16
     (`ShieldedV3Verifier`), LECMA1 Ed25519 authority signatures and LECM3 voucher
     signature checks; MASP proof weight per tick is capped at 4.
7. **Finalize**: after a successful pull the DO signs a fresh bootstrap 5/7 QC for its
   own new tip with its own validator keys (`buildFinalityQc` → `verifyFinalityQc` →
   `finalizeEpoch`), so `finalized_height` advances immediately (same effect as the
   15-minute cron `finalizeTip`). The peer's QC is never adopted.

## Fork / conflict rule (longest/heaviest finalized)

`syncBranch` keeps its sticky-finalized hard rejection for `POST /v1/sync` and every
other caller. Only the internal auto-sync path passes
`allowFinalizedOverride: { peerFinalizedHeight }`: a branch forking below the local
finalized height is accepted **only if**

- the peer's `finalized_height` (from its validated `/v1/status`) is **strictly greater**
  than the local `finalized_height`, and
- the branch extends past the local finalized height, validates from genesis to tip
  (PoW / LWMA / roots / bodies / shielded proofs), and wins fork choice on cumulative
  work.

On override, the local `finalized_height/hash` are re-anchored at the fork point (so
finality never points at an orphaned block) and the node re-finalizes the new tip with
its own validator keys. Local blocks above the fork are preserved in `orphan_blocks`.
Reorgs that fork across MASP v3 (`LECBLK5`) blocks are refused fail-closed.

## Status surface (public, read-only, zero secrets)

`GET /v1/status` now includes:

- `peers`, `peer_count` (healthy peers from last probe; stored-card count when no peer
  source is configured), `peer_cards` (stored signed cards);
- `sync_state` (`synced` | `syncing` | `behind` | `error` | `disabled`),
  `last_sync_at`, `last_sync_peer`, `last_sync_height`, `last_sync_error`;
- `peer_sync`: full `peer_sync_state` view (`last_attempt_at/peer`,
  `last_sync_peer_height`, `peer_count`, `peers[]` with ok/height/finalized/error,
  `interval_s`, `blocks_per_tick`, `sources`).

`GET /v1/sync/status` returns the same view plus chain identity/height/finalized.
`GET /v1/sync/blocks?from=&to=` is the public canonical block export used by peers.

## Deployment note for the live `lec-node`

A node syncing the live chain from genesis must be able to validate historical
shielded-mint records and MASP v3 multiplier mints carried by those blocks, so it needs
the same testnet faucet configuration pins as the chain:

- `TESTNET_FAUCET_ENABLED=1`;
- `FAUCET_OPERATOR_PUBKEY` (or the same `FAUCET_SIGNING_KEY` / `NODE_SIGNING_KEY` seed
  that derives it) equal to lec-edge's faucet operator key.

Without them the sync fails closed with `FAUCET_OPERATOR_KEY_UNCONFIGURED` /
`FAUCET_DISABLED` (never silently skips blocks).

## Phase 23A — public faucet operator key + HSTS

`GET /v1/status` and `GET /v1/shielded/status` now expose the read-only
`faucet_operator_pubkey` field (64-char lowercase hex Ed25519 **public** key, or
`null` when unconfigured). It is derived from `FAUCET_OPERATOR_PUBKEY` when pinned,
otherwise from `FAUCET_SIGNING_KEY` / `NODE_SIGNING_KEY`; the private seed is never
returned. A peer operator can read it from `lec-edge` and pin it as
`FAUCET_OPERATOR_PUBKEY` on their own node. It is intentionally NOT added to
`GET /v1/sync/status` (that surface stays secret-pattern-free).

Every HTTPS response from `src/worker.ts` and `src/miner-entry.ts` now carries
`Strict-Transport-Security: max-age=31536000; includeSubDomains` (plain-HTTP requests
are untouched). `GET /v1/sync/status` is wired in `src/worker.ts` (`isKnownRoute` +
handler via `/internal/peer-sync/status`) and covered by real `worker.fetch` HTTP
tests in `tests/phase23a-hardening.test.ts`.
