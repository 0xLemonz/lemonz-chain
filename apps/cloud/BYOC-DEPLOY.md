# Cloud-LEC — Bring-Your-Own-Cloud (BYOC) Node & Miner Deployment Guide

Run your own **Cloud-LEC** node (edge Worker + `ChainDO` SQLite Durable Object +
optional Postgres archive) **without a credit card and without Cloudflare R2**.

| Layer | Service | Card required? | Free-tier ceiling (2026-12) |
|---|---|---|---|
| Edge API | Cloudflare Workers Free | No | 100,000 req/day, 10 ms CPU/invocation, 128 MB |
| Hot state | Durable Objects SQLite Free (`ChainDO`) | No | 1 GB / DO, 5 GB / account, 5,000,000 rows read/day, 100,000 rows written/day, 13,000 GB-s/day |
| Archive (optional) | Neon Free **or** Supabase Free | No | Neon 1 GB / 100 CU-hr/mo / 5 GB egress; Supabase 500 MB DB |
| Static UI / params | Cloudflare Pages Free / Workers Static Assets | No | 20,000 files, 25 MiB/file, static requests unmetered |
| Object store | **None — R2 is deliberately absent** | — | — |

> **Honesty note (blueprint §7):** a single BYOC node sees your requests (IP + timing)
> unless you use OHTTP with an independent relay. Free-tier limits are hard stops, not
> billing traps. Genesis finality starts in **Bootstrap Federation (5/7, f=2)** until a
> `ValidatorSetTransition` moves the chain to live 43/64.

---

## 0. Prerequisites

- Node.js **22.x** and npm 10+ (`node -v`, `npm -v`).
- A **Cloudflare account** (no credit card, no R2 subscription).
- *(optional)* a **Neon** or **Supabase** account for the cold archive.
- A terminal with `curl` and (for migrations) either `psql` or the provider's SQL editor.
- An Ed25519 node keypair. Generate one (the public half is your `NODE_ID`):

  ```sh
  node -e "const c=require('node:crypto');const {publicKey}=\
  c.generateKeyPairSync('ed25519');console.log(publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('hex'))"
  ```

---

## 1. Get the code

```sh
cd apps/cloud
npm install          # TypeScript 5.8, Vitest 3, PGlite (tests only)
npm run typecheck    # 0 errors expected
npm test             # 106 tests expected (8 files, all green)
```

The Worker entry point is `src/worker.ts`; the Durable Object class is `ChainDO` in
`src/chain-do.ts`; configuration is `wrangler.toml`.

---

## 2. Choose your storage backend

`wrangler.toml` defaults to `LEC_STORAGE = "do"` (**PureCF**: DO SQLite only — nothing
outside Cloudflare). Pick one of:

### Option A — PureCF (simplest, zero extra accounts)

Nothing to do. Hot window lives in `ChainDO` (≤ 7 days / < 250 MB policy) and archive
outbox rows wait until you attach Neon/Supabase later. Suitable for testing and light use.

### Option B — Neon Free (recommended archive)

1. Create a project at <https://console.neon.tech> (Free, no card). Copy the
   **pooled or direct connection string** (`postgresql://user:pass@ep-….neon.tech/db?sslmode=require`).
2. Apply the shared schema and version contract **only** (the Supabase-only RPC in `002`
   is skipped on Neon):

   ```sh
   psql "$DATABASE_URL" -f migrations/001_archive_schema.sql
   psql "$DATABASE_URL" -f migrations/003_storage_adapter_contract.sql
   psql "$DATABASE_URL" -c "SELECT * FROM public.lec_storage_contract_check();"
   ```

   Every row of `lec_storage_contract_check()` should have `ok = true`
   (the RPC rows read `true` on Neon only because the roles `anon`/`service_role`
   do not exist there; the SQL guard treats them as satisfied).
3. In `wrangler.toml` set `LEC_STORAGE = "neon"`.
4. Store the connection string as a **Worker secret** (never in `wrangler.toml`,
   never in the browser, never in `VITE_*`):

   ```sh
   npx wrangler secret put DATABASE_URL
   ```

### Option C — Supabase Free (optional adapter)

1. Create a project at <https://supabase.com> (Free). Keep it active: Supabase may pause
   a project after “a week of low activity” — this is **not guaranteed** (blueprint §2.2).
2. Open **SQL Editor** and run, in order:
   `migrations/001_archive_schema.sql`, `migrations/002_rpc_lec_append_epoch.sql`,
   `migrations/003_storage_adapter_contract.sql`.
   Confirm:

   ```sql
   SELECT * FROM public.lec_storage_contract_check();   -- required after every migrate: every ok = true
   ```

   The function `public.lec_append_epoch` is `SECURITY DEFINER`,
   `SET search_path = pg_catalog, public`, `EXECUTE` only for `service_role`
   (`REVOKE ALL ... FROM PUBLIC, anon, authenticated`), and `anon`/`authenticated`
   get `SQLSTATE 42501 permission denied` on every archive table.
3. In `wrangler.toml` set `LEC_STORAGE = "supabase"`.
4. Set secrets (use the **`service_role`** key only — never the `anon` key):

   ```sh
   npx wrangler secret put SUPABASE_URL            # https://<project-ref>.supabase.co
   npx wrangler secret put SUPABASE_SERVICE_ROLE_KEY
   ```

**Anti-pause runbook (Supabase):** keep a daily (or several-times-daily) health probe
against your own `/v1/health` (dynamic Worker route) and run a real archive sync at least
once per day; if the project is paused, restore it from the Supabase dashboard and the
alarm handler resumes the pending `archive_outbox` rows automatically (fail-closed on any
digest mismatch).

---

## 3. Configure the node

Edit non-secret values in `wrangler.toml` under `[vars]`:

| Var | Meaning |
|---|---|
| `CHAIN_ID` | `lec-cloud-1` (must match peers) |
| `NETWORK_ID` | `1` |
| `LEC_STORAGE` | `do` · `neon` · `supabase` |
| `CIRCUIT_VERSION` | `3` (Phase 1 artifact; any other version is rejected `422 E-1109`) |
| `PQ_CAPABILITY_REQUIRED` | `0` report only · `1` fail closed `503 E-1111` without ML-KEM-768 |
| `FAILOVER_URL` | optional **https only** origin advertised in `X-LEC-Failover` during limit/shed |
| `CHAIN_DO_NAME` | DO singleton name (`lec-cloud-1`) |
| `VERIFIED_OPERATORS` | comma-separated verified `operator_id`s for PeerCard quorum (≥ 2) |
| `GENESIS_HASH` | 64-hex domain-bound chain genesis advertised as `X-LEC-Genesis` (must equal ChainDO `chain_meta.genesis_hash`; default = `sha256("LEC_CLOUD_GENESIS:lec-cloud-1:1")`) |
| `PINNED_VK_2_B64` / `PINNED_VK_2_SHA256` | kind-2 (`ActionBundleCircuit<2>`, 23 public inputs) verifying key artifact (base64) + its SHA-256 pin |
| `PINNED_VK_8_B64` / `PINNED_VK_8_SHA256` | kind-8 (`ActionBundleCircuit<8>`, 71 public inputs) verifying key artifact (base64) + its SHA-256 pin |

Regenerate the pinned-key vars from `keys/vk2.bin` + `keys/vk8.bin` with:

```sh
node scripts/embed-pinned-keys.mjs   # prints the four [vars] lines for wrangler.toml
```

> **Ceremony note:** the committed `keys/` + `wrangler.toml` pins are **deterministic
> DEV fixtures** (23/71-input test circuits) pending the Phase 6 Groth16 ceremony.
> Replace `keys/vk2.bin`, `keys/vk8.bin` (compressed `VerifyingKey` bytes — or
> `PreparedVerifyingKey` via `artifactKind: 'pvk'` in `PINNED_VERIFIER_KEYS`) and re-run
> `scripts/embed-pinned-keys.mjs`. Never deploy without pins: the verifier is fail-closed
> (`503 E-1114 VERIFIER_UNAVAILABLE`).

Put secrets only through `wrangler secret put`:

```sh
npx wrangler secret put NODE_ID          # 64 hex chars (Ed25519 pubkey)
npx wrangler secret put GENESIS_HASH     # 64 hex chars; optional (derived deterministically if absent)
npx wrangler secret put PVK_SHA256       # 64 hex chars of the pinned proving-key
# + DATABASE_URL  OR  SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY   (from step 2)
```

`wrangler.toml` contains **no R2 binding, no D1, no KV** and no secret. Compatibility flags
are locked to `webcrypto_ed25519_spec_verify`, `webcrypto_modern_algorithms`,
`wasm_source_url_support` (mandatory for spec Ed25519 PeerCard verification and the
ML-KEM-768 capability probe).

---

## 4. Deploy to Cloudflare Workers Free

The production entry is `src/entry.ts` (`main` in `wrangler.toml`): it statically imports
`wasm/lec_groth16_gate.wasm` (bundled by wrangler as `CompiledWasm`) and registers it once
per isolate; `src/worker.ts` holds the router. Build the gate wasm first (the compiled
artifact is committed at `wasm/lec_groth16_gate.wasm`, 380,565 B raw / ~120 KiB gzip):

```sh
npm run build:gate       # cargo build -p lec-groth16-gate --target wasm32-unknown-unknown --release --offline
npm run deploy:dry       # npx wrangler deploy --dry-run --outdir /tmp/lec-worker-dist
npx wrangler deploy
```

**Wave 2 measured bundle (Free plan limit: 3 MiB gzip):**

| Artifact | Raw | gzip (zlib level 9) |
|---|---:|---:|
| `entry.js` (Worker + ChainDO + storage adapters) | 223,867 B | 53,031 B |
| `lec_groth16_gate.wasm` (pinned in `wrangler.toml` / `wasm/`) | 380,565 B | 121,139 B |
| **wrangler `Total Upload`** | **590.27 KiB** | **170.49 KiB (5.6 % of 3 MiB)** |

`wrangler deploy --dry-run` also reports the `CompiledWasm` rule, the `CHAIN_DO` Durable
Object binding and the 4 `PINNED_VK_*` vars. On a local `workerd` (`npx wrangler dev
--local`) cold boot → first `/health` 200 is ~5 s (CLI+workerd startup) and the first
request that initializes the gate in-DO is logged at ~220 ms wall.

This creates the Worker `lec-edge`, the SQLite-backed Durable Object class `ChainDO`
(`[[migrations]] tag = "v1" new_sqlite_classes = ["ChainDO"]`), and binds `CHAIN_DO`.
No card is requested and no R2 bucket is created.

### Smoke-test

```sh
BASE="https://lec-edge.<your-subdomain>.workers.dev"
curl -s "$BASE/health" | jq
curl -s "$BASE/v1/tip" | jq
curl -s "$BASE/v1/status" | jq
curl -sI "$BASE/v1/tip" | grep -Ei 'x-lec|x-robots|access-control|cache-control|etag'
```

Expect on **every** response:

- `X-LEC-Load: ok|warn|limit|shed` (locked thresholds: `ok < 65%`, `warn ≥ 65%`, `limit ≥ 85%`, `paused ≥ 95%`)
- `X-LEC-Quota: read=<pct>;write=<pct>;req=<pct>;reset=<unix>`
- `X-LEC-Failover: <https-origin>` only during limit/shed, only for a valid https URL
- `X-LEC-Node`, `X-LEC-Genesis`
- `X-Robots-Tag: noindex, nofollow`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`
- `Access-Control-Expose-Headers: X-LEC-Load, X-LEC-Quota, X-LEC-Failover, Retry-After, ETag, X-LEC-Genesis`
- **never** `Access-Control-Allow-Origin` (same-origin only; CORS preflight ⇒ 405, cross-origin ⇒ 403).

Live logs (no query strings or secrets are ever logged):

```sh
npx wrangler tail
```

---

## 5. Light miner / prover (client-side only)

Per blueprint **L-05** there is **no mining and no proof generation on the Worker** (10 ms
CPU limit; Cloudflare ToS). The miner/prover runs on the user's device:

- **Browser PWA / Web Worker (WASM)** — Groth16 prove + optional `LEC-Light-PoW`
  (BLAKE3 over the 316-byte header), presets **Off / Low / Balanced** (default **Off**;
  stop instantly on `hidden`, not charging, Doze or overheating).
- **Android (`lec-mobile-ffi`)** and **CLI** — same proof + Light-PoW loop.

The miner posts canonical `LECB1` bundles (`ACTION_V1_WIRE = 1,529 B`,
`≤ 32,768 B` total) to your node:

```sh
curl -X POST "$BASE/v1/submit" \
  -H 'Content-Type: application/lec-action-bundle' \
  -H 'Idempotency-Key: my-unique-key' \
  --data-binary @bundle.bin
# 202 {"ok":true,"txid":"…","state":"accepted","verified":true,…}
```

With the WASM Groth16 gate configured (default in `src/entry.ts`), `/v1/submit` verifies
the 128-byte proof before the DO is called: valid bundles are admitted `accepted` with
`verified=true`; tampered proofs ⇒ `400 E-1103 PROOF_INVALID`; wrong/missing pins ⇒
`422 E-1109 PVK_PIN_MISMATCH` (zero WASM calls, pre-WASM fast-fail); broken verifier
config ⇒ `503 E-1114 VERIFIER_UNAVAILABLE` (never a silent fallback).

### 5.1 BYOC Miner CLI (`byoc-miner`) — real `LEC-Light-PoW` blocks

`tools/byoc-miner.ts` (bundled single-file zero-dependency CLI at `tools/byoc-miner.mjs`,
rebuild with `npm run build:miner`) mines **real** `LEC-Light-PoW` blocks locally:

```sh
node tools/byoc-miner.mjs \
  --node https://lec-edge.<your-subdomain>.workers.dev \
  --expect-genesis <64-hex> \
  --expect-pvk <64-hex> \
  --mode low --max-blocks 10
# flags: --node (repeatable), --address, --mode off|low|balanced (default low),
#        --max-blocks N, --dry-run, --base-interval-ms N, --json,
#        --allow-insecure-localhost (dev only: http://127.0.0.1|localhost)
```

Flow per block: `GET /health` (prints and enforces `genesis_hash` + `pvk_sha256` — refuses
to mine on the wrong chain) → `GET /v1/tip` → `GET /v1/pow` (LWMA window + expected
target) → solves `BLAKE3_256("LEC_LPOW_V1" || genesis || chain_id || header[0..308] ||
nonce) < target << 192` → `POST /v1/block` (`application/lec-block`, canonical `LECBLK1`
wire). `X-LEC-Load` handling is locked: `ok < 65 %` proceed; `warn ≥ 65 %` ⇒ 2× backoff
with ±20 % jitter; `limit/shed ≥ 85 %` ⇒ failover to `X-LEC-Failover` / next `--node`, or
stop (`LOAD_LIMIT`). The CLI holds **no** `DATABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` or
admin key and never prints environment secrets.

Node-side block admission (`POST /v1/block`, body ≤ 65,536 B ⇒ `413 E-1106`):

| Check | Rejection |
|---|---|
| magic/header length/`block_len` trailer, 316-byte canonical header | `400 E-1103` |
| bundle count > 2 or total weight > 8 (`[2,8]`, `[8,8]`) before any proof verify | `413 E-1112` |
| `bundle.circuit_version ≠ CIRCUIT_VERSION` | `422 E-1109` |
| `header.height ≠ tip+1` / `prev_hash` / state roots / tree sizes mismatch | `409 E-1105` |
| `timestamp ≤ max(parent, MTP(11))`, broken MTP window, or `> now + 90 s` | `400 E-1110` |
| `header.target ≠ LWMA-1(expected)` (never "just pow_hash < target") | `400 E-1110` |
| `pow_hash ≥ target << 192` / nonce rejected | `400 E-1110` |
| verified tx waiting + 3 consecutive empty blocks | `400 E-1110 EMPTY_BLOCK_GUARD` |
| bundle proof rejected by the WASM gate | `400 E-1103` |
| verifier unavailable / no pinned keys | `503 E-1114` |

`GET /v1/pow` returns `{expected_target, tip_target, window:[{height,timestamp,target}]}`
for miners (public, cached 2 s). Every block is re-validated inside `ChainDO.admitBlock`
when the canonical header is supplied (LWMA, BLAKE3 PoW, header↔state binding, empty-block
guard) as defense in depth.

Pre-verification fast-fail gates (all before any Groth16 pairing):

| Condition | Response |
|---|---|
| body > 32,768 B | `413 E-1106 PAYLOAD_TOO_LARGE` |
| bundle kind > 8 / not in `{2,8}` (e.g. `[9]`, `[2,8]`, `[8,8]`, `[2,2,2]`) | `413 E-1112 BUNDLE_WEIGHT_EXCEEDED` |
| action wire length ≠ 1,529 B / bad `bundle_len` | `400 E-1103` |
| `circuit_version ≠ 3` | `422 E-1109 UNKNOWN_CIRCUIT_VERSION` |
| duplicate / reserved nullifier | `409 E-1104 NULLIFIER_SPENT` |
| same `Idempotency-Key` with different bundle | `409 E-1108` |

> **Verifier scope (honest):** the pairings run in the `lec-groth16-gate` wasm32 C-ABI
> module (`wasm/lec_groth16_gate.wasm`, 7-point gate: canonical compressed decode, no
> trailing bytes, on-curve + subgroup, non-identity, exact 23/71 public-input count,
> canonical `< Fr`, `gamma_g2 ≠ delta_g2`, constant-time SHA-256 pin). Only when no wasm
> module and no `PROOF_VERIFIER` is configured (unit tests / `PROOF_VERIFIER=null`) does
> `/v1/submit` fall back to `pending_verification` (`verified=0`, never admitted to a
> block).

---

## 6. Run a second (or third) node & failover

1. Deploy this Worker again on a **separate Cloudflare account** (a different operator).
   Give it its own `NODE_ID` and a distinct `operator_id` (e.g. `ed25519:<pubkey>` or your domain).
2. Publish a signed **PeerCard** for each node in the genesis-signed `peers.json`
   (`GET /v1/peers` serves validated cards; cards are **data-only** — a PeerCard URL may
   never host `.js`/`.wasm`/`.html`, capabilities outside the allowlist are rejected).
3. Clients require **K = 3** agreeing cards from **≥ 2 distinct verified operators** on
   the same `(finalized_height, checkpoint_hash)`; a single-operator Sybil cluster fails
   closed (`SYBIL_SINGLE_OPERATOR` / `INSUFFICIENT_OPERATORS`).
4. Set `FAILOVER_URL` on each node to the next node's https origin. When a node reports
   `X-LEC-Load: limit` (or `503 E-1102`), clients fail over immediately; `Retry-After` is
   seconds to **00:00 UTC + jitter (0–900 s)** to prevent a midnight stampede.

---

## 7. Free-tier guardrails (what happens when you approach the ceiling)

The node enforces a central `QuotaLease` ledger (`quota_lease` row per UTC day in `ChainDO`):

| Resource | Daily limit | Lease ceiling (65%) | Lease quantum | Renew |
|---|---:|---:|---:|---:|
| `requests` | 100,000 | 65,000 | 2,500 | at 80% consumed |
| `rows_read` | 5,000,000 | 3,250,000 | 10,000 | at 80% consumed |
| `rows_written` | 100,000 | 65,000 | 1,000 | at 80% consumed |

- **Ring-fenced alarm reserve:** `11,520` row writes/day (1,440 blocks × 8) is separate
  from the 65% lease ceiling and keeps `ChainDO`'s single 60 s alarm alive.
- **Worst-case self-consumption:** `65,000 + 11,520 + 430 (ledger) = 76,950 = 76.95%`
  ≤ 77% < 100,000 → the node never trips Cloudflare's account-wide DO lock on its own.
- **Circuit breaker at the Worker edge (outside the DO):** once the lease ceiling is
  reached (or the ledger is unreachable), the Worker answers
  `503 {"error":{"lec_code":"E-1102","message":"QUOTA_SHED: …"}}` with
  `Retry-After`, `X-LEC-Load: limit` and `X-LEC-Failover` — the DO is **not** called again
  until 00:00 UTC + jitter. At `paused` (≥ 95%, only possible with external usage on the
  same Cloudflare account) it returns `503 E-1107 NODE_PAUSED`.
- **UTC midnight reset:** the ledger key is strictly `UTC YYYY-MM-DD`; yesterday's lease
  never decrements today's counters.
- **Cache:** `GET /v1/bundles/:height` is edge-cached (`immutable`, 1 year) with a 30 s
  negative cache for `404`; only cache misses touch the DO. Reads never write data rows.

---

## 8. Troubleshooting

| Symptom | Meaning / fix |
|---|---|
| `503 E-1102 QUOTA_SHED` | Daily lease ceiling reached or ledger unreachable. Wait for `Retry-After` (00:00 UTC + jitter) or fail over. |
| `503 E-1107 NODE_PAUSED` | ≥ 95% of a daily budget consumed (usually external usage on the same Cloudflare account). Use a dedicated account. |
| `422 E-1109 CIRCUIT_VERSION_MISMATCH` / `PVK_PIN_MISMATCH` | Bundle circuit version ≠ `CIRCUIT_VERSION`, or node `PVK_SHA256` ≠ `EXPECTED_PVK_SHA256`. Check both nodes’ pins. |
| `503 E-1111 PQ_CAPABILITY_MISSING` | `PQ_CAPABILITY_REQUIRED=1` but WebCrypto ML-KEM-768 is unavailable on the runtime. Read routes still work if you set it to `0`. |
| `503 E-1114 VERIFIER_UNAVAILABLE` | The wasm gate module is present but its pinned keys/config are missing/invalid, or the pinned key failed the 7-point structural gate. Never a fallback — fix `PINNED_VK_*` vars (and `PINNED_*_SHA256` pins) and redeploy. |
| `400 E-1110 EMPTY_BLOCK_GUARD` | A verified tx has been waiting in the mempool and 3 consecutive empty blocks were already admitted; include a bundle in the next block. |
| Miner exits `LOAD_LIMIT` / `LOAD_WARN_PERSISTENT` | Node reported `X-LEC-Load: limit/shed` (no failover node configured) or stayed `warn` after 8 × 2× backoff cycles. Add a second `--node` (matching genesis/pvk pins) or wait for `Retry-After`. |
| `warn: ARCHIVE_CONFLICT` / `halted=1` persists after restart | By design (Jack `#561`): the halt flag lives in `ChainDO` SQLite `sync_state`, so a fresh isolate/alarm stays halted and never prunes until the operator fixes the remote archive and clears the state explicitly. |
| `500 E-1113 ARCHIVE_CONFLICT` | Read-back `sha256`/`byte_len` (or Supabase RPC status) did not match the local digest. Sync and pruning halted; **no hot rows were deleted**. Fix the remote copy, re-run sync — never force-prune. |
| `42501 permission denied` from Supabase/Neon | You used the wrong key (anon) or wrong role. Use `service_role`/`DATABASE_URL` only in Worker secrets. Run `SELECT * FROM public.lec_storage_contract_check()`. |
| `/health` returns nothing / Worker error | `npx wrangler tail`; check `wrangler.toml` bindings and that `CHAIN_DO` is bound (`new_sqlite_classes`). |
| Supabase project paused | Restore in dashboard; archive outbox will resume on the next alarm. |
| Schema version mismatch | Re-run `migrations/003_storage_adapter_contract.sql`; `lec_schema_version.version` must be `1`. |

---

## 9. Security checklist before exposing the node publicly

- [ ] No secrets in `wrangler.toml`, git, client bundles, logs, or URLs. Rotate `SUPABASE_SERVICE_ROLE_KEY` / `DATABASE_URL` if ever exposed.
- [ ] Sensitive query params are rejected: `?viewkey=`, `?seed=`, `?mnemonic=`, `?password=` … ⇒ `400 E-1103` and never logged.
- [ ] Never send `Access-Control-Allow-Origin`; the API is same-origin/API-client only.
- [ ] PeerCard URLs: https only, port 443, no IP literals, no userinfo, no private/loopback/link-local/metadata ranges (v4 + v6 + IPv4-mapped), DNS answers checked, no redirects, no `.js/.mjs/.wasm/.html`, no script capabilities.
- [ ] Put `X-Robots-Tag: noindex, nofollow` (already emitted) and do not publish the `workers.dev` URL in indexes.
- [ ] **Dedicated Cloudflare account recommended** — DO free-tier usage is account-wide.
- [ ] Use `LEC_STORAGE=do` if you want zero third-party data stores.

---

## 10. Tear-down

```sh
npx wrangler delete lec-edge          # removes the Worker + ChainDO (all hot state)
```

Drop the Neon/Supabase database/project separately if you created one. No R2 buckets
exist to clean up.
