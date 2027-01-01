/**
 * Cloud-LEC — canonical constants, wire types and the fail-closed error taxonomy.
 *
 * Every number in this file is locked to `CLOUD-LEC-BLUEPRINT.md` v2.0
 * (`ACTION_V1_WIRE = 1,529`, `MAX_ACTION_WEIGHT = 8`, `MAX_BUNDLES_PER_BLOCK = 2`,
 * `ROWS_READ_LIMIT = 5,000,000`, `ROWS_WRITTEN_LIMIT = 100,000`,
 * `REQUESTS_LIMIT = 100,000`, `LEASE_CEILING_RATIO = 0.65`,
 * `RING_FENCE_ALARM = 11,520`, quorum `2,500 / 10,000 / 1,000`).
 *
 * The unit tests assert these locks directly (`types.test` + quota/block suites).
 */

// ───────────────────────────── Canonical wire sizes ─────────────────────────────

/** `ACTION_V1_WIRE` — exact byte length of one canonical Action (blueprint §5.5). */
export const ACTION_V1_WIRE = 1529;

/** `cmx(32) + nf(32) + cv(32) + rk(32) + epk(32) + view_tag(1) + enc_ct(1304) + out_ct(64)`. */
export const ACTION_V1_PREFIX_BYTES = 160;
export const ACTION_V1_VIEW_TAG_OFFSET = 160;
export const ACTION_V1_VIEW_TAG_BYTES = 1;
export const ACTION_V1_ENC_CT_OFFSET = 161;
export const ACTION_V1_ENC_CT_BYTES = 1304;
export const ACTION_V1_XWING_CT_BYTES = 1120;
export const ACTION_V1_NOTE_AEAD_BYTES = 184;
export const ACTION_V1_OUT_CT_OFFSET = 1465;
export const ACTION_V1_OUT_CT_BYTES = 64;
export const ACTION_V1_NF_OFFSET = 32;
export const ACTION_V1_CMX_OFFSET = 0;
export const ACTION_V1_CMX_BYTES = 32;
export const ACTION_V1_NF_BYTES = 32;
/** Cloud-LEC v2 action wire offsets (blueprint §5.5): cv@64, rk@96, epk@128, view_tag@160. */
export const ACTION_V1_CV_OFFSET = 64;
export const ACTION_V1_CV_BYTES = 32;
export const ACTION_V1_RK_OFFSET = 96;
export const ACTION_V1_RK_BYTES = 32;
export const ACTION_V1_EPK_OFFSET = 128;
export const ACTION_V1_EPK_BYTES = 32;

/** Canonical bundle magic + fixed header (`LECB1` + version + circuit_version + kind + reserved). */
export const BUNDLE_MAGIC = 'LECB1';
export const BUNDLE_VERSION = 2;
/** `LECB1(5) + version(1) + circuit_version(2) + bundle_kind(1) + reserved(1)` */
export const BUNDLE_HEADER_BYTES = 10;
export const BUNDLE_ANCHOR_BYTES = 32;
export const BUNDLE_EXT_DATA_HASH_BYTES = 32;
export const BUNDLE_PROOF_BYTES = 128;
export const BUNDLE_TRAILER_BYTES = 4;
/** Header + proof + bundle_len trailer, everything except actions and memo. */
export const BUNDLE_OVERHEAD_BYTES = BUNDLE_HEADER_BYTES + BUNDLE_ANCHOR_BYTES + BUNDLE_EXT_DATA_HASH_BYTES + BUNDLE_PROOF_BYTES + BUNDLE_TRAILER_BYTES;
export const BUNDLE_KIND_2 = 2;
export const BUNDLE_KIND_8 = 8;
export const BUNDLE_2_MAX_MEMO = 1024;
export const BUNDLE_8_MAX_MEMO = 4096;
/** `206 + 2 * 1529 + 1024 = 4,288` */
export const BUNDLE_2_MAX_BYTES = BUNDLE_OVERHEAD_BYTES + BUNDLE_KIND_2 * ACTION_V1_WIRE + BUNDLE_2_MAX_MEMO;
/** `206 + 8 * 1529 + 4096 = 16,534` */
export const BUNDLE_8_MAX_BYTES = BUNDLE_OVERHEAD_BYTES + BUNDLE_KIND_8 * ACTION_V1_WIRE + BUNDLE_8_MAX_MEMO;
export const MAX_TX_BODY_BYTES = 32768;
/** Phase 14C — max MASP proofs per block (measured 3.89 ms p50 verify each ⇒ 2 × 3.89 ms stays under the 10 ms Free-tier CPU budget). */
export const MAX_MASP_PROOFS_PER_BLOCK = 2;
export const MAX_BLOCK_BYTES = 65536;
export const HEADER_BYTES = 316;
export const MAX_PUBLIC_INPUTS_2 = 23;
export const MAX_PUBLIC_INPUTS_8 = 71;
/** Cloud-LEC consensus branch bound into the Groth16 public inputs (blueprint §3.3). */
export const CLOUD_CONSENSUS_BRANCH = 1;
/** Exact N_PUBLIC_INPUTS per bundle kind (enforced by the verifier bridge and WASM gate). */
export const VERIFIER_INPUT_COUNTS = { 2: MAX_PUBLIC_INPUTS_2, 8: MAX_PUBLIC_INPUTS_8 } as const;

// ───────────────────────────── Block / consensus locks ─────────────────────────────

export const MAX_ACTION_WEIGHT = 8;
export const MAX_BUNDLES_PER_BLOCK = 2;

/** Bob #552 pre-WASM fast-fail wire length (alias of ACTION_V1_WIRE for contract clarity). */
export const ACTION_V1_WIRE_LEN = ACTION_V1_WIRE;

export const EPOCH_BLOCKS = 60;
export const BLOCK_SECONDS = 60;
/** 1,440 blocks/day at 60 s per block. */
export const BLOCKS_PER_DAY = 1440;

export const BOOTSTRAP_VALIDATORS = 7;
export const BOOTSTRAP_QUORUM = 5;
export const BOOTSTRAP_EPOCHS = 720;
export const BOOTSTRAP_RENEWAL_EPOCHS = 120;
export const HANDOFF_MIN_BONDED_VALIDATORS = 4;
export const VALIDATOR_BOND_LEM = 2500;
export const LIVE_VALIDATORS = 64;
export const LIVE_QUORUM_CAP = 43;

export type QcPhase = 'bootstrap_5_7' | 'bft_43_64';
export type FinalityState = 'FINALIZED_QC' | 'POW_UNFINALIZED';

// ───────────────────────────── Phase 8 Wave 2A — LECT1 public (transparent) UTXO path ─────────────────────────────

/** `LECT1` transaction magic (5 ASCII bytes). */
export const LECT1_MAGIC = 'LECT1';
export const LECT1_MAGIC_BYTES = 5;
export const LECT1_VERSION = 1;
/** kind=1: transfer (1..8 inputs, 1..16 outputs, Ed25519 per-input signatures). */
export const LECT1_KIND_TRANSFER = 1;
/** kind=2: faucet mint (signed by the operator faucet Ed25519 key, `mint_nonce = claim_id`). */
export const LECT1_KIND_MINT = 2;
/**
 * Phase 9 Wave 2A — kind=3: `SHIELD` (public `tut…` UTXOs → private BN254 note).
 * Signed with the separate `LEC_SHIELD_V1\0` domain over inputs (incl. `spender_pk`),
 * change outputs, `cm_out`, `shield_value_lem` and `fee_lem`. On chain only the
 * client-computed note commitment `cm_out` + `shield_value_lem` are published.
 */
export const LECT1_KIND_SHIELD = 3;
/** Testnet transparent address network byte (`tut…` payload byte 1). Bound into every signature. */
export const LECT1_NETWORK_ID = 0x54;
export const LECT1_MAX_TX_BYTES = 8192;
export const LECT1_MAX_INPUTS = 8;
export const LECT1_MAX_OUTPUTS = 16;
/** magic(5) + version(1) + kind(1) + reserved(1) + genesis(32) + network(1) + expiry(8) + in(1) + out(1) */
export const LECT1_BASE_BYTES = 51;
export const LECT1_INPUT_BYTES = 130;
export const LECT1_OUTPUT_BYTES = 28;
/** mint_nonce(8) + faucet_pk(32) + signature(64) */
export const LECT1_MINT_TAIL_BYTES = 104;
/** kind=3 tail: `cm_out[32] || shield_value_lem u64le[8]`. */
export const LECT1_SHIELD_TAIL_BYTES = 40;
/** Protocol constant for testnet v1 shield txs (still signed + in the conservation law). */
export const LECT1_SHIELD_FEE_LEM = 0n;
/** Dedicated signature domain for kind=3 (`LEC_SHIELD_V1\0`, NUL-terminated, 14 B). */
export const LECT1_SHIELD_SIGHASH_DOMAIN = 'LEC_SHIELD_V1\0';
export const LECT1_MAX_SHIELD_OUTPUTS = 16;
/** Minimal kind=3 wire: base 51 + 1 input 130 + tail 40 + trailer 4 = 225 B. */
export const LECT1_MIN_SHIELD_BYTES = 51 + 130 + 40 + 4;
/** Stream-enforced body cap for `application/lecshield1` (413 E-1106 before any DO hop). */
export const LECT1_SHIELD_MAX_TX_BYTES = 4096;
/** Dedicated media type for `LECT1` v1 kind=3 (never JSON / octet-stream). */
export const LECSHIELD1_MEDIA_TYPE = 'application/lecshield1';
/** Reserved Stage-2 media type for `Unshield` (z→t) — fail-closed until circuit v2 ships. */
export const LECUNSHIELD1_MEDIA_TYPE = 'application/lecunshield1';
/**
 * Phase 9B Wave 2B — circuit-v2 `LECS2` media types (strict, D-10):
 *   - `application/lecunshield2` ⇔ `LECS2` exit only (`unshield_amount_lem > 0`, action_kind 0x01)
 *   - `application/lecs2`        ⇔ `LECS2` z→z only  (`unshield_amount_lem == 0`, action_kind 0x00)
 * `application/lecunshield1` stays `501 UNSHIELD_DISABLED` forever.
 */
export const LECS2_MEDIA_TYPE = 'application/lecs2';
export const LECUNSHIELD2_MEDIA_TYPE = 'application/lecunshield2';
/** Streamed request-body cap for both v2 media types (`413 E-1106` before any DO hop). */
export const LECS2_SUBMIT_MAX_BYTES = 2048;
/** Exact maximum `LECS2` bundle length (K = 8 → 1,252 B). */
export const SHIELDED_V2_MAX_BUNDLE_BYTES = 1252;
/** `value_pools_root` V2 composite commitment domain (first shield block onward). */
export const VALUE_POOLS_ROOT_V2_DOMAIN = 'LEC_VALUE_POOLS_V2\0';
/** Derived (read-only) Turnstile root v1 domain. */
export const TURNSTILE_ROOT_V1_DOMAIN = 'LEC_TURNSTILE_V1\0';
/** Pending-cm reservation TTL (seconds), mirrors pending input/nullifier reservations. */
export const PENDING_CM_TTL_SECONDS = 3600;
/** O-1: raw-byte budget for `pending.public_hex` in `/v1/work` (keeps the 16 KiB JSON cap). */
export const WORK_PUBLIC_HEX_RAW_BUDGET = 5000;
/** D-19: total verify weight (`Groth16 actionWeight + shield weight`) per `/v1/sync` call. */
export const SYNC_MAX_VERIFY_WEIGHT = 8;
export const LECT1_TRAILER_BYTES = 4;
export const LECT1_ACCOUNT_ID_BYTES = 20;
export const LECT1_PUBKEY_BYTES = 32;
export const LECT1_SIG_BYTES = 64;
/** Hard per-output cap (10^16 lem); individual values are also kept within JS safe integers. */
export const LECT1_MAX_VALUE_LEM = 10n ** 16n;
export const PUBLIC_MEMPOOL_CAP = 256;
export const PUBLIC_BLOCK_MAX_TXS = 8;
/** Second-generation block wire magic carrying `LECT1` public txs after the bundles. */
export const LECBLK2_MAGIC = 'LECBLK2';
/**
 * Phase 8B Wave 3 — third-generation block wire magic: `LECBLK2` body followed by the
 * `LECS1` shielded bundle section (`shielded_count(u8) | (u32 len | LECS1)*`). Emitted
 * only when a block carries at least one shielded bundle; `LECBLK1`/`LECBLK2` stay
 * byte-identical for every block without one.
 */
export const LECBLK3_MAGIC = 'LECBLK3';
/**
 * Phase 8B Wave 7C-3 — fourth-generation block wire magic: `LECBLK3` body plus the
 * `LECBLK4` shielded-mint section (`mint_count(u8) | (u32 len | LECSM1 record)*`).
 * Emitted iff a block carries at least one signed shielded-faucet mint record;
 * `LECBLK1`/`LECBLK2`/`LECBLK3` stay byte-identical for every block without mints.
 */
export const LECBLK4_MAGIC = 'LECBLK4';
/**
 * Phase 14C — fifth-generation block wire magic: `"LECBLK5"(7) | header(316) |
 * masp_count(u8 ∈ [1,2]) | (u32le len | masp item)* | u32le total_len`. Carries
 * MASP v3 items (`LECS3` / `LECM3` / `LECMA1`); emitted only when a block carries at
 * least one v3 item, `LECBLK1..4` stay byte-identical for legacy blocks.
 */
export const LECBLK5_MAGIC = 'LECBLK5';
export const PUBLIC_UTXO_ROOT_DOMAIN = 'LEC_PUBLIC_UTXO_ROOT_V1\0';
/** Binary domain tag for the LECT1 signing digest (NUL-terminated, never JSON). */
export const LECT1_SIGHASH_DOMAIN = 'LECT1_SIGN_V1\0';
/** Separate binary domain tag for the txid preimage (`LECT1_TXID_V1\0 || canonical_signed_bytes`). */
export const LECT1_TXID_DOMAIN = 'LECT1_TXID_V1\0';
export const LECT1_ACCOUNT_DOMAIN = 'LEC_TU_ED25519_V1';
export const QC_SIGNING_DOMAIN = 'LEC_QC_V1\0';
/** Maximum LEC supply (21M LEC in lemoni) — conservation overflow ceiling. */
export const MAX_SUPPLY_LEM = 21_000_000n * 100_000_000n;
/** Honest finality label exposed on `/v1/status` (never "decentralized"). */
export const FINALITY_MODEL = 'single-operator testnet bootstrap set (7 keys, 5/7)';

// ───────────────────────────── Free-tier quotas (P0-01) ─────────────────────────────

export const REQUESTS_LIMIT = 100_000;
export const ROWS_READ_LIMIT = 5_000_000;
export const ROWS_WRITTEN_LIMIT = 100_000;

/** The ledger may allocate at most 65% of each daily resource to edge leases. */
export const LEASE_CEILING_RATIO = 0.65;
export const REQUESTS_LEASE_CAP = Math.floor(REQUESTS_LIMIT * LEASE_CEILING_RATIO); // 65,000
export const ROWS_READ_LEASE_CAP = Math.floor(ROWS_READ_LIMIT * LEASE_CEILING_RATIO); // 3,250,000
export const ROWS_WRITTEN_LEASE_CAP = Math.floor(ROWS_WRITTEN_LIMIT * LEASE_CEILING_RATIO); // 65,000

/** Ring-fenced alarm budget: 1,440 blocks/day × 8 row writes per block. */
export const RING_FENCE_ALARM = 11_520;
export const ALARM_WRITES_PER_BLOCK = 8;
/** Ledger writes: 65k/2.5k (26) + 3.25M/10k (325) + 65k/1k (65) = 416 + day rows. */
export const LEDGER_WRITE_CEILING = 430;
export const LEDGER_DAY_ROW_WRITES = 2;

// Phase 7 Wave 2 (§6.2 / §6.7) — solo-request budget carved out of the lease.
/** Daily cap for unauthenticated `GET /v1/work` solo miners (= 10% of the 65k lease). */
export const SOLO_REQ_CAP = 6_500;
/** Grant quantum for the solo ledger source (≤ 13 ledger writes/day at the cap). */
export const SOLO_QUANTUM = 500;
/** `floor(6500 / 1440)` = 4 cron-only solo miners per node. */
export const SOLO_MAX_CLIENTS = 4;
export const SOLO_MAX_CLIENTS_HARD = 32;
export const SOLO_MIN_INTERVAL_S = 60;
export const SOLO_MAX_INTERVAL_S = 3600;
export const SOLO_SHARE_RATIO = 0.1;

// Phase 7 Wave 2 (§5 / §6.2) — Cloud Miner Worker + peer selection constants.
export const HASHES_PER_INVOCATION = 96;
export const CPU_GUARD_MS = 6;
export const MINER_NONCE_DOMAIN = 'LEC_MINER_NONCE_V1';
export const MINER_SECRET_SEED_BYTES = 32;
export const MINER_CRON = '* * * * *';
export const ECO_CRON = '*/2 * * * *';
export const ALARM_BOOST_MS = 30_000;
export const ALARM_BOOST_MAX_PER_DAY = 2_880;
export const MINER_GUARD_CRON = '*/15 * * * *';
export const MAX_PROBES = 3;
export const PROBE_TIMEOUT_MS = 3000;
// 32 KiB: a work body may carry up to 8 public_hex + 2 shielded_hex (LECS1) +
// 4 shielded_mints_hex (144 B records) + up to 2 `pending.masp_hex` MASP v3 items
// (`LECMA1` ≤ 4,096 B each ⇒ 16 KiB of hex) — 16 KiB truncated legitimate work JSON.
export const MAX_WORK_RESPONSE_BYTES = 32 * 1024;
export const PEER_SELECT_NOISE_WEIGHT = 0.35;
export const PEER_SELECT_EWMA_WEIGHT = 0.25;
export const WORK_CACHE_TTL_SECONDS = 2;
export const WORK_ROWS_READ_COST = 65;
export const WORK_CLIENT_BURST = 2;
export const WORK_CLIENT_REFILL_S = 50;
export const BLOCK_CLIENT_BURST = 2;
export const BLOCK_CLIENT_REFILL_S = 30;
export const LEASE_RATIO_BOTH_BOOST = 0.59;
export const WATCHDOG_CRON = '*/15 * * * *';
export const WATCHDOG_SOFT = 0.65;
export const WATCHDOG_HARD = 0.85;
export const WATCHDOG_SHED = 0.95;

/** Effective lease ratio for `both + Alarm-Boost` (kept ≤ 77% worst-case). */
export const REQUESTS_LEASE_CAP_BOTH_BOOST = Math.floor(REQUESTS_LIMIT * LEASE_RATIO_BOTH_BOOST);
export const ROWS_READ_LEASE_CAP_BOTH_BOOST = Math.floor(ROWS_READ_LIMIT * LEASE_RATIO_BOTH_BOOST);
export const ROWS_WRITTEN_LEASE_CAP_BOTH_BOOST = Math.floor(ROWS_WRITTEN_LIMIT * LEASE_RATIO_BOTH_BOOST);

export const QUANTA = {
  requests: 2_500,
  rows_read: 10_000,
  rows_written: 1_000,
  solo_requests: SOLO_QUANTUM,
} as const;

/**
 * Phase 7 Wave 3 (live quota fix, 2026-12-31) — cold-start lease doubling ladder
 * (Jack #628). A cold isolate evicted after 1–2 requests must NEVER burn a full
 * 2,500-request lease: 26 cold isolates did exactly that and exhausted the whole
 * 65,000/day lease ceiling on ~65 real requests (live QUOTA_SHED / E-1102).
 *
 *  - Cold start (no lease / expired lease) → the first rung of the ladder.
 *  - Active isolate (≥80% of its lease consumed within TTL) → the next rung (×2,
 *    capped at `QUANTA`).
 *  - Worst cases: 57 cold isolates = 57 × 32 = 1,824 req (2.8% of the 65,000 cap);
 *    500 cold isolates = 16,000 req (24.6%) — still far below the 65% warn mark.
 */
export const BOOTSTRAP_QUANTA = {
  requests: 32,
  rows_read: 256,
  rows_written: 32,
  solo_requests: 8,
} as const;

export const LEASE_QUANTUM_LADDER = {
  requests: [32, 64, 128, 256, 512, 1024, 2500],
  rows_read: [256, 512, 1024, 2048, 4096, 10000],
  rows_written: [32, 64, 128, 256, 512, 1000],
  solo_requests: [8, 16, 32, 64, 128, 256, 500],
} as const;

/** Ramp factor applied when an active isolate renews its lease (≤ `QUANTA`). */
export const LEASE_QUANTUM_RAMP_FACTOR = 2;

/**
 * Dynamic hard ceiling on total rows written per UTC day (0.77 × 100,000 = 77,000):
 * `write_reserved + alarm_write_used + ledger_writes` may never exceed this. The
 * static `LEDGER_WRITE_CEILING = 430` is the ledger share when the write leases and
 * the alarm ring-fence are fully saturated; with adaptive bootstrap leases a
 * read-only day legitimately needs more than 430 quota-ledger writes, so the SQL
 * guard enforces the true ≤ 77% total directly instead of a fixed 430.
 */
export const MAX_DAILY_ROWS_WRITTEN_CEILING = Math.floor(ROWS_WRITTEN_LIMIT * 0.77); // 77,000

export type QuotaResource = keyof typeof QUANTA;

export const DAILY_LIMITS: Record<QuotaResource, number> = {
  requests: REQUESTS_LIMIT,
  rows_read: ROWS_READ_LIMIT,
  rows_written: ROWS_WRITTEN_LIMIT,
  solo_requests: REQUESTS_LIMIT,
};

export const LEASE_CAPS: Record<QuotaResource, number> = {
  requests: REQUESTS_LEASE_CAP,
  rows_read: ROWS_READ_LEASE_CAP,
  rows_written: ROWS_WRITTEN_LEASE_CAP,
  solo_requests: SOLO_REQ_CAP,
};

/** Lease caps for a given ceiling ratio (default 0.65; 0.59 for both+Alarm-Boost). */
export function leaseCapsForRatio(ratio: number = LEASE_CEILING_RATIO): Record<QuotaResource, number> {
  if (!Number.isFinite(ratio) || ratio <= 0 || ratio > LEASE_CEILING_RATIO) {
    throw new RangeError(`lease ceiling ratio must be in (0, ${LEASE_CEILING_RATIO}], got ${ratio}`);
  }
  return {
    requests: Math.floor(REQUESTS_LIMIT * ratio),
    rows_read: Math.floor(ROWS_READ_LIMIT * ratio),
    rows_written: Math.floor(ROWS_WRITTEN_LIMIT * ratio),
    solo_requests: Math.min(SOLO_REQ_CAP, Math.floor(REQUESTS_LIMIT * ratio * SOLO_SHARE_RATIO)),
  };
}

// Locked thresholds (Agent #555 / Suçuk #554): ok < 65% · warn >= 65% · limit >= 85%.
// paused >= 95% (maps to X-LEC-Load: shed); `shed` never fires between 85–95%.
export const LOAD_WARN_RATIO = 0.65;
export const LOAD_LIMIT_RATIO = 0.85;
export const LOAD_SHED_RATIO = 0.95;
export const LOAD_PAUSED_RATIO = 0.95;

export type LoadState = 'ok' | 'warn' | 'limit' | 'shed' | 'paused';

/** Release an in-isolate lease when 80% of its quantum has been consumed. */
export const LEASE_RENEW_RATIO = 0.8;
export const LEASE_TTL_SECONDS = 300;
export const JITTER_MAX_SECONDS = 900;
export const DAY_SECONDS = 86400;

// ───────────────────────────── Archive (P0-02 / P0-03) ─────────────────────────────

export const MAX_EPOCH_BLOCKS = 60;
export const MAX_EPOCH_NULLIFIERS = EPOCH_BLOCKS * MAX_ACTION_WEIGHT; // 480
export const MAX_EPOCH_TILES = 256;
export const MAX_NOTE_BUNDLE_BYTES = 262_144;
export const MAX_OUTBOX_ROWS_PENDING = 2_000;
export const MAX_OUTBOX_BYTES_PENDING = 64 * 1024 * 1024;
export const SYNC_LEASE_SECONDS = 300;

// ───────────────────────────── Peer cards ─────────────────────────────

export const PEER_CARD_MAX_TTL_SECONDS = 3600;
export const PEER_CARD_MAX_FUTURE_SKEW_SECONDS = 60;
export const PEERS_MAX = 20;
export const PEER_QUORUM_K = 3;
export const PEER_QUORUM_MIN_OPERATORS = 2;

/** Peer cards are data-only: no peer URL may be used to load JS/WASM/code. */
export const PEER_ALLOWED_CAPABILITIES = ['edge', 'archive', 'ohttp-gw', 'relay', 'indexer', 'data'] as const;
export const PEER_FORBIDDEN_CAPABILITIES = ['js', 'wasm', 'script', 'scripts', 'prove', 'prover', 'wallet', 'wallet-script', 'eval', 'html'] as const;

// ───────────────────────────── Phase 2 team contracts (#551/#552/#553) ─────────────────────────────

/** Circuit version active in Phase 1 artifacts (Bob #552). */
export const ACTIVE_CIRCUIT_VERSION = 3;
/** Storage adapter HTTP timeout per Neon/Supabase request (3s; blueprint §6.3). */
export const STORAGE_TIMEOUT_MS = 3000;
/** Schema version tracked by `003_storage_adapter_contract.sql`. */
export const ARCHIVE_SCHEMA_VERSION = 1;
/** Headers browsers must be allowed to read (Agent #551). No `Access-Control-Allow-Origin` is ever sent. */
export const X_LEC_EXPOSE_HEADERS = 'X-LEC-Load, X-LEC-Quota, X-LEC-Failover, Retry-After, ETag, X-LEC-Genesis';

export const SENSITIVE_QUERY_PARAMS = [
  'viewkey',
  'view_key',
  'seed',
  'mnemonic',
  'phrase',
  'sk',
  'spending_key',
  'spendkey',
  'ivk',
  'ovk',
  'nk',
  'nfk',
  'password',
  'passphrase',
  'secret',
  'token',
  'apikey',
  'key',
] as const;

// ───────────────────────────── Error taxonomy (§5.4) ─────────────────────────────

export type LecErrorCode =
  | 'E-0404'
  | 'E-1101'
  | 'E-1102'
  | 'E-1103'
  | 'E-1104'
  | 'E-1105'
  | 'E-1106'
  | 'E-1107'
  | 'E-1108'
  | 'E-1109'
  | 'E-1110'
  | 'E-1111'
  | 'E-1112'
  | 'E-1113'
  | 'E-1114'
  | 'E-1115'
  // Phase 14C — MASP v3 / Shielded-Only taxonomy (blueprint §6.5).
  | 'E-1116'
  | 'E-1117'
  | 'E-1118'
  | 'E-1119'
  | 'E-1120'
  | 'E-1121'
  | 'E-1122'
  | 'E-1123'
  | 'E-1124'
  | 'E-1125';

export const ERROR_HTTP_STATUS: Record<LecErrorCode, number> = {
  'E-0404': 404,
  'E-1101': 429,
  'E-1102': 503,
  'E-1103': 400,
  'E-1104': 409,
  'E-1105': 409,
  'E-1106': 413,
  'E-1107': 503,
  'E-1108': 409,
  'E-1109': 422,
  'E-1110': 400,
  'E-1111': 503,
  'E-1112': 413,
  'E-1113': 500,
  'E-1114': 503,
  'E-1115': 409,
  'E-1116': 410,
  'E-1117': 409,
  'E-1118': 409,
  'E-1119': 409,
  'E-1120': 429,
  'E-1121': 400,
  'E-1122': 403,
  'E-1123': 410,
  'E-1124': 400,
  'E-1125': 409,
};

export const ERROR_NAME: Record<LecErrorCode, string> = {
  'E-0404': 'NOT_FOUND',
  'E-1101': 'RATE_LIMITED',
  'E-1102': 'QUOTA_SHED',
  'E-1103': 'PROOF_INVALID',
  'E-1104': 'NULLIFIER_SPENT',
  'E-1105': 'STALE_ANCHOR_OR_BAD_PARENT',
  'E-1106': 'PAYLOAD_TOO_LARGE',
  'E-1107': 'NODE_PAUSED',
  'E-1108': 'IDEMPOTENCY_CONFLICT',
  'E-1109': 'CIRCUIT_VERSION_MISMATCH',
  'E-1110': 'POW_INVALID',
  'E-1111': 'PQ_CAPABILITY_MISSING',
  'E-1112': 'BUNDLE_WEIGHT_EXCEEDED',
  'E-1113': 'ARCHIVE_CONFLICT',
  'E-1114': 'VERIFIER_UNAVAILABLE',
  'E-1115': 'TURNSTILE_VIOLATION',
  'E-1116': 'SHIELDED_ONLY_CHAIN',
  'E-1117': 'BATCH_FULL',
  'E-1118': 'BATCH_NOT_READY',
  'E-1119': 'BATCH_EXPIRED',
  'E-1120': 'ASSET_CAP_REACHED',
  'E-1121': 'ASSET_ID_INVALID',
  'E-1122': 'MINT_NOT_AUTHORIZED',
  'E-1123': 'LEGACY_SOURCE_FORBIDDEN',
  'E-1124': 'V3_NOT_ACTIVE',
  'E-1125': 'TURNSTILE_UNDERFLOW',
};

export interface ApiErrorBody {
  ok: false;
  error: {
    lec_code: LecErrorCode;
    name: string;
    message: string;
  };
}

/**
 * Every failure in the Cloud-LEC backend is a `LecError` carrying the canonical
 * `E-11xx` code. Nothing is swallowed and nothing degrades silently.
 */
export class LecError extends Error {
  readonly lecCode: LecErrorCode;
  readonly httpStatus: number;
  readonly retryAfterSeconds: number | undefined;
  readonly extraHeaders: Record<string, string>;
  /** Optional per-error `name` override (e.g. `MALFORMED_QUERY` on a 400 E-1103 query error). */
  readonly errorNameOverride: string | undefined;

  constructor(
    lecCode: LecErrorCode,
    message: string,
    opts: {
      retryAfterSeconds?: number;
      headers?: Record<string, string>;
      cause?: unknown;
      httpStatus?: number;
      nameOverride?: string;
    } = {},
  ) {
    super(message, opts.cause === undefined ? undefined : { cause: opts.cause });
    this.name = 'LecError';
    this.lecCode = lecCode;
    this.httpStatus = opts.httpStatus ?? ERROR_HTTP_STATUS[lecCode];
    this.retryAfterSeconds = opts.retryAfterSeconds;
    this.extraHeaders = opts.headers ?? {};
    this.errorNameOverride = opts.nameOverride;
  }

  toBody(): ApiErrorBody {
    return {
      ok: false,
      error: { lec_code: this.lecCode, name: this.errorNameOverride ?? ERROR_NAME[this.lecCode], message: this.message },
    };
  }
}

export function errorBody(lecCode: LecErrorCode, message: string): ApiErrorBody {
  return { ok: false, error: { lec_code: lecCode, name: ERROR_NAME[lecCode], message } };
}

// ───────────────────────────── Read/wire response shapes ─────────────────────────────

export interface SnapshotInfo {
  height: number;
  hash: string;
  tree_size?: number;
  checkpoint_epoch?: number;
  provenance?: string;
}

/** `/v1/tip` — same fields as `apps/web/packages/core/src/api.ts` + additive `qc_phase`. */
export interface TipResponse {
  snapshot: SnapshotInfo;
  height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
  epoch: number;
  finality_state: FinalityState;
  qc_phase: QcPhase;
  finalized_epoch: number;
  finalized_height: number;
  finalized_hash: string | null;
  note_tree_size: number;
  nullifier_tree_size: number;
  note_root: string;
  nullifier_root: string;
  value_pools_root: string;
  turnstile_root: string;
  validator_set_root: string;
  fee_step: number;
  marginal_fee_lem: number;
}

export interface QuotaLedgerView {
  day_utc: string;
  req_reserved: number;
  read_reserved: number;
  write_reserved: number;
  alarm_write_used: number;
  ledger_writes: number;
  active_leases: number;
  state: LoadState;
  updated_at: number;
  /** Phase 7 Wave 2: solo-request reservations (`solo_requests` ledger source). */
  solo_req_reserved?: number;
  /** Phase 7 Wave 2: account-wide usage ratio from the L1 watchdog (0..1). */
  external_ratio?: number;
  /** Phase 7 Wave 2: watchdog freshness state (`ok|unknown|stale`). */
  watchdog_state?: string;
}

export interface QuotaHeaderValues {
  readPct: number;
  writePct: number;
  reqPct: number;
  /** Solo-budget percentage relative to `SOLO_REQ_CAP` (0..100). */
  soloPct?: number;
  resetAt: number;
  load: LoadState;
}

/** Phase 7 Wave 2 — L1 account-usage watchdog snapshot (GraphQL reconciler). */
export interface WatchdogView {
  day_utc: string;
  req_used: number;
  do_req_used: number;
  rows_read_used: number;
  rows_written_used: number;
  duration_used: number;
  storage_used: number;
  external_ratio: number;
  state: string;
  updated_at: number;
}
