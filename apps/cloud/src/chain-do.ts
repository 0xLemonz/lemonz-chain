/**
 * `ChainDO` — single-writer Durable Object (SQLite) that is the source of
 * truth for Cloud-LEC.
 *
 * Contains the full blueprint §5.1 SQLite schema (`chain_meta` single row as
 * CBOR, `blocks`, `nullifiers`, `pending_txs`, `pending_nullifiers`,
 * `note_bundles`, `archive_outbox` UNIQUE+CHECK, `sync_state`, `quota_lease`,
 * `usage_buckets`, …), block admission with the P0-04 shape gate
 * (`MAX_ACTION_WEIGHT = 8` + `MAX_BUNDLES_PER_BLOCK = 2`), the two-phase
 * finality logic (Bootstrap 5/7 → `ValidatorSetTransition` → Live 43/64), the
 * P0-03 archive receipt / prune gate, and a safe `alarm()` handler bound to
 * the ring-fenced alarm budget (`11,520` row writes/day).
 *
 * The class uses the classic Durable Object constructor `(ctx, env)` so the
 * exact same code runs on workerd and against `node:sqlite` in Vitest.
 */

import {
  ACTIVE_CIRCUIT_VERSION,
  ALARM_WRITES_PER_BLOCK,
  BLOCKS_PER_DAY,
  BOOTSTRAP_EPOCHS,
  BOOTSTRAP_QUORUM,
  BOOTSTRAP_RENEWAL_EPOCHS,
  BOOTSTRAP_VALIDATORS,
  BUNDLE_KIND_2,
  BUNDLE_KIND_8,
  EPOCH_BLOCKS,
  HANDOFF_MIN_BONDED_VALIDATORS,
  LECT1_KIND_MINT,
  LECT1_KIND_SHIELD,
  LECT1_KIND_TRANSFER,
  LECT1_SHIELD_FEE_LEM,
  LECBLK2_MAGIC,
  PENDING_CM_TTL_SECONDS,
  TURNSTILE_ROOT_V1_DOMAIN,
  VALUE_POOLS_ROOT_V2_DOMAIN,
  WORK_PUBLIC_HEX_RAW_BUDGET,
  LIVE_QUORUM_CAP,
  LIVE_VALIDATORS,
  MAX_BUNDLES_PER_BLOCK,
  MAX_EPOCH_BLOCKS,
  MAX_MASP_PROOFS_PER_BLOCK,
  MAX_SUPPLY_LEM,
  MAX_NOTE_BUNDLE_BYTES,
  MAX_OUTBOX_BYTES_PENDING,
  MAX_OUTBOX_ROWS_PENDING,
  PEERS_MAX,
  PUBLIC_BLOCK_MAX_TXS,
  PUBLIC_MEMPOOL_CAP,
  PUBLIC_UTXO_ROOT_DOMAIN,
  SOLO_MAX_CLIENTS,
  SOLO_MIN_INTERVAL_S,
  SOLO_REQ_CAP,
  SYNC_LEASE_SECONDS,
  SYNC_MAX_VERIFY_WEIGHT,
  LECT1_MAX_TX_BYTES,
  LecError,
  type FinalityState,
  type QcPhase,
  type QuotaLedgerView,
  type QuotaResource,
  type TipResponse,
  type WatchdogView,
} from './types';
import { hmacSha256, sha256, fromHex, isHexOfLength, normalizeHash, toBlob, toBytes, toHex, utf8Encode } from './crypto';
import { cborDecode, cborEncode, type CborValue } from './cbor';
import { execStatements, queryAll, queryOne, type SqlStorageLike } from './sql';
import { LeaseManager, QUOTA_LEASE_DDL, WATCHDOG_STATE_DDL, nextUtcMidnight, parseLeaseCeilingRatio, secondsToUtcMidnight, utcDay } from './quota-lease';
import {
  FAUCET_COOLDOWN_SECONDS,
  FAUCET_DRIP_LEM,
  FAUCET_ROW_TTL_SECONDS,
  MAX_FAUCET_CLAIMS_PER_DAY,
  MAX_FAUCET_ROWS,
  canonicalAddressText,
  decodeTransparentAccountId,
  isFaucetEnabled,
  validateFaucetAddress,
  type FaucetBalanceResponse,
  type FaucetClaimResponse,
} from './faucet';

/** Hard cap on persisted idempotency keys so unique-key submissions cannot grow DO SQLite unboundedly. */
export const MAX_IDEMPOTENCY_ROWS = 4096;
import {
  CLOUD_HEADER_BYTES,
  EMPTY_BLOCK_STARVATION_LIMIT,
  EMPTY_BODY_ROOT_HEX,
  GENESIS_TARGET_U64,
  LWMA1_N,
  MAX_TARGET_U64,
  assertEmptyBlockAllowed,
  chooseForkTip,
  computeBlockIdHex,
  computeBodyRootHex,
  decodeLightPowHeader,
  lwma1NextTarget,
  powHash,
  validateBlockTimestamp,
  verifyLightPow,
  workForTarget,
  type ForkCandidate,
  type LightPowHeader,
} from './light-pow';
import { deriveValuePools } from './tokenomics';
import { emptyRootsLeHex, le32ToFrCanonical } from './poseidon-bn254';
import {
  ASSET_MAX_SUPPLY_BASE,
  ASSET_CREATION_FEE_LEM,
  DEAD_PKH_HEX,
  LEC_ASSET_ID_HEX,
  MAX_AMM_DEADLINE_BLOCKS,
  MAX_ASSETS,
  MAX_ICON_BYTES,
  MAX_ICON_STORE_BYTES,
  MAX_POOLS,
  TOKEN_SCHEMA_STATEMENTS,
  applyLectK1Op,
  chainIdHashOf,
  hasLectK1Magic,
  iconMimeToCode,
  shortAssetId,
  validateIconBytes,
  type AssetIconMeta,
  type AssetRow,
  type ParsedLectK1Tx,
} from './tokens';
import {
  AMM_FEE_BPS,
  AMM_SCHEMA_STATEMENTS,
  LECAMM1_OP_NAMES,
  applyLecAmm1Op,
  getAmountOut,
  hasLecAmm1Magic,
  isNativeLec,
  pairIdOf,
  priceImpactBps,
  type ParsedLecAmm1Tx,
} from './amm';
import {
  parsePublicTxAny,
  verifyPublicTxAny,
  type AnyPublicTx,
} from './public-tx';
import {
  SqlLedgerPort,
  assetRowFromSql,
  poolRowFromSql,
  readLedgerTablesFromSql,
} from './sql-ledger';
import {
  MemoryLedgerPort,
  OverlayUtxoAccess,
  memoryLedgerFromSql,
} from './memory-ledger';
import {
  deleteRowByKey,
  restoreRowFromSnapshot,
  type JournalKind,
} from './ledger-snapshot';
import {
  hasLect1Magic,
  lect1KindName,
  lect1Txid,
  outpointKey,
  parseLect1Tx,
  publicAccountId,
  publicUtxoRoot,
  verifyLect1Signatures,
  type Lect1Tx,
  type PublicUtxoRootEntry,
} from './lect1';
import {
  buildFinalityQc,
  deriveValidatorSeeds,
  resolveFaucetOperatorPubkey,
  resolveValidatorPubkeys,
  verifyFinalityQc,
  type FinalityQcLike,
} from './finality';
import { CloudProofVerifier, decodeBase64 as fromBase64Bytes, type PinnedCircuitKey } from './verifier';
import { getGateModule } from './gate-modules';
import {
  PEER_SYNC_EXPORT_MAX_BLOCKS,
  PEER_SYNC_EXPORT_MAX_BYTES,
  PEER_SYNC_EXPORT_TIMEOUT_MS,
  PEER_SYNC_MAX_BACKOFF_S,
  PEER_SYNC_MAX_CANDIDATES,
  PEER_SYNC_MAX_FULL_BRANCH_BLOCKS,
  PEER_SYNC_PROBE_TIMEOUT_MS,
  PEER_SYNC_REGISTRY_MAX_BYTES,
  PEER_SYNC_REGISTRY_TIMEOUT_MS,
  PEER_SYNC_STATUS_MAX_BYTES,
  chooseBestSyncPeer,
  extractRegistryCards,
  fetchJsonBounded,
  isRegistryUrlUsable,
  normalizeOrigin,
  parsePeerSyncBlocksPerTickEnv,
  parsePeerSyncIntervalEnv,
  parsePeerSyncStatus,
  parsePeerSyncUrls,
  resolveSyncPeerCard,
  type FetchImpl,
  type PeerSyncStateName,
} from './peer-sync';
import { parseBundle, assertBlockShape, computeTxid, type ParsedBundle } from './bundle';
import { ArchiveConflictError, verifyArchiveReadBack, type ReadBackRow } from './archive-receipt';
import { validatePeerCard, validatePeerCardWithSignature, type PeerCard } from './peer-card';
import {
  NeonAdapter,
  SupabaseAdapter,
  type StorageAdapter,
  type StorageKind,
} from './storage-adapter';
import {
  EMPTY_NCT_ROOT_HEX,
  NCT_SCHEMA_STATEMENTS,
  appendNctLeaves,
  computeShieldedTxid,
  countNctLeaves,
  countNctLeavesBySource,
  decodeNctFrontier,
  encodeAddedNullifiers,
  isValidAnchor,
  listNctLeaves,
  loadNctState,
  nctLeafExists,
  nctRootHex,
  recordNctLeaf,
  recordNctSubtree,
  recordValidAnchor,
  rollbackShieldedState,
  snapshotNctState,
  writeNctState,
  type NctLeafSource,
  type NctState,
} from './nct';
import {
  SHIELDED_CIRCUIT_VERSION,
  SHIELDED_DOMAIN_ID,
  SHIELDED_MAX_ACTION_WEIGHT,
  SHIELDED_MAX_BUNDLES_PER_BLOCK,
  ShieldedVerifier,
  checkShieldedPolicy,
  parseShieldedBundle,
  shieldedGateError,
  shieldedParamsStatic,
  type ParsedShieldedBundle,
} from './shielded-v1';
import {
  SHIELDED_V2_CIRCUIT_VERSION,
  SHIELDED_V2_DOMAIN_ID,
  ShieldedV2Verifier,
  checkShieldedV2Policy,
  computeShieldedV2Txid,
  hasShieldedV2Magic,
  isShieldedV2DeadlineExpired,
  parseShieldedBundleV2,
  shieldedV2GateError,
  shieldedV2ParamsStatic,
  type ParsedShieldedBundleV2,
} from './shielded-v2';
import {
  MAX_SHIELDED_PENDING_MINTS,
  SHIELDED_FAUCET_DRIP_LEM,
  SHIELDED_LEAVES_DEFAULT_LIMIT,
  SHIELDED_LEAVES_MAX_LIMIT,
  SHIELDED_MAX_MINTS_PER_BLOCK,
  SHIELDED_MAX_MINTS_WIRE,
  SHIELDED_MINT_DOMAIN,
  SHIELDED_MINT_RECORD_BYTES,
  SHIELDED_MINT_LABEL,
  SHIELDED_PENDING_UNSIGNED_TTL_SECONDS,
  parseShieldedMintBody,
  parseShieldedMintRecord,
  shieldedMintTxid,
  verifyShieldedMintRecord,
  type ParsedShieldedMintRecord,
} from './shielded-mint';
import {
  ACTION_KIND_BURN,
  FEE_BURN_LEM,
  LECMA1_OP_CREATE_ASSET,
  LECMA1_OP_MINT,
  LECMA1_OP_RENOUNCE_MINT,
  LECMA1_OP_TRANSFER_OWNER,
  LECS3_K2_BYTES,
  MAX_MASP_ASSETS,
  MAX_MASP_ITEM_BYTES,
  SHIELDED_FAUCET_DRIP_LEM as MASP_V3_FAUCET_DRIP_LEM,
  SHIELDED_V3_CIRCUIT_VERSION,
  VK2_V3_SHA256,
  VK_MINT_V3_SHA256,
  checkLecm3FaucetPolicy,
  checkLecs3FeeBurnPolicy,
  checkLecs3StandalonePolicy,
  checkLecma1CreateMintPolicy,
  checkLecma1MintPolicy,
  classifyLecs3,
  computeLecm3Txid,
  computeLecs3Txid,
  hasLecma1Magic,
  hasLecm3Magic,
  hasLecs3Magic,
  isLecm3Expired,
  parseLecma1,
  parseLecm3,
  parseLecs3,
  parseMintNoteBundle,
  shieldedV3ParamsStatic,
  shieldedV3GateError,
  validateLecma1Create,
  verifyLecma1Signature,
  verifyLecm3VoucherSignature,
  ShieldedV3Verifier,
  type Lecma1CreateValidation,
  type ParsedLecma1,
  type ParsedLecma1Create,
  type ParsedLecma1Mint,
  type ParsedLecm3,
  type ParsedLecs3,
  type ParsedMintNote,
} from './shielded-v3';

// ───────────────────────────── ChainDO structural types ─────────────────────────────

/**
 * Hard bounds on one node-to-node `syncBranch` request (Phase 6 audit).
 *
 * The branch arrives as a single JSON document and is dry-run in memory inside one
 * DO request. The old cap of 1,000,000 blocks permitted a multi-hundred-MB body and a
 * CPU/memory DoS on the Durable Object. 10,000 blocks is ~7 days of 60 s blocks; the
 * 16 MiB total-bundle budget bounds the request body regardless of block count.
 */
export const MAX_SYNC_BRANCH_BLOCKS = 10_000;
export const MAX_SYNC_BRANCH_BUNDLE_BYTES = 16 * 1024 * 1024;

/**
 * Canonical root of the **empty** depth-32 `LEC_POSEIDON_NCT` Note Commitment Tree
 * (`lec_state::merkle::empty_subtree(32)` == `lec_wallet_core::GraftFrontier::new().root()`,
 * 32-byte little-endian canonical `Fp` encoding; pinned by the Rust test
 * `empty_frontier_root_is_canonical_poseidon_depth32_empty`).
 *
 * Legacy Cloud-LEC Durable Objects persisted 32 zero bytes as `chain_meta.note_root` at
 * `note_tree_size === 0` (genesis + empty mined blocks). The wallet's
 * `LecWallet.scan_compact_page` compares its Poseidon frontier root against the served
 * `note_root` and fails with `E-0402` (`GraftMismatch`) when handed zeros, so every
 * read/write path canonicalizes the empty tree root **without re-mining** existing blocks.
 */
export const EMPTY_NOTE_TREE_ROOT_HEX =
  '64a00486748725e63b49b556f9d0d763e8b53fcbc5fdc0733b91ec25ae16de0f';

/** Legacy persisted spelling of an unset note root (32 zero bytes). */
export const ZERO_NOTE_ROOT_HEX = '00'.repeat(32);

/**
 * Canonical state commitment for a Note Commitment Tree of `noteTreeSize` leaves:
 * an empty tree (size 0) that still carries the legacy 32-zero placeholder is served
 * and persisted as `EMPTY_NOTE_TREE_ROOT_HEX`. Non-empty states are returned unchanged.
 */
export function canonicalNoteRoot(noteTreeSize: number | bigint, noteRoot: string): string {
  const size = typeof noteTreeSize === 'bigint' ? Number(noteTreeSize) : noteTreeSize;
  const root = noteRoot.toLowerCase();
  if (size === 0 && root === ZERO_NOTE_ROOT_HEX) return EMPTY_NOTE_TREE_ROOT_HEX;
  return root;
}

/**
 * Accept both spellings of the empty-tree commitment in a header's pre-state check
 * (canonical Poseidon empty root, or the legacy 32-zero placeholder on blocks mined
 * before the canonical root existed) so already-live blocks never require re-mining.
 */
export function noteRootMatchesHeader(
  noteTreeSize: number | bigint,
  stateNoteRoot: string,
  headerNoteRoot: string,
): boolean {
  const size = typeof noteTreeSize === 'bigint' ? Number(noteTreeSize) : noteTreeSize;
  const header = headerNoteRoot.toLowerCase();
  const state = stateNoteRoot.toLowerCase();
  if (size === 0) {
    if (header === EMPTY_NOTE_TREE_ROOT_HEX || header === ZERO_NOTE_ROOT_HEX) return true;
    return header === state;
  }
  return header === state;
}

export interface DurableObjectStorageLike {
  sql: SqlStorageLike;
  transactionSync<T>(fn: () => T): T;
  setAlarm(when: number | Date): Promise<void>;
  getAlarm(): Promise<number | null>;
  deleteAlarm(): Promise<void>;
}

export interface DurableObjectStateLike {
  storage: DurableObjectStorageLike;
  blockConcurrencyWhile<T>(fn: () => Promise<T>): Promise<T>;
  waitUntil?(promise: Promise<unknown>): void;
}

export interface ChainDoEnv {
  GENESIS_HASH?: string;
  CHAIN_ID?: string;
  NETWORK_ID?: string;
  CIRCUIT_VERSION?: string;
  PVK_SHA256?: string;
  NODE_ID?: string;
  LEC_STORAGE?: string;
  DATABASE_URL?: string;
  SUPABASE_URL?: string;
  SUPABASE_SERVICE_ROLE_KEY?: string;
  NEON_ENDPOINT?: string;
  VERIFIED_OPERATORS?: string;
  FAILOVER_URL?: string;
  STORAGE_ADAPTER?: StorageAdapter | null;
  /** Compact genesis Light-PoW target (u64 decimal string); default GENESIS_TARGET_U64 = 2^52. */
  LIGHT_POW_GENESIS_TARGET?: string;
  /** Phase 7 Wave 2: lease ceiling ratio override (`0.59` for both+Alarm-Boost; default 0.65). */
  LEASE_CEILING_RATIO?: string;
  /** Testnet-only faucet opt-in (`"1"` enables it; absent ⇒ disabled). */
  TESTNET_FAUCET_ENABLED?: string;
  /** Phase 8 Wave 2A: pinned Ed25519 pubkey (hex) of the faucet operator mint key. */
  FAUCET_OPERATOR_PUBKEY?: string;
  /** Phase 8 Wave 2A: faucet Ed25519 signing seed (secret; fallback derives from NODE_SIGNING_KEY). */
  FAUCET_SIGNING_KEY?: string;
  NODE_SIGNING_KEY?: string;
  /** Phase 8 Wave 2A: expected finality QC validator pubkeys / master seed (secrets). */
  BOOTSTRAP_VALIDATORS?: string;
  VALIDATOR_SEED_KEYS?: string;
  BOOTSTRAP_VALIDATOR_MASTER_SEED?: string;
  /** Test-only clock override (production uses Date.now()). */
  NOW?: () => number;
  /** Phase 14C — Shielded-Only cutover height (`0` = unset; immutable once written to chain_meta). */
  SHIELDED_ONLY_HEIGHT?: string;
  /** Phase 14C — block-level MASP v3 proof budget (default `2` from `MAX_MASP_PROOFS_PER_BLOCK`). */
  MASP_BLOCK_VERIFY_BUDGET_MS?: string;
  /** Phase 16C — separate secret for the faucet voucher IP HMAC (NEVER `FAUCET_SIGNING_KEY`). */
  FAUCET_RATE_SECRET?: string;
  /** Phase 22A — comma-separated node-to-node sync peers (`https://*.workers.dev` origins). */
  BOOTSTRAP_PEERS?: string;
  /** Phase 22A — alias peer list merged with `BOOTSTRAP_PEERS`. */
  PEER_SYNC_URLS?: string;
  /** Phase 22A — optional self-signed PeerCard registry (`/v1/peers`) used for discovery. */
  PEERS_REGISTRY_URL?: string;
  /** Phase 22A — sync attempt interval seconds (default 300, clamped 60..3600). */
  PEER_SYNC_INTERVAL_SECONDS?: string;
  /** Phase 22A — max new blocks per alarm tick (default 5, clamped 1..5). */
  PEER_SYNC_BLOCKS_PER_TICK?: string;
  /** Phase 22A — public origin of this node (excluded from peer candidates). */
  NODE_PUBLIC_URL?: string;
  /** Phase 22A — injectable outbound fetch (tests); defaults to global `fetch`. */
  FETCH?: FetchImpl;
  /** Phase 22A — gate wasm modules for re-verifying peer proofs inside the DO alarm. */
  GATE_WASM_MODULE?: WebAssembly.Module | null;
  GATE_V2_WASM_MODULE?: WebAssembly.Module | null;
  GATE_V3_WASM_MODULE?: WebAssembly.Module | null;
  /** Phase 22A — pinned legacy `LECB1` verifying keys (re-verifies peer legacy bundles). */
  PINNED_VERIFIER_KEYS?: PinnedCircuitKey[] | null;
  PINNED_VK_2_B64?: string;
  PINNED_VK_2_SHA256?: string;
  PINNED_VK_8_B64?: string;
  PINNED_VK_8_SHA256?: string;
}

// ───────────────────────────── Schema (§5.1) ─────────────────────────────

// ───────────────────────────── Phase 14C — MASP v3 schema (additive, Shielded-Only) ─────────────────────────────

/**
 * MASP v3 (`Shielded-Only`) tables (blueprint §6.1, brief item 3).
 *
 * `masp_assets` deliberately has **zero `creator_pkh` / `tut…` columns**: the only
 * creator-linked value is the one-time `creator_ot_pk` (never a wallet account).
 * The LEC row is NOT stored in `masp_value_pools` (single source of truth: legacy
 * sums + `masp_mints` − `masp_burns`).
 */
export const MASP_SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS masp_value_pools (
    asset_id_hex TEXT PRIMARY KEY CHECK(length(asset_id_hex) = 64),
    asset_tag_hex TEXT NOT NULL UNIQUE CHECK(length(asset_tag_hex) = 64),
    kind TEXT NOT NULL CHECK(kind IN ('token','lp')),
    shielded_supply INTEGER NOT NULL CHECK(shielded_supply >= 0),
    max_supply INTEGER NOT NULL CHECK(max_supply >= 0),
    total_shielded_in INTEGER NOT NULL DEFAULT 0 CHECK(total_shielded_in >= 0),
    total_unshielded_out INTEGER NOT NULL DEFAULT 0 CHECK(total_unshielded_out >= 0),
    updated_height INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_pool_undo (
    height INTEGER NOT NULL,
    asset_id_hex TEXT NOT NULL,
    created_in_block INTEGER NOT NULL DEFAULT 0 CHECK(created_in_block IN (0,1)),
    prev_shielded_supply INTEGER,
    prev_total_shielded_in INTEGER,
    prev_total_unshielded_out INTEGER,
    prev_updated_height INTEGER,
    PRIMARY KEY(height, asset_id_hex)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_pool_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    height INTEGER NOT NULL,
    txid_hex TEXT NOT NULL,
    asset_id_hex TEXT NOT NULL,
    delta INTEGER NOT NULL,
    kind TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS masp_pool_flows_asset ON masp_pool_flows(asset_id_hex)`,
  `CREATE TABLE IF NOT EXISTS masp_assets (
    asset_id_hex TEXT PRIMARY KEY CHECK(length(asset_id_hex) = 64),
    asset_tag_hex TEXT NOT NULL UNIQUE CHECK(length(asset_tag_hex) = 64),
    name TEXT NOT NULL,
    symbol TEXT NOT NULL,
    symbol_lc TEXT NOT NULL UNIQUE,
    decimals INTEGER NOT NULL CHECK(decimals BETWEEN 0 AND 9),
    max_supply_u64 INTEGER NOT NULL CHECK(max_supply_u64 > 0),
    initial_supply_u64 INTEGER NOT NULL DEFAULT 0,
    total_supply_u64 INTEGER NOT NULL DEFAULT 0 CHECK(total_supply_u64 >= 0),
    minted_total_u64 INTEGER NOT NULL DEFAULT 0,
    burned_total_u64 INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT '',
    icon_mime TEXT NOT NULL DEFAULT '',
    icon_sha256 TEXT,
    mint_authority_pk TEXT,
    metadata_mutable INTEGER NOT NULL DEFAULT 0 CHECK(metadata_mutable IN (0,1)),
    creator_ot_pk TEXT NOT NULL CHECK(length(creator_ot_pk) = 64),
    creation_salt TEXT NOT NULL CHECK(length(creation_salt) = 64),
    metadata_hash TEXT NOT NULL CHECK(length(metadata_hash) = 64),
    created_height INTEGER NOT NULL,
    create_digest TEXT NOT NULL CHECK(length(create_digest) = 64),
    txid TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_voucher_nonces (
    nonce TEXT PRIMARY KEY,
    txid_hex TEXT NOT NULL,
    height INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_mints (
    txid_hex TEXT PRIMARY KEY CHECK(length(txid_hex) = 64),
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    asset_id_hex TEXT NOT NULL CHECK(length(asset_id_hex) = 64),
    amount_lem INTEGER NOT NULL CHECK(amount_lem > 0),
    kind TEXT NOT NULL CHECK(kind IN ('faucet','create','mint','coinbase')),
    nonce TEXT,
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS masp_mints_asset ON masp_mints(asset_id_hex)`,
  `CREATE TABLE IF NOT EXISTS masp_burns (
    txid_hex TEXT PRIMARY KEY CHECK(length(txid_hex) = 64),
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    asset_id_hex TEXT NOT NULL CHECK(length(asset_id_hex) = 64),
    amount_lem INTEGER NOT NULL CHECK(amount_lem > 0),
    kind TEXT NOT NULL CHECK(kind IN ('burn','fee')),
    create_txid_hex TEXT,
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS masp_burns_asset ON masp_burns(asset_id_hex)`,
  `CREATE TABLE IF NOT EXISTS masp_txs (
    txid_hex TEXT PRIMARY KEY CHECK(length(txid_hex) = 64),
    kind TEXT NOT NULL,
    height INTEGER NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 4096),
    received_at INTEGER NOT NULL,
    signer_pk_hex TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS masp_txs_height ON masp_txs(height)`,
  `CREATE TABLE IF NOT EXISTS masp_pending (
    txid_hex TEXT PRIMARY KEY CHECK(length(txid_hex) = 64),
    kind TEXT NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 4096),
    received_at INTEGER NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
    signer_pk_hex TEXT
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_pending_cm (
    cm BLOB PRIMARY KEY CHECK(length(cm) = 32),
    ref TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Phase 16C (C-1) — off-chain faucet voucher issuance ledger: enforces the global
  // UTC daily cap and the per-IP-HMAC daily cap atomically inside the ChainDO. Stores
  // only `HMAC-SHA256(FAUCET_RATE_SECRET, "LEC_FAUCET_RL_V1\0" || day_utc || ":" || ip)`
  // (never the raw IP address); `day_utc` inside the HMAC gives rolling daily anonymity.
  // Bounded: rows of earlier UTC days are deleted on every reservation. Never rolled
  // back by chain reorgs (issuance is off-chain).
  `CREATE TABLE IF NOT EXISTS faucet_voucher_issuance (
    voucher_id TEXT PRIMARY KEY CHECK(length(voucher_id) BETWEEN 1 AND 32),
    day_utc TEXT NOT NULL CHECK(length(day_utc) = 10),
    ip_hmac TEXT NOT NULL CHECK(length(ip_hmac) = 64),
    issued_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS faucet_voucher_issuance_day_ip ON faucet_voucher_issuance(day_utc, ip_hmac)`,
  `CREATE INDEX IF NOT EXISTS faucet_voucher_issuance_at ON faucet_voucher_issuance(issued_at)`,
];

export const CHAIN_SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS chain_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    v BLOB NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS blocks (
    height INTEGER PRIMARY KEY,
    hash BLOB UNIQUE NOT NULL,
    prev_hash BLOB NOT NULL,
    header BLOB NOT NULL,
    ts INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    tx_count INTEGER NOT NULL DEFAULT 0,
    action_count INTEGER NOT NULL DEFAULT 0,
    cumulative_work BLOB NOT NULL,
    finality TEXT NOT NULL DEFAULT 'POW_UNFINALIZED' CHECK (finality IN ('FINALIZED_QC','POW_UNFINALIZED')),
    qc_phase TEXT NOT NULL DEFAULT 'bootstrap_5_7' CHECK (qc_phase IN ('bootstrap_5_7','bft_43_64')),
    compact BLOB,
    body_root TEXT,
    block_id BLOB
  )`,
  `CREATE TABLE IF NOT EXISTS orphan_blocks (
    hash BLOB PRIMARY KEY,
    height INTEGER NOT NULL,
    prev_hash BLOB NOT NULL,
    header BLOB NOT NULL,
    ts INTEGER NOT NULL,
    cumulative_work TEXT NOT NULL,
    orphaned_at INTEGER NOT NULL,
    reason TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS nullifiers (
    nf BLOB PRIMARY KEY,
    height INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    leaf_index INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS subtree_roots (
    pool_id INTEGER NOT NULL DEFAULT 1,
    subtree_index INTEGER NOT NULL,
    root BLOB NOT NULL,
    completing_height INTEGER NOT NULL,
    completing_hash BLOB NOT NULL,
    leaf_count INTEGER NOT NULL,
    PRIMARY KEY (pool_id, subtree_index)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS tree_state (
    id TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    root BLOB NOT NULL,
    frontier BLOB NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS pending_txs (
    txid BLOB PRIMARY KEY,
    wtxid BLOB NOT NULL,
    received_at INTEGER NOT NULL,
    fee_lem INTEGER NOT NULL,
    payload BLOB NOT NULL CHECK(length(payload) <= 32768),
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1))
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS pending_nullifiers (
    nf BLOB PRIMARY KEY,
    txid BLOB NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS note_bundles (
    lo_height INTEGER PRIMARY KEY,
    hi_height INTEGER NOT NULL UNIQUE,
    data BLOB NOT NULL CHECK(length(data) <= 262144),
    sha256 BLOB NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS idempotency (
    key TEXT PRIMARY KEY,
    request_hash BLOB NOT NULL,
    txid BLOB,
    status INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS epoch_finality (
    epoch INTEGER PRIMARY KEY,
    checkpoint_height INTEGER NOT NULL,
    checkpoint_hash BLOB NOT NULL,
    roots BLOB NOT NULL,
    qc_bitmap BLOB NOT NULL,
    qc_sig BLOB NOT NULL,
    qc_phase TEXT NOT NULL,
    finalized_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS archive_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    payload BLOB NOT NULL CHECK(length(payload) <= 262144),
    sha256 BLOB NOT NULL,
    byte_len INTEGER NOT NULL,
    synced INTEGER NOT NULL DEFAULT 0,
    UNIQUE(kind, ref_id)
  )`,
  `CREATE TABLE IF NOT EXISTS sync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    syncing INTEGER NOT NULL DEFAULT 0,
    lease_until INTEGER,
    last_ok_seq INTEGER,
    halted INTEGER NOT NULL DEFAULT 0,
    halt_reason TEXT
  ) WITHOUT ROWID`,
  // Phase 22A — node-to-node peer sync state (alarm-driven pull from `BOOTSTRAP_PEERS` /
  // `PEER_SYNC_URLS` / `PEERS_REGISTRY_URL` / stored peer cards). Additive table; the
  // legacy `sync_state` above stays the archive-outbox sync lease.
  `CREATE TABLE IF NOT EXISTS peer_sync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL DEFAULT 'disabled',
    last_attempt_at INTEGER,
    last_attempt_peer TEXT,
    last_sync_at INTEGER,
    last_sync_peer TEXT,
    last_sync_height INTEGER,
    last_sync_peer_height INTEGER,
    last_error TEXT,
    last_error_at INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    peer_count INTEGER NOT NULL DEFAULT 0,
    peers_json TEXT NOT NULL DEFAULT '[]'
  ) WITHOUT ROWID`,
  QUOTA_LEASE_DDL,
  WATCHDOG_STATE_DDL,
  `CREATE TABLE IF NOT EXISTS usage_buckets (
    day_utc TEXT NOT NULL,
    bucket_key TEXT NOT NULL,
    node_id TEXT NOT NULL DEFAULT '',
    req_count INTEGER NOT NULL DEFAULT 0,
    read_count INTEGER NOT NULL DEFAULT 0,
    write_count INTEGER NOT NULL DEFAULT 0,
    invalid_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day_utc, bucket_key)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS peer_cards (
    node_id TEXT PRIMARY KEY,
    card TEXT NOT NULL,
    operator_id TEXT NOT NULL,
    valid_until INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Testnet-only faucet ledger — separate from the shielded UTXO set and from the
  // consensus value pools (`deriveValuePools()` never reads these tables). Stores ONLY
  // `SHA-256(canonical address)` — never the raw address, IP or any PII. Row count is
  // hard-capped at MAX_FAUCET_ROWS (2,048) by `claimFaucet()` (expired rows pruned first,
  // fail-closed 429 if all rows are active within 24 h).
  `CREATE TABLE IF NOT EXISTS faucet_claims (
    address_hash TEXT PRIMARY KEY,
    balance_lem INTEGER NOT NULL CHECK(balance_lem > 0),
    claim_count INTEGER NOT NULL DEFAULT 1,
    first_grant_ts INTEGER NOT NULL,
    last_grant_ts INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS faucet_claims_last_grant ON faucet_claims(last_grant_ts)`,
  // Single-row daily counter. Rollover is clock-skew-safe: only `day_utc < today` resets
  // the counter (a backwards clock never resets it).
  `CREATE TABLE IF NOT EXISTS faucet_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    day_utc TEXT NOT NULL,
    claims_today INTEGER NOT NULL DEFAULT 0,
    claim_seq INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // ── Phase 8 Wave 2A — public (transparent) LECT1 UTXO set, mempool and per-height finality ──
  // `public_utxos` is the real transparent UTXO set: the output of every admitted
  // LECT1 tx, spent atomically inside `admitBlock`'s transaction. `value_pools_root`
  // in chain_meta commits to this set (SHA-256 over the sorted unspent entries).
  `CREATE TABLE IF NOT EXISTS public_utxos (
    txid BLOB NOT NULL,
    vout INTEGER NOT NULL,
    account_id BLOB NOT NULL,
    value_lem INTEGER NOT NULL,
    height INTEGER NOT NULL,
    spent_at INTEGER,
    spent_txid BLOB,
    PRIMARY KEY (txid, vout)
  )`,
  `CREATE INDEX IF NOT EXISTS public_utxos_acct ON public_utxos(account_id, spent_at)`,
  `CREATE TABLE IF NOT EXISTS public_txs (
    txid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    height INTEGER NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 8192),
    fee_lem INTEGER NOT NULL DEFAULT 0,
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS public_txs_height ON public_txs(height)`,
  `CREATE TABLE IF NOT EXISTS pending_public_txs (
    txid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    expiry_height INTEGER NOT NULL,
    payload BLOB NOT NULL CHECK(length(payload) <= 8192),
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1)),
    mint_nonce TEXT
  ) WITHOUT ROWID`,
  // Burned faucet mint nonces: one row per mint_nonce, forever bound to its txid.
  // A replay of the SAME mint tx is idempotent; any other tx with the same nonce
  // is rejected `409 DUPLICATE_MINT` (never a double mint, even across a reorg).
  `CREATE TABLE IF NOT EXISTS public_mints (
    mint_nonce TEXT PRIMARY KEY,
    txid BLOB NOT NULL UNIQUE,
    height INTEGER,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS pending_public_inputs (
    outpoint TEXT PRIMARY KEY,
    txid BLOB NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS finality_checkpoints (
    height INTEGER PRIMARY KEY,
    hash BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    qc_bitmap BLOB NOT NULL,
    qc_sig BLOB NOT NULL,
    qc_phase TEXT NOT NULL,
    roots BLOB NOT NULL,
    finalized_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Canonical note-root history for the LECB1 bundle anchor check (#679 / B-3).
  `CREATE TABLE IF NOT EXISTS note_roots_seen (
    note_root TEXT PRIMARY KEY,
    height INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Phase 8B Wave 2 — real depth-32 Poseidon1-BN254 NCT tables (nct_frontier,
  // nct_subtrees, nct_leaves, shielded_nullifiers, valid_anchors, nct_undo,
  // shielded_txs, shielded_pending, pending_shielded_nullifiers). Additive: blocks
  // without shielded bundles never touch these tables (zero re-genesis).
  ...NCT_SCHEMA_STATEMENTS,
  // Phase 8B Wave 7C-3 — Client-Blind shielded faucet mints (`LECSM1`).
  // `shielded_mints_pending` holds reserved (record NULL) then signed (record 144 B)
  // records offered by GET /v1/work; `shielded_minted` is the canonical admitted set
  // (UNIQUE cm + nonce, rolled back on reorg and re-queued into pending).
  `CREATE TABLE IF NOT EXISTS shielded_mints_pending (
    nonce TEXT PRIMARY KEY,
    cm BLOB NOT NULL UNIQUE CHECK(length(cm) = 32),
    value_lem INTEGER NOT NULL,
    faucet_pk BLOB NOT NULL CHECK(length(faucet_pk) = 32),
    record BLOB CHECK(record IS NULL OR length(record) = 144),
    received_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS shielded_mints_pending_received ON shielded_mints_pending(received_at)`,
  `CREATE TABLE IF NOT EXISTS shielded_minted (
    cm BLOB PRIMARY KEY CHECK(length(cm) = 32),
    height INTEGER NOT NULL,
    mint_index INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    value_lem INTEGER NOT NULL,
    nonce TEXT NOT NULL UNIQUE,
    faucet_pk BLOB NOT NULL CHECK(length(faucet_pk) = 32),
    record BLOB NOT NULL CHECK(length(record) = 144),
    received_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS shielded_minted_height ON shielded_minted(height)`,
  // ── Phase 9 Wave 2A — `Shield` (public tut… → private BN254 note) accounting ──
  // `pending_cm` is the single cross-flow mempool commitment reservation shared by
  // shield txs (`shield`), shielded faucet mints (`mint`) and `LECS1` bundles
  // (`shielded_tx`): one commitment can never be pending twice across flows
  // (three-layer UNIQUE(cm) — Jack #740). `shield_txs` is the mined set: O(1)
  // indexed supply sums, rolled back on reorg like `shielded_minted`.
  `CREATE TABLE IF NOT EXISTS pending_cm (
    cm BLOB PRIMARY KEY CHECK(length(cm) = 32),
    source TEXT NOT NULL CHECK(source IN ('shield','mint','shielded_tx')),
    ref TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS pending_cm_expires ON pending_cm(expires_at)`,
  `CREATE TABLE IF NOT EXISTS shield_txs (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    cm BLOB NOT NULL UNIQUE CHECK(length(cm) = 32),
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    value_lem INTEGER NOT NULL CHECK(value_lem > 0),
    received_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS shield_txs_height ON shield_txs(height)`,
  // ── Phase 9B Wave 2B — `Unshield` (z→t, `LECS2` circuit v2) accounting ──
  // One row per admitted exit bundle. Derived sums: `unshieldedOutLem()` =
  // Σ unshield_amount_lem (gross pool debit), `unshieldFeesBurnedLem()` = Σ fee_lem,
  // `totalBurnedLem()` = asset_fees + unshield fees. The payout `public_utxos` row
  // (txid = LECS2 txid, vout 0) is a plain transparent UTXO (no `public_txs` row).
  `CREATE TABLE IF NOT EXISTS unshield_txs (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    bundle_kind INTEGER NOT NULL CHECK(bundle_kind IN (2,8)),
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    ext_data_hash BLOB NOT NULL CHECK(length(ext_data_hash) = 32),
    recipient_pkh BLOB NOT NULL CHECK(length(recipient_pkh) = 32),
    unshield_amount_lem INTEGER NOT NULL CHECK(unshield_amount_lem > 0),
    fee_lem INTEGER NOT NULL DEFAULT 0 CHECK(fee_lem >= 0),
    payout_value_lem INTEGER NOT NULL CHECK(payout_value_lem > 0),
    deadline_height INTEGER NOT NULL DEFAULT 0,
    received_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS unshield_txs_height ON unshield_txs(height)`,
  // Jack #755 — explicit reverse journal for public (transparent) UTXOs (LECT1 txs
  // + unshield payouts): concatenated outpoint keys `txid[32] ‖ vout u32le`.
  `CREATE TABLE IF NOT EXISTS public_undo (
    height INTEGER PRIMARY KEY,
    created_outpoints_blob BLOB NOT NULL,
    spent_outpoints_blob BLOB NOT NULL
  ) WITHOUT ROWID`,
  // ── Phase 10 Wave 2A — LECTK1 token factory + LECAMM1 AMM tables (additive) ──
  ...TOKEN_SCHEMA_STATEMENTS,
  ...AMM_SCHEMA_STATEMENTS,
  // ── Phase 14C — MASP v3 (Shielded-Only) tables ──
  ...MASP_SCHEMA_STATEMENTS,
];

// ───────────────────────────── Chain metadata (CBOR single row) ─────────────────────────────

export interface ValidatorTransitionRecord {
  epoch: number;
  height: number;
  old_set_root: string;
  new_set_root: string;
  new_validator_count: number;
  signer_bitmap: string;
  aggregate_sig: string;
}

export interface ChainMeta {
  schema_version: number;
  chain_id: string;
  network_id: number;
  genesis_hash: string;
  tip_height: number;
  tip_hash: string;
  tip_prev_hash: string;
  tip_timestamp: number;
  finalized_height: number;
  finalized_hash: string;
  finalized_epoch: number;
  epoch: number;
  note_tree_size: number;
  note_root: string;
  nullifier_tree_size: number;
  nullifier_root: string;
  value_pools_root: string;
  turnstile_root: string;
  validator_set_root: string;
  fee_step: number;
  marginal_fee_lem: number;
  blocks_in_interval: number;
  circuit_version: number;
  pvk_sha256: string;
  cumulative_work: string;
  qc_phase: QcPhase;
  bootstrap_epoch_end: number;
  bootstrap_vote_authorized: boolean;
  bonded_validators: number;
  validator_transition: ValidatorTransitionRecord | null;
  quota_day: string;
  /** Phase 8 Wave 2A (additive, string decimal): live unspent public UTXO supply. */
  public_utxo_supply_lem?: string;
  /** Phase 8 Wave 2A (additive, string decimal): cumulative faucet LECT1 mints. */
  faucet_minted_lem?: string;
  /** Phase 8B Wave 7C-3 (additive, string decimal): admitted shielded-faucet mints. */
  shielded_pool_supply_lem?: string;
  /**
   * Phase 9 Wave 2A (additive, D-15): true once any `Shield` (LECT1 kind=3) tx has
   * been admitted on the canonical chain. While false `value_pools_root` is the V1
   * UTXO-set root; once true it is the V2 composite commitment over the UTXO set
   * root + transparent supply + shielded pool supply + total_shielded_in + total_unshielded_out.
   */
  value_pools_v2?: boolean;
  /** Phase 10 Wave 2A: true once any LECTK1 / LECAMM1 tx was admitted (V3 composite root). */
  value_pools_v3?: boolean;
  /** Phase 10 Wave 2A (decimal string): Σ LEC-side AMM reserves held by pools. */
  amm_lec_reserve_lem?: string;
  /** Phase 10 Wave 2A (decimal string): Σ burned token creation fees (`asset_fees`). */
  total_burned_lem?: string;
  /** Phase 14C — `SHIELDED_ONLY_HEIGHT` (`0` = cutover not scheduled; immutable once set > 0). */
  shielded_only_height?: number;
}

function metaToCborObject(m: ChainMeta): { [k: string]: CborValue } {
  return {
    schema_version: m.schema_version,
    chain_id: m.chain_id,
    network_id: m.network_id,
    genesis_hash: m.genesis_hash,
    tip_height: m.tip_height,
    tip_hash: m.tip_hash,
    tip_prev_hash: m.tip_prev_hash,
    tip_timestamp: m.tip_timestamp,
    finalized_height: m.finalized_height,
    finalized_hash: m.finalized_hash,
    finalized_epoch: m.finalized_epoch,
    epoch: m.epoch,
    note_tree_size: m.note_tree_size,
    note_root: m.note_root,
    nullifier_tree_size: m.nullifier_tree_size,
    nullifier_root: m.nullifier_root,
    value_pools_root: m.value_pools_root,
    turnstile_root: m.turnstile_root,
    validator_set_root: m.validator_set_root,
    fee_step: m.fee_step,
    marginal_fee_lem: m.marginal_fee_lem,
    blocks_in_interval: m.blocks_in_interval,
    circuit_version: m.circuit_version,
    pvk_sha256: m.pvk_sha256,
    cumulative_work: m.cumulative_work,
    qc_phase: m.qc_phase,
    bootstrap_epoch_end: m.bootstrap_epoch_end,
    bootstrap_vote_authorized: m.bootstrap_vote_authorized,
    bonded_validators: m.bonded_validators,
    validator_transition: m.validator_transition
      ? {
          epoch: m.validator_transition.epoch,
          height: m.validator_transition.height,
          old_set_root: m.validator_transition.old_set_root,
          new_set_root: m.validator_transition.new_set_root,
          new_validator_count: m.validator_transition.new_validator_count,
          signer_bitmap: m.validator_transition.signer_bitmap,
          aggregate_sig: m.validator_transition.aggregate_sig,
        }
      : null,
    quota_day: m.quota_day,
    public_utxo_supply_lem: m.public_utxo_supply_lem ?? '0',
    faucet_minted_lem: m.faucet_minted_lem ?? '0',
    shielded_pool_supply_lem: m.shielded_pool_supply_lem ?? '0',
    value_pools_v2: m.value_pools_v2 === true,
    value_pools_v3: m.value_pools_v3 === true,
    amm_lec_reserve_lem: m.amm_lec_reserve_lem ?? '0',
    total_burned_lem: m.total_burned_lem ?? '0',
    shielded_only_height: m.shielded_only_height ?? 0,
  };
}

function cborStrOpt(o: Record<string, CborValue>, k: string, dflt: string): string {
  const v = o[k];
  return typeof v === 'string' ? v : dflt;
}

export function encodeChainMeta(m: ChainMeta): Uint8Array {
  return cborEncode(metaToCborObject(m));
}

function cborStr(o: Record<string, CborValue>, k: string): string {
  const v = o[k];
  if (typeof v !== 'string') throw new Error(`chain_meta corrupt: ${k} must be string`);
  return v;
}
function cborNum(o: Record<string, CborValue>, k: string): number {
  const v = o[k];
  if (typeof v !== 'number' || !Number.isSafeInteger(v)) throw new Error(`chain_meta corrupt: ${k} must be integer`);
  return v;
}
function cborBool(o: Record<string, CborValue>, k: string): boolean {
  const v = o[k];
  if (typeof v !== 'boolean') throw new Error(`chain_meta corrupt: ${k} must be boolean`);
  return v;
}
function cborBoolOpt(o: Record<string, CborValue>, k: string, dflt: boolean): boolean {
  const v = o[k];
  return typeof v === 'boolean' ? v : dflt;
}
function cborNumOpt(o: Record<string, CborValue>, k: string, dflt: number): number {
  const v = o[k];
  return typeof v === 'number' && Number.isSafeInteger(v) ? v : dflt;
}

export function decodeChainMeta(bytes: Uint8Array): ChainMeta {
  const v = cborDecode(bytes);
  if (v === null || typeof v !== 'object' || Array.isArray(v) || v instanceof Uint8Array) {
    throw new Error('chain_meta corrupt: not a CBOR map');
  }
  const o = v as Record<string, CborValue>;
  const qcRaw = cborStr(o, 'qc_phase');
  if (qcRaw !== 'bootstrap_5_7' && qcRaw !== 'bft_43_64') throw new Error(`chain_meta corrupt: qc_phase ${qcRaw}`);
  const trRaw = o.validator_transition;
  let transition: ValidatorTransitionRecord | null = null;
  if (trRaw !== null && trRaw !== undefined) {
    if (typeof trRaw !== 'object' || Array.isArray(trRaw) || trRaw instanceof Uint8Array) {
      throw new Error('chain_meta corrupt: validator_transition must be map or null');
    }
    const t = trRaw as Record<string, CborValue>;
    transition = {
      epoch: cborNum(t, 'epoch'),
      height: cborNum(t, 'height'),
      old_set_root: cborStr(t, 'old_set_root'),
      new_set_root: cborStr(t, 'new_set_root'),
      new_validator_count: cborNum(t, 'new_validator_count'),
      signer_bitmap: cborStr(t, 'signer_bitmap'),
      aggregate_sig: cborStr(t, 'aggregate_sig'),
    };
  }
  return {
    schema_version: cborNum(o, 'schema_version'),
    chain_id: cborStr(o, 'chain_id'),
    network_id: cborNum(o, 'network_id'),
    genesis_hash: cborStr(o, 'genesis_hash'),
    tip_height: cborNum(o, 'tip_height'),
    tip_hash: cborStr(o, 'tip_hash'),
    tip_prev_hash: cborStr(o, 'tip_prev_hash'),
    tip_timestamp: cborNum(o, 'tip_timestamp'),
    finalized_height: cborNum(o, 'finalized_height'),
    finalized_hash: cborStr(o, 'finalized_hash'),
    finalized_epoch: cborNum(o, 'finalized_epoch'),
    epoch: cborNum(o, 'epoch'),
    note_tree_size: cborNum(o, 'note_tree_size'),
    note_root: cborStr(o, 'note_root'),
    nullifier_tree_size: cborNum(o, 'nullifier_tree_size'),
    nullifier_root: cborStr(o, 'nullifier_root'),
    value_pools_root: cborStr(o, 'value_pools_root'),
    turnstile_root: cborStr(o, 'turnstile_root'),
    validator_set_root: cborStr(o, 'validator_set_root'),
    fee_step: cborNum(o, 'fee_step'),
    marginal_fee_lem: cborNum(o, 'marginal_fee_lem'),
    blocks_in_interval: cborNum(o, 'blocks_in_interval'),
    circuit_version: cborNum(o, 'circuit_version'),
    pvk_sha256: cborStr(o, 'pvk_sha256'),
    cumulative_work: cborStr(o, 'cumulative_work'),
    qc_phase: qcRaw,
    bootstrap_epoch_end: cborNum(o, 'bootstrap_epoch_end'),
    bootstrap_vote_authorized: cborBool(o, 'bootstrap_vote_authorized'),
    bonded_validators: cborNum(o, 'bonded_validators'),
    validator_transition: transition,
    quota_day: cborStr(o, 'quota_day'),
    public_utxo_supply_lem: cborStrOpt(o, 'public_utxo_supply_lem', '0'),
    faucet_minted_lem: cborStrOpt(o, 'faucet_minted_lem', '0'),
    shielded_pool_supply_lem: cborStrOpt(o, 'shielded_pool_supply_lem', '0'),
    value_pools_v2: cborBoolOpt(o, 'value_pools_v2', false),
    value_pools_v3: cborBoolOpt(o, 'value_pools_v3', false),
    amm_lec_reserve_lem: cborStrOpt(o, 'amm_lec_reserve_lem', '0'),
    total_burned_lem: cborStrOpt(o, 'total_burned_lem', '0'),
    shielded_only_height: cborNumOpt(o, 'shielded_only_height', 0),
  };
}

/**
 * Phase 9 Wave 2A (D-15) — pure `value_pools_root` V2 composite commitment:
 * `SHA-256("LEC_VALUE_POOLS_V2\0" || utxo_set_root[32] || u64le(transparent) ||
 *  u64le(shielded_pool) || u64le(total_shielded_in) || u64le(total_unshielded_out))`.
 */
export function computeValuePoolsRootV2(
  utxoSetRootHex: string,
  transparentSupply: bigint,
  shieldedPool: bigint,
  totalShieldedIn: bigint,
  totalUnshieldedOut: bigint,
): string {
  const parts: Uint8Array[] = [utf8Encode(VALUE_POOLS_ROOT_V2_DOMAIN), fromHex(utxoSetRootHex)];
  for (const v of [transparentSupply, shieldedPool, totalShieldedIn, totalUnshieldedOut]) {
    const b = new Uint8Array(8);
    // BigInt.asUintN(64, v) = u64 two's complement (negatives become distinct words).
    let x = BigInt.asUintN(64, v);
    for (let i = 0; i < 8; i++) {
      b[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    parts.push(b);
  }
  let len = 0;
  for (const p of parts) len += p.length;
  const buf = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    buf.set(p, off);
    off += p.length;
  }
  return toHex(sha256(buf));
}

/**
 * Phase 10 Wave 2A (D-13) — pure `value_pools_root` V3 composite commitment:
 * `SHA-256("LEC_VALUE_POOLS_V3\0" || utxo_set_root[32] || u64le(transparent) ||
 *  u64le(shielded_pool) || u64le(shield_in) || u64le(unshield_out) ||
 *  u64le(amm_lec_reserve) || u64le(total_burned))`.
 */
export function computeValuePoolsRootV3(
  utxoSetRootHex: string,
  transparentSupply: bigint,
  shieldedPool: bigint,
  totalShieldedIn: bigint,
  totalUnshieldedOut: bigint,
  ammLecReserve: bigint,
  totalBurned: bigint,
): string {
  const parts: Uint8Array[] = [utf8Encode('LEC_VALUE_POOLS_V3\0'), fromHex(utxoSetRootHex)];
  for (const v of [transparentSupply, shieldedPool, totalShieldedIn, totalUnshieldedOut, ammLecReserve, totalBurned]) {
    const b = new Uint8Array(8);
    let x = BigInt.asUintN(64, v);
    for (let i = 0; i < 8; i++) {
      b[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    parts.push(b);
  }
  let len = 0;
  for (const p of parts) len += p.length;
  const buf = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    buf.set(p, off);
    off += p.length;
  }
  return toHex(sha256(buf));
}

// ───────────────────────────── Quorum / finality logic ─────────────────────────────

export interface QuorumCertificate {
  phase: QcPhase;
  epoch: number;
  height: number;
  checkpoint_hash: string;
  validator_set_root: string;
  /** Hex bitmap, little-endian bit order: bit i = validator i signed (byte i>>3, bit i&7). */
  signer_bitmap: string;
  total_validators: number;
  aggregate_sig: string;
  /**
   * Optional roots commitment; when present it is signed inside the QC digest
   * (`LEC_QC_V2`, Phase 8B Wave 7C-1 / Jack #717) and must equal stateAt(height) roots.
   */
  roots?: string;
  round?: number;
}

export interface ValidatorSetTransition {
  epoch: number;
  height: number;
  old_set_root: string;
  new_set_root: string;
  new_validator_count: number;
  aggregate_sig: string;
}

/** Count set bits with strict range validation (no trailing garbage / set padding bits). */
export function validateSignerBitmap(
  bitmapHex: string,
  totalValidators: number,
): { count: number; valid: boolean; reason?: string } {
  if (!Number.isSafeInteger(totalValidators) || totalValidators <= 0 || totalValidators > 1024) {
    return { count: 0, valid: false, reason: 'INVALID_VALIDATOR_COUNT' };
  }
  const expectedBytes = Math.ceil(totalValidators / 8);
  if (typeof bitmapHex !== 'string' || bitmapHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(bitmapHex)) {
    return { count: 0, valid: false, reason: 'BITMAP_NOT_HEX' };
  }
  const bytes = fromHex(bitmapHex);
  if (bytes.length !== expectedBytes) {
    return { count: 0, valid: false, reason: `BITMAP_LENGTH expected ${expectedBytes} bytes, got ${bytes.length}` };
  }
  // Padding bits (indices >= totalValidators) must be zero.
  for (let i = totalValidators; i < expectedBytes * 8; i++) {
    if ((bytes[i >> 3]! >> (i & 7)) & 1) {
      return { count: 0, valid: false, reason: `BITMAP_PADDING_BIT_SET index ${i}` };
    }
  }
  let count = 0;
  for (let i = 0; i < totalValidators; i++) {
    if ((bytes[i >> 3]! >> (i & 7)) & 1) count++;
  }
  return { count, valid: true };
}

export function bootstrapQuorumValid(qc: Pick<QuorumCertificate, 'phase' | 'total_validators' | 'signer_bitmap'>): boolean {
  if (qc.phase !== 'bootstrap_5_7') return false;
  if (qc.total_validators !== BOOTSTRAP_VALIDATORS) return false;
  const b = validateSignerBitmap(qc.signer_bitmap, BOOTSTRAP_VALIDATORS);
  return b.valid && b.count >= BOOTSTRAP_QUORUM;
}

/** `floor(2*n/3) + 1`, capped at 43 for the 64-validator live set. */
export function liveQuorumRequired(nActive: number): number {
  if (!Number.isSafeInteger(nActive) || nActive <= 0) return Number.POSITIVE_INFINITY;
  return Math.min(Math.floor((2 * nActive) / 3) + 1, LIVE_QUORUM_CAP);
}

export function liveQuorumValid(
  qc: Pick<QuorumCertificate, 'phase' | 'total_validators' | 'signer_bitmap'>,
  nActive = LIVE_VALIDATORS,
): boolean {
  if (qc.phase !== 'bft_43_64') return false;
  if (nActive > LIVE_VALIDATORS || nActive <= 0) return false;
  if (qc.total_validators !== nActive) return false;
  const b = validateSignerBitmap(qc.signer_bitmap, nActive);
  return b.valid && b.count >= liveQuorumRequired(nActive);
}

export interface QcValidation {
  ok: boolean;
  count: number;
  required: number;
  reason?: string;
}

/** Validate a QC against the chain's current finality phase and validator set root. */
export function validateQcForMeta(qc: QuorumCertificate, meta: ChainMeta): QcValidation {
  if (!isHexOfLength(qc.checkpoint_hash, 32)) return { ok: false, count: 0, required: 0, reason: 'QC_BAD_CHECKPOINT_HASH' };
  if (!isHexOfLength(qc.validator_set_root, 32)) return { ok: false, count: 0, required: 0, reason: 'QC_BAD_SET_ROOT' };
  if (qc.validator_set_root.toLowerCase() !== meta.validator_set_root.toLowerCase()) {
    return { ok: false, count: 0, required: 0, reason: 'QC_WRONG_VALIDATOR_SET_ROOT' };
  }
  if (meta.qc_phase === 'bootstrap_5_7') {
    if (!meta.bootstrap_vote_authorized) {
      return { ok: false, count: 0, required: BOOTSTRAP_QUORUM, reason: 'BOOTSTRAP_VOTES_REVOKED' };
    }
    const b = validateSignerBitmap(qc.signer_bitmap, qc.total_validators);
    if (qc.phase !== 'bootstrap_5_7' || qc.total_validators !== BOOTSTRAP_VALIDATORS || !b.valid) {
      return { ok: false, count: 0, required: BOOTSTRAP_QUORUM, reason: 'QC_PHASE_MISMATCH' };
    }
    return b.count >= BOOTSTRAP_QUORUM
      ? { ok: true, count: b.count, required: BOOTSTRAP_QUORUM }
      : { ok: false, count: b.count, required: BOOTSTRAP_QUORUM, reason: 'BOOTSTRAP_QUORUM_NOT_MET' };
  }
  // Live mode: bootstrap keys are permanently revoked.
  if (qc.phase === 'bootstrap_5_7') {
    return { ok: false, count: 0, required: liveQuorumRequired(LIVE_VALIDATORS), reason: 'BOOTSTRAP_VOTES_REVOKED' };
  }
  const b = validateSignerBitmap(qc.signer_bitmap, qc.total_validators);
  if (qc.phase !== 'bft_43_64' || qc.total_validators !== LIVE_VALIDATORS || !b.valid) {
    return { ok: false, count: 0, required: liveQuorumRequired(LIVE_VALIDATORS), reason: 'QC_PHASE_MISMATCH' };
  }
  const required = liveQuorumRequired(LIVE_VALIDATORS);
  return b.count >= required
    ? { ok: true, count: b.count, required }
    : { ok: false, count: b.count, required, reason: 'LIVE_QUORUM_NOT_MET' };
}

/**
 * B-20 bootstrap window: if the window ended while bonded validators < 4,
 * extend it by +120 epochs; otherwise the chain awaits ValidatorSetTransition.
 */
export function evaluateBootstrapWindow(
  meta: Pick<ChainMeta, 'bootstrap_epoch_end' | 'bonded_validators'>,
  currentEpoch: number,
): { endEpoch: number; extended: boolean; transitionEligible: boolean } {
  if (currentEpoch < meta.bootstrap_epoch_end) {
    return { endEpoch: meta.bootstrap_epoch_end, extended: false, transitionEligible: false };
  }
  if (meta.bonded_validators < HANDOFF_MIN_BONDED_VALIDATORS) {
    return {
      endEpoch: meta.bootstrap_epoch_end + BOOTSTRAP_RENEWAL_EPOCHS,
      extended: true,
      transitionEligible: false,
    };
  }
  return { endEpoch: meta.bootstrap_epoch_end, extended: false, transitionEligible: true };
}

/**
 * Apply the `ValidatorSetTransition` block: only bootstrap phase, only after
 * the bootstrap window with >= 4 bonded validators, only with a 5/7 bootstrap
 * QC over the new 64-validator set root. Bootstrap votes are revoked forever.
 */
export function applyValidatorSetTransition(
  meta: ChainMeta,
  transition: ValidatorSetTransition,
  qc: QuorumCertificate,
  opts: { nowSec?: number } = {},
): ChainMeta {
  if (meta.qc_phase !== 'bootstrap_5_7' || !meta.bootstrap_vote_authorized) {
    throw new LecError('E-1103', 'QC_INVALID: validator-set transition only allowed during bootstrap phase');
  }
  if (transition.new_validator_count !== LIVE_VALIDATORS) {
    throw new LecError('E-1103', `QC_INVALID: transition must install exactly ${LIVE_VALIDATORS} validators`);
  }
  if (!isHexOfLength(transition.new_set_root, 32) || !isHexOfLength(transition.old_set_root, 32)) {
    throw new LecError('E-1103', 'QC_INVALID: transition set roots must be 32-byte hex');
  }
  if (transition.old_set_root.toLowerCase() !== meta.validator_set_root.toLowerCase()) {
    throw new LecError('E-1103', 'QC_INVALID: transition old_set_root does not match current validator_set_root');
  }
  if (transition.new_set_root.toLowerCase() === transition.old_set_root.toLowerCase()) {
    throw new LecError('E-1103', 'QC_INVALID: transition new_set_root equals old_set_root');
  }
  if (transition.epoch < meta.bootstrap_epoch_end) {
    throw new LecError('E-1103', `QC_INVALID: transition before bootstrap window end (${meta.bootstrap_epoch_end})`);
  }
  if (meta.bonded_validators < HANDOFF_MIN_BONDED_VALIDATORS) {
    throw new LecError(
      'E-1103',
      `QC_INVALID: handoff requires >= ${HANDOFF_MIN_BONDED_VALIDATORS} bonded validators (have ${meta.bonded_validators})`,
    );
  }
  if (qc.phase !== 'bootstrap_5_7' || qc.total_validators !== BOOTSTRAP_VALIDATORS) {
    throw new LecError('E-1103', 'QC_INVALID: transition QC must be signed by the bootstrap 5/7 set');
  }
  if (qc.validator_set_root.toLowerCase() !== transition.new_set_root.toLowerCase()) {
    throw new LecError('E-1103', 'QC_INVALID: transition QC must sign the new 64-validator set root');
  }
  const b = validateSignerBitmap(qc.signer_bitmap, BOOTSTRAP_VALIDATORS);
  if (!b.valid || b.count < BOOTSTRAP_QUORUM) {
    throw new LecError('E-1103', `QC_INVALID: transition QC needs ${BOOTSTRAP_QUORUM}/7 bootstrap signatures (got ${b.count})`);
  }
  const next: ChainMeta = {
    ...meta,
    qc_phase: 'bft_43_64',
    validator_set_root: transition.new_set_root.toLowerCase(),
    bootstrap_vote_authorized: false,
    validator_transition: {
      epoch: transition.epoch,
      height: transition.height,
      old_set_root: transition.old_set_root.toLowerCase(),
      new_set_root: transition.new_set_root.toLowerCase(),
      new_validator_count: transition.new_validator_count,
      signer_bitmap: qc.signer_bitmap.toLowerCase(),
      aggregate_sig: transition.aggregate_sig,
    },
  };
  if (opts.nowSec !== undefined) next.quota_day = utcDay(opts.nowSec);
  return next;
}

// ───────────────────────────── ChainDO public types ─────────────────────────────

export interface BlockBundleInput {
  bytes: Uint8Array;
  /** Attested by the edge verifier (Groth16 gate) before the DO is called. */
  proofVerified: boolean;
}

export interface BlockPublicTxInput {
  bytes: Uint8Array;
  /** Attested by the edge / DO fetch handler after real Ed25519 verification. */
  sigVerified: boolean;
}

export interface BlockShieldedBundleInput {
  bytes: Uint8Array;
  /** Attested by the edge `ShieldedVerifier` (real BN254 Groth16 gate) before the DO is called. */
  proofVerified: boolean;
}

export interface BlockShieldedMintInput {
  /** Canonical 144-byte `LECSM1` shielded-faucet mint record. */
  bytes: Uint8Array;
  /**
   * Attested by the DO `/internal/block` (or `/internal/sync`) handler after a real
   * Ed25519 verification of the operator signature (`verifyShieldedMintRecord`).
   */
  sigVerified: boolean;
}

/** Phase 14C — one MASP v3 block item (`LECS3` 420 B / `LECM3` 388 B / `LECMA1` ≤ 4,096 B). */
export interface BlockMaspItemInput {
  bytes: Uint8Array;
  /** Attested by the edge `ShieldedV3Verifier` (real gate-v3 wasm) before the DO is called. */
  proofVerified: boolean;
  /** `LECMA1` ops 3/4 need an Ed25519 attestation by the current mint authority. */
  sigVerified?: boolean;
  /**
   * Phase 24C — LECMA1 signer pubkey actually verified by the DO/peer verifier
   * (`creator_ot_pk` for CREATE_ASSET, current `mint_authority_pk` for
   * MINT/RENOUNCE/TRANSFER). Enforced in `applyMaspItems` so a same-block
   * `[TRANSFER_OWNER, MINT(old)]` cannot mint with the pre-block authority.
   */
  signerPkHex?: string | null;
}

/** Parsed MASP v3 item (used by `precheckMaspItem` / `applyMaspItems`). */
export type ParsedMaspItem =
  | {
      kind: 'lecs3';
      txidHex: string;
      txidBytes: Uint8Array;
      lecs3: ParsedLecs3;
      actionKind: 'transfer' | 'burn';
    }
  | { kind: 'lecm3'; txidHex: string; txidBytes: Uint8Array; lecm3: ParsedLecm3 }
  | {
      kind: 'lecma1';
      txidHex: string;
      txidBytes: Uint8Array;
      lecma1: ParsedLecma1;
      feeBundle?: ParsedLecs3;
      create?: Lecma1CreateValidation;
      /** Embedded 264 B `MintNoteCircuit` bundle (CREATE has_mint=1 or MINT op 2). */
      mint?: ParsedMintNote;
      /** Phase 24C — verified LECMA1 signer pubkey passed in from admission. */
      signerPkHex?: string | null;
    };

/**
 * Phase 14F — Groth16 v3 proof weight of one parsed MASP v3 item. A `LECMA1 CREATE_ASSET`
 * with `has_mint = 1` carries TWO proofs (fee-burn `LECS3` + embedded `MintNoteCircuit`);
 * `LECMA1 MINT` carries one; `RENOUNCE_MINT` / `TRANSFER_OWNER` carry none.
 */
function maspItemProofWeight(item: ParsedMaspItem): number {
  if (item.kind === 'lecs3' || item.kind === 'lecm3') return 1;
  if (item.kind === 'lecma1') {
    if (item.lecma1.op === LECMA1_OP_CREATE_ASSET) return item.mint ? 2 : 1;
    if (item.lecma1.op === LECMA1_OP_MINT) return 1;
  }
  return 0;
}

/**
 * Phase 14H audit — a `parseMaspItem` rejection that may clear on its own (another
 * pending item must be mined first: nullifier/commitment reservation conflict, or a
 * pool underflow that a pending mint can top up) keeps its `masp_pending` row queued.
 * Every other rejection is a hard state rejection at `tip_height + 1` ⇒ evicted.
 */
function isTransientMaspPendingError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return (
    msg.includes('reserved by a pending transaction') ||
    msg.includes('reserved by pending MASP flow') ||
    msg.includes('TURNSTILE_UNDERFLOW')
  );
}

export interface BlockCandidateInput {
  height: number;
  hash: string;
  prevHash: string;
  timestamp: number;
  target: string;
  nonce: string | number;
  header?: Uint8Array;
  minerPk?: string;
  payoutAddrHash?: string;
  bundles: BlockBundleInput[];
  /** Phase 8 Wave 2A: LECT1 public txs carried by a LECBLK2 block. */
  publicTxs?: BlockPublicTxInput[];
  /** Phase 8B Wave 2: real `LECS1` shielded bundles carried by this block. */
  shieldedBundles?: BlockShieldedBundleInput[];
  /** Phase 8B Wave 7C-3: `LECSM1` shielded-faucet mint records carried by a `LECBLK4` block. */
  shieldedMints?: BlockShieldedMintInput[];
  /** Phase 14C — MASP v3 items (`LECS3` / `LECM3` / `LECMA1`) carried by a `LECBLK5` block (≤ 2 proofs). */
  maspItems?: BlockMaspItemInput[];
  /**
   * Phase 8B Wave 4: canonical `body_root` over `(bundles, public_txs, shielded_bundles)`.
   * Verified against the parsed body when supplied (the `/internal/block` handler always
   * supplies it); when omitted (legacy in-process callers) the DO derives it from the body.
   */
  bodyRoot?: string;
  /** Pinned faucet operator pubkey (hex) resolved by the DO fetch handler from env/secrets. */
  faucetOperatorPubkey?: string | null;
  qc?: QuorumCertificate | null;
  transition?: ValidatorSetTransition | null;
}

export interface AdmitBlockResult {
  ok: true;
  height: number;
  hash: string;
  actionWeight: number;
  bundleCount: number;
  publicTxCount: number;
  /** Phase 8B Wave 2: number of `LECS1` shielded bundles admitted in this block. */
  shieldedBundleCount: number;
  /** Total `cm_out` leaves appended to the BN254 NCT by this block. */
  shieldedLeafCount: number;
  /** Phase 8B Wave 7C-3: number of `LECSM1` shielded-mint records admitted in this block. */
  shieldedMintCount: number;
  /** Phase 9 Wave 2A: number of `Shield` (`LECT1 kind=3`) transactions admitted in this block. */
  shieldTxCount: number;
  qcPhase: QcPhase;
  finalized: boolean;
  finalizedEpoch: number | null;
  /** `Σ floor(2^256 / (target256 + 1))` after this block (decimal string). */
  cumulativeWork: string;
  /** Phase 8B Wave 4: canonical body commitment stored on the block. */
  bodyRoot: string;
  /** Phase 8B Wave 4: body-committed block identifier `BLAKE3("LEC_BLOCK_ID_V1" || hash || body_root)`. */
  blockId: string;
}

export interface SubmitPublicTxResult {
  ok: true;
  txid: string;
  state: 'accepted';
  kind: 'public' | 'mint' | 'shield' | 'asset' | 'amm';
  duplicate?: boolean;
}

export interface SubmitBundleResult {
  ok: true;
  txid: string;
  state: 'pending_verification' | 'accepted';
  bundleKind: 2 | 8;
  actionWeight: number;
  verified: boolean;
}

export interface SubmitShieldedBundleResult {
  ok: true;
  txid: string;
  state: 'accepted';
  bundleKind: 2 | 8;
  actionWeight: number;
  verified: true;
  duplicate?: boolean;
  /** Phase 9B Wave 2B — `1` (LECS1, omitted on v1 responses) / `2` (LECS2). */
  bundleVersion?: 1 | 2;
  /** Phase 9B Wave 2B — present on v2 responses only. */
  circuit_version?: number;
  action_kind?: 'shielded_transfer' | 'unshield';
}

export interface SyncStateView {
  syncing: number;
  lease_until: number | null;
  last_ok_seq: number | null;
  halted: number;
  halt_reason: string | null;
}

export interface OutboxReceiptView {
  epoch: number;
  kind: string;
  ref_id: string;
  synced: boolean;
  sha256: string;
  byte_len: number;
  halted: boolean;
  halt_reason: string | null;
}

// ───────────────────────────── Sync (node-to-node) public types ─────────────────────────────

export interface SyncBlockInput {
  /** Canonical 316-byte Light-PoW header (hex); hash/height/prev/target/nonce are read from it. */
  header_hex: string;
  bundles: Array<{ bytes_hex: string }>;
  /** Phase 8B Wave 4: `LECT1` public txs carried by this block (part of `body_root`). */
  public_txs?: Array<{ bytes_hex: string }>;
  /**
   * Phase 8B Wave 2: real `LECS1` shielded bundles carried by this block.
   * `proof_verified` is set to `true` ONLY by the Worker layer after a real
   * `ShieldedVerifier.verifyBundle` Groth16 check; the DO rejects any shielded
   * bundle without it (`E-1103 SHIELDED_NOT_VERIFIED`).
   */
  shielded_bundles?: Array<{ bytes_hex: string; proof_verified?: boolean }>;
  /** Phase 8B Wave 7C-3: `LECSM1` shielded-mint records carried by this block. */
  shielded_mints?: Array<{ bytes_hex: string; sig_verified?: boolean }>;
  /** Phase 22A: MASP v3 items (`LECS3` / `LECM3` / `LECMA1`) carried by a `LECBLK5` block. */
  masp_items?: Array<{ bytes_hex: string }>;
  /** Phase 8B Wave 4: optional canonical `body_root` claim, verified against the body. */
  body_root?: string;
  qc?: QuorumCertificate | null;
  transition?: ValidatorSetTransition | null;
}

export interface SyncBlockView {
  height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
  cumulative_work: string;
  header_hex: string;
  bundles: Array<{ bytes_hex: string }>;
  public_txs?: Array<{ bytes_hex: string }>;
  shielded_bundles?: Array<{ bytes_hex: string }>;
  /** Phase 8B Wave 7C-3: `LECSM1` shielded-mint records carried by this block. */
  shielded_mints?: Array<{ bytes_hex: string }>;
  /** Phase 22A: MASP v3 items (`LECS3` / `LECM3` / `LECMA1`) carried by a `LECBLK5` block. */
  masp_items?: Array<{ bytes_hex: string }>;
  /** Phase 8B Wave 4: canonical body commitment (stored, or derived for legacy blocks). */
  body_root: string;
  /** Phase 8B Wave 4: body-committed block identifier. */
  block_id: string;
}

export interface SyncBranchResult {
  ok: true;
  action: 'noop' | 'extended' | 'reorged';
  chosen: 'local' | 'branch';
  forkHeight: number;
  previousHeight: number;
  previousHash: string;
  height: number;
  hash: string;
  cumulativeWork: string;
  appliedBlocks: number;
  orphanedBlocks: number;
  orphanedTipHashes: string[];
  requeuedTxs: number;
  reason: string | null;
  /** Phase 8B Wave 4: body commitment + body-committed identifier of the resulting tip. */
  bodyRoot: string;
  blockId: string;
  /** Phase 9 Wave 2A: orphaned shield txs re-queued / dropped on reorg. */
  shieldRequeued?: number;
  shieldRequeueDropped?: number;
  /** Phase 22A: true when a lower local finalized prefix was replaced by a strictly higher peer-finalized branch. */
  finalizedOverride?: boolean;
}

// ───────────────────────────── Phase 22A — peer sync types ─────────────────────────────

export interface PeerSyncPeerView {
  url: string;
  ok: boolean;
  height: number | null;
  finalized_height: number | null;
  error: string | null;
}

export interface PeerSyncStateView {
  sync_state: PeerSyncStateName;
  /** Phase 24C (`@bob #893`) — explicit reason when sync is `disabled`. */
  sync_disabled_reason?: 'no_peers_configured';
  last_attempt_at: number | null;
  last_attempt_peer: string | null;
  last_sync_at: number | null;
  last_sync_peer: string | null;
  last_sync_height: number | null;
  last_sync_peer_height: number | null;
  last_error: string | null;
  last_error_at: number | null;
  consecutive_failures: number;
  next_attempt_at: number | null;
  peer_count: number;
  peers: PeerSyncPeerView[];
  height: number;
  finalized_height: number;
  interval_s: number;
  blocks_per_tick: number;
  sources: {
    bootstrap_peers: number;
    registry: boolean;
    stored_cards: number;
    configured: boolean;
  };
}

interface PeerSyncRow {
  state: PeerSyncStateName;
  last_attempt_at: number | null;
  last_attempt_peer: string | null;
  last_sync_at: number | null;
  last_sync_peer: string | null;
  last_sync_height: number | null;
  last_sync_peer_height: number | null;
  last_error: string | null;
  last_error_at: number | null;
  consecutive_failures: number;
  next_attempt_at: number;
  peer_count: number;
  peers: PeerSyncPeerView[];
}

/** Normalized block as exported by a peer's public `GET /v1/sync/blocks` endpoint. */
interface PeerSyncExportedBlock {
  height: number;
  /** Peer-claimed hash — NEVER trusted; used only for linkage heuristics, re-computed locally. */
  hash: string;
  prev_hash: string;
  timestamp: number;
  header_hex: string;
  bundles: Array<{ bytes_hex: string }>;
  public_txs: Array<{ bytes_hex: string }>;
  shielded_bundles: Array<{ bytes_hex: string }>;
  shielded_mints: Array<{ bytes_hex: string }>;
  masp_items: Array<{ bytes_hex: string }>;
  body_root: string;
}

// Phase 22A — DO-isolate verifier instances keyed by the wasm module identity.
const doShieldedV1Cache = new WeakMap<WebAssembly.Module, Promise<ShieldedVerifier | null>>();
const doShieldedV2Cache = new WeakMap<WebAssembly.Module, Promise<ShieldedV2Verifier | null>>();
const doShieldedV3Cache = new WeakMap<WebAssembly.Module, Promise<ShieldedV3Verifier | null>>();
const doLegacyVerifierCache = new Map<string, Promise<CloudProofVerifier | null>>();

function normalizePeerExportedBlock(raw: unknown, expectedHeight: number): PeerSyncExportedBlock {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new LecError('E-1102', `PEER_SYNC_EXPORT_INVALID: block ${expectedHeight} is not an object`);
  }
  const b = raw as Record<string, unknown>;
  if (typeof b.height !== 'number' || b.height !== expectedHeight) {
    throw new LecError(
      'E-1102',
      `PEER_SYNC_EXPORT_INVALID: expected block ${expectedHeight}, got ${String(b.height)}`,
    );
  }
  const hexStr = (v: unknown, name: string, bytes: number | null): string => {
    if (typeof v !== 'string' || v.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(v)) {
      throw new LecError('E-1102', `PEER_SYNC_EXPORT_INVALID: block ${expectedHeight} ${name} must be hex`);
    }
    if (bytes !== null && v.length !== bytes * 2) {
      throw new LecError(
        'E-1102',
        `PEER_SYNC_EXPORT_INVALID: block ${expectedHeight} ${name} must be ${bytes} B, got ${v.length / 2} B`,
      );
    }
    return v.toLowerCase();
  };
  const section = (key: string): Array<{ bytes_hex: string }> => {
    const v = b[key];
    if (v === undefined || v === null) return [];
    if (!Array.isArray(v)) {
      throw new LecError('E-1102', `PEER_SYNC_EXPORT_INVALID: block ${expectedHeight} ${key} must be an array`);
    }
    return v.map((it, i) => {
      const o = it as { bytes_hex?: unknown } | null;
      if (!o || typeof o !== 'object' || typeof o.bytes_hex !== 'string' || o.bytes_hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(o.bytes_hex)) {
        throw new LecError('E-1102', `PEER_SYNC_EXPORT_INVALID: block ${expectedHeight} ${key}[${i}] invalid`);
      }
      return { bytes_hex: o.bytes_hex.toLowerCase() };
    });
  };
  if (typeof b.timestamp !== 'number' || !Number.isSafeInteger(b.timestamp) || b.timestamp < 0) {
    throw new LecError('E-1102', `PEER_SYNC_EXPORT_INVALID: block ${expectedHeight} timestamp invalid`);
  }
  const prevHash = hexStr(b.prev_hash, 'prev_hash', 32);
  const claimedHash = hexStr(b.hash, 'hash', 32);
  const headerHex = hexStr(b.header_hex, 'header_hex', CLOUD_HEADER_BYTES);
  const bodyRoot = hexStr(b.body_root, 'body_root', 32);
  return {
    height: expectedHeight,
    hash: claimedHash,
    prev_hash: prevHash,
    timestamp: b.timestamp,
    header_hex: headerHex,
    bundles: section('bundles'),
    public_txs: section('public_txs'),
    shielded_bundles: section('shielded_bundles'),
    shielded_mints: section('shielded_mints'),
    masp_items: section('masp_items'),
    body_root: bodyRoot,
  };
}

function cumulativeFromBytes(v: unknown): string {
  const hex = toHex(toBytes(v));
  if (hex === '') return '0';
  return BigInt(`0x${hex}`).toString(10);
}

/**
 * Phase 9B Wave 2B — `public_undo` outpoint blob codec: concatenated 36-byte
 * records `txid[32] ‖ vout u32le`. Keys use the canonical `outpointKey()` text form
 * (`<64-hex txid>:<vout>`).
 */
const PUBLIC_UNDO_OUTPOINT_BYTES = 36;

export function encodeOutpointKeysBlob(keys: readonly string[]): Uint8Array {
  const out = new Uint8Array(keys.length * PUBLIC_UNDO_OUTPOINT_BYTES);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < keys.length; i++) {
    const [txidHex, voutRaw] = keys[i]!.split(':');
    if (!txidHex || !isHexOfLength(txidHex, 32)) throw new Error(`public_undo: bad outpoint key ${keys[i]}`);
    const vout = Number(voutRaw);
    if (!Number.isInteger(vout) || vout < 0 || vout > 0xffffffff) {
      throw new Error(`public_undo: bad outpoint vout ${keys[i]}`);
    }
    out.set(fromHex(txidHex), i * PUBLIC_UNDO_OUTPOINT_BYTES);
    dv.setUint32(i * PUBLIC_UNDO_OUTPOINT_BYTES + 32, vout >>> 0, true);
  }
  return out;
}

export function decodeOutpointKeysBlob(blob: Uint8Array): Array<{ txid: Uint8Array; vout: number }> {
  if (blob.length % PUBLIC_UNDO_OUTPOINT_BYTES !== 0) {
    throw new Error('public_undo: outpoint blob length must be a multiple of 36');
  }
  const out: Array<{ txid: Uint8Array; vout: number }> = [];
  for (let off = 0; off < blob.length; off += PUBLIC_UNDO_OUTPOINT_BYTES) {
    const txid = blob.slice(off, off + 32);
    const vout = new DataView(blob.buffer, blob.byteOffset + off + 32, 4).getUint32(0, true);
    out.push({ txid, vout });
  }
  return out;
}

// ───────────────────────────── ChainDO ─────────────────────────────

/**
 * Phase 25 — minimum seconds between two `ensureAlarm()` storage checks on one live
 * isolate. The first request on a fresh isolate always checks (`alarmCheckedAtSec` is
 * null); afterwards normal read traffic adds at most one `getAlarm()` per window.
 */
export const ENSURE_ALARM_THROTTLE_SECONDS = 300;

export class ChainDO {
  readonly sql: SqlStorageLike;
  private readonly ctx: DurableObjectStateLike;
  private readonly env: ChainDoEnv;
  private readonly leases: LeaseManager;
  private readonly adapter: StorageAdapter | null;
  /** Count of data-path (non-ledger) SQL writes; used by adversarial tests. */
  dataWrites = 0;
  /** Phase 25 — last `nowSec` at which `ensureAlarm()` ran (null until the first request). */
  private alarmCheckedAtSec: number | null = null;
  /** Phase 17B (@jack #848) — 2 s memo for `getShieldedStatusView` (fingerprint-keyed). */
  private shieldedStatusMemo: {
    key: string;
    at: number;
    view: ReturnType<ChainDO['computeShieldedStatusView']>;
  } | null = null;

  constructor(ctx: DurableObjectStateLike, env: ChainDoEnv = {}) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this.adapter = resolveStorageAdapter(env);
    const leaseRatio = parseLeaseCeilingRatio(env.LEASE_CEILING_RATIO);
    this.leases = new LeaseManager(this.sql, () => this.nowSec(), { leaseCeilingRatio: leaseRatio });
    this.init();
    void ctx.blockConcurrencyWhile(async () => {
      this.init();
    });
  }

  private nowSec(): number {
    if (this.env.NOW) return Math.floor(this.env.NOW());
    return Math.floor(Date.now() / 1000);
  }

  /** Idempotent schema + seed. */
  init(): void {
    execStatements(this.sql, CHAIN_SCHEMA_STATEMENTS);
    // Phase 9 Wave 2A (D-7) — legacy `nct_leaves` CHECK only allowed ('mint','shielded_tx');
    // rebuild it in place to accept 'shield' + guarantee UNIQUE(cm), preserving every row.
    this.migrateNctLeavesForShield();
    // Phase 14C (D-16) — atomic `nct_leaves` CHECK rebuild extending the leaf source
    // vocabulary to MASP v3 ('masp_tx' / 'mint_v3' / 'swap_lp' / 'coinbase_shielded') while
    // preserving every live row (`leaf_index 0..2` + the 30 LEC v1 note root).
    this.migrateNctLeavesForMasp();
    // Phase 8B Wave 4 — additive block body-commitment columns on pre-existing DO
    // databases (live `lec-edge` chain): `CREATE TABLE IF NOT EXISTS` never alters an
    // existing table, so add the columns in place when missing.
    this.ensureColumn('blocks', 'body_root', 'body_root TEXT');
    this.ensureColumn('blocks', 'block_id', 'block_id BLOB');
    // Phase 9B Wave 2B (D-15) — guarded additive column on pre-v2 DO databases:
    // 1 = LECS1 (default; every existing row untouched), 2 = LECS2.
    this.ensureColumn('shielded_txs', 'bundle_version', 'bundle_version INTEGER NOT NULL DEFAULT 1');
    this.ensureColumn('shielded_pending', 'bundle_version', 'bundle_version INTEGER NOT NULL DEFAULT 1');
    // Phase 24C — `masp_pending.signer_pk_hex`: the LECMA1 signer accepted at submission
    // time (CREATE_ASSET: creator_ot_pk; MINT/RENOUNCE/TRANSFER: mint_authority_pk). Safe
    // idempotent migration for already-live Durable Objects.
    this.ensureColumn('masp_pending', 'signer_pk_hex', 'signer_pk_hex TEXT');
    // Phase 24F (F-24E-05) — `masp_txs.signer_pk_hex`: the verified LECMA1 signer recorded
    // with the mined item (NULL for LECS3/LECM3). Reorg requeue reads this first so its
    // pending row carries the original signer instead of a guess from post-rollback state.
    this.ensureColumn('masp_txs', 'signer_pk_hex', 'signer_pk_hex TEXT');
    this.sql.exec(
      `INSERT INTO sync_state (id, syncing, lease_until, last_ok_seq, halted, halt_reason)
       VALUES (1, 0, NULL, NULL, 0, NULL) ON CONFLICT(id) DO NOTHING`,
    );
    this.sql.exec(
      `INSERT INTO peer_sync_state (id, state, consecutive_failures, next_attempt_at, peer_count, peers_json)
       VALUES (1, 'disabled', 0, 0, 0, '[]') ON CONFLICT(id) DO NOTHING`,
    );
    const existing = queryOne<{ v: unknown }>(this.sql, `SELECT v FROM chain_meta WHERE id = 1`);
    if (!existing) {
      const meta = defaultGenesisMeta(this.env, this.nowSec());
      this.writeMeta(meta);
    }
    // Phase 14C — `SHIELDED_ONLY_HEIGHT` cutover (blueprint §6.3): read once from env,
    // immutable afterwards; `H > finalized_height` is required and enforced fail-closed.
    this.applyShieldedOnlyHeightFromEnv();
  }

  /** Parse `SHIELDED_ONLY_HEIGHT` (`undefined` / `''` / `'0'` ⇒ disabled). */
  private parseShieldedOnlyHeightEnv(): number | null {
    const raw = this.env.SHIELDED_ONLY_HEIGHT;
    if (raw === undefined || raw.trim() === '' || raw.trim() === '0') return null;
    if (!/^\d{1,10}$/.test(raw.trim())) {
      throw new LecError('E-1103', `SHIELDED_ONLY_HEIGHT_INVALID: must be a non-negative integer, got ${JSON.stringify(raw)}`);
    }
    const h = Number(raw.trim());
    if (!Number.isSafeInteger(h) || h <= 0) {
      throw new LecError('E-1103', `SHIELDED_ONLY_HEIGHT_INVALID: must be a positive integer, got ${raw}`);
    }
    return h;
  }

  private applyShieldedOnlyHeightFromEnv(): void {
    const envH = this.parseShieldedOnlyHeightEnv();
    if (envH === null) return;
    const meta = this.readMeta();
    const current = meta.shielded_only_height ?? 0;
    if (current === 0) {
      if (envH <= meta.finalized_height) {
        throw new LecError(
          'E-1103',
          `CUTOVER_HEIGHT_NOT_FINAL: SHIELDED_ONLY_HEIGHT ${envH} must exceed finalized_height ${meta.finalized_height}`,
        );
      }
      this.writeMeta({ ...meta, shielded_only_height: envH });
    } else if (current !== envH) {
      throw new LecError(
        'E-1103',
        `SHIELDED_ONLY_HEIGHT_IMMUTABLE: chain_meta.shielded_only_height=${current} conflicts with env ${envH}`,
      );
    }
  }

  /**
   * Phase 9 Wave 2A — guarded `nct_leaves` migration (idempotent). A fresh DB already
   * gets the 3-source CHECK from `NCT_SCHEMA_STATEMENTS`; a pre-Phase-9 DB is rebuilt
   * inside one transaction (`INSERT ... SELECT` preserves ALL live rows — live table
   * has 3 mint leaves — then DROP/RENAME + re-create the two indexes including
   * `nct_leaves_cm_unique`).
   */
  private migrateNctLeavesForShield(): void {
    const row = queryOne<{ sql: string | null }>(
      this.sql,
      `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'nct_leaves'`,
    );
    if (!row) return;
    const ddl = String(row.sql ?? '');
    if (ddl.includes("'shield'")) {
      this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`);
      return;
    }
    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS nct_leaves_v2 (
          leaf_index INTEGER PRIMARY KEY,
          cm BLOB NOT NULL CHECK(length(cm) = 32),
          height INTEGER NOT NULL,
          source TEXT NOT NULL CHECK(source IN ('mint','shielded_tx','shield')),
          txid BLOB NOT NULL CHECK(length(txid) = 32)
        ) WITHOUT ROWID`,
      );
      this.sql.exec(
        `INSERT INTO nct_leaves_v2 (leaf_index, cm, height, source, txid)
         SELECT leaf_index, cm, height, source, txid FROM nct_leaves`,
      );
      this.sql.exec(`DROP TABLE nct_leaves`);
      this.sql.exec(`ALTER TABLE nct_leaves_v2 RENAME TO nct_leaves`);
      this.sql.exec(`CREATE INDEX IF NOT EXISTS nct_leaves_height ON nct_leaves(height)`);
      this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`);
    });
  }

  /**
   * Phase 14C (D-16 / `#782`) — atomic `nct_leaves` CHECK migration to the full MASP v3
   * source vocabulary. Idempotent (no-op once the DDL already contains `'masp_tx'`).
   * Rebuilds inside one `transactionSync`: `CREATE new → INSERT SELECT → DROP → RENAME →
   * recreate indexes (incl. UNIQUE(cm))`, then asserts every pre-migration row
   * (`leaf_index`, `cm`, `height`, `source`, `txid`) survived bit-for-bit.
   */
  private migrateNctLeavesForMasp(): void {
    const row = queryOne<{ sql: string | null }>(
      this.sql,
      `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'nct_leaves'`,
    );
    if (!row) return;
    const ddl = String(row.sql ?? '');
    if (ddl.includes("'masp_tx'")) {
      this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`);
      return;
    }
    const snapshot = (): string => {
      const rows = queryAll<{ leaf_index: number; cm: unknown; height: number; source: string; txid: unknown }>(
        this.sql,
        `SELECT leaf_index, cm, height, source, txid FROM nct_leaves ORDER BY leaf_index ASC`,
      );
      return rows
        .map(
          (r) =>
            `${Number(r.leaf_index)}:${toHex(toBytes(r.cm))}:${Number(r.height)}:${String(r.source)}:${toHex(toBytes(r.txid))}`,
        )
        .join('|');
    };
    this.ctx.storage.transactionSync(() => {
      const before = snapshot();
      const beforeRoot = queryOne<{ note_root: string }>(this.sql, `SELECT note_root FROM nct_frontier WHERE id = 1`);
      void beforeRoot;
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS nct_leaves_masp (
          leaf_index INTEGER PRIMARY KEY,
          cm BLOB NOT NULL CHECK(length(cm) = 32),
          height INTEGER NOT NULL,
          source TEXT NOT NULL CHECK(source IN ('mint','shielded_tx','shield','masp_tx','mint_v3','swap_lp','coinbase_shielded')),
          txid BLOB NOT NULL CHECK(length(txid) = 32)
        ) WITHOUT ROWID`,
      );
      this.sql.exec(
        `INSERT INTO nct_leaves_masp (leaf_index, cm, height, source, txid)
         SELECT leaf_index, cm, height, source, txid FROM nct_leaves`,
      );
      this.sql.exec(`DROP TABLE nct_leaves`);
      this.sql.exec(`ALTER TABLE nct_leaves_masp RENAME TO nct_leaves`);
      this.sql.exec(`CREATE INDEX IF NOT EXISTS nct_leaves_height ON nct_leaves(height)`);
      this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`);
      const after = snapshot();
      if (after !== before) {
        throw new Error('nct_leaves migration corrupted rows (pre/post snapshot mismatch)');
      }
      const rootAfter = queryOne<{ note_root: string }>(this.sql, `SELECT note_root FROM nct_frontier WHERE id = 1`);
      if ((beforeRoot?.note_root ?? null) !== (rootAfter?.note_root ?? null)) {
        throw new Error('nct_leaves migration changed nct_frontier.note_root');
      }
    });
  }

  readMeta(): ChainMeta {
    const row = queryOne<{ v: unknown }>(this.sql, `SELECT v FROM chain_meta WHERE id = 1`);
    if (!row) throw new Error('chain_meta missing');
    return decodeChainMeta(toBytes(row.v));
  }

  writeMeta(meta: ChainMeta): void {
    const blob = toBlob(encodeChainMeta(meta));
    this.sql.exec(
      `INSERT INTO chain_meta (id, v) VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET v = excluded.v`,
      blob,
    );
    this.dataWrites++;
  }

  /** Overwrite metadata (used by genesis/bootstrap tests and admin flows). */
  replaceMeta(meta: ChainMeta): void {
    this.writeMeta(meta);
  }

  /** Add a column to an existing SQLite table when it is missing (idempotent). */
  private ensureColumn(table: string, column: string, ddl: string): void {
    try {
      const cols = queryAll<{ name: unknown }>(this.sql, `PRAGMA table_info(${table})`);
      if (cols.some((c) => String(c.name).toLowerCase() === column.toLowerCase())) return;
    } catch {
      /* PRAGMA unavailable on this SQLite build: fall through to ALTER (duplicate ignored) */
    }
    try {
      this.sql.exec(`ALTER TABLE ${table} ADD COLUMN ${ddl}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!/duplicate column/i.test(msg)) throw err;
    }
  }

  // ─────────── Phase 8B Wave 4 — block body commitment (`body_root` / `block_id`) ───────────

  /**
   * Canonical block body of a persisted block from its storage tables: legacy bundles
   * (`archive_outbox` `block:*`), `LECT1` public txs (`public_txs.raw`) and `LECS1`
   * shielded bundles (`shielded_txs.raw`) in wire order.
   */
  private storedBlockBody(height: number): {
    bundles: Uint8Array[];
    publicTxs: Uint8Array[];
    shieldedBundles: Uint8Array[];
    shieldedMints: Uint8Array[];
  } {
    const bundles = queryAll<{ payload: unknown }>(
      this.sql,
      `SELECT payload FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1 ORDER BY kind ASC`,
      String(height),
    ).map((r) => toBytes(r.payload));
    const publicTxs = queryAll<{ raw: unknown }>(
      this.sql,
      `SELECT raw FROM public_txs WHERE height = ?1 ORDER BY rowid ASC`,
      height,
    ).map((r) => toBytes(r.raw));
    const shieldedBundles = queryAll<{ raw: unknown }>(
      this.sql,
      `SELECT raw FROM shielded_txs WHERE height = ?1 ORDER BY rowid ASC`,
      height,
    ).map((r) => toBytes(r.raw));
    const shieldedMints = queryAll<{ record: unknown }>(
      this.sql,
      `SELECT record FROM shielded_minted WHERE height = ?1 ORDER BY mint_index ASC`,
      height,
    ).map((r) => toBytes(r.record));
    return { bundles, publicTxs, shieldedBundles, shieldedMints };
  }

  /**
   * Canonical `body_root` of a block on the local chain (genesis `0` ⇒ empty body root).
   * New blocks store `body_root` at admission; legacy blocks mined before Phase 8B Wave 4
   * (live heights `0..N`) derive it deterministically from their stored body — no
   * re-genesis, no header rewrite, `GENESIS_HASH` untouched.
   */
  blockBodyRootHex(height: number): string {
    if (height === 0) return EMPTY_BODY_ROOT_HEX;
    const row = queryOne<{ body_root: string | null }>(
      this.sql,
      `SELECT body_root FROM blocks WHERE height = ?1`,
      height,
    );
    if (!row) throw new LecError('E-1102', `body_root: block ${height} missing`);
    if (typeof row.body_root === 'string' && /^[0-9a-f]{64}$/i.test(row.body_root)) {
      return row.body_root.toLowerCase();
    }
    const b = this.storedBlockBody(height);
    return computeBodyRootHex(b.bundles, b.publicTxs, b.shieldedBundles, b.shieldedMints);
  }

  /** Body-committed block identifier `BLAKE3("LEC_BLOCK_ID_V1" || hash || body_root)`. */
  blockIdHexFor(hashHex: string, bodyRootHex: string): string {
    return computeBlockIdHex(hashHex, bodyRootHex);
  }

  // ─────────── Phase 8 Wave 2A — public UTXO set helpers ───────────

  private publicUtxoEntries(): PublicUtxoRootEntry[] {
    const rows = queryAll<{ txid: unknown; vout: number; value_lem: number; account_id: unknown }>(
      this.sql,
      `SELECT txid, vout, value_lem, account_id FROM public_utxos WHERE spent_at IS NULL`,
    );
    return rows.map((r) => ({
      txid: toBytes(r.txid),
      vout: Number(r.vout),
      valueLem: BigInt(Number(r.value_lem)),
      accountId: toBytes(r.account_id),
    }));
  }

  /** Deterministic canonical commitment over the live unspent public UTXO set. */
  publicUtxoRootHex(): string {
    return publicUtxoRoot(this.publicUtxoEntries());
  }

  private publicUtxoSupplyLem(): bigint {
    let sum = 0n;
    for (const e of this.publicUtxoEntries()) sum += e.valueLem;
    return sum;
  }

  private faucetMintedLem(): bigint {
    const row = queryOne<{ total: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(u.value_lem), 0) AS total FROM public_utxos u JOIN public_txs t ON t.txid = u.txid WHERE t.kind = 2`,
    );
    return BigInt(Number(row?.total ?? 0));
  }

  // ─────────── Phase 8B Wave 7C-3 — shielded faucet supply helpers ───────────

  /** Phase 9 Wave 2A — cumulative `Shield` value admitted into the shielded pool. */
  shieldedInLem(): bigint {
    const row = queryOne<{ total: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(value_lem), 0) AS total FROM shield_txs`,
    );
    return BigInt(Number(row?.total ?? 0));
  }

  /** Stage 1: `Unshield` (z→t) is disabled on circuit v1 ⇒ always 0 (never invented). */
  unshieldedOutLem(): bigint {
    const row = queryOne<{ total: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(unshield_amount_lem), 0) AS total FROM unshield_txs`,
    );
    return BigInt(Number(row?.total ?? 0));
  }

  /** Phase 9B Wave 2B — Σ exit fee carved out of the gross amount (burned). */
  unshieldFeesBurnedLem(): bigint {
    const row = queryOne<{ total: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(fee_lem), 0) AS total FROM unshield_txs`,
    );
    return BigInt(Number(row?.total ?? 0));
  }

  unshieldTxCount(): number {
    return Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM unshield_txs`)?.c ?? 0);
  }

  unshieldLastHeight(): number | null {
    const r = queryOne<{ h: number | null }>(this.sql, `SELECT MAX(height) AS h FROM unshield_txs`);
    return r?.h !== null && r?.h !== undefined ? Number(r.h) : null;
  }

  unshieldPendingCount(): number {
    return Number(
      queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shielded_pending WHERE verified = 1 AND bundle_version = 2`)
        ?.c ?? 0,
    );
  }

  /** Cumulative admitted shielded-faucet (`LECSM1`) mint value. */
  shieldedFaucetMintedLem(): bigint {
    const row = queryOne<{ total: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(value_lem), 0) AS total FROM shielded_minted`,
    );
    return BigInt(Number(row?.total ?? 0));
  }

  shieldTxCount(): number {
    return Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shield_txs`)?.c ?? 0);
  }

  private shieldCountAtHeight(height: number): number {
    return Number(
      queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shield_txs WHERE height = ?1`, height)?.c ?? 0,
    );
  }

  shieldLastHeight(): number | null {
    const r = queryOne<{ h: number | null }>(this.sql, `SELECT MAX(height) AS h FROM shield_txs`);
    return r?.h !== null && r?.h !== undefined ? Number(r.h) : null;
  }

  /**
   * Real admitted shielded-pool supply = faucet shielded mints + shields in − unshields out
   * (Stage 1: unshield = 0). Includes every `LECS1` transfer which conserves value.
   */
  shieldedPoolSupplyLem(): bigint {
    return this.shieldedFaucetMintedLem() + this.shieldedInLem() - this.unshieldedOutLem();
  }

  // ─────────── Phase 14C — MASP v3 accounting, cutover & Shielded-Only views ───────────

  /** `SHIELDED_ONLY_HEIGHT` stored in `chain_meta` (`0` = cutover not scheduled). */
  shieldedOnlyHeight(): number {
    return this.readMeta().shielded_only_height ?? 0;
  }

  /** True when `nextHeight` is at/after the cutover (`H > 0`). */
  isShieldedOnlyNextHeight(nextHeight: number): boolean {
    const h = this.shieldedOnlyHeight();
    return h > 0 && nextHeight >= h;
  }

  /** True once the canonical tip has reached `H`. */
  isShieldedOnlyActive(): boolean {
    const m = this.readMeta();
    const h = m.shielded_only_height ?? 0;
    return h > 0 && m.tip_height >= h;
  }

  /** True when MASP v3 items may be admitted at `height` (`H` unset ⇒ v3 enabled for dev/tests; `H > 0` ⇒ only `>= H`). */
  isMaspV3ActiveAt(height: number): boolean {
    const h = this.shieldedOnlyHeight();
    return h === 0 ? true : height >= h;
  }

  /** Cheap cutover snapshot for the edge `410 E-1116` gate (`/internal/cutover`). */
  getCutoverView() {
    const m = this.readMeta();
    const h = m.shielded_only_height ?? 0;
    return {
      tip_height: m.tip_height,
      finalized_height: m.finalized_height,
      shielded_only_height: h,
      shielded_only_active: h > 0 && m.tip_height >= h,
      next_block_cutover: h > 0 && m.tip_height + 1 >= h,
      masp_v3_active: this.isMaspV3ActiveAt(m.tip_height + 1),
    };
  }

  /**
   * Phase 16C (C-1, team consensus @jack #822 / @sucuk #823 / @bob #825) — atomic
   * faucet voucher issuance decision in one ChainDO RPC (`/internal/faucet-voucher-issue`).
   *
   * Enforces inside ONE `transactionSync`:
   *  - `ip_hmac = HMAC-SHA256(FAUCET_RATE_SECRET, "LEC_FAUCET_RL_V1\0" || day_utc || ":" || ip)`
   *    (separate secret from `FAUCET_SIGNING_KEY`; `day_utc` inside the HMAC gives rolling
   *    daily anonymity and ZERO raw IP is ever stored);
   *  - per-`ip_hmac` daily cap (`ipPerDay`) AND global UTC daily cap (`globalPerDay`),
   *    fail-closed `429 E-1109` with `retryAfterSeconds` (→ `Retry-After` header +
   *    `retry_after_sec` in JSON);
   *  - bounded table: rows of earlier UTC days are deleted on every issuance.
   *
   * Also returns the chain's `genesis_hash` and `tip_height` so the edge signs the voucher
   * from THIS single RPC (no separate `/internal/finality-state` + `/internal/cutover` hops).
   */
  issueFaucetVoucher(args: {
    voucherId: string;
    ip: string;
    nowSec?: number;
    ipPerDay: number;
    globalPerDay: number;
  }): {
    ok: true;
    voucher_id: string;
    day_utc: string;
    issued_today: number;
    global_limit: number;
    remaining_today: number;
    ip_issued_today: number;
    ip_limit: number;
    genesis_hash: string;
    tip_height: number;
  } {
    const voucherId = String(args.voucherId ?? '');
    if (!/^\d{1,24}$/.test(voucherId)) {
      throw new LecError('E-1103', 'FAUCET_VOUCHER_ID_INVALID: voucher_id must be a decimal string');
    }
    const ip = String(args.ip ?? '').trim().toLowerCase().slice(0, 128) || 'unknown';
    const ipPerDay = Number(args.ipPerDay);
    const globalPerDay = Number(args.globalPerDay);
    if (!Number.isSafeInteger(ipPerDay) || ipPerDay < 0 || !Number.isSafeInteger(globalPerDay) || globalPerDay < 0) {
      throw new LecError('E-1103', 'FAUCET_VOUCHER_CAP_INVALID: caps must be non-negative integers');
    }
    const rateSecret = this.env.FAUCET_RATE_SECRET?.trim();
    if (!rateSecret) {
      throw new LecError(
        'E-1107',
        'FAUCET_RATE_SECRET_UNCONFIGURED: faucet voucher rate limiting requires a separate FAUCET_RATE_SECRET secret',
      );
    }
    if (this.env.FAUCET_SIGNING_KEY && rateSecret === this.env.FAUCET_SIGNING_KEY.trim()) {
      throw new LecError(
        'E-1107',
        'FAUCET_RATE_SECRET_INVALID: FAUCET_RATE_SECRET must be a separate secret from FAUCET_SIGNING_KEY (domain separation)',
      );
    }
    const now = args.nowSec ?? this.nowSec();
    const day = utcDay(now);
    // Rolling daily anonymity: day_utc is part of the HMAC input, so an IP maps to a
    // different 32-byte bucket key each UTC day and cannot be correlated across days.
    const ipHmac = toHex(
      hmacSha256(
        utf8Encode(rateSecret),
        utf8Encode(`LEC_FAUCET_RL_V1\0${day}:${ip}`),
      ),
    );
    const retry = Math.max(1, secondsToUtcMidnight(now));
    return this.ctx.storage.transactionSync(() => {
      // Old-day cleanup keeps the table bounded (only today's rows remain).
      this.sql.exec(`DELETE FROM faucet_voucher_issuance WHERE day_utc <> ?1`, day);
      // Phase 17B (@jack #843 P2) — explicit duplicate-id guard (clean 409 instead of a raw
      // SQLite PRIMARY KEY error if a nonce ever repeats).
      if (
        queryOne<{ voucher_id: string }>(
          this.sql,
          `SELECT voucher_id FROM faucet_voucher_issuance WHERE voucher_id = ?1`,
          voucherId,
        )
      ) {
        throw new LecError('E-1104', `FAUCET_VOUCHER_DUPLICATE: voucher_id ${voucherId} was already issued`, { httpStatus: 409 });
      }
      const globalRow = queryOne<{ c: number }>(
        this.sql,
        `SELECT COUNT(*) AS c FROM faucet_voucher_issuance WHERE day_utc = ?1`,
        day,
      );
      const issuedToday = Number(globalRow?.c ?? 0);
      if (issuedToday >= globalPerDay) {
        throw new LecError(
          'E-1109',
          `FAUCET_VOUCHER_GLOBAL_CAP: ${globalPerDay} vouchers/day reached; retry after ${retry}s`,
          { httpStatus: 429, retryAfterSeconds: retry },
        );
      }
      const ipRow = queryOne<{ c: number }>(
        this.sql,
        `SELECT COUNT(*) AS c FROM faucet_voucher_issuance WHERE day_utc = ?1 AND ip_hmac = ?2`,
        day,
        ipHmac,
      );
      const ipIssued = Number(ipRow?.c ?? 0);
      if (ipIssued >= ipPerDay) {
        throw new LecError(
          'E-1109',
          `FAUCET_VOUCHER_IP_CAP: ${ipPerDay} vouchers/IP/day reached; retry after ${retry}s`,
          { httpStatus: 429, retryAfterSeconds: retry },
        );
      }
      this.sql.exec(
        `INSERT INTO faucet_voucher_issuance (voucher_id, day_utc, ip_hmac, issued_at) VALUES (?1, ?2, ?3, ?4)`,
        voucherId,
        day,
        ipHmac,
        now,
      );
      this.dataWrites += 2;
      const meta = this.readMeta();
      return {
        ok: true as const,
        voucher_id: voucherId,
        day_utc: day,
        issued_today: issuedToday + 1,
        global_limit: globalPerDay,
        remaining_today: Math.max(0, globalPerDay - issuedToday - 1),
        ip_issued_today: ipIssued + 1,
        ip_limit: ipPerDay,
        genesis_hash: meta.genesis_hash,
        tip_height: meta.tip_height,
      };
    });
  }

  /** Σ LEC minted through MASP v3 (`LECM3` faucet vouchers + `LECMA1` create-mint). */
  maspMintLem(): bigint {
    const row = queryOne<{ t: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(amount_lem), 0) AS t FROM masp_mints WHERE asset_id_hex = ?1`,
      '00'.repeat(32),
    );
    return BigInt(Number(row?.t ?? 0));
  }

  /** Σ LEC burned through MASP v3 (`LECS3 BURN` + `LECMA1` 5 LEC fee burn). */
  maspBurnLem(): bigint {
    const row = queryOne<{ t: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(amount_lem), 0) AS t FROM masp_burns WHERE asset_id_hex = ?1`,
      '00'.repeat(32),
    );
    return BigInt(Number(row?.t ?? 0));
  }

  /** Honest LEC pool supply: legacy v1/v2 pool + MASP v3 mints − MASP v3 burns (transfers conserve). */
  maspLecPoolLem(): bigint {
    return this.shieldedPoolSupplyLem() + this.maspMintLem() - this.maspBurnLem();
  }

  /**
   * Mahdi's locked `Q-8` decision (`#11021` / `#11026`): once Shielded-Only is active, every
   * remaining historical public UTXO is **permanently burned / unspendable** (zero sweep
   * into the shielded pool). Before activation this is `0`.
   */
  burnedPublicSupplyLem(): bigint {
    return this.isShieldedOnlyActive() ? this.publicUtxoSupplyLem() : 0n;
  }

  /** Active (spendable) public supply: `0` once Shielded-Only is active. */
  activePublicSupplyLem(): bigint {
    return this.isShieldedOnlyActive() ? 0n : this.publicUtxoSupplyLem();
  }

  maspAssetCount(): number {
    return Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM masp_assets`)?.c ?? 0);
  }

  maspAssetRow(assetIdHex: string): {
    asset_id_hex: string;
    asset_tag_hex: string;
    name: string;
    symbol: string;
    decimals: number;
    max_supply_u64: number;
    initial_supply_u64: number;
    total_supply_u64: number;
    minted_total_u64: number;
    burned_total_u64: number;
    icon_sha256: string | null;
    icon_mime: string;
    mint_authority_pk: string | null;
    metadata_mutable: number;
    creator_ot_pk: string;
    creation_salt: string;
    metadata_hash: string;
    created_height: number;
    create_digest: string;
    txid: string;
  } | null {
    const r = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT asset_id_hex, asset_tag_hex, name, symbol, decimals, max_supply_u64, initial_supply_u64,
              total_supply_u64, minted_total_u64, burned_total_u64, icon_sha256, icon_mime, mint_authority_pk,
              metadata_mutable, creator_ot_pk, creation_salt, metadata_hash, created_height, create_digest, txid
         FROM masp_assets WHERE asset_id_hex = ?1`,
      assetIdHex.toLowerCase(),
    );
    if (!r) return null;
    return {
      asset_id_hex: String(r.asset_id_hex),
      asset_tag_hex: String(r.asset_tag_hex),
      name: String(r.name),
      symbol: String(r.symbol),
      decimals: Number(r.decimals),
      max_supply_u64: Number(r.max_supply_u64),
      initial_supply_u64: Number(r.initial_supply_u64),
      total_supply_u64: Number(r.total_supply_u64),
      minted_total_u64: Number(r.minted_total_u64),
      burned_total_u64: Number(r.burned_total_u64),
      icon_sha256: r.icon_sha256 === null || r.icon_sha256 === undefined ? null : String(r.icon_sha256),
      icon_mime: String(r.icon_mime),
      mint_authority_pk: r.mint_authority_pk === null || r.mint_authority_pk === undefined ? null : String(r.mint_authority_pk),
      metadata_mutable: Number(r.metadata_mutable),
      creator_ot_pk: String(r.creator_ot_pk),
      creation_salt: String(r.creation_salt),
      metadata_hash: String(r.metadata_hash),
      created_height: Number(r.created_height),
      create_digest: String(r.create_digest),
      txid: String(r.txid),
    };
  }

  maspPoolRow(assetIdHex: string): {
    asset_id_hex: string;
    asset_tag_hex: string;
    kind: string;
    shielded_supply: number;
    max_supply: number;
    total_shielded_in: number;
    total_unshielded_out: number;
    updated_height: number;
  } | null {
    const r = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT asset_id_hex, asset_tag_hex, kind, shielded_supply, max_supply, total_shielded_in, total_unshielded_out, updated_height
         FROM masp_value_pools WHERE asset_id_hex = ?1`,
      assetIdHex.toLowerCase(),
    );
    if (!r) return null;
    return {
      asset_id_hex: String(r.asset_id_hex),
      asset_tag_hex: String(r.asset_tag_hex),
      kind: String(r.kind),
      shielded_supply: Number(r.shielded_supply),
      max_supply: Number(r.max_supply),
      total_shielded_in: Number(r.total_shielded_in),
      total_unshielded_out: Number(r.total_unshielded_out),
      updated_height: Number(r.updated_height),
    };
  }

  /**
   * Phase 14C — public asset registry view (`GET /v1/masp/assets`): ONLY the public
   * anti-inflation turnstile metadata of registered MASP v3 assets. Never returns the
   * creator key (`creator_ot_pk`), the mint authority pubkey (`mint_authority_pk`),
   * creation salt, metadata hash, icon, txid inputs or any note/amount detail.
   * `pending_count` is the aggregate number of verified MASP v3 items waiting in the
   * mempool (count only — no asset id, txid or owner).
   */
  listMaspAssets() {
    const now = this.nowSec();
    const rows = queryAll<{
      asset_id_hex: string;
      name: string;
      symbol: string;
      decimals: number;
      max_supply_u64: number;
      total_supply_u64: number;
      mint_authority_pk: string | null;
      created_height: number;
      txid: string;
    }>(
      this.sql,
      `SELECT asset_id_hex, name, symbol, decimals, max_supply_u64, total_supply_u64,
              mint_authority_pk, created_height, txid
         FROM masp_assets ORDER BY created_height ASC, asset_id_hex ASC LIMIT ?1`,
      MAX_MASP_ASSETS,
    );
    const pendingCount = Number(
      queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM masp_pending WHERE verified = 1`)?.c ?? 0,
    );
    return {
      ok: true as const,
      assets: rows.map((r) => ({
        asset_id: String(r.asset_id_hex).toLowerCase(),
        symbol: String(r.symbol),
        name: String(r.name),
        decimals: Number(r.decimals),
        total_supply: String(r.total_supply_u64),
        max_supply: String(r.max_supply_u64),
        mint_enabled: r.mint_authority_pk !== null && r.mint_authority_pk !== undefined,
        created_height: Number(r.created_height),
        txid: String(r.txid).toLowerCase(),
      })),
      count: rows.length,
      pending_count: pendingCount,
      ts: now,
    };
  }

  /**
   * Purge expired MASP v3 pending reservations (TTL 259,200 s = 72 h).
   *
   * Phase 17B (@jack #843 P1) — `masp_pending_cm` reservations AND the pending rows
   * themselves now expire on the same 259,200 s (72 h) TTL: a `verified = 1` item that was never
   * mined used to stay in `masp_pending` forever after its commitment reservation was
   * deleted (unbounded row growth, permanently inflated `masp_pending_count` and the
   * 256-row mempool cap). Expiring a row atomically releases its `masp_pending_cm` +
   * `pending_shielded_nullifiers` reservations; `pending_shielded_nullifiers` rows whose
   * own `expires_at` elapsed are dropped too (pure-v3 nodes never call the legacy
   * shielded purge).
   */
  private purgeExpiredMaspPending(now: number): void {
    this.sql.exec(`DELETE FROM masp_pending_cm WHERE expires_at <= ?1`, now);
    const cutoff = now - 259200;
    const stale = queryAll<{ txid_hex: string }>(
      this.sql,
      `SELECT txid_hex FROM masp_pending WHERE received_at < ?1`,
      cutoff,
    );
    for (const r of stale) {
      const hex = String(r.txid_hex).toLowerCase();
      this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, r.txid_hex);
      this.sql.exec(`DELETE FROM masp_pending_cm WHERE ref = ?1`, `masp:${hex}`);
      if (isHexOfLength(hex, 32)) {
        this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE txid = ?1`, toBlob(fromHex(hex)));
      }
    }
    // Any remaining expired nullifier reservation (legacy LECS1/LECS2 or MASP) is dead.
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE expires_at <= ?1`, now);
  }

  /**
   * Validate one MASP v3 item against chain state (cheap pre-gate checks: anchors,
   * nullifiers, commitments, deadline, asset registry, voucher nonce, asset cap).
   */
  private parseMaspItem(bytes: Uint8Array, opts: { atHeight: number; now: number }): ParsedMaspItem {
    const meta = this.readMeta();
    if (hasLecs3Magic(bytes)) {
      const lecs3 = parseLecs3(bytes);
      const c = classifyLecs3(lecs3);
      if (c.kind === 'fee_burn_shape') {
        throw new LecError(
          'E-1103',
          'FEE_BURN_REQUIRES_CREATE: a 5 LEC FEE_BURN is only valid inside an atomic LECMA1 CREATE_ASSET',
        );
      }
      for (const a of lecs3.actions) {
        const anchorHex = toHex(a.anchor);
        if (!isValidAnchor(this.sql, anchorHex)) {
          throw new LecError(
            'E-1105',
            `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}… is not a canonical BNCT root in valid_anchors history`,
            { httpStatus: 422 },
          );
        }
      }
      if (lecs3.deadlineHeight !== 0n && BigInt(opts.atHeight) > lecs3.deadlineHeight) {
        throw new LecError(
          'E-1103',
          `DEADLINE_EXPIRED: LECS3 deadline_height ${lecs3.deadlineHeight.toString()} < height ${opts.atHeight}`,
          { httpStatus: 400 },
        );
      }
      if (c.kind === 'burn') {
        if (lecs3.assetIdFr === 0n) {
          const lecPool = this.maspLecPoolLem();
          if (lecs3.poolOut > lecPool) {
            throw new LecError(
              'E-1125',
              `TURNSTILE_UNDERFLOW: LEC burn ${lecs3.poolOut.toString()} exceeds LEC pool ${lecPool.toString()}`,
              { httpStatus: 409 },
            );
          }
        } else {
          const assetIdHex = toHex(lecs3.assetId);
          const asset = this.maspAssetRow(assetIdHex);
          if (!asset) {
            throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex.slice(0, 16)}… is not a registered MASP asset`);
          }
          const pool = this.maspPoolRow(assetIdHex);
          const supply = pool ? BigInt(pool.shielded_supply) : 0n;
          if (lecs3.poolOut > supply) {
            throw new LecError(
              'E-1125',
              `TURNSTILE_UNDERFLOW: burn ${lecs3.poolOut.toString()} exceeds token pool supply ${supply.toString()}`,
              { httpStatus: 409 },
            );
          }
        }
      }
      const txidBytes = computeLecs3Txid(bytes);
      const txidHex = toHex(txidBytes);
      this.assertMaspSpendFresh(lecs3.spendNullifiers, lecs3.outputCms, txidHex, opts.now);
      return { kind: 'lecs3', txidHex, txidBytes, lecs3, actionKind: c.kind };
    }
    if (hasLecm3Magic(bytes)) {
      const lecm3 = parseLecm3(bytes);
      checkLecm3FaucetPolicy(lecm3, fromHex(meta.genesis_hash));
      if (isLecm3Expired(lecm3, opts.atHeight)) {
        throw new LecError(
          'E-1103',
          `DEADLINE_EXPIRED: LECM3 expiry_height ${lecm3.expiryHeight.toString()} < height ${opts.atHeight}`,
          { httpStatus: 400 },
        );
      }
      const nonceKey = lecm3.nonce.toString();
      if (queryOne<{ nonce: string }>(this.sql, `SELECT nonce FROM masp_voucher_nonces WHERE nonce = ?1`, nonceKey)) {
        throw new LecError('E-1104', `DUPLICATE_MINT: faucet voucher nonce ${nonceKey} was already used`, { httpStatus: 409 });
      }
      const txidBytes = computeLecm3Txid(bytes);
      const txidHex = toHex(txidBytes);
      this.assertMaspSpendFresh([], [...lecm3.cmOut], txidHex, opts.now);
      return { kind: 'lecm3', txidHex, txidBytes, lecm3 };
    }
    if (hasLecma1Magic(bytes)) {
      const lecma1 = parseLecma1(bytes);
      if (toHex(lecma1.genesisHash) !== meta.genesis_hash.toLowerCase()) {
        throw new LecError('E-1103', 'GENESIS_MISMATCH: LECMA1 genesis_hash does not match this chain');
      }
      if (toHex(lecma1.chainIdHash) !== toHex(chainIdHashOf(meta.chain_id))) {
        throw new LecError('E-1103', 'CHAIN_ID_MISMATCH: LECMA1 chain_id_hash does not match this chain');
      }
      if (lecma1.networkId !== 0x54) {
        throw new LecError('E-1103', `LECMA1_WIRE: network_id ${lecma1.networkId} != 0x54`);
      }
      if (lecma1.expiryHeight !== 0n && BigInt(opts.atHeight) > lecma1.expiryHeight) {
        throw new LecError(
          'E-1103',
          `DEADLINE_EXPIRED: LECMA1 expiry_height ${lecma1.expiryHeight.toString()} < height ${opts.atHeight}`,
          { httpStatus: 400 },
        );
      }
      const txidBytes = lecma1.txid;
      const txidHex = toHex(txidBytes);
      if (lecma1.op === LECMA1_OP_MINT) {
        // Phase 14F — embedded MintNoteCircuit verification is wired (gate-v3 ABI 2
        // `verify_mint_note`); cheap consensus policy runs here BEFORE the edge gate.
        const body = lecma1.body as ParsedLecma1Mint;
        const assetIdHex = toHex(body.assetId);
        const asset = this.maspAssetRow(assetIdHex);
        if (!asset) {
          throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex.slice(0, 16)}… is not a registered MASP asset`);
        }
        if (asset.mint_authority_pk === null) {
          throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority has been renounced', { httpStatus: 403 });
        }
        if (body.amount <= 0n) {
          throw new LecError('E-1103', 'AMOUNT_INVALID: MINT amount must be > 0');
        }
        if (body.amount > ASSET_MAX_SUPPLY_BASE) {
          throw new LecError(
            'E-1103',
            `SUPPLY_INVALID: MINT amount exceeds ASSET_MAX_SUPPLY_BASE (${ASSET_MAX_SUPPLY_BASE.toString()})`,
          );
        }
        const mint = parseMintNoteBundle(body.mintBundle);
        checkLecma1MintPolicy(mint, {
          genesisHash: fromHex(meta.genesis_hash),
          chainIdHash: lecma1.chainIdHash,
          networkId: lecma1.networkId,
          expiryHeight: lecma1.expiryHeight,
          assetId: body.assetId,
          amount: body.amount,
        });
        const supply = BigInt(asset.total_supply_u64);
        const maxSupply = BigInt(asset.max_supply_u64);
        if (supply + body.amount > maxSupply) {
          throw new LecError(
            'E-1103',
            `MAX_SUPPLY_EXCEEDED: total_supply ${supply.toString()} + amount ${body.amount.toString()} > max_supply ${maxSupply.toString()}`,
          );
        }
        if (supply + body.amount > ASSET_MAX_SUPPLY_BASE) {
          throw new LecError('E-1103', 'MAX_SUPPLY_EXCEEDED: total supply would exceed ASSET_MAX_SUPPLY_BASE');
        }
        this.assertMaspSpendFresh([], [...mint.cmOut], txidHex, opts.now);
        return { kind: 'lecma1', txidHex, txidBytes, lecma1, mint };
      }
      if (lecma1.op === LECMA1_OP_CREATE_ASSET) {
        const body = lecma1.body as ParsedLecma1Create;
        const val = validateLecma1Create(lecma1);
        let mint: ParsedMintNote | undefined;
        if (body.hasMint) {
          if (!body.mintBundle) {
            throw new LecError('E-1103', 'MASP_V3_WIRE: has_mint = 1 requires a 264 B mint bundle');
          }
          mint = parseMintNoteBundle(body.mintBundle);
          checkLecma1CreateMintPolicy(mint, {
            genesisHash: fromHex(meta.genesis_hash),
            createDigest: val.createDigest,
            assetId: val.assetId,
            initialSupply: body.initialSupply,
          });
        }
        if (this.maspAssetCount() >= MAX_MASP_ASSETS) {
          throw new LecError('E-1120', `ASSET_CAP_REACHED: MAX_MASP_ASSETS = ${MAX_MASP_ASSETS}`, { httpStatus: 429 });
        }
        if (this.maspAssetRow(val.assetIdHex) || this.maspPoolRow(val.assetIdHex)) {
          throw new LecError('E-1121', `ASSET_ID_INVALID: asset_id ${val.assetIdHex.slice(0, 16)}… already exists`);
        }
        if (
          queryOne<{ asset_id_hex: string }>(
            this.sql,
            `SELECT asset_id_hex FROM masp_assets WHERE symbol_lc = ?1`,
            val.symbol.toLowerCase(),
          )
        ) {
          throw new LecError('E-1103', `SYMBOL_TAKEN: symbol ${val.symbol} is already registered`);
        }
        if (body.iconMime !== 0) {
          const ic = queryOne<{ sha256: unknown }>(
            this.sql,
            `SELECT sha256 FROM asset_icons WHERE sha256 = ?1`,
            toBlob(fromHex(val.iconSha256Hex)),
          );
          if (!ic) {
            throw new LecError(
              'E-1103',
              `ICON_NOT_UPLOADED: icon_sha256 ${val.iconSha256Hex.slice(0, 16)}… has not been uploaded via POST /v1/tokens/icon`,
            );
          }
        }
        const feeBundle = parseLecs3(body.feeBundle);
        checkLecs3FeeBurnPolicy(feeBundle, {
          createDigest: val.createDigest,
          createdAssetId: val.assetId,
          iconSha256: body.iconSha256,
        });
        for (const a of feeBundle.actions) {
          const anchorHex = toHex(a.anchor);
          if (!isValidAnchor(this.sql, anchorHex)) {
            throw new LecError(
              'E-1105',
              `BAD_ANCHOR: fee bundle anchor ${anchorHex.slice(0, 16)}… is not a canonical BNCT root in valid_anchors history`,
              { httpStatus: 422 },
            );
          }
        }
        if (feeBundle.deadlineHeight !== 0n && BigInt(opts.atHeight) > feeBundle.deadlineHeight) {
          throw new LecError(
            'E-1103',
            `DEADLINE_EXPIRED: fee bundle deadline_height ${feeBundle.deadlineHeight.toString()} < height ${opts.atHeight}`,
            { httpStatus: 400 },
          );
        }
        if (FEE_BURN_LEM > this.maspLecPoolLem()) {
          throw new LecError(
            'E-1125',
            `TURNSTILE_UNDERFLOW: 5 LEC fee burn exceeds LEC pool ${this.maspLecPoolLem().toString()}`,
            { httpStatus: 409 },
          );
        }
        this.assertMaspSpendFresh(
          feeBundle.spendNullifiers,
          mint ? [...feeBundle.outputCms, ...mint.cmOut] : feeBundle.outputCms,
          txidHex,
          opts.now,
        );
        return { kind: 'lecma1', txidHex, txidBytes, lecma1, feeBundle, create: val, ...(mint ? { mint } : {}) };
      }
      // RENOUNCE_MINT / TRANSFER_OWNER
      const assetIdHex = toHex((lecma1.body as { assetId: Uint8Array }).assetId);
      const asset = this.maspAssetRow(assetIdHex);
      if (!asset) {
        throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex.slice(0, 16)}… is not a registered MASP asset`);
      }
      if (asset.mint_authority_pk === null) {
        throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority has been renounced', { httpStatus: 403 });
      }
      return { kind: 'lecma1', txidHex, txidBytes, lecma1 };
    }
    throw new LecError('E-1103', 'MASP_V3_WIRE: unknown magic (expected LECS3, LECM3 or LECMA1)');
  }

  /** Nullifier + commitment freshness for a MASP v3 item (pre-gate, fail-closed). */
  private assertMaspSpendFresh(
    nullifiers: readonly Uint8Array[],
    cms: readonly Uint8Array[],
    txidHex: string,
    now: number,
  ): void {
    const seenNf = new Set<string>();
    for (const nf of nullifiers) {
      const hex = toHex(nf);
      if (seenNf.has(hex)) {
        throw new LecError('E-1104', 'NULLIFIER_SPENT: duplicate nullifier inside one MASP v3 item', { httpStatus: 409 });
      }
      seenNf.add(hex);
      if (queryOne<{ nf: unknown }>(this.sql, `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`, toBlob(nf))) {
        throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier already spent on chain', { httpStatus: 409 });
      }
      const reserved = queryOne<{ txid: unknown; expires_at: number }>(
        this.sql,
        `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
        toBlob(nf),
      );
      if (reserved && Number(reserved.expires_at) > now && toHex(toBytes(reserved.txid)) !== txidHex) {
        throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier reserved by a pending transaction', {
          httpStatus: 409,
        });
      }
    }
    const seenCm = new Set<string>();
    for (const cm of cms) {
      const hex = toHex(cm);
      if (seenCm.has(hex)) {
        throw new LecError('E-1104', 'DUPLICATE_CM: commitment repeats inside one MASP v3 item', { httpStatus: 409 });
      }
      seenCm.add(hex);
      if (nctLeafExists(this.sql, cm)) {
        throw new LecError('E-1104', `DUPLICATE_CM: commitment ${hex.slice(0, 16)}… is already an NCT leaf`, { httpStatus: 409 });
      }
      const reserved = queryOne<{ ref: string; expires_at: number }>(
        this.sql,
        `SELECT ref, expires_at FROM masp_pending_cm WHERE cm = ?1`,
        toBlob(cm),
      );
      if (reserved && Number(reserved.expires_at) > now && String(reserved.ref) !== `masp:${txidHex}`) {
        throw new LecError('E-1104', `DUPLICATE_CM: commitment ${hex.slice(0, 16)}… is reserved by pending MASP flow`, {
          httpStatus: 409,
        });
      }
    }
  }

  /** Cheap txid of any MASP v3 item from its magic (structural parse for LECMA1). */
  private maspTxidHexOf(bytes: Uint8Array): string | null {
    if (hasLecs3Magic(bytes)) return toHex(computeLecs3Txid(bytes));
    if (hasLecm3Magic(bytes)) return toHex(computeLecm3Txid(bytes));
    if (hasLecma1Magic(bytes)) {
      try {
        return toHex(parseLecma1(bytes).txid);
      } catch {
        return null;
      }
    }
    return null;
  }

  /**
   * Phase 14C — edge pre-check RPC for a MASP v3 item (`POST /internal/masp/precheck`):
   * cheap state-only validation BEFORE any Groth16 gate work. Returns the signer pubkey
   * the edge must verify the `LECMA1` Ed25519 signature against (`creator_ot_pk` for
   * CREATE_ASSET, current `mint_authority_pk` for RENOUNCE/TRANSFER). Already-mined or
   * pending items short-circuit as `duplicate: true` (idempotent-quiet resubmission).
   */
  precheckMaspItem(bytes: Uint8Array): {
    ok: true;
    tip_height: number;
    txid: string;
    kind: 'lecs3' | 'lecm3' | 'lecma1' | 'unknown';
    action_kind: string;
    signer_pk_hex: string | null;
    duplicate?: true;
  } {
    const meta = this.readMeta();
    const now = this.nowSec();
    const nextHeight = meta.tip_height + 1;
    if (!this.isMaspV3ActiveAt(nextHeight)) {
      throw new LecError(
        'E-1124',
        `V3_NOT_ACTIVE: MASP v3 items activate at SHIELDED_ONLY_HEIGHT ${meta.shielded_only_height} (next height ${nextHeight})`,
      );
    }
    const txidFast = this.maspTxidHexOf(bytes);
    if (txidFast !== null) {
      const dupMined = queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, txidFast) !== null;
      const dupPending = queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1`, txidFast) !== null;
      if (dupMined || dupPending) {
        const kind = hasLecs3Magic(bytes) ? 'lecs3' : hasLecm3Magic(bytes) ? 'lecm3' : hasLecma1Magic(bytes) ? 'lecma1' : 'unknown';
        return {
          ok: true,
          tip_height: meta.tip_height,
          txid: txidFast,
          kind,
          action_kind: 'duplicate',
          signer_pk_hex: null,
          duplicate: true,
        };
      }
    }
    const item = this.parseMaspItem(bytes, { atHeight: nextHeight, now });
    let signerPkHex: string | null = null;
    let actionKind: string = item.kind;
    if (item.kind === 'lecs3') actionKind = item.actionKind;
    if (item.kind === 'lecma1') {
      actionKind = item.lecma1.opName;
      if (item.lecma1.op === LECMA1_OP_CREATE_ASSET) {
        signerPkHex = toHex((item.lecma1.body as ParsedLecma1Create).creatorOtPk);
      } else {
        const assetIdHex = toHex((item.lecma1.body as { assetId: Uint8Array }).assetId);
        signerPkHex = this.maspAssetRow(assetIdHex)?.mint_authority_pk ?? null;
      }
    }
    return {
      ok: true,
      tip_height: meta.tip_height,
      txid: item.txidHex,
      kind: item.kind,
      action_kind: actionKind,
      signer_pk_hex: signerPkHex,
    };
  }

  /**
   * Phase 24C — signer pubkey stored with a `masp_pending` row (null for non-LECMA1):
   * `creator_ot_pk` for CREATE_ASSET, the current `mint_authority_pk` for the ops that
   * require mint authority (MINT / RENOUNCE_MINT / TRANSFER_OWNER).
   */
  private maspPendingSignerHex(item: ParsedMaspItem): string | null {
    if (item.kind !== 'lecma1') return null;
    if (item.lecma1.op === LECMA1_OP_CREATE_ASSET) {
      return toHex((item.lecma1.body as ParsedLecma1Create).creatorOtPk);
    }
    const assetIdHex = toHex((item.lecma1.body as { assetId: Uint8Array }).assetId);
    return this.maspAssetRow(assetIdHex)?.mint_authority_pk ?? null;
  }

  /**
   * Phase 14C — enqueue one proof-verified MASP v3 item (`POST /internal/submit-masp`).
   * Mirrors `submitShieldedV2Bundle`: cheap policy + pending reservations (`masp_pending`,
   * `masp_pending_cm`, `pending_shielded_nullifiers`), idempotent on duplicate txid.
   */
  submitMaspItem(
    bytes: Uint8Array,
    opts: { nowSec?: number; verified?: boolean; sigVerified?: boolean } = {},
  ): {
    ok: true;
    txid: string;
    state: 'accepted';
    kind: 'lecs3' | 'lecm3' | 'lecma1';
    masp: true;
    duplicate?: true;
    tx_kind: string;
  } {
    if (opts.verified !== true) {
      throw new LecError('E-1103', 'PROOF_NOT_VERIFIED: MASP v3 item requires edge gate-v3 verification');
    }
    const now = opts.nowSec ?? this.nowSec();
    return this.ctx.storage.transactionSync(() => {
      this.purgeExpiredMaspPending(now);
      const meta = this.readMeta();
      const nextHeight = meta.tip_height + 1;
      if (!this.isMaspV3ActiveAt(nextHeight)) {
        throw new LecError(
          'E-1124',
          `V3_NOT_ACTIVE: MASP v3 items activate at SHIELDED_ONLY_HEIGHT ${meta.shielded_only_height} (next height ${nextHeight})`,
        );
      }
      // Idempotent-quiet resubmission: an already-mined or already-pending txid wins
      // before any policy check (nullifiers may be spent / asset rows created).
      const txidFast = this.maspTxidHexOf(bytes);
      if (txidFast !== null) {
        const dupMined = queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, txidFast);
        const dupPending = queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1`, txidFast);
        if (dupMined || dupPending) {
          const kind = hasLecs3Magic(bytes) ? 'lecs3' : hasLecm3Magic(bytes) ? 'lecm3' : 'lecma1';
          return { ok: true as const, txid: txidFast, state: 'accepted' as const, kind, masp: true as const, duplicate: true as const, tx_kind: 'duplicate' };
        }
      }
      const item = this.parseMaspItem(bytes, { atHeight: nextHeight, now });
      let txKind: string = item.kind;
      if (item.kind === 'lecs3') txKind = item.actionKind;
      if (item.kind === 'lecma1') txKind = item.lecma1.opName;
      const needsSig =
        item.kind === 'lecma1' &&
        (item.lecma1.op === LECMA1_OP_CREATE_ASSET ||
          item.lecma1.op === LECMA1_OP_MINT ||
          item.lecma1.op === LECMA1_OP_RENOUNCE_MINT ||
          item.lecma1.op === LECMA1_OP_TRANSFER_OWNER);
      if (needsSig && opts.sigVerified !== true) {
        throw new LecError('E-1103', 'SIG_NOT_VERIFIED: LECMA1 requires edge Ed25519 verification');
      }
      const duplicate =
        queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, item.txidHex) !== null ||
        queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1`, item.txidHex) !== null;
      if (duplicate) {
        return { ok: true as const, txid: item.txidHex, state: 'accepted' as const, kind: item.kind, masp: true as const, duplicate: true as const, tx_kind: txKind };
      }
      const pendingCount = Number(
        queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM masp_pending WHERE verified = 1`)?.c ?? 0,
      );
      if (pendingCount >= 256) {
        throw new LecError('E-1107', 'NODE_PAUSED: MASP v3 mempool full (256 pending items)');
      }
      const signerPkHex = this.maspPendingSignerHex(item);
      this.sql.exec(
        `INSERT INTO masp_pending (txid_hex, kind, raw, received_at, verified, signer_pk_hex) VALUES (?1, ?2, ?3, ?4, 1, ?5)`,
        item.txidHex,
        item.kind,
        toBlob(bytes),
        now,
        signerPkHex,
      );
      const nullifiers: Uint8Array[] =
        item.kind === 'lecs3'
          ? item.lecs3.spendNullifiers
          : item.kind === 'lecma1' && item.feeBundle
            ? item.feeBundle.spendNullifiers
            : [];
      const cms: Uint8Array[] =
        item.kind === 'lecs3'
          ? item.lecs3.outputCms
          : item.kind === 'lecm3'
            ? [...item.lecm3.cmOut]
            : item.kind === 'lecma1'
              ? [
                  ...(item.feeBundle ? item.feeBundle.outputCms : []),
                  ...(item.mint ? [...item.mint.cmOut] : []),
                ]
              : [];
      for (const cm of cms) {
        this.sql.exec(
          `INSERT INTO masp_pending_cm (cm, ref, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(cm) DO UPDATE SET ref = excluded.ref, expires_at = excluded.expires_at`,
          toBlob(cm),
          `masp:${item.txidHex}`,
          now + 259200,
        );
      }
      for (const nf of nullifiers) {
        this.sql.exec(
          `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          toBlob(nf),
          toBlob(item.txidBytes),
          now + 259200,
        );
      }
      this.dataWrites += 1 + cms.length + nullifiers.length;
      return { ok: true as const, txid: item.txidHex, state: 'accepted' as const, kind: item.kind, masp: true as const, tx_kind: txKind };
    });
  }

  /**
   * Phase 14C — apply parsed MASP v3 items inside the block's single `transactionSync`:
   * nullifiers (`shielded_nullifiers`), LECM3 faucet voucher nonces + `masp_mints`, LECMA1
   * CREATE_ASSET (asset registry row, `masp_value_pools` row, 5 LEC fee burn, undo rows),
   * `LECS3 BURN` token accounting, `RENOUNCE_MINT`/`TRANSFER_OWNER`, `masp_txs` archive.
   * Leaf appends (NCT + `nct_leaves`) happen in `admitBlock` in canonical wire order.
   */
  private applyMaspItems(
    parsedMasp: readonly ParsedMaspItem[],
    ctx: {
      height: number;
      now: number;
      blockHashBytes: Uint8Array;
      nextNfIndex: { v: number };
      removedPendingCms: Set<string>;
    },
  ): { nfCount: number } {
    const LEC_HEX = '00'.repeat(32);
    let nfCount = 0;
    const insertNf = (nf: Uint8Array, txidHex: string): void => {
      this.sql.exec(
        `INSERT INTO shielded_nullifiers (nf, height, block_hash, leaf_index) VALUES (?1, ?2, ?3, ?4)`,
        toBlob(nf),
        ctx.height,
        toBlob(ctx.blockHashBytes),
        ctx.nextNfIndex.v++,
      );
      nfCount += 1;
      const holder = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM pending_shielded_nullifiers WHERE nf = ?1`,
        toBlob(nf),
      );
      if (holder) {
        const holderTxid = toBytes(holder.txid);
        if (toHex(holderTxid) !== txidHex) {
          this.evictPendingHolder(holderTxid);
        }
      }
      this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf = ?1`, toBlob(nf));
    };
    const poolFlow = (txidHex: string, assetIdHex: string, delta: bigint, kind: string): void => {
      this.sql.exec(
        `INSERT INTO masp_pool_flows (height, txid_hex, asset_id_hex, delta, kind) VALUES (?1, ?2, ?3, ?4, ?5)`,
        ctx.height,
        txidHex,
        assetIdHex,
        Number(delta),
        kind,
      );
    };
    const snapshotPoolUndo = (assetIdHex: string, createdInBlock: boolean): void => {
      const cur = this.maspPoolRow(assetIdHex);
      this.sql.exec(
        `INSERT INTO masp_pool_undo (height, asset_id_hex, created_in_block, prev_shielded_supply, prev_total_shielded_in, prev_total_unshielded_out, prev_updated_height)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(height, asset_id_hex) DO NOTHING`,
        ctx.height,
        assetIdHex,
        createdInBlock ? 1 : 0,
        cur ? cur.shielded_supply : null,
        cur ? cur.total_shielded_in : null,
        cur ? cur.total_unshielded_out : null,
        cur ? cur.updated_height : null,
      );
    };
    const dropPending = (txidHex: string, cms: readonly Uint8Array[]): void => {
      this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, txidHex);
      for (const cm of cms) {
        ctx.removedPendingCms.add(toHex(cm));
        this.sql.exec(`DELETE FROM masp_pending_cm WHERE cm = ?1 AND ref = ?2`, toBlob(cm), `masp:${txidHex}`);
      }
    };
    const blockTxidSet = new Set(parsedMasp.map((it) => it.txidHex));
    // Phase 24C (P1-1) — after an authority change (`TRANSFER_OWNER` / `RENOUNCE_MINT`),
    // every other queued LECMA1 item for the same asset was signed by the old authority
    // and can never be included. Evict them (row + reservations) up front so the pending
    // queue never blocks the chain until the 72 h TTL. Items in THIS block are kept and
    // are checked by the live-authority guard below (P2-1).
    const evictStaleMaspAssetQueue = (assetIdHex: string): void => {
      const target = assetIdHex.toLowerCase();
      const pendingRows = queryAll<{ txid_hex: string; raw: unknown }>(
        this.sql,
        `SELECT txid_hex, raw FROM masp_pending WHERE kind = 'lecma1'`,
      );
      for (const r of pendingRows) {
        const rowHex = String(r.txid_hex).toLowerCase();
        if (blockTxidSet.has(rowHex)) continue;
        let itemBytes: Uint8Array;
        try {
          itemBytes = toBytes(r.raw);
        } catch {
          continue;
        }
        if (!hasLecma1Magic(itemBytes)) continue;
        let lmPending: ParsedLecma1;
        try {
          lmPending = parseLecma1(itemBytes);
        } catch {
          continue;
        }
        if (lmPending.op === LECMA1_OP_CREATE_ASSET) continue;
        if (toHex((lmPending.body as { assetId: Uint8Array }).assetId) !== target) continue;
        this.evictMaspPendingRow(rowHex);
      }
    };

    for (const m of parsedMasp) {
      // Phase 24F (F-24E-05) — the verified LECMA1 signer of this mined item (null for
      // LECS3/LECM3). Persisted on `masp_txs` so a later reorg/requeue can re-queue the
      // item with the exact signer it was signed with (never a post-rollback guess).
      const maspTxSignerHex = m.kind === 'lecma1' ? (m.signerPkHex ?? null) : null;
      if (m.kind === 'lecs3') {
        const sb = m.lecs3;
        for (const nf of sb.spendNullifiers) insertNf(nf, m.txidHex);
        if (sb.poolOut > 0n) {
          const assetIdHex = toHex(sb.assetId);
          if (assetIdHex === LEC_HEX) {
            // Phase 17B — running in-block LEC pool check (a block can carry 2 MASP items;
            // each was only checked against the pre-block pool in `parseMaspItem`).
            const lecPoolNow = this.maspLecPoolLem();
            if (sb.poolOut > lecPoolNow) {
              throw new LecError('E-1125', `TURNSTILE_UNDERFLOW: LEC burn ${sb.poolOut.toString()} exceeds LEC pool ${lecPoolNow.toString()}`, { httpStatus: 409 });
            }
            this.sql.exec(
              `INSERT INTO masp_burns (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, create_txid_hex, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 'burn', NULL, ?6)`,
              m.txidHex,
              ctx.height,
              toBlob(ctx.blockHashBytes),
              LEC_HEX,
              Number(sb.poolOut),
              ctx.now,
            );
            poolFlow(m.txidHex, LEC_HEX, -sb.poolOut, 'burn');
          } else {
            snapshotPoolUndo(assetIdHex, false);
            const pool = this.maspPoolRow(assetIdHex);
            const supply = pool ? BigInt(pool.shielded_supply) : 0n;
            if (sb.poolOut > supply) {
              throw new LecError('E-1125', `TURNSTILE_UNDERFLOW: burn ${sb.poolOut.toString()} exceeds token pool supply ${supply.toString()}`, { httpStatus: 409 });
            }
            this.sql.exec(
              `UPDATE masp_value_pools SET shielded_supply = shielded_supply - ?1, total_unshielded_out = total_unshielded_out + ?1, updated_height = ?2
               WHERE asset_id_hex = ?3`,
              Number(sb.poolOut),
              ctx.height,
              assetIdHex,
            );
            this.sql.exec(
              `UPDATE masp_assets SET total_supply_u64 = total_supply_u64 - ?1, burned_total_u64 = burned_total_u64 + ?1 WHERE asset_id_hex = ?2`,
              Number(sb.poolOut),
              assetIdHex,
            );
            this.sql.exec(
              `INSERT INTO masp_burns (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, create_txid_hex, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 'burn', NULL, ?6)`,
              m.txidHex,
              ctx.height,
              toBlob(ctx.blockHashBytes),
              assetIdHex,
              Number(sb.poolOut),
              ctx.now,
            );
            poolFlow(m.txidHex, assetIdHex, -sb.poolOut, 'burn');
          }
        }
        this.sql.exec(
          `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at, signer_pk_hex) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
          m.txidHex,
          m.actionKind,
          ctx.height,
          toBlob(sb.raw),
          ctx.now,
          maspTxSignerHex,
        );
        dropPending(m.txidHex, sb.outputCms);
      } else if (m.kind === 'lecm3') {
        const lm = m.lecm3;
        const nonceKey = lm.nonce.toString();
        this.sql.exec(
          `INSERT INTO masp_voucher_nonces (nonce, txid_hex, height) VALUES (?1, ?2, ?3)`,
          nonceKey,
          m.txidHex,
          ctx.height,
        );
        this.sql.exec(
          `INSERT INTO masp_mints (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, nonce, received_at)
           VALUES (?1, ?2, ?3, ?4, ?5, 'faucet', ?6, ?7)`,
          m.txidHex,
          ctx.height,
          toBlob(ctx.blockHashBytes),
          LEC_HEX,
          Number(lm.poolIn),
          nonceKey,
          ctx.now,
        );
        poolFlow(m.txidHex, LEC_HEX, lm.poolIn, 'faucet_mint');
        this.sql.exec(
          `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at, signer_pk_hex) VALUES (?1, 'faucet_mint', ?2, ?3, ?4, ?5)`,
          m.txidHex,
          ctx.height,
          toBlob(lm.raw),
          ctx.now,
          maspTxSignerHex,
        );
        dropPending(m.txidHex, lm.cmOut);
      } else {
        const lm = m.lecma1;
        if (lm.op === LECMA1_OP_CREATE_ASSET) {
          const body = lm.body as ParsedLecma1Create;
          const val = m.create!;
          const fb = m.feeBundle!;
          const mint = m.mint;
          const initialSupply = body.hasMint ? Number(body.initialSupply) : 0;
          // Phase 17B — same-block duplicate CREATE guard (clean 4xx instead of a raw
          // SQLite UNIQUE error that would surface as 500 while still rolling back).
          if (this.maspAssetRow(val.assetIdHex)) {
            throw new LecError('E-1121', `ASSET_ID_INVALID: asset_id ${val.assetIdHex.slice(0, 16)}… already exists`);
          }
          if (
            queryOne<{ asset_id_hex: string }>(
              this.sql,
              `SELECT asset_id_hex FROM masp_assets WHERE symbol_lc = ?1`,
              val.symbol.toLowerCase(),
            )
          ) {
            throw new LecError('E-1103', `SYMBOL_TAKEN: symbol ${val.symbol} is already registered`);
          }
          // Phase 17B — running in-block LEC pool check for the 5 LEC fee burn.
          if (FEE_BURN_LEM > this.maspLecPoolLem()) {
            throw new LecError('E-1125', `TURNSTILE_UNDERFLOW: 5 LEC fee burn exceeds LEC pool ${this.maspLecPoolLem().toString()}`, { httpStatus: 409 });
          }
          for (const nf of fb.spendNullifiers) insertNf(nf, m.txidHex);
          // 1) 5 LEC fee burn (native LEC, atomic with the create).
          this.sql.exec(
            `INSERT INTO masp_burns (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, create_txid_hex, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'fee', ?1, ?6)`,
            m.txidHex,
            ctx.height,
            toBlob(ctx.blockHashBytes),
            LEC_HEX,
            Number(FEE_BURN_LEM),
            ctx.now,
          );
          poolFlow(m.txidHex, LEC_HEX, -FEE_BURN_LEM, 'create_fee');
          // 2) asset registry + value pool rows (initial_supply lands straight in the pool
          //    only through a verified embedded MintNoteCircuit bundle).
          this.sql.exec(
            `INSERT INTO masp_assets (asset_id_hex, asset_tag_hex, name, symbol, symbol_lc, decimals, max_supply_u64,
               initial_supply_u64, total_supply_u64, minted_total_u64, burned_total_u64, description, icon_mime, icon_sha256,
               mint_authority_pk, metadata_mutable, creator_ot_pk, creation_salt, metadata_hash, created_height, create_digest, txid, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)`,
            val.assetIdHex,
            val.assetTagHex,
            val.name,
            val.symbol,
            val.symbol.toLowerCase(),
            body.decimals,
            Number(body.maxSupply),
            initialSupply,
            initialSupply,
            initialSupply,
            val.description,
            body.iconMime === 1 ? 'image/png' : body.iconMime === 2 ? 'image/webp' : '',
            body.iconMime === 0 ? null : val.iconSha256Hex,
            toHex(body.creatorOtPk),
            body.flags & 1,
            toHex(body.creatorOtPk),
            toHex(body.creationSalt),
            val.metadataHashHex,
            ctx.height,
            toHex(val.createDigest),
            m.txidHex,
            ctx.now,
          );
          this.sql.exec(
            `INSERT INTO masp_value_pools (asset_id_hex, asset_tag_hex, kind, shielded_supply, max_supply, total_shielded_in, total_unshielded_out, updated_height)
             VALUES (?1, ?2, 'token', ?3, ?4, ?5, 0, ?6)`,
            val.assetIdHex,
            val.assetTagHex,
            initialSupply,
            Number(body.maxSupply),
            initialSupply,
            ctx.height,
          );
          snapshotPoolUndo(val.assetIdHex, true);
          if (mint) {
            this.sql.exec(
              `INSERT INTO masp_mints (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, nonce, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 'create', NULL, ?6)`,
              m.txidHex,
              ctx.height,
              toBlob(ctx.blockHashBytes),
              val.assetIdHex,
              initialSupply,
              ctx.now,
            );
            poolFlow(m.txidHex, val.assetIdHex, body.initialSupply, 'create_mint');
          }
          this.sql.exec(
            `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at, signer_pk_hex) VALUES (?1, 'create', ?2, ?3, ?4, ?5)`,
            m.txidHex,
            ctx.height,
            toBlob(lm.raw),
            ctx.now,
            maspTxSignerHex,
          );
          dropPending(m.txidHex, [...fb.outputCms, ...(mint ? mint.cmOut : [])]);
        } else if (lm.op === LECMA1_OP_MINT) {
          const body = lm.body as ParsedLecma1Mint;
          const mint = m.mint!;
          const assetIdHex = toHex(body.assetId);
          const pool = this.maspPoolRow(assetIdHex);
          if (!pool) {
            throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: value pool for ${assetIdHex.slice(0, 16)}… is missing`);
          }
          // Phase 17B — re-check `max_supply` / `ASSET_MAX_SUPPLY_BASE` against the LIVE
          // in-block row: two `LECMA1 MINT` items in one block each passed `parseMaspItem`
          // against the pre-block supply, so together they could exceed the hard cap
          // (and push `total_supply_u64` above 2^53 exactlyness).
          const assetNow = this.maspAssetRow(assetIdHex);
          if (!assetNow) {
            throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex.slice(0, 16)}… is not registered`);
          }
          if (assetNow.mint_authority_pk === null) {
            throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority has been renounced', { httpStatus: 403 });
          }
          // Phase 24C (P1-1/P2-1) — exact equality against the LIVE authority: the
          // verified LECMA1 signer must be the authority at apply time (so a same-block
          // `[TRANSFER_OWNER(old→new), MINT(old)]` is rejected).
          const mintSignerHex = m.signerPkHex?.toLowerCase() ?? null;
          if (mintSignerHex === null || mintSignerHex !== assetNow.mint_authority_pk.toLowerCase()) {
            throw new LecError(
              'E-1122',
              'MINT_NOT_AUTHORIZED: MINT signer does not match the current mint authority',
              { httpStatus: 403 },
            );
          }
          const supplyNow = BigInt(assetNow.total_supply_u64);
          const maxSupplyNow = BigInt(assetNow.max_supply_u64);
          if (supplyNow + body.amount > maxSupplyNow) {
            throw new LecError(
              'E-1103',
              `MAX_SUPPLY_EXCEEDED: total_supply ${supplyNow.toString()} + amount ${body.amount.toString()} > max_supply ${maxSupplyNow.toString()}`,
            );
          }
          if (supplyNow + body.amount > ASSET_MAX_SUPPLY_BASE) {
            throw new LecError('E-1103', 'MAX_SUPPLY_EXCEEDED: total supply would exceed ASSET_MAX_SUPPLY_BASE');
          }
          snapshotPoolUndo(assetIdHex, false);
          this.sql.exec(
            `UPDATE masp_value_pools SET shielded_supply = shielded_supply + ?1, total_shielded_in = total_shielded_in + ?1, updated_height = ?2
             WHERE asset_id_hex = ?3`,
            Number(body.amount),
            ctx.height,
            assetIdHex,
          );
          this.sql.exec(
            `UPDATE masp_assets SET total_supply_u64 = total_supply_u64 + ?1, minted_total_u64 = minted_total_u64 + ?1 WHERE asset_id_hex = ?2`,
            Number(body.amount),
            assetIdHex,
          );
          this.sql.exec(
            `INSERT INTO masp_mints (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, nonce, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'mint', NULL, ?6)`,
            m.txidHex,
            ctx.height,
            toBlob(ctx.blockHashBytes),
            assetIdHex,
            Number(body.amount),
            ctx.now,
          );
          poolFlow(m.txidHex, assetIdHex, body.amount, 'mint');
          this.sql.exec(
            `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at, signer_pk_hex) VALUES (?1, 'mint', ?2, ?3, ?4, ?5)`,
            m.txidHex,
            ctx.height,
            toBlob(lm.raw),
            ctx.now,
            maspTxSignerHex,
          );
          dropPending(m.txidHex, mint.cmOut);
        } else if (lm.op === LECMA1_OP_RENOUNCE_MINT) {
          const assetIdHex = toHex((lm.body as { assetId: Uint8Array }).assetId);
          const assetNow = this.maspAssetRow(assetIdHex);
          if (!assetNow) {
            throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex.slice(0, 16)}… is not registered`);
          }
          if (assetNow.mint_authority_pk === null) {
            throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority has been renounced', { httpStatus: 403 });
          }
          const renounceSignerHex = m.signerPkHex?.toLowerCase() ?? null;
          if (renounceSignerHex === null || renounceSignerHex !== assetNow.mint_authority_pk.toLowerCase()) {
            throw new LecError(
              'E-1122',
              'MINT_NOT_AUTHORIZED: RENOUNCE_MINT signer does not match the current mint authority',
              { httpStatus: 403 },
            );
          }
          this.sql.exec(`UPDATE masp_assets SET mint_authority_pk = NULL WHERE asset_id_hex = ?1`, assetIdHex);
          this.sql.exec(
            `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at, signer_pk_hex) VALUES (?1, 'renounce_mint', ?2, ?3, ?4, ?5)`,
            m.txidHex,
            ctx.height,
            toBlob(lm.raw),
            ctx.now,
            maspTxSignerHex,
          );
          dropPending(m.txidHex, []);
          evictStaleMaspAssetQueue(assetIdHex);
        } else if (lm.op === LECMA1_OP_TRANSFER_OWNER) {
          const b = lm.body as { assetId: Uint8Array; newOwnerPk: Uint8Array };
          const assetIdHex = toHex(b.assetId);
          // Phase 16C (D-4) — defense-in-depth: `parseLecma1` already rejects an all-zero
          // new owner; re-check here so a zero key can never reach `masp_assets`.
          if (b.newOwnerPk.length !== 32 || b.newOwnerPk.every((x) => x === 0)) {
            throw new LecError(
              'E-1103',
              'INVALID_OWNER_KEY: TRANSFER_OWNER new_owner_pk must not be all-zero — use RENOUNCE_MINT to burn mint authority permanently',
            );
          }
          const assetNow = this.maspAssetRow(assetIdHex);
          if (!assetNow) {
            throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex.slice(0, 16)}… is not registered`);
          }
          if (assetNow.mint_authority_pk === null) {
            throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority has been renounced', { httpStatus: 403 });
          }
          const transferSignerHex = m.signerPkHex?.toLowerCase() ?? null;
          if (transferSignerHex === null || transferSignerHex !== assetNow.mint_authority_pk.toLowerCase()) {
            throw new LecError(
              'E-1122',
              'MINT_NOT_AUTHORIZED: TRANSFER_OWNER signer does not match the current mint authority',
              { httpStatus: 403 },
            );
          }
          this.sql.exec(
            `UPDATE masp_assets SET mint_authority_pk = ?1 WHERE asset_id_hex = ?2`,
            toHex(b.newOwnerPk),
            assetIdHex,
          );
          this.sql.exec(
            `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at, signer_pk_hex) VALUES (?1, 'transfer_owner', ?2, ?3, ?4, ?5)`,
            m.txidHex,
            ctx.height,
            toBlob(lm.raw),
            ctx.now,
            maspTxSignerHex,
          );
          dropPending(m.txidHex, []);
          evictStaleMaspAssetQueue(assetIdHex);
        }
      }
    }
    return { nfCount };
  }

  /**
   * Phase 14C — reorg unwind of every MASP v3 table above `forkHeight` (descending restore
   * from `masp_pool_undo`, delete created assets, mint/burn/nonce/tx rows). Called inside
   * the `syncBranch` unwind transaction AFTER `rollbackShieldedState` (nullifiers/leaves).
   */
  rollbackMaspState(forkHeight: number): void {
    const undos = queryAll<{
      height: number;
      asset_id_hex: string;
      created_in_block: number;
      prev_shielded_supply: number | null;
      prev_total_shielded_in: number | null;
      prev_total_unshielded_out: number | null;
      prev_updated_height: number | null;
    }>(
      this.sql,
      `SELECT height, asset_id_hex, created_in_block, prev_shielded_supply, prev_total_shielded_in, prev_total_unshielded_out, prev_updated_height
         FROM masp_pool_undo WHERE height > ?1 ORDER BY height DESC, asset_id_hex ASC`,
      forkHeight,
    );
    for (const u of undos) {
      if (Number(u.created_in_block) === 1) {
        this.sql.exec(`DELETE FROM masp_value_pools WHERE asset_id_hex = ?1`, u.asset_id_hex);
        this.sql.exec(`DELETE FROM masp_assets WHERE asset_id_hex = ?1`, u.asset_id_hex);
      } else if (u.prev_shielded_supply !== null) {
        this.sql.exec(
          `UPDATE masp_value_pools SET shielded_supply = ?1, total_shielded_in = ?2, total_unshielded_out = ?3, updated_height = ?4 WHERE asset_id_hex = ?5`,
          Number(u.prev_shielded_supply),
          Number(u.prev_total_shielded_in ?? 0),
          Number(u.prev_total_unshielded_out ?? 0),
          Number(u.prev_updated_height ?? forkHeight),
          u.asset_id_hex,
        );
      }
    }
    // Anything created at > fork whose undo row is missing is still removed fail-closed.
    this.sql.exec(`DELETE FROM masp_assets WHERE created_height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_value_pools WHERE asset_id_hex NOT IN (SELECT asset_id_hex FROM masp_assets)`);
    this.sql.exec(`DELETE FROM masp_pool_undo WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_pool_flows WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_burns WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_mints WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_voucher_nonces WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_txs WHERE height > ?1`, forkHeight);
    // Recompute asset supply counters from the surviving mint/burn journal: `LECMA1 MINT`
    // bumps `masp_assets.total_supply_u64` / `minted_total_u64` and has no per-asset undo
    // row (the pool undo restores `masp_value_pools`). Runs after the orphan mints/burns
    // above are deleted, so a reorg restores `total_supply` byte-exactly.
    this.sql.exec(
      `UPDATE masp_assets SET
         minted_total_u64 = COALESCE((SELECT SUM(amount_lem) FROM masp_mints
           WHERE masp_mints.asset_id_hex = masp_assets.asset_id_hex AND kind IN ('create','mint')), 0),
         burned_total_u64 = COALESCE((SELECT SUM(amount_lem) FROM masp_burns
           WHERE masp_burns.asset_id_hex = masp_assets.asset_id_hex AND kind = 'burn'), 0),
         total_supply_u64 = COALESCE((SELECT SUM(amount_lem) FROM masp_mints
           WHERE masp_mints.asset_id_hex = masp_assets.asset_id_hex AND kind IN ('create','mint')), 0)
           - COALESCE((SELECT SUM(amount_lem) FROM masp_burns
           WHERE masp_burns.asset_id_hex = masp_assets.asset_id_hex AND kind = 'burn'), 0)`,
    );
  }

  /** Purge the legacy mempool the first time a block at/after `SHIELDED_ONLY_HEIGHT` is admitted. */
  private purgeLegacyMempoolForShieldedOnly(): void {
    this.sql.exec(`DELETE FROM pending_public_txs`);
    this.sql.exec(`DELETE FROM pending_public_inputs`);
    this.sql.exec(`DELETE FROM shielded_mints_pending`);
    this.sql.exec(`DELETE FROM shielded_pending`);
    this.sql.exec(`DELETE FROM pending_cm`);
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers`);
    this.sql.exec(`DELETE FROM pending_txs`);
    this.sql.exec(`DELETE FROM pending_nullifiers`);
  }

  /**
   * Phase 9 Wave 2A (D-15 / Jack #740) — `value_pools_root` V2 composite commitment:
   * `SHA-256("LEC_VALUE_POOLS_V2\0" || utxo_set_root[32] || u64le(transparent) ||
   *  u64le(shielded_pool) || u64le(total_shielded_in) || u64le(total_unshielded_out))`.
   * Only active from the first admitted shield tx onward; blocks 0..N stay V1.
   */
  valuePoolsRootV2Hex(
    utxoSetRootHex?: string,
    transparentSupply?: bigint,
    shieldedPool?: bigint,
    totalShieldedIn?: bigint,
    totalUnshieldedOut?: bigint,
  ): string {
    const utxoRoot = utxoSetRootHex ?? this.publicUtxoRootHex();
    const transparent = transparentSupply ?? this.publicUtxoSupplyLem();
    const pool = shieldedPool ?? this.shieldedPoolSupplyLem();
    const shieldIn = totalShieldedIn ?? this.shieldedInLem();
    const unshieldOut = totalUnshieldedOut ?? this.unshieldedOutLem();
    return computeValuePoolsRootV2(utxoRoot, transparent, pool, shieldIn, unshieldOut);
  }

  /** Phase 10 Wave 2A — Σ LEC-side AMM reserves (pools always store native LEC as asset_a). */
  ammLecReserveLem(): bigint {
    const row = queryOne<{ t: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(reserve_a), 0) AS t FROM amm_pools WHERE asset_a = ?1`,
      toBlob(fromHex(LEC_ASSET_ID_HEX)),
    );
    return BigInt(Number(row?.t ?? 0));
  }

  /** Phase 10 Wave 2A — Σ burned token creation fees (`asset_fees`) + Phase 9B v2 unshield exit fees + MASP v3 burns. */
  totalBurnedLem(): bigint {
    const row = queryOne<{ t: number | null }>(this.sql, `SELECT COALESCE(SUM(fee_lem), 0) AS t FROM asset_fees`);
    return BigInt(Number(row?.t ?? 0)) + this.unshieldFeesBurnedLem() + this.maspBurnLem();
  }

  /** Phase 10 Wave 2A (D-13) — V3 `value_pools_root` (active from the first token/AMM block). */
  valuePoolsRootV3Hex(
    utxoSetRootHex?: string,
    transparentSupply?: bigint,
    shieldedPool?: bigint,
    totalShieldedIn?: bigint,
    totalUnshieldedOut?: bigint,
    ammLecReserve?: bigint,
    totalBurned?: bigint,
  ): string {
    return computeValuePoolsRootV3(
      utxoSetRootHex ?? this.publicUtxoRootHex(),
      transparentSupply ?? this.publicUtxoSupplyLem(),
      shieldedPool ?? this.shieldedPoolSupplyLem(),
      totalShieldedIn ?? this.shieldedInLem(),
      totalUnshieldedOut ?? this.unshieldedOutLem(),
      ammLecReserve ?? this.ammLecReserveLem(),
      totalBurned ?? this.totalBurnedLem(),
    );
  }

  /**
   * Phase 9 Wave 2A — honest Turnstile view derived ONLY from real tracked tables
   * (never from the height-schedule projection):
   *   tracked issuance = faucet_minted_lem (all mint outputs ever created) + shielded mints
   *   conserved ⇔ public_utxo_supply + shielded_pool_supply == tracked issuance AND pool ≥ 0
   * `turnstile_root_v1` is a derived read-only digest (header `turnstile_root` stays zero).
   */
  turnstileView(): {
    public_utxo_supply_lem: bigint;
    faucet_minted_lem: bigint;
    shielded_faucet_minted_lem: bigint;
    total_shielded_in_lem: bigint;
    total_unshielded_out_lem: bigint;
    shielded_pool_balance_lem: bigint;
    amm_lec_reserve_lem: bigint;
    total_burned_lem: bigint;
    tracked_issuance_lem: bigint;
    public_plus_shielded_lem: bigint;
    turnstile_ok: boolean;
    turnstile_violation: boolean;
    turnstile_root_v1: string;
  } {
    const publicSupply = this.publicUtxoSupplyLem();
    const faucetMinted = this.faucetMintedLem();
    const shieldedFaucetMinted = this.shieldedFaucetMintedLem();
    const shieldIn = this.shieldedInLem();
    const unshieldOut = this.unshieldedOutLem();
    const maspMint = this.maspMintLem();
    const maspBurn = this.maspBurnLem();
    const pool = shieldedFaucetMinted + shieldIn - unshieldOut + maspMint - maspBurn;
    const ammLecReserve = this.ammLecReserveLem();
    const totalBurned = this.totalBurnedLem();
    const trackedIssuance = faucetMinted + shieldedFaucetMinted + maspMint;
    const publicPlusShielded = publicSupply + pool + ammLecReserve + totalBurned;
    const violation = pool < 0n;
    const ok = !violation && publicPlusShielded === trackedIssuance;
    const parts: Uint8Array[] = [utf8Encode(TURNSTILE_ROOT_V1_DOMAIN)];
    for (const v of [publicSupply, pool, shieldIn, unshieldOut, 0n]) {
      const b = new Uint8Array(8);
      let x = BigInt.asUintN(64, v);
      for (let i = 0; i < 8; i++) {
        b[i] = Number(x & 0xffn);
        x >>= 8n;
      }
      parts.push(b);
    }
    let len = 0;
    for (const p of parts) len += p.length;
    const buf = new Uint8Array(len);
    let off = 0;
    for (const p of parts) {
      buf.set(p, off);
      off += p.length;
    }
    return {
      public_utxo_supply_lem: publicSupply,
      faucet_minted_lem: faucetMinted,
      shielded_faucet_minted_lem: shieldedFaucetMinted,
      total_shielded_in_lem: shieldIn,
      total_unshielded_out_lem: unshieldOut,
      shielded_pool_balance_lem: pool,
      amm_lec_reserve_lem: ammLecReserve,
      total_burned_lem: totalBurned,
      tracked_issuance_lem: trackedIssuance,
      public_plus_shielded_lem: publicPlusShielded,
      turnstile_ok: ok,
      turnstile_violation: violation,
      turnstile_root_v1: toHex(sha256(buf)),
    };
  }

  shieldedMintCount(): number {
    return Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shielded_minted`)?.c ?? 0);
  }

  shieldedPendingMintCount(): number {
    return Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shielded_mints_pending`)?.c ?? 0);
  }


  private recordNoteRootSeen(root: string, height: number): void {
    this.sql.exec(
      `INSERT INTO note_roots_seen (note_root, height) VALUES (?1, ?2) ON CONFLICT(note_root) DO NOTHING`,
      root.toLowerCase(),
      height,
    );
  }

  /**
   * LECB1 bundle anchor check against canonical note-root history (Suçuk #679 / B-3).
   * While the chain's Poseidon note tree is empty (`note_tree_size === 0`) the
   * dev-fixture Groth16 gate is the only bundle source and the anchor carries no
   * note commitment; once any note exists the anchor must equal the current
   * canonical note_root or a root previously committed on the canonical chain.
   */
  private assertBundleAnchorCanonical(anchorHex: string, meta: ChainMeta): void {
    // While the Poseidon note tree has no real state (empty / unchanged empty root)
    // the dev-fixture Groth16 gate is the only bundle source and its anchor is a
    // fixture constant; the check activates as soon as the canonical note_root
    // leaves the empty-tree root (real NCT state).
    if (meta.note_tree_size <= 0) return;
    const current = canonicalNoteRoot(meta.note_tree_size, meta.note_root).toLowerCase();
    if (current === EMPTY_NOTE_TREE_ROOT_HEX.toLowerCase()) return;
    const anchor = anchorHex.toLowerCase();
    if (anchor === current) {
      this.recordNoteRootSeen(current, meta.tip_height);
      return;
    }
    const seen = queryOne<{ note_root: string }>(
      this.sql,
      `SELECT note_root FROM note_roots_seen WHERE note_root = ?1`,
      anchor,
    );
    if (seen) return;
    throw new LecError(
      'E-1105',
      `STALE_ANCHOR_OR_BAD_PARENT: bundle anchor ${anchor.slice(0, 16)}… is not a canonical note_root in chain history`,
    );
  }

  /** Drop expired pending public txs and stale outpoint reservations. */
  private purgeExpiredPublicPending(tipHeight: number, now: number): void {
    this.sql.exec(
      `DELETE FROM pending_public_txs WHERE expiry_height > 0 AND expiry_height < ?1`,
      tipHeight,
    );
    this.sql.exec(
      `DELETE FROM pending_public_inputs WHERE expires_at <= ?1 OR txid NOT IN (SELECT txid FROM pending_public_txs)`,
      now,
    );
    this.purgeExpiredPendingCm(now);
  }

  /**
   * Phase 9 Wave 2A — release expired / orphaned `pending_cm` reservations across all
   * three pending flows (shield txs, shielded faucet mints, `LECS1` bundles). Called
   * from every mempool purge path so one commitment can never be stuck reserved.
   */
  private purgeExpiredPendingCm(now: number): void {
    this.sql.exec(`DELETE FROM pending_cm WHERE expires_at <= ?1`, now);
    this.sql.exec(
      `DELETE FROM pending_cm WHERE source = 'shield' AND ref NOT IN (SELECT 't:' || lower(hex(txid)) FROM pending_public_txs)`,
    );
    this.sql.exec(
      `DELETE FROM pending_cm WHERE source = 'shielded_tx' AND ref NOT IN (SELECT 'stx:' || lower(hex(txid)) FROM shielded_pending)`,
    );
    this.sql.exec(
      `DELETE FROM pending_cm WHERE source = 'mint' AND ref NOT IN (SELECT 'mint:' || nonce FROM shielded_mints_pending)`,
    );
  }

  /** Reserve one commitment in the cross-flow `pending_cm` table (caller checked uniqueness). */
  private reservePendingCm(cm: Uint8Array, source: 'shield' | 'mint' | 'shielded_tx', ref: string, now: number): void {
    this.sql.exec(
      `INSERT INTO pending_cm (cm, source, ref, expires_at) VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT(cm) DO UPDATE SET source = excluded.source, ref = excluded.ref, expires_at = excluded.expires_at`,
      toBlob(cm),
      source,
      ref,
      now + PENDING_CM_TTL_SECONDS,
    );
  }

  /**
   * Phase 9 Wave 2A — after a block admits leaves, evict any OTHER pending flow that
   * still held a `pending_cm` reservation for one of those commitments (mirror of the
   * nullifier-holder eviction) and drop the admitted reservations.
   */
  private evictPendingCmConflicts(admittedCms: ReadonlySet<string>): void {
    if (admittedCms.size === 0) return;
    const rows = queryAll<{ cm: unknown; source: string; ref: string }>(
      this.sql,
      `SELECT cm, source, ref FROM pending_cm`,
    );
    for (const r of rows) {
      const cmBytes = toBytes(r.cm);
      const hex = toHex(cmBytes);
      if (!admittedCms.has(hex)) continue;
      const source = String(r.source);
      const ref = String(r.ref);
      if (source === 'mint') {
        this.sql.exec(`DELETE FROM shielded_mints_pending WHERE nonce = ?1`, ref.slice('mint:'.length));
      } else if (source === 'shield') {
        const txidHex = ref.slice('t:'.length);
        if (isHexOfLength(txidHex, 32)) {
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, toBlob(fromHex(txidHex)));
          this.sql.exec(`DELETE FROM pending_public_inputs WHERE txid = ?1`, toBlob(fromHex(txidHex)));
        }
      } else if (source === 'shielded_tx') {
        const txidHex = ref.slice('stx:'.length);
        if (isHexOfLength(txidHex, 32)) {
          this.sql.exec(`DELETE FROM shielded_pending WHERE txid = ?1`, toBlob(fromHex(txidHex)));
          this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE txid = ?1`, toBlob(fromHex(txidHex)));
        }
      }
      this.sql.exec(`DELETE FROM pending_cm WHERE cm = ?1`, toBlob(cmBytes));
    }
  }

  /** Whether `cm` is already mined / reserved in a way that forbids a new pending flow. */
  private cmTakenForNewPending(cm: Uint8Array): string | null {
    if (nctLeafExists(this.sql, cm)) return 'already an NCT leaf';
    const minted = queryOne<{ cm: unknown }>(this.sql, `SELECT cm FROM shielded_minted WHERE cm = ?1`, toBlob(cm));
    if (minted) return 'already minted (shielded faucet)';
    const mintPending = queryOne<{ nonce: string }>(this.sql, `SELECT nonce FROM shielded_mints_pending WHERE cm = ?1`, toBlob(cm));
    if (mintPending) return 'pending shielded mint';
    return null;
  }

  private verifiedPublicPendingCount(tipHeight: number): number {
    const row = queryOne<{ c: number }>(
      this.sql,
      `SELECT COUNT(*) AS c FROM pending_public_txs WHERE verified = 1 AND (expiry_height = 0 OR expiry_height >= ?1)`,
      tipHeight,
    );
    return Number(row?.c ?? 0);
  }

  /** Oldest-first hex payloads of verified, non-expired pending public txs (for /v1/work). */
  getPendingPublicHex(limit = 8): string[] {
    const m = this.readMeta();
    const rows = queryAll<{ payload: unknown }>(
      this.sql,
      `SELECT payload FROM pending_public_txs
       WHERE verified = 1 AND (expiry_height = 0 OR expiry_height >= ?1)
       ORDER BY received_at ASC, txid ASC LIMIT ?2`,
      m.tip_height,
      Math.max(1, Math.min(limit, 8)),
    );
    // O-1 (Suçuk / Phase 9 Wave 2A): raw-byte budget so a full mempool of large
    // shield txs can never blow the 16 KiB `/v1/work` JSON response cap. Always
    // returns the oldest tx even when it alone exceeds the budget.
    const out: string[] = [];
    let budget = 0;
    for (const r of rows) {
      const bytes = toBytes(r.payload);
      if (out.length > 0 && budget + bytes.length > WORK_PUBLIC_HEX_RAW_BUDGET) break;
      out.push(toHex(bytes));
      budget += bytes.length;
    }
    return out;
  }

  /** Raw payload bytes of verified pending public txs (seed idempotency / introspection). */
  listPendingPublicPayloads(limit = 256): Uint8Array[] {
    return queryAll<{ payload: unknown }>(
      this.sql,
      `SELECT payload FROM pending_public_txs WHERE verified = 1 ORDER BY received_at ASC, txid ASC LIMIT ?1`,
      Math.max(1, Math.min(256, limit)),
    ).map((r) => toBytes(r.payload));
  }

  /**
   * Real confirmed + pending public balance for one 20-byte account id.
   * Transparent coins are public data; no key or address is stored here.
   */
  getPublicAccount(accountIdHex: string, nowSec?: number) {
    const acct = accountIdHex.toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(acct)) {
      throw new LecError('E-1103', 'INVALID_ACCOUNT_ID: account_id must be 20-byte (40 hex)');
    }
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    this.purgeExpiredPublicPending(meta.tip_height, now);
    const rows = queryAll<{ txid: unknown; vout: number; value_lem: number; height: number }>(
      this.sql,
      `SELECT txid, vout, value_lem, height FROM public_utxos
       WHERE account_id = ?1 AND spent_at IS NULL ORDER BY height ASC, txid ASC, vout ASC`,
      toBlob(fromHex(acct)),
    );
    let confirmed = 0n;
    let pendingOut = 0n;
    const utxos = rows.map((r) => {
      const txidHex = toHex(toBytes(r.txid));
      const reservation = queryOne<{ txid: unknown; expires_at: number }>(
        this.sql,
        `SELECT txid, expires_at FROM pending_public_inputs WHERE outpoint = ?1`,
        outpointKey(txidHex, Number(r.vout)),
      );
      const reservedBy =
        reservation && Number(reservation.expires_at) > now ? toHex(toBytes(reservation.txid)) : null;
      const value = BigInt(Number(r.value_lem));
      confirmed += value;
      if (reservedBy !== null) pendingOut += value;
      const finalized = Number(r.height) <= meta.finalized_height;
      return {
        txid: txidHex,
        vout: Number(r.vout),
        value_lem: Number(r.value_lem),
        height: Number(r.height),
        finalized,
        spendable: finalized && reservedBy === null,
        reserved_by: reservedBy,
      };
    });
    let pendingIn = 0n;
    const incoming: Array<{ txid: string; value_lem: number; vout: number }> = [];
    const pendingRows = queryAll<{ txid: unknown; payload: unknown }>(
      this.sql,
      `SELECT txid, payload FROM pending_public_txs WHERE verified = 1`,
    );
    for (const pr of pendingRows) {
      try {
        const pt = parseLect1Tx(toBytes(pr.payload));
        for (let vout = 0; vout < pt.outputs.length; vout++) {
          const o = pt.outputs[vout]!;
          if (toHex(o.accountId) === acct) {
            pendingIn += o.valueLem;
            incoming.push({ txid: toHex(toBytes(pr.txid)), value_lem: Number(o.valueLem), vout });
          }
        }
      } catch {
        /* malformed pending payload is ignored */
      }
    }
    return {
      ok: true as const,
      account_id: acct,
      confirmed_lem: Number(confirmed),
      pending_in_lem: Number(pendingIn),
      pending_out_lem: Number(pendingOut),
      finalized_height: meta.finalized_height,
      height: meta.tip_height,
      utxo_count: utxos.length,
      utxos,
      incoming_pending: incoming,
    };
  }

  /**
   * Validate and enqueue one `LECT1` public tx. Signature verification is the
   * caller's job (edge verifier / DO fetch handler sets `verified: true`).
   * All lem conservation math is bigint; value conservation needs the spent UTXOs.
   */
  submitPublicTx(
    bytes: Uint8Array,
    opts: {
      nowSec?: number;
      verified?: boolean;
      allowMint?: boolean;
      faucetOperatorPubkey?: string | null;
    } = {},
  ): SubmitPublicTxResult {
    // Phase 10 Wave 2A — token/AMM families ride the same public section.
    if (hasLectK1Magic(bytes)) {
      return this.submitTokenTx(bytes, {
        family: 'lectk1',
        nowSec: opts.nowSec,
        verified: opts.verified,
        faucetOperatorPubkey: opts.faucetOperatorPubkey,
      });
    }
    if (hasLecAmm1Magic(bytes)) {
      return this.submitTokenTx(bytes, {
        family: 'lecamm1',
        nowSec: opts.nowSec,
        verified: opts.verified,
        faucetOperatorPubkey: opts.faucetOperatorPubkey,
      });
    }
    const now = opts.nowSec ?? this.nowSec();
    const tx = parseLect1Tx(bytes);
    const meta = this.readMeta();
    if (toHex(tx.genesisHash) !== meta.genesis_hash.toLowerCase()) {
      throw new LecError('E-1103', 'GENESIS_MISMATCH: tx genesis_hash does not match this chain');
    }
    if (opts.verified !== true) {
      throw new LecError('E-1103', 'PROOF_NOT_VERIFIED: LECT1 tx requires edge Ed25519 verification');
    }
    const txidBytes = lect1Txid(tx);
    const txidHex = toHex(txidBytes);
    const kindName: 'public' | 'mint' | 'shield' = lect1KindName(tx.kind);
    return this.ctx.storage.transactionSync(() => {
      const mined = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM public_txs WHERE txid = ?1`,
        toBlob(txidBytes),
      );
      if (mined) return { ok: true as const, txid: txidHex, state: 'accepted' as const, kind: kindName, duplicate: true };
      const pendingSame = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM pending_public_txs WHERE txid = ?1`,
        toBlob(txidBytes),
      );
      if (pendingSame) return { ok: true as const, txid: txidHex, state: 'accepted' as const, kind: kindName, duplicate: true };
      if (tx.expiryHeight !== 0n && BigInt(meta.tip_height) > tx.expiryHeight) {
        throw new LecError('E-1103', `LECT1_EXPIRED: tx expiry_height ${tx.expiryHeight.toString()} < tip ${meta.tip_height}`);
      }
      this.purgeExpiredPublicPending(meta.tip_height, now);
      if (this.verifiedPublicPendingCount(meta.tip_height) >= PUBLIC_MEMPOOL_CAP) {
        throw new LecError('E-1107', `NODE_PAUSED: public mempool full (${PUBLIC_MEMPOOL_CAP} pending txs)`);
      }
      if (tx.kind === LECT1_KIND_MINT) {
        if (opts.allowMint !== true) {
          throw new LecError('E-1103', 'MINT_NOT_ALLOWED: mints are only created by the faucet flow (POST /v1/faucet)', {
            httpStatus: 403,
          });
        }
        if (
          !isFaucetEnabled({
            TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
            CHAIN_ID: this.env.CHAIN_ID,
            NETWORK_ID: this.env.NETWORK_ID,
          })
        ) {
          throw new LecError('E-1103', 'FAUCET_DISABLED: the testnet faucet is not enabled on this node', { httpStatus: 403 });
        }
        const expectedOp = opts.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
        if (!expectedOp) {
          throw new LecError('E-1103', 'FAUCET_OPERATOR_KEY_UNCONFIGURED: set FAUCET_SIGNING_KEY or FAUCET_OPERATOR_PUBKEY');
        }
        if (toHex(tx.faucetPk!) !== expectedOp.toLowerCase()) {
          throw new LecError('E-1103', 'MINT_OPERATOR_MISMATCH: faucet_pk does not match the pinned operator key');
        }
        const nonceKey = (tx.mintNonce ?? 0n).toString();
        const burned = queryOne<{ txid: unknown }>(
          this.sql,
          `SELECT txid FROM public_mints WHERE mint_nonce = ?1`,
          nonceKey,
        );
        if (burned && toHex(toBytes(burned.txid)) !== txidHex) {
          throw new LecError('E-1104', `DUPLICATE_MINT: mint_nonce ${nonceKey} is already bound to another mint tx`, {
            httpStatus: 409,
          });
        }
        const pendNonce = queryOne<{ txid: unknown }>(
          this.sql,
          `SELECT txid FROM pending_public_txs WHERE mint_nonce = ?1`,
          nonceKey,
        );
        if (pendNonce && toHex(toBytes(pendNonce.txid)) !== txidHex) {
          throw new LecError('E-1104', `DUPLICATE_MINT: mint_nonce ${nonceKey} already pending`, { httpStatus: 409 });
        }
        this.sql.exec(
          `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
           VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)`,
          toBlob(txidBytes),
          tx.kind,
          now,
          Number(tx.expiryHeight),
          toBlob(bytes),
          nonceKey,
        );
        this.dataWrites += 1;
        return { ok: true as const, txid: txidHex, state: 'accepted' as const, kind: kindName };
      }
      // Transfer / Shield (kind 1 / kind 3): ownership, spendability, outpoint reservation, bigint conservation.
      // Kind 3 locks `shieldValueLem` into the shielded pool and reserves its `cm_out`
      // in the cross-flow `pending_cm` table (409 DUPLICATE_CM on any collision).
      const isShield = tx.kind === LECT1_KIND_SHIELD;
      const lockLem = isShield ? (tx.shieldValueLem ?? 0n) : 0n;
      if (isShield) {
        const cm = tx.cmOut!;
        const cmHex = toHex(cm);
        const taken = this.cmTakenForNewPending(cm);
        if (taken !== null) {
          throw new LecError('E-1104', `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}… is ${taken}`, { httpStatus: 409 });
        }
        const reservedCm = queryOne<{ ref: string }>(this.sql, `SELECT ref FROM pending_cm WHERE cm = ?1`, toBlob(cm));
        if (reservedCm && String(reservedCm.ref) !== `t:${txidHex}`) {
          throw new LecError(
            'E-1104',
            `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}… is already reserved by pending ${String(reservedCm.ref).split(':')[0]} flow`,
            { httpStatus: 409 },
          );
        }
      }
      const seenKeys = new Set<string>();
      let inSum = 0n;
      for (const inp of tx.inputs) {
        const prevHex = toHex(inp.prevTxid);
        const key = outpointKey(prevHex, inp.prevVout);
        if (seenKeys.has(key)) {
          throw new LecError('E-1103', `LECT1_INVALID: duplicate input outpoint ${key}`);
        }
        seenKeys.add(key);
        const utxo = queryOne<{ account_id: unknown; value_lem: number; spent_at: number | null }>(
          this.sql,
          `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
          toBlob(inp.prevTxid),
          inp.prevVout,
        );
        if (!utxo) throw new LecError('E-1104', `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
        if (utxo.spent_at !== null) {
          throw new LecError('E-1104', `NULLIFIER_SPENT: outpoint ${key} is already spent`, { httpStatus: 409 });
        }
        if (toHex(toBytes(utxo.account_id)).toLowerCase() !== toHex(publicAccountId(inp.spenderPk))) {
          throw new LecError(
            'E-1103',
            `INPUT_OWNER_MISMATCH: spender_pk of input ${key} does not own that UTXO`,
            { httpStatus: 422 },
          );
        }
        const reserved = queryOne<{ txid: unknown; expires_at: number }>(
          this.sql,
          `SELECT txid, expires_at FROM pending_public_inputs WHERE outpoint = ?1`,
          key,
        );
        if (reserved && Number(reserved.expires_at) > now && toHex(toBytes(reserved.txid)) !== txidHex) {
          throw new LecError('E-1104', `OUTPOINT_RESERVED: ${key} is reserved by another pending tx`, {
            httpStatus: 409,
          });
        }
        inSum += BigInt(Number(utxo.value_lem));
      }
      let outSum = 0n;
      for (const o of tx.outputs) outSum += o.valueLem;
      if (inSum !== outSum + lockLem + (isShield ? LECT1_SHIELD_FEE_LEM : 0n)) {
        throw new LecError(
          'E-1103',
          isShield
            ? `VALUE_CONSERVATION: Σin ${inSum.toString()} != Σout ${outSum.toString()} + shield ${lockLem.toString()} + fee 0 (fee must be 0 in testnet v1)`
            : `VALUE_CONSERVATION: Σin ${inSum.toString()} != Σout ${outSum.toString()} (fee must be 0 in testnet v1)`,
        );
      }
      if (inSum > MAX_SUPPLY_LEM) {
        throw new LecError('E-1106', 'VALUE_OVERFLOW: amount exceeds MAX_SUPPLY');
      }
      this.sql.exec(
        `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL)`,
        toBlob(txidBytes),
        tx.kind,
        now,
        Number(tx.expiryHeight),
        toBlob(bytes),
      );
      for (const inp of tx.inputs) {
        const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
        this.sql.exec(
          `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          key,
          toBlob(txidBytes),
          now + 3600,
        );
      }
      if (isShield) {
        this.reservePendingCm(tx.cmOut!, 'shield', `t:${txidHex}`, now);
        this.dataWrites += 1;
      }
      this.dataWrites += 2 + tx.inputs.length;
      return { ok: true as const, txid: txidHex, state: 'accepted' as const, kind: kindName };
    });
  }

  // ─────────── Phase 10 Wave 2A — token factory + AMM intake / views / icons ───────────

  /**
   * Validate and enqueue one `LECTK1` (kind 4) or `LECAMM1` (kind 5) tx. The
   * full stateful rules are dry-run against an in-memory overlay of the live
   * ledger; only the pending row + outpoint reservations are written.
   */
  private submitTokenTx(
    bytes: Uint8Array,
    opts: {
      family: 'lectk1' | 'lecamm1';
      nowSec?: number;
      verified?: boolean;
      faucetOperatorPubkey?: string | null;
    },
  ): SubmitPublicTxResult {
    const now = opts.nowSec ?? this.nowSec();
    const any = parsePublicTxAny(bytes);
    if (any.family !== opts.family) {
      throw new LecError('E-1103', 'MEDIA_MAGIC_MISMATCH: declared media type does not match tx magic');
    }
    const meta = this.readMeta();
    if (toHex(any.genesisHash) !== meta.genesis_hash.toLowerCase()) {
      throw new LecError('E-1103', 'GENESIS_MISMATCH: tx genesis_hash does not match this chain');
    }
    const tokenTx = any.family === 'lectk1' ? any.lectk1! : any.lecamm1!;
    if (toHex(tokenTx.chainIdHash) !== toHex(chainIdHashOf(meta.chain_id))) {
      throw new LecError('E-1103', 'CHAIN_ID_MISMATCH: chain_id_hash does not match this chain');
    }
    if (opts.verified !== true) {
      throw new LecError('E-1103', 'PROOF_NOT_VERIFIED: token tx requires edge Ed25519 verification');
    }
    if (any.family === 'lecamm1') {
      const exp = any.expiryHeight;
      if (exp < BigInt(meta.tip_height + 1)) {
        throw new LecError('E-1103', `LECAMM_EXPIRED: deadline_height ${exp.toString()} < next height ${meta.tip_height + 1}`);
      }
      if (exp > BigInt(meta.tip_height + MAX_AMM_DEADLINE_BLOCKS)) {
        throw new LecError(
          'E-1103',
          `LECAMM1_INVALID: deadline_height ${exp.toString()} > tip ${meta.tip_height} + ${MAX_AMM_DEADLINE_BLOCKS}`,
        );
      }
    } else if (any.expiryHeight !== 0n && BigInt(meta.tip_height) > any.expiryHeight) {
      throw new LecError('E-1103', `LECTK1_EXPIRED: tx expired at height ${any.expiryHeight.toString()}`);
    }
    const txidBytes = any.txid;
    const txidHex = any.txidHex;
    const kindName: 'asset' | 'amm' = any.family === 'lectk1' ? 'asset' : 'amm';
    const signerPkhBytes = publicAccountId(tokenTx.signerPk);
    const signerAccountHex = toHex(signerPkhBytes);
    return this.ctx.storage.transactionSync(() => {
      const mined = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM public_txs WHERE txid = ?1`,
        toBlob(txidBytes),
      );
      if (mined) return { ok: true as const, txid: txidHex, state: 'accepted' as const, kind: kindName, duplicate: true };
      const pendingSame = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM pending_public_txs WHERE txid = ?1`,
        toBlob(txidBytes),
      );
      if (pendingSame) return { ok: true as const, txid: txidHex, state: 'accepted' as const, kind: kindName, duplicate: true };
      this.purgeExpiredPublicPending(meta.tip_height, now);
      if (this.verifiedPublicPendingCount(meta.tip_height) >= PUBLIC_MEMPOOL_CAP) {
        throw new LecError('E-1107', `NODE_PAUSED: public mempool full (${PUBLIC_MEMPOOL_CAP} pending txs)`);
      }
      if (tokenTx.nonce !== 0n) {
        const nonceKey = tokenTx.nonce.toString();
        const used = queryOne<{ txid: unknown }>(
          this.sql,
          `SELECT txid FROM asset_nonces WHERE signer_pkh = ?1 AND nonce = ?2`,
          toBlob(signerPkhBytes),
          nonceKey,
        );
        if (used && toHex(toBytes(used.txid)) !== txidHex) {
          throw new LecError('E-1104', `DUPLICATE_NONCE: (signer, nonce ${nonceKey}) is already bound to another tx`, {
            httpStatus: 409,
          });
        }
        const pendRows = queryAll<{ txid: unknown; payload: unknown }>(
          this.sql,
          `SELECT txid, payload FROM pending_public_txs WHERE kind IN (4,5)`,
        );
        for (const pr of pendRows) {
          if (toHex(toBytes(pr.txid)) === txidHex) continue;
          try {
            const other = parsePublicTxAny(toBytes(pr.payload));
            if (other.family === 'lect1') continue;
            const otherTx = other.family === 'lectk1' ? other.lectk1! : other.lecamm1!;
            if (otherTx.nonce === tokenTx.nonce && toHex(otherTx.signerPkh) === signerAccountHex) {
              throw new LecError('E-1104', `DUPLICATE_NONCE: (signer, nonce ${nonceKey}) is already pending`, {
                httpStatus: 409,
              });
            }
          } catch (err) {
            if (err instanceof LecError) throw err;
          }
        }
      }
      const keys: string[] = [];
      for (const inp of any.inputs) {
        const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
        const utxo = queryOne<{ account_id: unknown; value_lem: number; spent_at: number | null }>(
          this.sql,
          `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
          toBlob(inp.prevTxid),
          inp.prevVout,
        );
        if (!utxo) throw new LecError('E-1104', `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
        if (utxo.spent_at !== null) throw new LecError('E-1104', `NULLIFIER_SPENT: outpoint ${key} is already spent`, { httpStatus: 409 });
        if (toHex(toBytes(utxo.account_id)).toLowerCase() !== signerAccountHex) {
          throw new LecError('E-1103', `INPUT_OWNER_MISMATCH: input ${key} is not owned by the signer`, { httpStatus: 422 });
        }
        const reserved = queryOne<{ txid: unknown; expires_at: number }>(
          this.sql,
          `SELECT txid, expires_at FROM pending_public_inputs WHERE outpoint = ?1`,
          key,
        );
        if (reserved && Number(reserved.expires_at) > now && toHex(toBytes(reserved.txid)) !== txidHex) {
          throw new LecError('E-1104', `OUTPOINT_RESERVED: ${key} is reserved by another pending tx`, { httpStatus: 409 });
        }
        keys.push(key);
      }
      const baseUtxo = (qTxid: string, qVout: number) => {
        const r = queryOne<{ account_id: unknown; value_lem: number; spent_at: number | null }>(
          this.sql,
          `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
          toBlob(fromHex(qTxid)),
          qVout,
        );
        if (!r) return null;
        return { accountIdHex: toHex(toBytes(r.account_id)), valueLem: BigInt(Number(r.value_lem)), spent: r.spent_at !== null };
      };
      const dryPort = memoryLedgerFromSql(this.sql, new OverlayUtxoAccess(baseUtxo));
      const dryCtx = {
        height: meta.tip_height + 1,
        nowSec: now,
        operatorPubkeyHex: opts.faucetOperatorPubkey ? opts.faucetOperatorPubkey.toLowerCase() : null,
        txidHex,
      };
      if (any.family === 'lectk1') applyLectK1Op(dryPort, any.lectk1!, dryCtx);
      else applyLecAmm1Op(dryPort, any.lecamm1!, dryCtx);
      this.sql.exec(
        `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL)`,
        toBlob(txidBytes),
        any.publicKind,
        now,
        Number(any.expiryHeight),
        toBlob(bytes),
      );
      for (const key of keys) {
        this.sql.exec(
          `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          key,
          toBlob(txidBytes),
          now + 3600,
        );
      }
      this.dataWrites += 2 + keys.length;
      return { ok: true as const, txid: txidHex, state: 'accepted' as const, kind: kindName };
    });
  }

  /** Validate + store a PNG/WebP icon (content-addressed, ≤ 32 KiB, ≤ 256×256). */
  uploadAssetIcon(bytes: Uint8Array, declaredMime: string | null, nowSec?: number) {
    if (bytes.length > MAX_ICON_BYTES) {
      throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: icon ${bytes.length} B exceeds ${MAX_ICON_BYTES} B`);
    }
    const v = validateIconBytes(bytes, declaredMime);
    const sha = toHex(sha256(bytes));
    const port = new SqlLedgerPort(this.sql, 0);
    const existing = port.getIcon(sha);
    const iconOut = (m: AssetIconMeta) => ({
      sha256: m.sha256,
      mime: m.mime,
      width: m.width,
      height: m.height,
      byte_len: m.byte_len,
      url: `/v1/tokens/icon/${m.sha256}`,
    });
    if (existing) return { ok: true as const, icon: iconOut(existing), duplicate: true };
    if (port.countIcons() >= 1024 || port.iconStoreBytes() + v.byte_len > MAX_ICON_STORE_BYTES) {
      throw new LecError('E-1107', 'ICON_STORE_FULL: free-tier icon store cap reached');
    }
    const now = nowSec ?? this.nowSec();
    const meta: AssetIconMeta = { sha256: sha, mime: v.mime, width: v.width, height: v.height, byte_len: v.byte_len };
    this.ctx.storage.transactionSync(() => {
      port.putIcon(meta, bytes, now);
    });
    this.dataWrites += 1;
    return { ok: true as const, icon: iconOut(meta) };
  }

  /** Raw icon bytes by content hash (for `GET /v1/tokens/icon/:sha`). */
  getIconBySha(shaHex: string): { mime: string; bytes_hex: string; byte_len: number } | null {
    const r = queryOne<{ mime: string; bytes: unknown; byte_len: number }>(
      this.sql,
      `SELECT mime, bytes, byte_len FROM asset_icons WHERE sha256 = ?1`,
      toBlob(fromHex(shaHex)),
    );
    if (!r) return null;
    const bytes = toBytes(r.bytes);
    return { mime: String(r.mime), bytes_hex: toHex(bytes), byte_len: Number(r.byte_len) };
  }

  /** Raw icon bytes for an asset (for `GET /v1/tokens/:asset_id/icon`). */
  getTokenIconByAsset(assetIdHex: string): { mime: string; bytes_hex: string; byte_len: number } | null {
    const r = queryOne<{ icon_sha256: unknown; icon_mime: string | null }>(
      this.sql,
      `SELECT icon_sha256, icon_mime FROM assets WHERE asset_id = ?1`,
      toBlob(fromHex(assetIdHex)),
    );
    if (!r || r.icon_sha256 === null || r.icon_sha256 === undefined) return null;
    return this.getIconBySha(toHex(toBytes(r.icon_sha256)));
  }

  private iconMetaFor(shaHex: string | null): AssetIconMeta | null {
    if (!shaHex) return null;
    const r = queryOne<{ sha256: unknown; mime: string; width: number; height: number; byte_len: number }>(
      this.sql,
      `SELECT sha256, mime, width, height, byte_len FROM asset_icons WHERE sha256 = ?1`,
      toBlob(fromHex(shaHex)),
    );
    if (!r) return null;
    return {
      sha256: toHex(toBytes(r.sha256)),
      mime: String(r.mime) as AssetIconMeta['mime'],
      width: Number(r.width),
      height: Number(r.height),
      byte_len: Number(r.byte_len),
    };
  }

  /** Token descriptor view (amounts as decimal strings; anti-spoof badges keyed by asset_id). */
  tokenView(asset: AssetRow) {
    const iconMeta = this.iconMetaFor(asset.icon_sha256);
    return {
      asset_id: asset.asset_id,
      asset_id_short: shortAssetId(asset.asset_id),
      symbol: asset.symbol,
      name: asset.name,
      decimals: asset.decimals,
      total_supply: asset.total_supply.toString(),
      max_supply: asset.max_supply.toString(),
      initial_supply: asset.initial_supply.toString(),
      minted_total: asset.minted_total.toString(),
      burned_total: asset.burned_total.toString(),
      mint_authority_pkh: asset.mint_authority_pkh,
      freeze_authority_pkh: asset.freeze_authority_pkh,
      metadata_mutable: asset.metadata_mutable,
      metadata_locked: asset.metadata_locked,
      official_testnet: asset.official_testnet,
      testnet_demo: asset.official_testnet,
      unverified: !asset.official_testnet,
      verified: asset.official_testnet ? 'testnet_demo' : 'unverified',
      has_icon: asset.icon_sha256 !== null,
      icon_sha256: asset.icon_sha256,
      icon_mime: asset.icon_mime,
      icon:
        asset.icon_sha256 && iconMeta
          ? {
              sha256: asset.icon_sha256,
              mime: iconMeta.mime,
              width: iconMeta.width,
              height: iconMeta.height,
              byte_len: iconMeta.byte_len,
              url: `/v1/tokens/${asset.asset_id}/icon`,
            }
          : null,
      description: asset.description,
      metadata_hash: asset.metadata_hash,
      creator_pkh: asset.creator_pkh,
      creator_pk: asset.creator_pk,
      creation_txid: asset.creation_txid,
      created_height: asset.created_height,
      holders: asset.holders,
      labels: asset.official_testnet ? ['TESTNET DEMO — not real USD/ETH/BTC'] : [],
    };
  }

  private poolAssetDescriptor(assetIdHex: string) {
    if (assetIdHex === LEC_ASSET_ID_HEX) {
      return {
        asset_id: LEC_ASSET_ID_HEX,
        symbol: 'LEC',
        name: 'Lemonz Chain',
        decimals: 8,
        native: true,
        official_testnet: false,
        unverified: false,
        icon_url: null as string | null,
      };
    }
    const r = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT * FROM assets WHERE asset_id = ?1`,
      toBlob(fromHex(assetIdHex)),
    );
    if (!r) {
      return {
        asset_id: assetIdHex,
        symbol: '?',
        name: 'unknown asset',
        decimals: 0,
        native: false,
        official_testnet: false,
        unverified: true,
        icon_url: null as string | null,
      };
    }
    const a = assetRowFromSql(r);
    return {
      asset_id: a.asset_id,
      symbol: a.symbol,
      name: a.name,
      decimals: a.decimals,
      native: false,
      official_testnet: a.official_testnet,
      unverified: !a.official_testnet,
      icon_url: a.icon_sha256 ? `/v1/tokens/${a.asset_id}/icon` : (null as string | null),
    };
  }

  private ratioDecimal(num: bigint, numDec: number, den: bigint, denDec: number): string {
    if (den === 0n) return '0';
    const SCALE = 12n;
    const shift = denDec - numDec + Number(SCALE);
    const scaled = shift >= 0 ? (num * 10n ** BigInt(shift)) / den : num / (den * 10n ** BigInt(-shift));
    const intPart = scaled / 10n ** SCALE;
    const frac = (scaled % 10n ** SCALE).toString().padStart(Number(SCALE), '0').replace(/0+$/, '');
    return frac.length > 0 ? `${intPart.toString()}.${frac}` : intPart.toString();
  }

  poolView(pool: ReturnType<typeof poolRowFromSql>) {
    const assetA = this.poolAssetDescriptor(pool.asset_a);
    const assetB = this.poolAssetDescriptor(pool.asset_b);
    const official = pool.asset_a === LEC_ASSET_ID_HEX && assetB.official_testnet;
    return {
      pair_id: pool.pair_id,
      asset_a: assetA,
      asset_b: assetB,
      reserve_a: pool.reserve_a.toString(),
      reserve_b: pool.reserve_b.toString(),
      spot: {
        asset_b_per_asset_a: this.ratioDecimal(pool.reserve_b, assetB.decimals, pool.reserve_a, assetA.decimals),
        asset_a_per_asset_b: this.ratioDecimal(pool.reserve_a, assetA.decimals, pool.reserve_b, assetB.decimals),
      },
      lp_supply: pool.lp_supply.toString(),
      lp_locked: pool.lp_locked.toString(),
      lp_locked_pkh: `0x${DEAD_PKH_HEX}`,
      fee_bps: pool.fee_bps,
      swap_count: pool.swap_count,
      created_height: pool.created_height,
      last_swap_height: pool.last_swap_height,
      volume_a: pool.volume_a.toString(),
      volume_b: pool.volume_b.toString(),
      k_last: pool.k_last,
      seed: official ? 'official_testnet' : null,
      labels: official ? ['TESTNET LIQUIDITY', 'TESTNET ONLY — not real USD/ETH/BTC'] : [],
    };
  }

  getTokensView(opts: { limit?: number; offset?: number; creator?: string | null; owner?: string | null } = {}) {
    const lim = Math.max(1, Math.min(100, Math.floor(Number.isFinite(opts.limit) ? (opts.limit as number) : 50)));
    const off = Math.max(0, Math.floor(Number.isFinite(opts.offset) ? (opts.offset as number) : 0));
    const where: string[] = [];
    const params: unknown[] = [];
    if (opts.creator) {
      params.push(toBlob(fromHex(opts.creator)));
      where.push(`creator_pkh = ?${params.length}`);
    }
    if (opts.owner) {
      params.push(toBlob(fromHex(opts.owner)));
      const n = params.length;
      params.push(toBlob(fromHex(opts.owner)));
      const n2 = params.length;
      where.push(`(mint_authority_pkh = ?${n} OR asset_id IN (SELECT asset_id FROM asset_balances WHERE owner_pkh = ?${n2} AND amount > 0))`);
    }
    const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const total = Number(
      queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM assets ${whereSql}`, ...(params as never[]))?.c ?? 0,
    );
    const rows = queryAll<Record<string, unknown>>(
      this.sql,
      `SELECT * FROM assets ${whereSql} ORDER BY created_height ASC, asset_id ASC LIMIT ?${params.length + 1} OFFSET ?${params.length + 2}`,
      ...(params as never[]),
      lim,
      off,
    );
    return {
      ok: true as const,
      total,
      limit: lim,
      offset: off,
      tokens: rows.map((r) => this.tokenView(assetRowFromSql(r))),
    };
  }

  getTokenDetailView(assetIdHex: string) {
    const r = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT * FROM assets WHERE asset_id = ?1`,
      toBlob(fromHex(assetIdHex)),
    );
    if (!r) throw new LecError('E-0404', `ASSET_NOT_FOUND: asset ${assetIdHex.slice(0, 16)}… does not exist`);
    const pool = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT * FROM amm_pools WHERE asset_a = ?1 OR asset_b = ?1`,
      toBlob(fromHex(assetIdHex)),
    );
    return {
      ok: true as const,
      asset: this.tokenView(assetRowFromSql(r)),
      pool: pool ? this.poolView(poolRowFromSql(pool)) : null,
    };
  }

  getBalancesView(accountIdHex: string) {
    const acct = accountIdHex.toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(acct)) {
      throw new LecError('E-1103', 'INVALID_ACCOUNT_ID: account_id must be 20-byte (40 hex)');
    }
    const rows = queryAll<Record<string, unknown>>(
      this.sql,
      `SELECT b.amount AS b_amount, b.frozen AS b_frozen, b.updated_height AS b_updated_height, a.*
         FROM asset_balances b JOIN assets a ON a.asset_id = b.asset_id
        WHERE b.owner_pkh = ?1 ORDER BY a.created_height ASC, a.asset_id ASC LIMIT 256`,
      toBlob(fromHex(acct)),
    );
    const balances = rows.map((row) => {
      const a = assetRowFromSql(row);
      const iconMeta = this.iconMetaFor(a.icon_sha256);
      return {
        asset_id: a.asset_id,
        asset_id_short: shortAssetId(a.asset_id),
        symbol: a.symbol,
        name: a.name,
        decimals: a.decimals,
        balance: BigInt(Number(row.b_amount)).toString(),
        frozen: Number(row.b_frozen) === 1,
        updated_height: Number(row.b_updated_height),
        official_testnet: a.official_testnet,
        unverified: !a.official_testnet,
        icon:
          a.icon_sha256 && iconMeta
            ? {
                sha256: a.icon_sha256,
                mime: iconMeta.mime,
                width: iconMeta.width,
                height: iconMeta.height,
                byte_len: iconMeta.byte_len,
                url: `/v1/tokens/${a.asset_id}/icon`,
              }
            : null,
      };
    });
    return { ok: true as const, account_id: acct, balances };
  }

  getPoolsView(opts: { limit?: number; offset?: number } = {}) {
    const lim = Math.max(1, Math.min(100, Math.floor(Number.isFinite(opts.limit) ? (opts.limit as number) : 50)));
    const off = Math.max(0, Math.floor(Number.isFinite(opts.offset) ? (opts.offset as number) : 0));
    const total = Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM amm_pools`)?.c ?? 0);
    const rows = queryAll<Record<string, unknown>>(
      this.sql,
      `SELECT * FROM amm_pools ORDER BY created_height ASC, pair_id ASC LIMIT ?1 OFFSET ?2`,
      lim,
      off,
    );
    return { ok: true as const, total, limit: lim, offset: off, pools: rows.map((r) => this.poolView(poolRowFromSql(r))) };
  }

  getPoolDetailView(pairIdHex: string | null, assetIdHex: string | null) {
    let row: Record<string, unknown> | null = null;
    if (pairIdHex) {
      row = queryOne<Record<string, unknown>>(
        this.sql,
        `SELECT * FROM amm_pools WHERE pair_id = ?1`,
        toBlob(fromHex(pairIdHex)),
      );
    } else if (assetIdHex) {
      row = queryOne<Record<string, unknown>>(
        this.sql,
        `SELECT * FROM amm_pools WHERE asset_a = ?1 OR asset_b = ?1`,
        toBlob(fromHex(assetIdHex)),
      );
    }
    if (!row) throw new LecError('E-0404', 'POOL_NOT_FOUND: pool does not exist');
    return { ok: true as const, pool: this.poolView(poolRowFromSql(row)) };
  }

  quoteView(pairIdHex: string, direction: number, amountInStr: string) {
    if (!/^\d{1,17}$/.test(amountInStr)) throw new LecError('E-1103', 'AMOUNT_INVALID: amount_in must be a decimal integer');
    const amountIn = BigInt(amountInStr);
    if (amountIn <= 0n || amountIn > ASSET_MAX_SUPPLY_BASE) {
      throw new LecError('E-1103', `AMOUNT_INVALID: amount_in outside (0, ${ASSET_MAX_SUPPLY_BASE.toString()}]`);
    }
    const row = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT * FROM amm_pools WHERE pair_id = ?1`,
      toBlob(fromHex(pairIdHex)),
    );
    if (!row) throw new LecError('E-0404', 'POOL_NOT_FOUND: pool does not exist');
    const pool = poolRowFromSql(row);
    if (direction !== 0 && direction !== 1) throw new LecError('E-1103', 'LECAMM1_INVALID: direction must be 0 or 1');
    const descA = this.poolAssetDescriptor(pool.asset_a);
    const descB = this.poolAssetDescriptor(pool.asset_b);
    const reserveIn = direction === 0 ? pool.reserve_a : pool.reserve_b;
    const reserveOut = direction === 0 ? pool.reserve_b : pool.reserve_a;
    const decIn = direction === 0 ? descA.decimals : descB.decimals;
    const decOut = direction === 0 ? descB.decimals : descA.decimals;
    const amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
    const impact = priceImpactBps(amountIn, reserveIn, reserveOut, amountOut);
    return {
      ok: true as const,
      pair_id: pool.pair_id,
      direction,
      asset_in: direction === 0 ? descA.asset_id : descB.asset_id,
      asset_out: direction === 0 ? descB.asset_id : descA.asset_id,
      amount_in: amountIn.toString(),
      amount_out: amountOut.toString(),
      fee_bps: AMM_FEE_BPS,
      reserve_in: reserveIn.toString(),
      reserve_out: reserveOut.toString(),
      spot_price: this.ratioDecimal(reserveOut, decOut, reserveIn, decIn),
      price_impact_bps: impact,
      note: 'pool reserve ratio only — no USD oracle',
    };
  }

  /** Reverse-replay `asset_undo` / `amm_undo` above `forkHeight` and drop token index rows > fork. */
  rollbackTokenLedger(forkHeight: number): void {
    const assetUndo = queryAll<{ tbl: string; key_a: string; key_b: string; prev_row: string | null }>(
      this.sql,
      `SELECT tbl, key_a, key_b, prev_row FROM asset_undo WHERE height > ?1 ORDER BY id DESC`,
      forkHeight,
    );
    for (const u of assetUndo) {
      const kind = String(u.tbl) as JournalKind;
      if (u.prev_row === null) deleteRowByKey(this.sql, kind, String(u.key_a), String(u.key_b));
      else restoreRowFromSnapshot(this.sql, kind, String(u.prev_row));
    }
    const ammUndo = queryAll<{ tbl: string; key_a: string; key_b: string; prev_row: string | null }>(
      this.sql,
      `SELECT tbl, key_a, key_b, prev_row FROM amm_undo WHERE height > ?1 ORDER BY id DESC`,
      forkHeight,
    );
    for (const u of ammUndo) {
      const kind = String(u.tbl) as JournalKind;
      if (u.prev_row === null) deleteRowByKey(this.sql, kind, String(u.key_a), String(u.key_b));
      else restoreRowFromSnapshot(this.sql, kind, String(u.prev_row));
    }
    this.sql.exec(`DELETE FROM asset_undo WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM amm_undo WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM asset_ops WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM amm_ops WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM asset_fees WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM asset_nonces WHERE height > ?1`, forkHeight);
  }

  /**
   * Reorg requeue for orphaned token/AMM txs: dry-run the op against the restored
   * fork state; requeue into `pending_public_txs` only if it still validates.
   */
  private requeueOrphanTokenTx(any: AnyPublicTx, forkHeight: number, now: number, operatorPubkeyHex: string | null): boolean {
    const txidBlob = toBlob(any.txid);
    if (queryOne(this.sql, `SELECT txid FROM public_txs WHERE txid = ?1`, txidBlob)) return false;
    if (queryOne(this.sql, `SELECT txid FROM pending_public_txs WHERE txid = ?1`, txidBlob)) return false;
    if (any.family === 'lecamm1') {
      if (any.expiryHeight < BigInt(forkHeight + 1)) return false;
      if (any.expiryHeight > BigInt(forkHeight + MAX_AMM_DEADLINE_BLOCKS)) return false;
    } else if (any.expiryHeight !== 0n && BigInt(forkHeight) > any.expiryHeight) {
      return false;
    }
    const tokenTx = any.family === 'lectk1' ? any.lectk1! : any.lecamm1!;
    if (tokenTx.nonce !== 0n) {
      const used = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM asset_nonces WHERE signer_pkh = ?1 AND nonce = ?2`,
        toBlob(tokenTx.signerPkh),
        tokenTx.nonce.toString(),
      );
      if (used && toHex(toBytes(used.txid)) !== any.txidHex) return false;
    }
    const baseUtxo = (qTxid: string, qVout: number) => {
      const r = queryOne<{ account_id: unknown; value_lem: number; spent_at: number | null }>(
        this.sql,
        `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
        toBlob(fromHex(qTxid)),
        qVout,
      );
      if (!r) return null;
      return { accountIdHex: toHex(toBytes(r.account_id)), valueLem: BigInt(Number(r.value_lem)), spent: r.spent_at !== null };
    };
    const dryPort = memoryLedgerFromSql(this.sql, new OverlayUtxoAccess(baseUtxo));
    const dryCtx = { height: forkHeight + 1, nowSec: now, operatorPubkeyHex, txidHex: any.txidHex };
    try {
      if (any.family === 'lectk1') applyLectK1Op(dryPort, any.lectk1!, dryCtx);
      else applyLecAmm1Op(dryPort, any.lecamm1!, dryCtx);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      console.log(JSON.stringify({ event: 'asset_requeue_dropped', txid: any.txidHex, reason }));
      return false;
    }
    this.sql.exec(
      `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
       VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL)`,
      txidBlob,
      any.publicKind,
      now,
      Number(any.expiryHeight),
      toBlob(any.raw),
    );
    for (const inp of any.inputs) {
      const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
      this.sql.exec(
        `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
        key,
        txidBlob,
        now + 3600,
      );
    }
    return true;
  }

  /** Chain state needed by the worker finalizer to build a real 5/7 QC. */
  getFinalityState() {
    const m = this.readMeta();
    return {
      chain_id: m.chain_id,
      network_id: m.network_id,
      genesis_hash: m.genesis_hash,
      validator_set_root: m.validator_set_root,
      height: m.tip_height,
      hash: m.tip_hash,
      finalized_height: m.finalized_height,
      finalized_hash: m.finalized_hash,
      epoch: m.epoch,
      qc_phase: m.qc_phase,
    };
  }

  // ─────────── Quota ledger (P0-01) ───────────

  grantLease(resource: QuotaResource, quantum: number, nowSec: number) {
    return this.leases.grant(resource, quantum, nowSec);
  }

  getLedger(nowSec?: number): QuotaLedgerView {
    return this.leases.ledger(nowSec ?? this.nowSec());
  }

  syncState(): SyncStateView {
    const row = queryOne<SyncStateView>(
      this.sql,
      `SELECT syncing, lease_until, last_ok_seq, halted, halt_reason FROM sync_state WHERE id = 1`,
    );
    return row ?? { syncing: 0, lease_until: null, last_ok_seq: null, halted: 0, halt_reason: null };
  }

  // ─────────── Read views ───────────

  getTip(): TipResponse {
    const m = this.readMeta();
    const finality_state: FinalityState =
      m.finalized_height === m.tip_height && m.tip_height > 0 ? 'FINALIZED_QC' : 'POW_UNFINALIZED';
    return {
      snapshot: {
        height: m.tip_height,
        hash: m.tip_hash,
        tree_size: m.note_tree_size,
        checkpoint_epoch: m.finalized_epoch,
        provenance: 'state',
      },
      height: m.tip_height,
      hash: m.tip_hash,
      prev_hash: m.tip_prev_hash,
      timestamp: m.tip_timestamp,
      epoch: m.epoch,
      finality_state,
      qc_phase: m.qc_phase,
      finalized_epoch: m.finalized_epoch,
      finalized_height: m.finalized_height,
      finalized_hash: m.finalized_hash,
      note_tree_size: m.note_tree_size,
      nullifier_tree_size: m.nullifier_tree_size,
      note_root: canonicalNoteRoot(m.note_tree_size, m.note_root),
      nullifier_root: m.nullifier_root,
      value_pools_root: m.value_pools_root,
      turnstile_root: m.turnstile_root,
      validator_set_root: m.validator_set_root,
      fee_step: m.fee_step,
      marginal_fee_lem: m.marginal_fee_lem,
    };
  }

  getStatus(nowSec?: number) {
    const now = nowSec ?? this.nowSec();
    const m = this.readMeta();
    const ledger = this.getLedger(now);
    const sync = this.syncState();
    const peerCount = queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM peer_cards WHERE valid_until >= ?1`, now)?.c ?? 0;
    const peerSync = this.getPeerSyncView(now);
    const healthyPeers = peerSync.sources.configured ? peerSync.peer_count : peerCount;
    const watchdog = this.getWatchdog();
    const day = utcDay(now);
    const faucet = queryOne<{ total: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(balance_lem), 0) AS total FROM faucet_claims`,
    );
    const faucetState = queryOne<{ day_utc: string; claims_today: number }>(
      this.sql,
      `SELECT day_utc, claims_today FROM faucet_state WHERE id = 1`,
    );
    const faucetClaimsToday =
      faucetState && faucetState.day_utc >= day ? Number(faucetState.claims_today) : 0;
    return {
      ok: true,
      chain_id: m.chain_id,
      network_id: m.network_id,
      genesis_hash: m.genesis_hash,
      height: m.tip_height,
      finalized_height: m.finalized_height,
      finalized_epoch: m.finalized_epoch,
      epoch: m.epoch,
      qc_phase: m.qc_phase,
      bootstrap_epoch_end: m.bootstrap_epoch_end,
      circuit_version: m.circuit_version,
      pvk_sha256: m.pvk_sha256,
      note_tree_size: m.note_tree_size,
      nullifier_tree_size: m.nullifier_tree_size,
      cumulative_work: m.cumulative_work,
      storage_backend: (this.env.LEC_STORAGE as StorageKind) ?? 'do',
      has_archive_adapter: this.adapter !== null,
      load: ledger.state,
      quota: ledger,
      solo: {
        cap: SOLO_REQ_CAP,
        reserved: ledger.solo_req_reserved ?? 0,
        pct: Math.max(0, Math.min(100, Math.floor(((ledger.solo_req_reserved ?? 0) / SOLO_REQ_CAP) * 100))),
        max_clients: SOLO_MAX_CLIENTS,
        min_interval_s: SOLO_MIN_INTERVAL_S,
      },
      watchdog,
      lease_ceiling_ratio: this.leases.leaseCeilingRatio,
      sync: { syncing: sync.syncing === 1, halted: sync.halted === 1, halt_reason: sync.halt_reason },
      // Phase 22A — real node-to-node peer sync view: healthy peer count (`peers`/`peer_count`),
      // sync state machine (`synced`/`syncing`/`behind`/`error`/`disabled`) and last sync facts.
      peers: healthyPeers,
      peer_count: healthyPeers,
      peer_cards: peerCount,
      peer_sync: peerSync,
      sync_state: peerSync.sync_state,
      last_sync_at: peerSync.last_sync_at,
      last_sync_peer: peerSync.last_sync_peer,
      last_sync_height: peerSync.last_sync_height,
      last_sync_error: peerSync.last_error,
      bootstrap_vote_authorized: m.bootstrap_vote_authorized,
      faucet_drip_total_lem: Number(faucet?.total ?? 0),
      faucet_claims_today: faucetClaimsToday,
      public_utxo_supply_lem: m.public_utxo_supply_lem ?? '0',
      faucet_minted_lem: m.faucet_minted_lem ?? '0',
      public_tx_count: Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM public_txs`)?.c ?? 0),
      asset_count: Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM assets`)?.c ?? 0),
      pool_count: Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM amm_pools`)?.c ?? 0),
      amm_lec_reserve_lem: this.ammLecReserveLem().toString(),
      total_burned_lem: this.totalBurnedLem().toString(),
      ...this.getShieldedStateView(),
      ts: now,
    };
  }

  // ─────────── Testnet-only faucet (separate SQLite ledger; value pools untouched) ───────────

  /**
   * Record one faucet drip for a validated address. Enforces the per-address cooldown,
   * the global daily cap (clock-skew-safe `day_utc < today` rollover) and the hard
   * 2,048-row cap (prune expired rows first; fail-closed 429 if still full) inside one
   * synchronous transaction. Never touches `chain_meta`, `blocks` or the value pools.
   * Only `SHA-256(canonical address)` is persisted — the raw address is never stored.
   */
  claimFaucet(address: string, nowSec?: number): FaucetClaimResponse {
    const checked = validateFaucetAddress(address);
    if (!checked.ok) throw new LecError('E-1103', `INVALID_ADDRESS: ${checked.reason}`);
    const canonical = canonicalAddressText(checked.address);
    const addressHash = toHex(sha256(utf8Encode(canonical)));
    const now = nowSec ?? this.nowSec();
    const today = utcDay(now);
    return this.ctx.storage.transactionSync(() => {
      // 1) Daily counter. Clock-skew-safe: ONLY `state.day_utc < today` rolls forward;
      //    if the clock moved backwards (`state.day_utc > today`) the counter never resets.
      const state = queryOne<{ day_utc: string; claims_today: number; claim_seq: number }>(
        this.sql,
        `SELECT day_utc, claims_today, claim_seq FROM faucet_state WHERE id = 1`,
      );
      let stateDay: string;
      let todayCount: number;
      let seq: number;
      if (!state) {
        stateDay = today;
        todayCount = 0;
        seq = 0;
        this.sql.exec(
          `INSERT INTO faucet_state (id, day_utc, claims_today, claim_seq, updated_at) VALUES (1, ?1, 0, 0, ?2)`,
          today,
          now,
        );
        this.dataWrites += 1;
      } else if (state.day_utc < today) {
        stateDay = today;
        todayCount = 0;
        seq = Number(state.claim_seq);
        this.sql.exec(
          `UPDATE faucet_state SET day_utc = ?1, claims_today = 0, updated_at = ?2 WHERE id = 1`,
          today,
          now,
        );
        this.dataWrites += 1;
      } else {
        stateDay = state.day_utc;
        todayCount = Number(state.claims_today);
        seq = Number(state.claim_seq);
      }
      if (todayCount >= MAX_FAUCET_CLAIMS_PER_DAY) {
        const retry = Math.max(1, secondsToUtcMidnight(now));
        throw new LecError(
          'E-1101',
          `FAUCET_DAILY_CAP: ${MAX_FAUCET_CLAIMS_PER_DAY} claims/day reached; retry after ${retry}s`,
          { retryAfterSeconds: retry },
        );
      }
      // 2) Per-address cooldown (row keyed by hash; raw address is never stored).
      const row = queryOne<{ balance_lem: number; claim_count: number; last_grant_ts: number }>(
        this.sql,
        `SELECT balance_lem, claim_count, last_grant_ts FROM faucet_claims WHERE address_hash = ?1`,
        addressHash,
      );
      if (row) {
        const elapsed = now - Number(row.last_grant_ts);
        if (elapsed < FAUCET_COOLDOWN_SECONDS) {
          const retry = elapsed < 0 ? FAUCET_COOLDOWN_SECONDS : FAUCET_COOLDOWN_SECONDS - elapsed;
          throw new LecError('E-1101', `FAUCET_COOLDOWN: address already claimed; retry in ${retry}s`, {
            retryAfterSeconds: Math.max(1, retry),
          });
        }
      }
      // 3) Hard row cap: prune expired rows (idle > 24 h) first; if every remaining row
      //    is 24 h-active, fail closed with 429 rather than growing past MAX_FAUCET_ROWS.
      if (!row) {
        const count = Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM faucet_claims`)?.c ?? 0);
        if (count >= MAX_FAUCET_ROWS) {
          this.sql.exec(`DELETE FROM faucet_claims WHERE last_grant_ts < ?1`, now - FAUCET_ROW_TTL_SECONDS);
          this.dataWrites += 1;
          const afterPrune = Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM faucet_claims`)?.c ?? 0);
          if (afterPrune >= MAX_FAUCET_ROWS) {
            throw new LecError(
              'E-1101',
              `FAUCET_FULL: all ${MAX_FAUCET_ROWS} faucet rows are active within 24h; retry later`,
              { retryAfterSeconds: 600 },
            );
          }
        }
      }
      // 4) Upsert the hashed address row.
      let balanceLem: number;
      let claimCount: number;
      if (row) {
        balanceLem = Number(row.balance_lem) + FAUCET_DRIP_LEM;
        claimCount = Number(row.claim_count) + 1;
        this.sql.exec(
          `UPDATE faucet_claims SET balance_lem = ?1, claim_count = ?2, last_grant_ts = ?3 WHERE address_hash = ?4`,
          balanceLem,
          claimCount,
          now,
          addressHash,
        );
      } else {
        balanceLem = FAUCET_DRIP_LEM;
        claimCount = 1;
        this.sql.exec(
          `INSERT INTO faucet_claims (address_hash, balance_lem, claim_count, first_grant_ts, last_grant_ts) VALUES (?1, ?2, 1, ?3, ?3)`,
          addressHash,
          FAUCET_DRIP_LEM,
          now,
        );
      }
      seq += 1;
      this.sql.exec(
        `UPDATE faucet_state SET claims_today = ?1, claim_seq = ?2, updated_at = ?3 WHERE id = 1`,
        todayCount + 1,
        seq,
        now,
      );
      this.dataWrites += 2;
      return {
        ok: true,
        address: checked.address,
        amount_lem: FAUCET_DRIP_LEM,
        balance_lem: balanceLem,
        claim_id: seq,
        cooldown_s: FAUCET_COOLDOWN_SECONDS,
        next_claim_at: now + FAUCET_COOLDOWN_SECONDS,
        claimed_at: now,
        day_utc: stateDay,
        claims_today: todayCount + 1,
        max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
        testnet_only: true,
      };
    });
  }

  private faucetReadDay(today: string): number {
    const state = queryOne<{ day_utc: string; claims_today: number }>(
      this.sql,
      `SELECT day_utc, claims_today FROM faucet_state WHERE id = 1`,
    );
    // Clock-skew-safe: only a strictly older state day means the daily count is 0.
    if (!state) return 0;
    return state.day_utc < today ? 0 : Number(state.claims_today);
  }

  /** Read-only: the server-persisted testnet faucet balance for one address. */
  getFaucetBalance(address: string, nowSec?: number): FaucetBalanceResponse {
    const checked = validateFaucetAddress(address);
    if (!checked.ok) throw new LecError('E-1103', `INVALID_ADDRESS: ${checked.reason}`);
    const canonical = canonicalAddressText(checked.address);
    const addressHash = toHex(sha256(utf8Encode(canonical)));
    const now = nowSec ?? this.nowSec();
    const today = utcDay(now);
    const row = queryOne<{ balance_lem: number; claim_count: number; last_grant_ts: number }>(
      this.sql,
      `SELECT balance_lem, claim_count, last_grant_ts FROM faucet_claims WHERE address_hash = ?1`,
      addressHash,
    );
    const lastAt = row ? Number(row.last_grant_ts) : null;
    const nextAt = lastAt === null ? null : lastAt + FAUCET_COOLDOWN_SECONDS;
    const remaining = nextAt === null ? 0 : Math.max(0, nextAt - now);
    return {
      ok: true,
      address: checked.address,
      balance_lem: row ? Number(row.balance_lem) : 0,
      claim_count: row ? Number(row.claim_count) : 0,
      last_claim_at: lastAt,
      next_claim_at: nextAt,
      cooldown_remaining_s: remaining,
      cooldown_s: FAUCET_COOLDOWN_SECONDS,
      day_utc: today,
      claims_today: this.faucetReadDay(today),
      max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
      testnet_only: true,
    };
  }

  // ─────────── Phase 8B Wave 7C-3 — Client-Blind shielded faucet mint (LECSM1) ───────────

  /**
   * Step 1 of `POST /v1/faucet/shielded`: validate + reserve one commitment.
   *
   * Inside one synchronous transaction:
   *  - fail-closed triple-lock faucet gate (`isFaucetEnabled(this.env)` ⇒ 404);
   *  - canonical `0 < cm < q` (already parsed by the caller; re-checked here);
   *  - `cm` uniqueness across **pending**, **minted** and **existing NCT leaves** ⇒ 409;
   *  - shared daily cap `MAX_FAUCET_CLAIMS_PER_DAY` (50/UTC day, clock-skew-safe rollover
   *    in `faucet_state`; the same `claim_seq` yields the monotonic mint `nonce`);
   *  - pending row cap `MAX_SHIELDED_PENDING_MINTS` (unsigned leftovers older than
   *    `SHIELDED_PENDING_UNSIGNED_TTL_SECONDS` pruned first);
   *  - inserts `(nonce, cm, value_lem, faucet_pk, record NULL, received_at)` and returns
   *    the chain context the Worker needs to sign the `LEC_SHIELDED_MINT_V1` digest.
   * The signed 144-byte record is attached by `commitShieldedMint`.
   */
  reserveShieldedMint(args: {
    cmHex: string;
    faucetPkHex: string;
    nowSec?: number;
  }): {
    ok: true;
    state: 'reserved';
    mint_id: number;
    nonce: string;
    cm_hex: string;
    value_lem: string;
    chain_id: string;
    network_id: number;
    genesis_hash: string;
    domain: string;
  } {
    if (
      !isFaucetEnabled({
        TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
        CHAIN_ID: this.env.CHAIN_ID,
        NETWORK_ID: this.env.NETWORK_ID,
      })
    ) {
      throw new LecError('E-0404', 'FAUCET_DISABLED: the testnet faucet is not enabled on this node');
    }
    const cmParsed = parseShieldedMintBody({ cm_hex: args.cmHex });
    if (typeof args.faucetPkHex !== 'string' || !/^[0-9a-f]{64}$/i.test(args.faucetPkHex)) {
      throw new LecError('E-1103', 'INVALID_FAUCET_PK: faucet_pk must be 32-byte hex');
    }
    const faucetPkHex = args.faucetPkHex.toLowerCase();
    const now = args.nowSec ?? this.nowSec();
    const today = utcDay(now);
    const meta = this.readMeta();
    return this.ctx.storage.transactionSync(() => {
      this.purgeExpiredPendingCm(now);
      // 1) Uniqueness across pending + minted + existing NCT leaves.
      const inPending = queryOne<{ nonce: string }>(
        this.sql,
        `SELECT nonce FROM shielded_mints_pending WHERE cm = ?1`,
        toBlob(cmParsed.cm),
      );
      if (inPending) {
        throw new LecError('E-1104', `DUPLICATE_CM: commitment ${cmParsed.cmHex.slice(0, 16)}… is already pending for a shielded mint`, {
          httpStatus: 409,
        });
      }
      const inMinted = queryOne<{ cm: unknown }>(
        this.sql,
        `SELECT cm FROM shielded_minted WHERE cm = ?1`,
        toBlob(cmParsed.cm),
      );
      if (inMinted) {
        throw new LecError('E-1104', `DUPLICATE_CM: commitment ${cmParsed.cmHex.slice(0, 16)}… was already minted`, {
          httpStatus: 409,
        });
      }
      if (nctLeafExists(this.sql, cmParsed.cm)) {
        throw new LecError('E-1104', `DUPLICATE_CM: commitment ${cmParsed.cmHex.slice(0, 16)}… is already an NCT leaf`, {
          httpStatus: 409,
        });
      }
      const reservedCm = queryOne<{ ref: string }>(
        this.sql,
        `SELECT ref FROM pending_cm WHERE cm = ?1`,
        toBlob(cmParsed.cm),
      );
      if (reservedCm) {
        throw new LecError(
          'E-1104',
          `DUPLICATE_CM: commitment ${cmParsed.cmHex.slice(0, 16)}… is already reserved by pending ${String(reservedCm.ref).split(':')[0]} flow`,
          { httpStatus: 409 },
        );
      }
      // 2) Shared daily counter (same clock-skew-safe rollover as claimFaucet).
      const state = queryOne<{ day_utc: string; claims_today: number; claim_seq: number }>(
        this.sql,
        `SELECT day_utc, claims_today, claim_seq FROM faucet_state WHERE id = 1`,
      );
      let todayCount: number;
      let seq: number;
      if (!state) {
        todayCount = 0;
        seq = 0;
        this.sql.exec(
          `INSERT INTO faucet_state (id, day_utc, claims_today, claim_seq, updated_at) VALUES (1, ?1, 0, 0, ?2)`,
          today,
          now,
        );
        this.dataWrites += 1;
      } else if (state.day_utc < today) {
        todayCount = 0;
        seq = Number(state.claim_seq);
        this.sql.exec(
          `UPDATE faucet_state SET day_utc = ?1, claims_today = 0, updated_at = ?2 WHERE id = 1`,
          today,
          now,
        );
        this.dataWrites += 1;
      } else {
        todayCount = Number(state.claims_today);
        seq = Number(state.claim_seq);
      }
      if (todayCount >= MAX_FAUCET_CLAIMS_PER_DAY) {
        const retry = Math.max(1, secondsToUtcMidnight(now));
        throw new LecError(
          'E-1101',
          `FAUCET_DAILY_CAP: ${MAX_FAUCET_CLAIMS_PER_DAY} claims/day reached; retry after ${retry}s`,
          { retryAfterSeconds: retry },
        );
      }
      // 3) Pending row cap: prune unsigned leftovers first, then fail closed.
      const pendingCount = Number(
        queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shielded_mints_pending`)?.c ?? 0,
      );
      if (pendingCount >= MAX_SHIELDED_PENDING_MINTS) {
        this.sql.exec(
          `DELETE FROM shielded_mints_pending WHERE record IS NULL AND received_at < ?1`,
          now - SHIELDED_PENDING_UNSIGNED_TTL_SECONDS,
        );
        this.dataWrites += 1;
        const after = Number(
          queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shielded_mints_pending`)?.c ?? 0,
        );
        if (after >= MAX_SHIELDED_PENDING_MINTS) {
          throw new LecError(
            'E-1101',
            `FAUCET_FULL: ${MAX_SHIELDED_PENDING_MINTS} shielded mints are pending; retry later`,
            { retryAfterSeconds: 600 },
          );
        }
      }
      // 4) Reserve (record NULL until the Worker commits the signed 144-byte record).
      const nonce = seq + 1;
      this.sql.exec(
        `INSERT INTO shielded_mints_pending (nonce, cm, value_lem, faucet_pk, record, received_at)
         VALUES (?1, ?2, ?3, ?4, NULL, ?5)`,
        nonce.toString(),
        toBlob(cmParsed.cm),
        Number(SHIELDED_FAUCET_DRIP_LEM),
        toBlob(fromHex(faucetPkHex)),
        now,
      );
      this.sql.exec(
        `UPDATE faucet_state SET claims_today = ?1, claim_seq = ?2, updated_at = ?3 WHERE id = 1`,
        todayCount + 1,
        nonce,
        now,
      );
      // Cross-flow commitment reservation (shield / shielded_tx see this cm as taken).
      this.reservePendingCm(cmParsed.cm, 'mint', `mint:${nonce.toString()}`, now);
      this.dataWrites += 3;
      return {
        ok: true as const,
        state: 'reserved' as const,
        mint_id: nonce,
        nonce: nonce.toString(),
        cm_hex: cmParsed.cmHex,
        value_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
        chain_id: meta.chain_id,
        network_id: meta.network_id,
        genesis_hash: meta.genesis_hash,
        domain: SHIELDED_MINT_DOMAIN,
      };
    });
  }

  /**
   * Step 2 of `POST /v1/faucet/shielded`: attach the Worker-signed 144-byte `LECSM1`
   * record to the pending row reserved by `reserveShieldedMint`. Idempotent when the
   * same record is committed again; rejects any record that does not match the
   * reservation (cm / value / faucet_pk / nonce). The Ed25519 signature itself is
   * verified at block admission (Worker `/v1/block` + DO `/internal/block`).
   */
  commitShieldedMint(args: { nonce: string; recordHex: string }): {
    ok: true;
    state: 'pending';
    mint_id: number;
    nonce: string;
    cm_hex: string;
    value_lem: string;
    record_hex: string;
  } {
    if (typeof args.nonce !== 'string' || !/^\d+$/.test(args.nonce)) {
      throw new LecError('E-1103', 'INVALID_NONCE: nonce must be a decimal string');
    }
    if (typeof args.recordHex !== 'string' || !/^[0-9a-fA-F]{288}$/.test(args.recordHex)) {
      throw new LecError('E-1103', `INVALID_RECORD: record_hex must be ${SHIELDED_MINT_RECORD_BYTES * 2} hex characters`);
    }
    const recordBytes = new Uint8Array(SHIELDED_MINT_RECORD_BYTES);
    for (let i = 0; i < recordBytes.length; i++) {
      recordBytes[i] = parseInt(args.recordHex.slice(i * 2, i * 2 + 2), 16);
    }
    const rec = parseShieldedMintRecord(recordBytes);
    return this.ctx.storage.transactionSync(() => {
      const row = queryOne<{
        nonce: string;
        cm: unknown;
        value_lem: number;
        faucet_pk: unknown;
        record: unknown | null;
      }>(
        this.sql,
        `SELECT nonce, cm, value_lem, faucet_pk, record FROM shielded_mints_pending WHERE nonce = ?1`,
        args.nonce,
      );
      if (!row) {
        throw new LecError('E-0404', `SHIELDED_MINT_NOT_RESERVED: no pending reservation for nonce ${args.nonce}`);
      }
      if (rec.nonce.toString() !== args.nonce) {
        throw new LecError('E-1103', 'SHIELDED_MINT_RECORD_MISMATCH: record nonce != reservation nonce');
      }
      if (toHex(toBytes(row.cm)) !== rec.cmHex) {
        throw new LecError('E-1103', 'SHIELDED_MINT_RECORD_MISMATCH: record cm != reserved cm');
      }
      if (Number(row.value_lem) !== Number(rec.valueLem)) {
        throw new LecError('E-1103', 'SHIELDED_MINT_RECORD_MISMATCH: record value != reserved value');
      }
      if (toHex(toBytes(row.faucet_pk)) !== rec.faucetPkHex) {
        throw new LecError('E-1103', 'SHIELDED_MINT_RECORD_MISMATCH: record faucet_pk != reserved faucet_pk');
      }
      if (row.record !== null && row.record !== undefined) {
        const prevHex = toHex(toBytes(row.record));
        if (prevHex !== toHex(recordBytes)) {
          throw new LecError('E-1108', 'IDEMPOTENCY_CONFLICT: reservation already committed with a different record');
        }
      } else {
        this.sql.exec(
          `UPDATE shielded_mints_pending SET record = ?1 WHERE nonce = ?2`,
          toBlob(recordBytes),
          args.nonce,
        );
        this.dataWrites += 1;
      }
      return {
        ok: true as const,
        state: 'pending' as const,
        mint_id: Number(args.nonce),
        nonce: args.nonce,
        cm_hex: rec.cmHex,
        value_lem: rec.valueLem.toString(),
        record_hex: toHex(recordBytes),
      };
    });
  }

  /**
   * Signed, unmined `LECSM1` records the next block should pack (oldest first, ≤
   * `SHIELDED_MAX_MINTS_PER_BLOCK`). Each returned record is re-validated (canonical
   * parse, cm not already minted / leaf) so a block built purely from this list passes
   * admission; the Ed25519 signature is verified again at admission.
   */
  getPendingShieldedMintsHex(limit = SHIELDED_MAX_MINTS_PER_BLOCK): string[] {
    const max = Math.max(1, Math.min(Math.floor(limit), SHIELDED_MAX_MINTS_WIRE));
    const rows = queryAll<{ record: unknown }>(
      this.sql,
      `SELECT record FROM shielded_mints_pending WHERE record IS NOT NULL
        ORDER BY received_at ASC, CAST(nonce AS INTEGER) ASC, nonce ASC LIMIT ?1`,
      max,
    );
    const out: string[] = [];
    for (const r of rows) {
      let rec: ParsedShieldedMintRecord;
      try {
        rec = parseShieldedMintRecord(toBytes(r.record));
      } catch {
        continue;
      }
      const mined = queryOne<{ cm: unknown }>(
        this.sql,
        `SELECT cm FROM shielded_minted WHERE cm = ?1 OR nonce = ?2`,
        toBlob(rec.cm),
        rec.nonce.toString(),
      );
      if (mined) continue;
      if (nctLeafExists(this.sql, rec.cm)) continue;
      out.push(toHex(rec.raw));
    }
    return out;
  }

  /**
   * `GET /v1/shielded/leaves?from=&limit=` — canonical NCT leaf pages (`nct_leaves`)
   * so a browser wallet can build exact depth-32 BN254 Poseidon Merkle paths for real
   * `LECS1` spending. Hard cap `limit ≤ SHIELDED_LEAVES_MAX_LIMIT` (512) per call;
   * returns the current `note_tree_size`, `note_root` and the 33 canonical
   * `empty_roots` as a path-building hint.
   */
  getNctLeavesPage(fromRaw: number, limitRaw: number) {
    const from = Number.isSafeInteger(fromRaw) && fromRaw >= 0 ? Math.floor(fromRaw) : 0;
    if (!Number.isSafeInteger(limitRaw) || limitRaw < 1 || limitRaw > SHIELDED_LEAVES_MAX_LIMIT) {
      throw new LecError(
        'E-1103',
        `LEAVES_LIMIT: limit must be an integer in [1, ${SHIELDED_LEAVES_MAX_LIMIT}]`,
      );
    }
    const limit = Math.floor(limitRaw);
    const nct = loadNctState(this.sql);
    const leaves = listNctLeaves(this.sql, from, limit);
    return {
      ok: true as const,
      leaf_index_start: from,
      leaf_index_end: leaves.length > 0 ? leaves[leaves.length - 1]!.leaf_index : from - 1,
      count: leaves.length,
      total: nct.treeSize,
      nct_leaf_rows: countNctLeaves(this.sql),
      note_tree_size: nct.treeSize,
      note_root: nct.rootHex,
      empty_roots_bn254: emptyRootsLeHex(),
      leaves: leaves.map((l) => ({
        leaf_index: l.leaf_index,
        cm_hex: l.cm_hex,
        height: l.height,
        source: l.source,
      })),
    };
  }

  // ─────────── Phase 7 Wave 2: L1 watchdog + combined /v1/work read view ───────────

  getWatchdog(): WatchdogView | null {
    try {
      const row = queryOne<{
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
      }>(
        this.sql,
        `SELECT day_utc, req_used, do_req_used, rows_read_used, rows_written_used, duration_used, storage_used,
                external_ratio, state, updated_at FROM watchdog_state WHERE id = 1`,
      );
      if (!row) return null;
      return {
        day_utc: row.day_utc,
        req_used: Number(row.req_used),
        do_req_used: Number(row.do_req_used),
        rows_read_used: Number(row.rows_read_used),
        rows_written_used: Number(row.rows_written_used),
        duration_used: Number(row.duration_used),
        storage_used: Number(row.storage_used),
        external_ratio: Number(row.external_ratio),
        state: row.state,
        updated_at: Number(row.updated_at),
      };
    } catch {
      return null;
    }
  }

  setWatchdog(
    snapshot: {
      day_utc: string;
      req_used: number;
      do_req_used: number;
      rows_read_used: number;
      rows_written_used: number;
      duration_used: number;
      storage_used: number;
      external_ratio: number;
      state: string;
    },
    nowSec?: number,
  ): WatchdogView {
    const now = nowSec ?? this.nowSec();
    const ratio = Number.isFinite(snapshot.external_ratio) ? Math.min(1, Math.max(0, snapshot.external_ratio)) : 0;
    this.sql.exec(
      `INSERT INTO watchdog_state (id, day_utc, req_used, do_req_used, rows_read_used, rows_written_used, duration_used, storage_used, external_ratio, state, updated_at)
       VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
       ON CONFLICT(id) DO UPDATE SET day_utc = excluded.day_utc, req_used = excluded.req_used,
         do_req_used = excluded.do_req_used, rows_read_used = excluded.rows_read_used,
         rows_written_used = excluded.rows_written_used, duration_used = excluded.duration_used,
         storage_used = excluded.storage_used, external_ratio = excluded.external_ratio,
         state = excluded.state, updated_at = excluded.updated_at`,
      snapshot.day_utc,
      Math.max(0, Math.floor(snapshot.req_used)),
      Math.max(0, Math.floor(snapshot.do_req_used)),
      Math.max(0, Math.floor(snapshot.rows_read_used)),
      Math.max(0, Math.floor(snapshot.rows_written_used)),
      Math.max(0, snapshot.duration_used),
      Math.max(0, Math.floor(snapshot.storage_used)),
      ratio,
      snapshot.state.slice(0, 32),
      now,
    );
    this.leases.invalidateWatchdog();
    this.dataWrites++;
    const view = this.getWatchdog();
    return (
      view ?? {
        day_utc: snapshot.day_utc,
        req_used: snapshot.req_used,
        do_req_used: snapshot.do_req_used,
        rows_read_used: snapshot.rows_read_used,
        rows_written_used: snapshot.rows_written_used,
        duration_used: snapshot.duration_used,
        storage_used: snapshot.storage_used,
        external_ratio: ratio,
        state: snapshot.state,
        updated_at: now,
      }
    );
  }

  /**
   * One-RPC read model for `GET /v1/work`: status/chain + tip + LWMA window in a
   * single DO call (instead of two RPCs for `/v1/tip` + `/v1/pow`).
   */
  getWorkView(maxCount: number = LWMA1_N + 1) {
    const m = this.readMeta();
    const now = this.nowSec();
    const pw = this.getPowWindow(maxCount);
    // Phase 8B Wave 3: verified, currently-includable `LECS1` shielded bundles the
    // next block should pack (≤ 2 bundles, total action weight ≤ 8), oldest first.
    const shieldedHex = this.getPendingShieldedHex(now);
    // Phase 14C: verified, includable MASP v3 items the next `LECBLK5` block should pack.
    const maspHex = this.getPendingMaspHex(now);
    return {
      ...pw,
      pvk_sha256: m.pvk_sha256,
      finalized_height: m.finalized_height,
      finalized_epoch: m.finalized_epoch,
      epoch: m.epoch,
      fee_step: m.fee_step,
      note_tree_size: m.note_tree_size,
      nullifier_tree_size: m.nullifier_tree_size,
      // Phase 8 Wave 2A: verified pending LECT1 txs the next block should pack.
      // Phase 14C: `masp_hex` carries verified MASP v3 items (LECS3/LECM3/LECMA1) for LECBLK5.
      pending: {
        public_hex: this.getPendingPublicHex(8),
        public_count: this.verifiedPublicPendingCount(m.tip_height),
        shielded_hex: shieldedHex,
        shielded_count: shieldedHex.length,
        shielded_mints_hex: this.getPendingShieldedMintsHex(),
        masp_hex: maspHex,
        masp_count: maspHex.length,
      },
    };
  }

  // ─────────── Submission intake ───────────

  /**
   * Validate an action bundle at the edge-facing boundary and enqueue it.
   * `verified=true` may only be set by the edge after the Groth16 gate ran;
   * without it the bundle is stored with `pending_txs.verified = 0` and can
   * never be admitted into a block (N-1 invariant).
   */
  submitBundle(
    bytes: Uint8Array,
    opts: { nowSec?: number; idempotencyKey?: string; verified?: boolean } = {},
  ): SubmitBundleResult {
    const now = opts.nowSec ?? this.nowSec();
    const bundle: ParsedBundle = parseBundle(bytes);
    const meta = this.readMeta();
    if (bundle.circuitVersion !== meta.circuit_version) {
      throw new LecError(
        'E-1109',
        `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${bundle.circuitVersion} != active ${meta.circuit_version}`,
      );
    }
    const txidBytes = computeTxid(bundle);
    const txidHex = toHex(txidBytes);
    const verified = opts.verified === true;
    // Suçuk #679: intra-bundle duplicate nullifier must be rejected at intake (parity with admitBlock).
    {
      const seenNf: string[] = [];
      const set = new Set<string>();
      for (const nf of bundle.nullifiers) {
        const hex = toHex(nf);
        if (set.has(hex)) {
          throw new LecError('E-1104', 'NULLIFIER_SPENT: duplicate nullifier inside bundle');
        }
        set.add(hex);
      }
      void seenNf;
    }
    // Suçuk #679 / B-3: the bundle anchor must exist in canonical note-root history.
    this.assertBundleAnchorCanonical(toHex(bundle.anchor), meta);

    return this.ctx.storage.transactionSync(() => {
      if (opts.idempotencyKey) {
        const prev = queryOne<{ request_hash: unknown; txid: unknown; status: number }>(
          this.sql,
          `SELECT request_hash, txid, status FROM idempotency WHERE key = ?1`,
          opts.idempotencyKey,
        );
        if (prev) {
          const prevHash = toHex(toBytes(prev.request_hash));
          if (prevHash !== txidHex) {
            throw new LecError('E-1108', 'IDEMPOTENCY_CONFLICT: idempotency key reused with a different bundle');
          }
          // Suçuk #679: replay returns the STORED verification state, never the caller's param.
          const storedRow = queryOne<{ verified: number }>(
            this.sql,
            `SELECT verified FROM pending_txs WHERE txid = ?1`,
            toBlob(txidBytes),
          );
          let storedVerified = storedRow ? Number(storedRow.verified) === 1 : false;
          if (!storedRow && bundle.nullifiers.length > 0) {
            storedVerified = bundle.nullifiers.every(
              (nf) => queryOne(this.sql, `SELECT nf FROM nullifiers WHERE nf = ?1`, toBlob(nf)) !== null,
            );
          }
          return {
            ok: true as const,
            txid: prev.txid ? toHex(toBytes(prev.txid)) : txidHex,
            state: storedVerified ? ('accepted' as const) : ('pending_verification' as const),
            bundleKind: bundle.kind,
            actionWeight: bundle.actionWeight,
            verified: storedVerified,
          };
        }
      }
      // Nullifier checks: spent or already reserved in the mempool.
      const expiredReservationTxids: string[] = [];
      for (const nf of bundle.nullifiers) {
        const spent = queryOne<{ nf: unknown }>(this.sql, `SELECT nf FROM nullifiers WHERE nf = ?1`, toBlob(nf));
        if (spent) throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier already spent on chain');
        const reserved = queryOne<{ txid: unknown; expires_at: number }>(
          this.sql,
          `SELECT txid, expires_at FROM pending_nullifiers WHERE nf = ?1`,
          toBlob(nf),
        );
        if (reserved && reserved.expires_at > now) {
          throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier reserved by a pending transaction');
        }
        // Suçuk #575 P2: an expired reservation is replaced — remember the stale txid so
        // its orphaned pending_txs row is cleaned up (no ghost entries in the 1,024 cap).
        if (reserved && reserved.expires_at <= now && reserved.txid) {
          const staleHex = toHex(toBytes(reserved.txid));
          if (staleHex !== txidHex) expiredReservationTxids.push(staleHex);
        }
      }
      // Suçuk #679: only VERIFIED rows count against the cap so unverified uploads can
      // never starve valid bundles; unverified rows get their own bounded FIFO slot.
      if (verified) {
        const pendingCount =
          queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM pending_txs WHERE verified = 1`)?.c ?? 0;
        if (pendingCount >= 1024) {
          throw new LecError('E-1107', 'NODE_PAUSED: mempool full (1024 verified pending txs)');
        }
      } else {
        const unverifiedCount =
          queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM pending_txs WHERE verified = 0`)?.c ?? 0;
        if (unverifiedCount >= 1024) {
          this.sql.exec(
            `DELETE FROM pending_txs WHERE txid IN (
               SELECT txid FROM pending_txs WHERE verified = 0 ORDER BY received_at ASC, txid ASC LIMIT ?1
             )`,
            unverifiedCount - 1023,
          );
        }
      }
      this.sql.exec(
        `INSERT INTO pending_txs (txid, wtxid, received_at, fee_lem, payload, verified) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(txid) DO UPDATE SET received_at = excluded.received_at, verified = MAX(verified, excluded.verified)`,
        toBlob(txidBytes),
        toBlob(sha256(bytes)),
        now,
        0,
        toBlob(bytes),
        verified ? 1 : 0,
      );
      // Suçuk #679: unverified rows never lock pending_nullifiers for 3,600 s.
      if (verified) {
        for (const nf of bundle.nullifiers) {
          this.sql.exec(
            `INSERT INTO pending_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
            toBlob(nf),
            toBlob(txidBytes),
            now + 3600,
          );
        }
      }
      // Suçuk #575 P2: remove stale pending_txs rows whose expired nullifier reservations
      // were just replaced (their remaining pending_nullifiers go too).
      for (const staleHex of expiredReservationTxids) {
        const staleBlob = toBlob(fromHex(staleHex));
        this.sql.exec(`DELETE FROM pending_txs WHERE txid = ?1`, staleBlob);
        this.sql.exec(`DELETE FROM pending_nullifiers WHERE txid = ?1`, staleBlob);
      }
      if (opts.idempotencyKey) {
        this.sql.exec(
          `INSERT INTO idempotency (key, request_hash, txid, status, created_at) VALUES (?1, ?2, ?3, 202, ?4)`,
          opts.idempotencyKey,
          toBlob(txidBytes),
          toBlob(txidBytes),
          now,
        );
        // Bound the idempotency ledger: keep only the newest MAX_IDEMPOTENCY_ROWS.
        const idemCount = queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM idempotency`)?.c ?? 0;
        if (idemCount > MAX_IDEMPOTENCY_ROWS) {
          this.sql.exec(
            `DELETE FROM idempotency WHERE key IN (
               SELECT key FROM idempotency ORDER BY created_at ASC, key ASC LIMIT ?1
             )`,
            idemCount - MAX_IDEMPOTENCY_ROWS,
          );
        }
      }
      this.dataWrites += 1 + (verified ? bundle.nullifiers.length : 0);
      return {
        ok: true as const,
        txid: txidHex,
        state: verified ? ('accepted' as const) : ('pending_verification' as const),
        bundleKind: bundle.kind,
        actionWeight: bundle.actionWeight,
        verified,
      };
    });
  }

  // ─────────── Phase 8B Wave 2 — real `LECS1` shielded bundles ───────────

  /** Current shielded NCT state + anchor/nullifier counts (read-only). */
  getShieldedStateView() {
    const nct = loadNctState(this.sql);
    const shieldedNullifiers = Number(
      queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shielded_nullifiers`)?.c ?? 0,
    );
    const validAnchors = Number(
      queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM valid_anchors`)?.c ?? 0,
    );
    const subtrees = Number(
      queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM nct_subtrees`)?.c ?? 0,
    );
    return {
      shielded_note_tree_size: nct.treeSize,
      shielded_note_root: nct.rootHex,
      shielded_nullifier_count: shieldedNullifiers,
      shielded_valid_anchor_count: validAnchors,
      shielded_subtree_count: subtrees,
      shielded_pool_supply_lem: this.shieldedPoolSupplyLem().toString(),
      shielded_mint_count: this.shieldedMintCount(),
      shielded_pending_mint_count: this.shieldedPendingMintCount(),
      shielded_leaf_count: countNctLeaves(this.sql),
    };
  }

  /**
   * Phase 8B Wave 3 — live shielded-chain status for `GET /v1/shielded/status`:
   * canonical BN254 NCT state, nullifier / anchor / subtree counts, shielded tx and
   * block totals, plus the includable shielded mempool (what `/v1/work` would offer).
   * Read-only; every number is read from the real SQLite tables, never estimated.
   */
  getShieldedStatusView() {
    const m = this.readMeta();
    const now = this.nowSec();
    // Phase 17B (@jack #848 P1) — `GET /v1/shielded/status` is anonymous and uncached
    // (`Cache-Control: no-store`), yet each call re-ran the mempool scan: up to 256
    // `masp_pending` rows parsed with `parseMaspItem()` + legacy shielded pending parse.
    // A 2 s in-DO memo keyed by a cheap table-count fingerprint turns a flood of status
    // polls into one scan per state change (and any submit / block changes the key, so
    // the answer is never stale across a real state transition).
    const fp = this.shieldedStatusFingerprint(m);
    if (this.shieldedStatusMemo && this.shieldedStatusMemo.key === fp && now - this.shieldedStatusMemo.at <= 2) {
      return this.shieldedStatusMemo.view;
    }
    const view = this.computeShieldedStatusView(m, now);
    this.shieldedStatusMemo = { key: fp, at: now, view };
    return view;
  }

  private computeShieldedStatusView(m: ChainMeta, now: number) {
    const nct = loadNctState(this.sql);
    const count = (where = '1=1'): number =>
      Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM ${where}`)?.c ?? 0);
    const includable = this.getPendingShieldedHex(now);
    // Phase 16C (C-6) — PUBLIC GET status is strictly read-only: `readOnly: true`
    // makes the MASP pending scan skip every eviction (a read must never write).
    // Eviction runs on `/v1/work`, `submitMaspItem` and `admitBlock` only.
    // (`getPendingShieldedHex` performs no writes at all — pure read scan.)
    const maspIncludable = this.getPendingMaspHex(now, MAX_MASP_PROOFS_PER_BLOCK, { readOnly: true });
    const lastRow = queryOne<{ h: number | null }>(this.sql, `SELECT MAX(height) AS h FROM shielded_txs`);
    const blockRow = queryOne<{ c: number }>(this.sql, `SELECT COUNT(DISTINCT height) AS c FROM shielded_txs`);
    const ts = this.turnstileView();
    const shieldTxCount = this.shieldTxCount();
    const shieldPendingCount = count(`pending_public_txs WHERE kind = ${LECT1_KIND_SHIELD} AND verified = 1`);
    const leafBySource = countNctLeavesBySource(this.sql);
    const view = {
      ok: true as const,
      height: m.tip_height,
      // Phase 14H audit — real finality height (matches `/health` / `/v1/status`,
      // never null on a live node) + explicit active circuit versions.
      finalized_height: m.finalized_height,
      shielded_circuit_version: SHIELDED_CIRCUIT_VERSION,
      active_shielded_versions: [SHIELDED_CIRCUIT_VERSION, SHIELDED_V2_CIRCUIT_VERSION, SHIELDED_V3_CIRCUIT_VERSION],
      masp_circuit_version: SHIELDED_V3_CIRCUIT_VERSION,
      shielded_domain_id: SHIELDED_DOMAIN_ID,
      // Live canonical shielded state (BN254 Poseidon1 NCT, depth 32).
      shielded_note_tree_size: nct.treeSize,
      shielded_note_root: nct.rootHex,
      note_tree_size: m.note_tree_size,
      note_root: canonicalNoteRoot(m.note_tree_size, m.note_root),
      shielded_nullifier_count: count('shielded_nullifiers'),
      shielded_valid_anchor_count: count('valid_anchors'),
      shielded_subtree_count: count('nct_subtrees'),
      // Admits
      shielded_tx_count: count('shielded_txs'),
      shielded_block_count: Number(blockRow?.c ?? 0),
      shielded_last_height: lastRow?.h !== null && lastRow?.h !== undefined ? Number(lastRow.h) : null,
      // Shielded mempool (verified rows + what is currently includable in the next block)
      shielded_pending_count: count(`shielded_pending WHERE verified = 1`),
      shielded_pending_includable: includable.length,
      shielded_pending_nullifier_reservations: count('pending_shielded_nullifiers'),
      // Phase 8B Wave 7C-3 — Client-Blind shielded faucet mints + leaves
      shielded_pool_supply_lem: this.shieldedPoolSupplyLem().toString(),
      shielded_mint_count: count('shielded_minted'),
      shielded_pending_mint_count: count('shielded_mints_pending'),
      shielded_pending_mint_includable: this.getPendingShieldedMintsHex().length,
      shielded_leaf_count: count('nct_leaves'),
      shielded_leaf_count_by_source: leafBySource,
      // Phase 9 Wave 2A — `Shield` (public → private) counters + honest Turnstile.
      // All values are real table sums (never the height-schedule projection).
      shield_tx_count: shieldTxCount,
      public_to_shielded_count: shieldTxCount,
      shield_pending_count: shieldPendingCount,
      shield_last_height: this.shieldLastHeight(),
      total_shielded_in_lem: ts.total_shielded_in_lem.toString(),
      shielded_faucet_minted_lem: ts.shielded_faucet_minted_lem.toString(),
      total_unshielded_out_lem: ts.total_unshielded_out_lem.toString(),
      shielded_pool_balance_lem: ts.shielded_pool_balance_lem.toString(),
      tracked_issuance_lem: ts.tracked_issuance_lem.toString(),
      public_plus_shielded_lem: ts.public_plus_shielded_lem.toString(),
      turnstile_ok: ts.turnstile_ok,
      turnstile_violation: ts.turnstile_violation,
      turnstile_root_v1: ts.turnstile_root_v1,
      value_pools_v2_active: m.value_pools_v2 === true,
      shielded_mint_domain: SHIELDED_MINT_DOMAIN,
      shielded_faucet_drip_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
      // Phase 9B Wave 2B — circuit v2 / Unshield (z→t) counters (all real table sums).
      shielded_v2_circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
      shielded_v2_domain_id: SHIELDED_V2_DOMAIN_ID,
      unshield_tx_count: this.unshieldTxCount(),
      unshield_last_height: this.unshieldLastHeight(),
      unshield_pending_count: this.unshieldPendingCount(),
      unshield_fee_burned_lem: this.unshieldFeesBurnedLem().toString(),
      total_burned_lem: ts.total_burned_lem.toString(),
      // Phase 14C — MASP v3 / Shielded-Only cutover (honest accounting).
      masp_v3_enabled: true as const,
      vk2_v3_sha256: VK2_V3_SHA256,
      vk_mint_v3_sha256: VK_MINT_V3_SHA256,
      shielded_only_height: m.shielded_only_height ?? 0,
      shielded_only_active: this.isShieldedOnlyActive(),
      burned_public_supply_lem: this.burnedPublicSupplyLem().toString(),
      active_public_supply_lem: this.activePublicSupplyLem().toString(),
      // Phase 16C (D-2) — transparent Shielded-Only supply accounting:
      //  - `shielded_pool_supply_lem` (kept backward-compatible) = legacy v1/v2 pool;
      //  - `masp_lec_pool_lem` = MASP v3 net contribution (mints − burns, can be negative);
      //  - `total_shielded_lec_lem` = legacy pool + MASP net = honest MASP-inclusive total.
      masp_lec_pool_lem: (this.maspMintLem() - this.maspBurnLem()).toString(),
      total_shielded_lec_lem: (this.shieldedPoolSupplyLem() + this.maspMintLem() - this.maspBurnLem()).toString(),
      masp_asset_count: this.maspAssetCount(),
      masp_pending_count: count(`masp_pending WHERE verified = 1`),
      masp_pending_includable: maspIncludable.length,
      masp_tx_count: count('masp_txs'),
      masp_leaf_count:
        (leafBySource.masp_tx ?? 0) +
        (leafBySource.mint_v3 ?? 0) +
        (leafBySource.swap_lp ?? 0) +
        (leafBySource.coinbase_shielded ?? 0),
      ts: now,
    };
    return view;
  }

  /** Cheap state fingerprint for the `getShieldedStatusView` 2 s memo (real table counts). */
  private shieldedStatusFingerprint(m: ChainMeta): string {
    const c = (t: string): number =>
      Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM ${t}`)?.c ?? 0);
    return [
      m.tip_height,
      m.finalized_height,
      m.note_tree_size,
      m.shielded_only_height ?? 0,
      c('shielded_pending'),
      c('masp_pending'),
      c('masp_pending_cm'),
      c('masp_assets'),
      c('masp_txs'),
      c('masp_mints'),
      c('masp_burns'),
      c('masp_pool_flows'),
      c('nct_leaves'),
      c('shielded_nullifiers'),
      c('valid_anchors'),
      c('shielded_txs'),
      c('shielded_minted'),
      c('pending_shielded_nullifiers'),
      c('pending_public_txs'),
    ].join(':');
  }

  /** Canonical anchor-history check (`BAD_ANCHOR` ⇒ 422 E-1105). */
  checkShieldedAnchors(anchorsHex: readonly string[]): { ok: true; valid: true } {
    for (const a of anchorsHex) {
      if (typeof a !== 'string' || !/^[0-9a-fA-F]{64}$/.test(a)) {
        throw new LecError('E-1103', 'SHIELDED_ANCHOR: anchor must be 32-byte hex');
      }
      if (!isValidAnchor(this.sql, a.toLowerCase())) {
        throw new LecError(
          'E-1105',
          `BAD_ANCHOR: anchor ${a.slice(0, 16)}… is not a canonical BNCT root in valid_anchors history`,
          { httpStatus: 422 },
        );
      }
    }
    return { ok: true, valid: true };
  }

  private purgeExpiredShieldedPending(now: number): void {
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE expires_at <= ?1`, now);
    this.sql.exec(
      `DELETE FROM shielded_pending WHERE txid NOT IN (SELECT txid FROM pending_shielded_nullifiers)
         AND received_at < ?1`,
      now - 3600,
    );
    this.purgeExpiredPendingCm(now);
  }

  /**
   * Validate and enqueue one real `LECS1` shielded bundle (proof verified by the
   * edge `ShieldedVerifier` through `lec-groth16-gate.wasm`).
   *
   *   - wire/policy re-check (`domain_id`, canonical `< q`, `Σ value_balance == fee`)
   *   - anchor must be in canonical anchor history (`422 BAD_ANCHOR`)
   *   - every non-zero `nf` is checked against `shielded_nullifiers` + pending
   *     reservations (`409 NULLIFIER_SPENT`); `nf == 0` dummy actions are skipped
   *     from the nullifier set (so a dummy bundle may be re-submitted freely)
   */
  /**
   * Phase 9B Wave 2B — cheap DO pre-check RPC for `LECS2` (`POST /internal/shield-v2-precheck`).
   * Runs BEFORE any Groth16 verification (CPU DoS protection per Suçuk #756 / Jack #755):
   *   - strict parse + `checkShieldedV2Policy` (canonical `< q`, domain 5,505,026, H-1
   *     signed-64 `Σ vb == unshield_amount`, exit/z→z canonical rules, testnet fee 0,
   *     `ext_data_hash == recomputed`);
   *   - anchors in canonical history (`422 E-1105`);
   *   - nullifiers unique in bundle, unspent (`shielded_nullifiers`), unreserved
   *     (`pending_shielded_nullifiers`) → `409 E-1104`;
   *   - deadline: `deadline_height != 0 && current_height > deadline_height` →
   *     `400 E-1103 DEADLINE_EXPIRED` (current_height = tip_height);
   *   - exit solvency: `shielded_pool_supply_lem >= unshield_amount_lem` else
   *     `409 E-1115 TURNSTILE_VIOLATION`;
   *   - every `cm_out` free (`409 DUPLICATE_CM`).
   * Returns `{ ok: true, tip_height }` so the edge can re-check the deadline before the gate.
   */
  precheckShieldedV2Bundle(bytes: Uint8Array): {
    ok: true;
    tip_height: number;
    bundle_kind: 2 | 8;
    action_kind: 'shielded_transfer' | 'unshield';
    action_weight: number;
    txid: string;
    unshield_amount_lem: string;
    deadline_height: string;
  } {
    const bundle = parseShieldedBundleV2(bytes);
    const policy = checkShieldedV2Policy(bundle);
    if (!policy.ok) throw new LecError('E-1103', policy.message);
    const meta = this.readMeta();
    const tipHeight = meta.tip_height;
    const txidHex = toHex(computeShieldedV2Txid(bytes));
    for (const a of bundle.actions) {
      const anchorHex = toHex(a.anchor);
      if (!isValidAnchor(this.sql, anchorHex)) {
        throw new LecError(
          'E-1105',
          `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}… is not a canonical BNCT root in valid_anchors history`,
          { httpStatus: 422 },
        );
      }
    }
    // Deadline BEFORE any pool/nullifier work (cheap, height-dependent).
    if (isShieldedV2DeadlineExpired(bundle, tipHeight)) {
      throw new LecError(
        'E-1103',
        `DEADLINE_EXPIRED: LECS2 deadline_height ${bundle.deadlineHeight.toString()} < current_height ${tipHeight}`,
        { httpStatus: 400 },
      );
    }
    const seen = new Set<string>();
    for (const nf of policy.spendNullifiers) {
      const hex = toHex(nf);
      if (seen.has(hex)) {
        throw new LecError('E-1104', 'NULLIFIER_SPENT: duplicate nullifier inside LECS2 bundle', { httpStatus: 409 });
      }
      seen.add(hex);
      if (queryOne<{ nf: unknown }>(this.sql, `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`, toBlob(nf))) {
        throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier already spent on chain', { httpStatus: 409 });
      }
      const reserved = queryOne<{ txid: unknown; expires_at: number }>(
        this.sql,
        `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
        toBlob(nf),
      );
      if (reserved && Number(reserved.expires_at) > this.nowSec()) {
        throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier reserved by a pending shielded transaction', {
          httpStatus: 409,
        });
      }
    }
    if (policy.unshieldAmountLem > 0n && this.shieldedPoolSupplyLem() < policy.unshieldAmountLem) {
      throw new LecError(
        'E-1115',
        `TURNSTILE_VIOLATION: unshield_amount_lem ${policy.unshieldAmountLem.toString()} exceeds shielded_pool_supply_lem ${this.shieldedPoolSupplyLem().toString()}`,
        { httpStatus: 409 },
      );
    }
    for (const a of bundle.actions) {
      const cmHex = toHex(a.cmOut);
      const taken = this.cmTakenForNewPending(a.cmOut);
      if (taken !== null && taken !== `stx:${txidHex}`) {
        throw new LecError(
          'E-1104',
          `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}… is ${taken}`,
          { httpStatus: 409 },
        );
      }
    }
    return {
      ok: true,
      tip_height: tipHeight,
      bundle_kind: bundle.kind,
      action_kind: bundle.actionKind === 0x01 ? 'unshield' : 'shielded_transfer',
      action_weight: bundle.actionWeight,
      txid: txidHex,
      unshield_amount_lem: bundle.unshieldAmountLem.toString(),
      deadline_height: bundle.deadlineHeight.toString(),
    };
  }

  /**
   * Phase 9B Wave 2B — validate and enqueue one real `LECS2` shielded bundle
   * (proof verified by the edge `ShieldedV2Verifier` through `lec_groth16_gate_v2.wasm`).
   * Mirrors `submitShieldedBundle` (v1) with the v2 policy, deadline, exit solvency
   * (`E-1115`) and `bundle_version = 2` reservation; dual-track.
   */
  submitShieldedV2Bundle(
    bytes: Uint8Array,
    opts: { nowSec?: number; verified?: boolean } = {},
  ): SubmitShieldedBundleResult {
    const now = opts.nowSec ?? this.nowSec();
    const bundle: ParsedShieldedBundleV2 = parseShieldedBundleV2(bytes);
    const policy = checkShieldedV2Policy(bundle);
    if (!policy.ok) throw new LecError('E-1103', policy.message);
    if (opts.verified !== true) {
      throw new LecError('E-1103', 'PROOF_NOT_VERIFIED: LECS2 bundle requires edge Groth16 v2 verification');
    }
    const txidBytes = computeShieldedV2Txid(bytes);
    const txidHex = toHex(txidBytes);
    const actionKindName = bundle.actionKind === 0x01 ? ('unshield' as const) : ('shielded_transfer' as const);
    const meta = this.readMeta();
    // Deadline is rejected BEFORE any state mutation (impossible to include at tip+1).
    if (bundle.deadlineHeight !== 0n && BigInt(meta.tip_height + 1) > bundle.deadlineHeight) {
      throw new LecError(
        'E-1103',
        `DEADLINE_EXPIRED: LECS2 deadline_height ${bundle.deadlineHeight.toString()} cannot be included at height ${meta.tip_height + 1}`,
        { httpStatus: 400 },
      );
    }
    for (const a of bundle.actions) {
      const anchorHex = toHex(a.anchor);
      if (!isValidAnchor(this.sql, anchorHex)) {
        throw new LecError(
          'E-1105',
          `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}… is not a canonical BNCT root in valid_anchors history`,
          { httpStatus: 422 },
        );
      }
    }
    return this.ctx.storage.transactionSync(() => {
      this.purgeExpiredShieldedPending(now);
      const seen = new Set<string>();
      for (const nf of policy.spendNullifiers) {
        const hex = toHex(nf);
        if (seen.has(hex)) {
          throw new LecError('E-1104', 'NULLIFIER_SPENT: duplicate nullifier inside LECS2 bundle', { httpStatus: 409 });
        }
        seen.add(hex);
        const spent = queryOne<{ nf: unknown }>(
          this.sql,
          `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf),
        );
        if (spent) throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier already spent on chain', { httpStatus: 409 });
        const reserved = queryOne<{ txid: unknown; expires_at: number }>(
          this.sql,
          `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf),
        );
        if (reserved && Number(reserved.expires_at) > now) {
          throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier reserved by a pending shielded transaction', {
            httpStatus: 409,
          });
        }
        if (reserved) {
          this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf = ?1`, toBlob(nf));
        }
      }
      const minedSame = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM shielded_txs WHERE txid = ?1`,
        toBlob(txidBytes),
      );
      if (minedSame) {
        return {
          ok: true as const,
          txid: txidHex,
          state: 'accepted' as const,
          bundleKind: bundle.kind,
          actionWeight: bundle.actionWeight,
          verified: true as const,
          duplicate: true,
          bundleVersion: 2 as const,
          circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
          action_kind: actionKindName,
        };
      }
      const pendingSame = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM shielded_pending WHERE txid = ?1`,
        toBlob(txidBytes),
      );
      if (pendingSame) {
        return {
          ok: true as const,
          txid: txidHex,
          state: 'accepted' as const,
          bundleKind: bundle.kind,
          actionWeight: bundle.actionWeight,
          verified: true as const,
          duplicate: true,
          bundleVersion: 2 as const,
          circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
          action_kind: actionKindName,
        };
      }
      const pendingCount = Number(
        queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shielded_pending WHERE verified = 1`)?.c ?? 0,
      );
      if (pendingCount >= 1024) {
        throw new LecError('E-1107', 'NODE_PAUSED: shielded mempool full (1024 pending shielded bundles)');
      }
      // Exit solvency pre-check (fail-closed E-1115 TURNSTILE_VIOLATION, 409).
      if (policy.unshieldAmountLem > 0n) {
        const pool = this.shieldedPoolSupplyLem();
        if (pool < policy.unshieldAmountLem) {
          throw new LecError(
            'E-1115',
            `TURNSTILE_VIOLATION: unshield_amount_lem ${policy.unshieldAmountLem.toString()} exceeds shielded_pool_supply_lem ${pool.toString()}`,
            { httpStatus: 409 },
          );
        }
      }
      for (const a of bundle.actions) {
        const cmHex = toHex(a.cmOut);
        const reserved = queryOne<{ source: string; ref: string }>(
          this.sql,
          `SELECT source, ref FROM pending_cm WHERE cm = ?1`,
          toBlob(a.cmOut),
        );
        if (reserved && String(reserved.ref) !== `stx:${txidHex}`) {
          throw new LecError(
            'E-1104',
            `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}… is already reserved by pending ${String(reserved.source)} flow`,
            { httpStatus: 409 },
          );
        }
      }
      this.sql.exec(
        `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified, bundle_version) VALUES (?1, ?2, ?3, ?4, ?5, 1, 2)`,
        toBlob(txidBytes),
        bundle.kind,
        bundle.feeLem.toString(10),
        toBlob(bytes),
        now,
      );
      for (const a of bundle.actions) {
        this.reservePendingCm(a.cmOut, 'shielded_tx', `stx:${txidHex}`, now);
      }
      for (const nf of policy.spendNullifiers) {
        this.sql.exec(
          `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          toBlob(nf),
          toBlob(txidBytes),
          now + 3600,
        );
      }
      this.dataWrites += 1 + policy.spendNullifiers.length + bundle.actions.length;
      return {
        ok: true as const,
        txid: txidHex,
        state: 'accepted' as const,
        bundleKind: bundle.kind,
        actionWeight: bundle.actionWeight,
        verified: true as const,
        bundleVersion: 2 as const,
        circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
        action_kind: actionKindName,
      };
    });
  }

  submitShieldedBundle(
    bytes: Uint8Array,
    opts: { nowSec?: number; verified?: boolean } = {},
  ): SubmitShieldedBundleResult {
    // Phase 9B Wave 2B — dual-track dispatch by wire magic (`LECS2` → v2, `LECS1` → v1).
    if (hasShieldedV2Magic(bytes)) return this.submitShieldedV2Bundle(bytes, opts);
    const now = opts.nowSec ?? this.nowSec();
    const bundle: ParsedShieldedBundle = parseShieldedBundle(bytes);
    const policy = checkShieldedPolicy(bundle);
    if (!policy.ok) throw new LecError('E-1103', policy.message);
    if (opts.verified !== true) {
      throw new LecError('E-1103', 'PROOF_NOT_VERIFIED: shielded bundle requires edge Groth16 verification');
    }
    const txidBytes = computeShieldedTxid(bytes);
    const txidHex = toHex(txidBytes);
    for (const a of bundle.actions) {
      const anchorHex = toHex(a.anchor);
      if (!isValidAnchor(this.sql, anchorHex)) {
        throw new LecError(
          'E-1105',
          `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}… is not a canonical BNCT root in valid_anchors history`,
          { httpStatus: 422 },
        );
      }
    }
    return this.ctx.storage.transactionSync(() => {
      this.purgeExpiredShieldedPending(now);
      // Non-zero nullifiers only (dummy actions, nf == 0, never enter seenNf/IMT).
      const seen = new Set<string>();
      for (const nf of policy.spendNullifiers) {
        const hex = toHex(nf);
        if (seen.has(hex)) {
          throw new LecError('E-1104', 'NULLIFIER_SPENT: duplicate nullifier inside shielded bundle');
        }
        seen.add(hex);
        const spent = queryOne<{ nf: unknown }>(
          this.sql,
          `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf),
        );
        if (spent) throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier already spent on chain');
        const reserved = queryOne<{ txid: unknown; expires_at: number }>(
          this.sql,
          `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf),
        );
        if (reserved && Number(reserved.expires_at) > now) {
          throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier reserved by a pending shielded transaction');
        }
        if (reserved) {
          this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf = ?1`, toBlob(nf));
        }
      }
      const minedSame = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM shielded_txs WHERE txid = ?1`,
        toBlob(txidBytes),
      );
      if (minedSame) {
        return {
          ok: true as const,
          txid: txidHex,
          state: 'accepted' as const,
          bundleKind: bundle.kind,
          actionWeight: bundle.actionWeight,
          verified: true as const,
          duplicate: true,
        };
      }
      const pendingSame = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM shielded_pending WHERE txid = ?1`,
        toBlob(txidBytes),
      );
      if (pendingSame) {
        return {
          ok: true as const,
          txid: txidHex,
          state: 'accepted' as const,
          bundleKind: bundle.kind,
          actionWeight: bundle.actionWeight,
          verified: true as const,
          duplicate: true,
        };
      }
      const pendingCount = Number(
        queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM shielded_pending WHERE verified = 1`)?.c ?? 0,
      );
      if (pendingCount >= 1024) {
        throw new LecError('E-1107', 'NODE_PAUSED: shielded mempool full (1024 pending shielded bundles)');
      }
      // Phase 9 Wave 2A — cross-flow UNIQUE(cm): every action `cm_out` (dummy included,
      // they all become NCT leaves) must be free in `pending_cm` (409 DUPLICATE_CM).
      for (const a of bundle.actions) {
        const cmHex = toHex(a.cmOut);
        const reserved = queryOne<{ source: string; ref: string }>(
          this.sql,
          `SELECT source, ref FROM pending_cm WHERE cm = ?1`,
          toBlob(a.cmOut),
        );
        if (reserved && String(reserved.ref) !== `stx:${txidHex}`) {
          throw new LecError(
            'E-1104',
            `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}… is already reserved by pending ${String(reserved.source)} flow`,
            { httpStatus: 409 },
          );
        }
      }
      this.sql.exec(
        `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified) VALUES (?1, ?2, ?3, ?4, ?5, 1)`,
        toBlob(txidBytes),
        bundle.kind,
        bundle.feeLem.toString(10),
        toBlob(bytes),
        now,
      );
      for (const a of bundle.actions) {
        this.reservePendingCm(a.cmOut, 'shielded_tx', `stx:${txidHex}`, now);
      }
      for (const nf of policy.spendNullifiers) {
        this.sql.exec(
          `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          toBlob(nf),
          toBlob(txidBytes),
          now + 3600,
        );
      }
      this.dataWrites += 1 + policy.spendNullifiers.length + bundle.actions.length;
      return {
        ok: true as const,
        txid: txidHex,
        state: 'accepted' as const,
        bundleKind: bundle.kind,
        actionWeight: bundle.actionWeight,
        verified: true as const,
      };
    });
  }

  /**
   * Phase 8B Wave 3 — verified, currently-includable `LECS1` shielded bundles for
   * `GET /v1/work` → `pending.shielded_hex` (oldest first, ≤ 2 bundles / weight ≤ 8).
   *
   * A queued bundle is offered ONLY while it can still be included in the next block:
   *  - canonical `LECS1` parse + policy (`domain_id`, `< q`, `Σ value_balance == fee`);
   *  - every action anchor is still in canonical anchor history (`valid_anchors`);
   *  - every non-zero nullifier is unspent (`shielded_nullifiers`) and still actively
   *    reserved for THIS bundle (`pending_shielded_nullifiers.txid == txid`, not expired);
   *  - it fits the block cap: ≤ `SHIELDED_MAX_BUNDLES_PER_BLOCK` bundles and total
   *    `SHIELDED_MAX_ACTION_WEIGHT` action weight (greedy, oldest first).
   * Stale entries (expired reservation, spent nf, reorged anchor) are skipped, never
   * offered — a block built purely from this list must pass block admission.
   */
  getPendingShieldedHex(nowSec?: number, limit = SHIELDED_MAX_BUNDLES_PER_BLOCK): string[] {
    const now = nowSec ?? this.nowSec();
    const maxCount = Math.max(1, Math.min(Math.floor(limit), SHIELDED_MAX_BUNDLES_PER_BLOCK));
    const rows = queryAll<{ txid: unknown; kind: number; raw: unknown }>(
      this.sql,
      `SELECT txid, kind, raw FROM shielded_pending WHERE verified = 1 ORDER BY received_at ASC, txid ASC LIMIT ?1`,
      Math.max(maxCount * 8, 16),
    );
    const out: string[] = [];
    const chosenNf = new Set<string>();
    let weight = 0;
    // Phase 9B Wave 2B — running exit-solvency budget across the chosen bundles.
    let poolRemaining = this.shieldedPoolSupplyLem();
    const tipHeight = this.readMeta().tip_height;
    for (const r of rows) {
      if (out.length >= maxCount) break;
      if (Number(r.kind) !== 2 && Number(r.kind) !== 8) continue;
      const raw = toBytes(r.raw);
      let actionWeight: number;
      let actions: Array<{ anchor: Uint8Array; nf: Uint8Array; isDummy: boolean }>;
      let spendNullifiers: Uint8Array[];
      let exitAmount = 0n;
      if (hasShieldedV2Magic(raw)) {
        let sb: ParsedShieldedBundleV2;
        try {
          sb = parseShieldedBundleV2(raw);
        } catch {
          continue;
        }
        if (sb.kind !== Number(r.kind)) continue;
        const policy = checkShieldedV2Policy(sb);
        if (!policy.ok) continue;
        // Deadline vs the next block height (a bundle that can no longer be included is stale).
        if (sb.deadlineHeight !== 0n && BigInt(tipHeight + 1) > sb.deadlineHeight) continue;
        if (policy.unshieldAmountLem > 0n && policy.unshieldAmountLem > poolRemaining) continue;
        exitAmount = policy.unshieldAmountLem;
        actionWeight = sb.actionWeight;
        actions = sb.actions;
        spendNullifiers = policy.spendNullifiers;
      } else {
        let sb: ParsedShieldedBundle;
        try {
          sb = parseShieldedBundle(raw);
        } catch {
          continue;
        }
        if (sb.kind !== Number(r.kind)) continue;
        const policy = checkShieldedPolicy(sb);
        if (!policy.ok) continue;
        actionWeight = sb.actionWeight;
        actions = sb.actions;
        spendNullifiers = policy.spendNullifiers;
      }
      if (weight + actionWeight > SHIELDED_MAX_ACTION_WEIGHT) continue;
      const txidHex = toHex(toBytes(r.txid));
      let ok = true;
      for (const a of actions) {
        if (!isValidAnchor(this.sql, toHex(a.anchor))) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
      for (const nf of spendNullifiers) {
        const hex = toHex(nf);
        if (chosenNf.has(hex)) {
          ok = false;
          break;
        }
        const spent = queryOne<{ nf: unknown }>(this.sql, `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`, toBlob(nf));
        if (spent) {
          ok = false;
          break;
        }
        const reservation = queryOne<{ txid: unknown; expires_at: number }>(
          this.sql,
          `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf),
        );
        if (
          !reservation ||
          Number(reservation.expires_at) <= now ||
          toHex(toBytes(reservation.txid)) !== txidHex
        ) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
      if (exitAmount > 0n) poolRemaining -= exitAmount;
      for (const nf of spendNullifiers) chosenNf.add(toHex(nf));
      weight += actionWeight;
      out.push(toHex(raw));
    }
    return out;
  }

  /** Spend nullifiers + output commitments of one parsed MASP v3 item. */
  private maspItemNullifiersAndCms(item: ParsedMaspItem): { nfs: Uint8Array[]; cms: Uint8Array[] } {
    if (item.kind === 'lecs3') {
      return { nfs: [...item.lecs3.spendNullifiers], cms: [...item.lecs3.outputCms] };
    }
    if (item.kind === 'lecm3') {
      return { nfs: [], cms: [...item.lecm3.cmOut] };
    }
    return {
      nfs: item.feeBundle ? [...item.feeBundle.spendNullifiers] : [],
      cms: [
        ...(item.feeBundle ? [...item.feeBundle.outputCms] : []),
        ...(item.mint ? [...item.mint.cmOut] : []),
      ],
    };
  }

  /**
   * Phase 14C — drop one pending flow that lost a reservation race: delete the pending
   * row plus every reservation it still holds (`masp_pending_cm`,
   * `pending_shielded_nullifiers`, legacy `pending_cm`, `shielded_pending`). Keeps the
   * pending tables free of stale rows that could never be included again.
   */
  private evictPendingHolder(holderTxid: Uint8Array): void {
    const hex = toHex(holderTxid);
    this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, hex);
    this.sql.exec(`DELETE FROM masp_pending_cm WHERE ref = ?1`, `masp:${hex}`);
    this.sql.exec(`DELETE FROM shielded_pending WHERE txid = ?1`, toBlob(holderTxid));
    this.sql.exec(`DELETE FROM pending_cm WHERE ref = ?1`, `stx:${hex}`);
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE txid = ?1`, toBlob(holderTxid));
  }

  /**
   * Phase 14C — verified, currently-includable MASP v3 items for `GET /v1/work` →
   * `pending.masp_hex` (oldest first, ≤ `MAX_MASP_PROOFS_PER_BLOCK = 2`, ≤ 4,096 B each).
   *
   * Mirrors `getPendingShieldedHex`: every offered item is re-validated against chain
   * state at the next block height (`parseMaspItem`: canonical anchors, unspent
   * nullifiers, fresh commitments, deadline, asset registry/supply, voucher nonces) so
   * a `LECBLK5` block built purely from this list passes `admitBlock`. Two selected items
   * never share a nullifier or commitment (an in-block PK collision would roll back the
   * whole block).
   *
   * Phase 14H audit — Head-of-Line Poisoning fix: a queued row that is **hard-invalid**
   * at `tip_height + 1` (expired deadline, anchor outside the window, already-spent
   * nullifier, commitment already a leaf, used voucher nonce, renounced mint authority,
   * exceeded max_supply / symbol taken / asset cap, already mined, malformed) can never
   * become includable again and is evicted here (`masp_pending` + `masp_pending_cm` +
   * `pending_shielded_nullifiers`). Without this, the scan window would keep returning
   * only stale rows and the block producer would see an empty `pending.masp_hex` forever.
   * Rows whose rejection is transient (`reserved by a pending transaction` / pool
   * underflow that a pending mint can top up) stay queued untouched.
   */
  getPendingMaspHex(
    nowSec?: number,
    limit = MAX_MASP_PROOFS_PER_BLOCK,
    opts: { readOnly?: boolean } = {},
  ): string[] {
    const now = nowSec ?? this.nowSec();
    if (!opts.readOnly) this.purgeExpiredMaspPending(now);
    const meta = this.readMeta();
    const nextHeight = meta.tip_height + 1;
    if (!this.isMaspV3ActiveAt(nextHeight)) return [];
    const maxCount = Math.max(1, Math.min(Math.floor(limit), MAX_MASP_PROOFS_PER_BLOCK));
    // The verified queue is capped at 256 rows (`submitMaspItem`) — one bounded scan
    // walks past any stale prefix until enough includable items are found (or the queue
    // is exhausted) while evicting hard-invalid rows on the way. Phase 16C: `readOnly`
    // skips every eviction (used by the public GET status view — a read must not write).
    const rows = queryAll<{ txid_hex: string; raw: unknown; signer_pk_hex: string | null }>(
      this.sql,
      `SELECT txid_hex, raw, signer_pk_hex FROM masp_pending WHERE verified = 1 ORDER BY received_at ASC, txid_hex ASC LIMIT 256`,
    );
    const out: string[] = [];
    const chosenNfs = new Set<string>();
    const chosenCms = new Set<string>();
    let chosenProofWeight = 0;
    // Phase 17B — running per-asset mint totals so the selected batch itself never
    // exceeds `max_supply` / `ASSET_MAX_SUPPLY_BASE`, plus chosen CREATE asset ids and
    // symbols to avoid two same-block creations that would collide on insert.
    const chosenMintAdds = new Map<string, bigint>();
    const chosenCreateAssets = new Set<string>();
    const chosenCreateSymbols = new Set<string>();
    for (const r of rows) {
      if (out.length >= maxCount) break;
      const rowTxidHex = String(r.txid_hex).toLowerCase();
      const rowSignerHex = r.signer_pk_hex ? String(r.signer_pk_hex).toLowerCase() : null;
      const raw = toBytes(r.raw);
      if (raw.length === 0 || raw.length > MAX_MASP_ITEM_BYTES) {
        if (!opts.readOnly) this.evictMaspPendingRow(rowTxidHex);
        continue;
      }
      let item: ParsedMaspItem;
      try {
        item = this.parseMaspItem(raw, { atHeight: nextHeight, now });
      } catch (err) {
        if (!opts.readOnly && !isTransientMaspPendingError(err)) this.evictMaspPendingRow(rowTxidHex);
        continue;
      }
      if (item.txidHex !== rowTxidHex) {
        if (!opts.readOnly) this.evictMaspPendingRow(rowTxidHex);
        continue;
      }
      // Phase 24C (P1-1) — a queued LECMA1 op that needs mint authority is only includable
      // if the signer accepted at submission is still the current `mint_authority_pk`.
      // After a `TRANSFER_OWNER` / `RENOUNCE_MINT` the stale row can never be included
      // (the admission signature check would reject any block carrying it) ⇒ evict it
      // here (row + reservations) so it never head-of-line blocks the chain for 72 h.
      if (item.kind === 'lecma1' && item.lecma1.op !== LECMA1_OP_CREATE_ASSET) {
        const assetIdHex = toHex((item.lecma1.body as { assetId: Uint8Array }).assetId);
        const expectedSigner = this.maspAssetRow(assetIdHex)?.mint_authority_pk ?? null;
        // Fail closed on a missing recorded signer too (pre-migration rows): the row cannot
        // be proven to match the current authority and must not be offered again.
        if (
          expectedSigner === null ||
          rowSignerHex === null ||
          rowSignerHex !== expectedSigner.toLowerCase()
        ) {
          if (!opts.readOnly) this.evictMaspPendingRow(rowTxidHex);
          continue;
        }
      }
      // Phase 14F — never offer a combination whose Groth16 proof weight exceeds the
      // block budget (e.g. CREATE has_mint=1 = 2 proofs + any other proof).
      const weight = maspItemProofWeight(item);
      if (chosenProofWeight + weight > maxCount) continue;
      if (
        queryOne<{ txid_hex: string }>(
          this.sql,
          `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`,
          item.txidHex,
        )
      ) {
        if (!opts.readOnly) this.evictMaspPendingRow(item.txidHex);
        continue;
      }
      const { nfs, cms } = this.maspItemNullifiersAndCms(item);
      if (nfs.some((nf) => chosenNfs.has(toHex(nf))) || cms.some((cm) => chosenCms.has(toHex(cm)))) continue;
      // Phase 17B — running in-batch cap / duplicate checks for LECMA1 items.
      if (item.kind === 'lecma1' && item.lecma1.op === LECMA1_OP_MINT) {
        const body = item.lecma1.body as ParsedLecma1Mint;
        const assetIdHex = toHex(body.assetId);
        const asset = this.maspAssetRow(assetIdHex);
        if (!asset || asset.mint_authority_pk === null) continue;
        const nextTotal =
          BigInt(asset.total_supply_u64) + (chosenMintAdds.get(assetIdHex) ?? 0n) + body.amount;
        if (nextTotal > BigInt(asset.max_supply_u64) || nextTotal > ASSET_MAX_SUPPLY_BASE) continue;
      }
      if (item.kind === 'lecma1' && item.lecma1.op === LECMA1_OP_CREATE_ASSET) {
        const val = item.create!;
        const symbolLc = val.symbol.toLowerCase();
        if (chosenCreateAssets.has(val.assetIdHex) || chosenCreateSymbols.has(symbolLc)) continue;
      }
      for (const nf of nfs) chosenNfs.add(toHex(nf));
      for (const cm of cms) chosenCms.add(toHex(cm));
      if (item.kind === 'lecma1' && item.lecma1.op === LECMA1_OP_MINT) {
        const body = item.lecma1.body as ParsedLecma1Mint;
        const assetIdHex = toHex(body.assetId);
        chosenMintAdds.set(assetIdHex, (chosenMintAdds.get(assetIdHex) ?? 0n) + body.amount);
      }
      if (item.kind === 'lecma1' && item.lecma1.op === LECMA1_OP_CREATE_ASSET) {
        const val = item.create!;
        chosenCreateAssets.add(val.assetIdHex);
        chosenCreateSymbols.add(val.symbol.toLowerCase());
      }
      chosenProofWeight += weight;
      out.push(toHex(raw));
    }
    return out;
  }

  /** Evict one `masp_pending` row by its stored txid hex (malformed hex ⇒ row-only delete). */
  private evictMaspPendingRow(txidHex: string): void {
    const hex = txidHex.toLowerCase();
    if (isHexOfLength(hex, 32)) {
      this.evictPendingHolder(fromHex(hex));
    } else {
      this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, txidHex);
    }
  }

  /** Mark a queued bundle as proof-verified (called by the edge Groth16 gate). */
  markBundleVerified(txidHex: string): boolean {
    if (!isHexOfLength(txidHex, 32)) throw new LecError('E-1103', 'txid must be 32-byte hex');
    const now = this.nowSec();
    return this.ctx.storage.transactionSync(() => {
      const row = queryOne<{ txid: unknown }>(
        this.sql,
        `UPDATE pending_txs SET verified = 1 WHERE txid = ?1 AND verified = 0 RETURNING txid`,
        toBlob(fromHex(txidHex)),
      );
      if (!row) return false;
      // A newly verified bundle now reserves its nullifiers (unverified rows never do).
      const payloadRow = queryOne<{ payload: unknown }>(
        this.sql,
        `SELECT payload FROM pending_txs WHERE txid = ?1`,
        toBlob(fromHex(txidHex)),
      );
      if (payloadRow) {
        try {
          const b = parseBundle(toBytes(payloadRow.payload));
          for (const nf of b.nullifiers) {
            this.sql.exec(
              `INSERT INTO pending_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              toBlob(nf),
              toBlob(fromHex(txidHex)),
              now + 3600,
            );
          }
        } catch {
          /* malformed payload cannot be verified later */
        }
      }
      this.dataWrites++;
      return true;
    });
  }

  // ─────────── Block admission (P0-04) ───────────

  /**
   * Admit a candidate block. All heavy verification (LWMA/PoW/Groth16 proofs)
   * happens on the edge; the DO enforces the structural shape gate, chain
   * linkage, nullifier uniqueness, timestamp rules, QC phase and applies state
   * inside ONE synchronous transaction.
   */
  admitBlock(candidate: BlockCandidateInput, nowSec?: number): AdmitBlockResult {
    const now = nowSec ?? this.nowSec();
    // 1) P0-04 shape gate: parse every bundle and validate aggregate weight.
    const parsed: ParsedBundle[] = candidate.bundles.map((b) => parseBundle(b.bytes));
    const actionWeight = assertBlockShape(parsed);
    for (let i = 0; i < parsed.length; i++) {
      if (!candidate.bundles[i]!.proofVerified) {
        throw new LecError('E-1103', `PROOF_NOT_VERIFIED: bundle ${i} has no edge Groth16 attestation`);
      }
    }
    if (parsed.length > MAX_BUNDLES_PER_BLOCK) {
      throw new LecError('E-1112', `block carries ${parsed.length} bundles > ${MAX_BUNDLES_PER_BLOCK}`);
    }
    // Phase 8B Wave 2 — parse + shape-check real `LECS1` shielded bundles.
    const shieldedInputs = candidate.shieldedBundles ?? [];
    if (shieldedInputs.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
      throw new LecError(
        'E-1112',
        `block carries ${shieldedInputs.length} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`,
      );
    }
    const parsedShielded: ParsedShieldedBundle[] = [];
    const parsedShieldedV2: ParsedShieldedBundleV2[] = [];
    // Phase 9B Wave 2B — wire-order union of v1/v2 shielded bundles (leaf order,
    // txid and nullifier loops all follow wire order across both tracks).
    const shieldedItems: Array<{ v: 1; sb: ParsedShieldedBundle } | { v: 2; sb: ParsedShieldedBundleV2 }> = [];
    let shieldedWeight = 0;
    for (let i = 0; i < shieldedInputs.length; i++) {
      if (!shieldedInputs[i]!.proofVerified) {
        throw new LecError('E-1103', `PROOF_NOT_VERIFIED: shielded bundle ${i} has no edge Groth16 attestation`);
      }
      const rawSb = shieldedInputs[i]!.bytes;
      if (hasShieldedV2Magic(rawSb)) {
        // Phase 9B Wave 2B — dual-track: `LECS2` (circuit v2, domain 5,505,026).
        const sb = parseShieldedBundleV2(rawSb);
        const policy = checkShieldedV2Policy(sb);
        if (!policy.ok) throw new LecError('E-1103', policy.message);
        // Deadline vs this block height (fail-closed before any state write / proof work).
        if (sb.deadlineHeight !== 0n && BigInt(candidate.height) > sb.deadlineHeight) {
          throw new LecError(
            'E-1103',
            `DEADLINE_EXPIRED: LECS2 shielded bundle ${i} deadline_height ${sb.deadlineHeight.toString()} < block height ${candidate.height}`,
            { httpStatus: 400 },
          );
        }
        parsedShieldedV2.push(sb);
        shieldedItems.push({ v: 2, sb });
        shieldedWeight += sb.actionWeight;
      } else {
        const sb = parseShieldedBundle(rawSb);
        const policy = checkShieldedPolicy(sb);
        if (!policy.ok) throw new LecError('E-1103', policy.message);
        parsedShielded.push(sb);
        shieldedItems.push({ v: 1, sb });
        shieldedWeight += sb.actionWeight;
      }
    }
    if (shieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
      throw new LecError(
        'E-1112',
        `shielded action weight ${shieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`,
      );
    }
    // Phase 9B Wave 2B (D-12, Jack #755) — whole-block exit solvency simulation BEFORE
    // any state write: `shielded_pool_supply >= unshield_lem` (u64 > 0), fail-closed
    // `E-1115 TURNSTILE_VIOLATION` (409). A throw rolls back the whole transaction.
    if (parsedShieldedV2.length > 0) {
      let poolSim = this.shieldedPoolSupplyLem();
      for (const it of shieldedItems) {
        if (it.v !== 2) continue;
        const amt = it.sb.unshieldAmountLem;
        if (amt === 0n) continue;
        if (amt > poolSim) {
          throw new LecError(
            'E-1115',
            `TURNSTILE_VIOLATION: unshield_amount_lem ${amt.toString()} exceeds shielded_pool_supply_lem ${poolSim.toString()}`,
            { httpStatus: 409 },
          );
        }
        poolSim -= amt;
      }
    }
    // Phase 8B Wave 7C-3 — `LECBLK4` shielded-mint records (`LECSM1`): shape,
    // canonical cm/value/nonce, operator signature attestation, faucet gate and
    // pinned operator key BEFORE any state write.
    const mintInputs = candidate.shieldedMints ?? [];
    if (mintInputs.length > SHIELDED_MAX_MINTS_WIRE) {
      throw new LecError(
        'E-1112',
        `block carries ${mintInputs.length} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`,
      );
    }
    const parsedMints: ParsedShieldedMintRecord[] = [];
    if (mintInputs.length > 0) {
      const faucetEnabledHere = isFaucetEnabled({
        TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
        CHAIN_ID: this.env.CHAIN_ID,
        NETWORK_ID: this.env.NETWORK_ID,
      });
      if (!faucetEnabledHere) {
        throw new LecError('E-1103', 'FAUCET_DISABLED: shielded mint in block but the testnet faucet is disabled');
      }
      const expectedFaucet = candidate.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
      if (!expectedFaucet) {
        throw new LecError(
          'E-1103',
          'FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot validate a shielded mint without the pinned faucet operator pubkey',
        );
      }
      for (let i = 0; i < mintInputs.length; i++) {
        if (!mintInputs[i]!.sigVerified) {
          throw new LecError('E-1103', `MINT_SIG_NOT_VERIFIED: shielded mint ${i} has no verified Ed25519 attestation`);
        }
        const rec = parseShieldedMintRecord(mintInputs[i]!.bytes);
        if (rec.faucetPkHex !== expectedFaucet.toLowerCase()) {
          throw new LecError('E-1103', `MINT_OPERATOR_MISMATCH: shielded mint ${i} faucet_pk does not match the pinned operator key`);
        }
        parsedMints.push(rec);
      }
    }
    // Phase 14C — MASP v3 block items (`LECBLK5`): proof attestation, ≤ 2 proofs budget,
    // cheap state checks (anchors / nullifiers / commitments / asset registry) BEFORE
    // any state write. `H` set ⇒ v3 active only from `H` (`E-1124` before).
    const maspInputs = candidate.maspItems ?? [];
    if (maspInputs.length > 0 && !this.isMaspV3ActiveAt(candidate.height)) {
      throw new LecError(
        'E-1124',
        `V3_NOT_ACTIVE: block ${candidate.height} carries MASP v3 items before SHIELDED_ONLY_HEIGHT ${this.shieldedOnlyHeight()}`,
      );
    }
    if (maspInputs.length > MAX_MASP_PROOFS_PER_BLOCK) {
      throw new LecError(
        'E-1115',
        `BLOCK_CPU_BUDGET: block carries ${maspInputs.length} MASP v3 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`,
      );
    }
    const parsedMasp: ParsedMaspItem[] = [];
    for (let i = 0; i < maspInputs.length; i++) {
      const mi = maspInputs[i]!;
      if (!mi.proofVerified) {
        throw new LecError('E-1103', `PROOF_NOT_VERIFIED: MASP v3 item ${i} has no edge gate-v3 attestation`);
      }
      const parsedItem = this.parseMaspItem(mi.bytes, { atHeight: candidate.height, now });
      if (parsedItem.kind === 'lecma1' && mi.signerPkHex !== undefined) {
        parsedItem.signerPkHex = mi.signerPkHex === null ? null : mi.signerPkHex.toLowerCase();
      }
      parsedMasp.push(parsedItem);
    }
    // Phase 14F — block-level Groth16 v3 proof budget (≤ 2 proofs): an embedded
    // `MintNoteCircuit` proof (CREATE has_mint=1 / MINT) counts as its own proof.
    const maspProofWeight = parsedMasp.reduce((sum, it) => sum + maspItemProofWeight(it), 0);
    if (maspProofWeight > MAX_MASP_PROOFS_PER_BLOCK) {
      throw new LecError(
        'E-1115',
        `BLOCK_CPU_BUDGET: block carries ${maspProofWeight} MASP v3 Groth16 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`,
      );
    }
    if (!isHexOfLength(candidate.hash, 32) || !isHexOfLength(candidate.prevHash, 32)) {
      throw new LecError('E-1103', 'block hash/prevHash must be 32-byte hex');
    }
    // Phase 8B Wave 4 — canonical block body commitment: always computed over the
    // complete body in wire order (legacy bundles, LECT1 public txs, LECS1 shielded
    // bundles, LECSM1 shielded mints, MASP v3 items). When the caller supplies
    // `bodyRoot` (the `/internal/block` handler and `syncBranch` always do) it must
    // equal the computed digest, fail-closed.
    const computedBodyRoot = computeBodyRootHex(
      candidate.bundles.map((b) => b.bytes),
      (candidate.publicTxs ?? []).map((p) => p.bytes),
      (candidate.shieldedBundles ?? []).map((s) => s.bytes),
      (candidate.shieldedMints ?? []).map((m) => m.bytes),
      (candidate.maspItems ?? []).map((m) => m.bytes),
    );
    if (candidate.bodyRoot !== undefined) {
      if (typeof candidate.bodyRoot !== 'string' || !/^[0-9a-f]{64}$/i.test(candidate.bodyRoot)) {
        throw new LecError('E-1103', 'BODY_ROOT_INVALID: body_root must be 32-byte hex');
      }
      if (candidate.bodyRoot.toLowerCase() !== computedBodyRoot) {
        throw new LecError(
          'E-1103',
          `BODY_ROOT_MISMATCH: declared body_root ${candidate.bodyRoot.toLowerCase().slice(0, 16)}… != computed ${computedBodyRoot.slice(0, 16)}…`,
        );
      }
    }
    const computedBlockId = computeBlockIdHex(candidate.hash.toLowerCase(), computedBodyRoot);
    const meta = this.readMeta();
    for (const b of parsed) {
      if (b.circuitVersion !== meta.circuit_version) {
        throw new LecError(
          'E-1109',
          `CIRCUIT_VERSION_MISMATCH: bundle circuit_version ${b.circuitVersion} != active ${meta.circuit_version}`,
        );
      }
    }
    // Phase 8 Wave 2A: parse + shape-check LECT1 public txs (LECBLK2).
    const publicInputs = candidate.publicTxs ?? [];
    if (publicInputs.length > PUBLIC_BLOCK_MAX_TXS) {
      throw new LecError('E-1112', `block carries ${publicInputs.length} public txs > ${PUBLIC_BLOCK_MAX_TXS}`);
    }
    const parsedPublic: Array<{
      any: AnyPublicTx;
      tx: Lect1Tx | null;
      raw: Uint8Array;
      txid: Uint8Array;
      txidHex: string;
    }> = [];
    {
      const seenBlockOutpoints = new Set<string>();
      const seenTxids = new Set<string>();
      for (let i = 0; i < publicInputs.length; i++) {
        const pi = publicInputs[i]!;
        if (!pi.sigVerified) {
          throw new LecError('E-1103', `PUBLIC_TX_NOT_VERIFIED: public tx ${i} has no edge Ed25519 attestation`);
        }
        const any = parsePublicTxAny(pi.bytes);
        if (toHex(any.genesisHash) !== meta.genesis_hash.toLowerCase()) {
          throw new LecError('E-1103', `GENESIS_MISMATCH: public tx ${i} genesis_hash does not match this chain`);
        }
        if (any.family !== 'lect1') {
          const tokenTx = any.family === 'lectk1' ? any.lectk1! : any.lecamm1!;
          if (toHex(tokenTx.chainIdHash) !== toHex(chainIdHashOf(meta.chain_id))) {
            throw new LecError('E-1103', 'CHAIN_ID_MISMATCH: token tx chain_id_hash does not match this chain');
          }
        }
        const txid = any.txid;
        const txidHex = any.txidHex;
        if (seenTxids.has(txidHex)) {
          throw new LecError('E-1104', `DUPLICATE_TXID: public tx ${txidHex} appears twice in one block`, { httpStatus: 409 });
        }
        seenTxids.add(txidHex);
        for (const inp of any.inputs) {
          const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
          if (seenBlockOutpoints.has(key)) {
            throw new LecError(
              'E-1104',
              `NULLIFIER_SPENT: duplicate outpoint ${key} across two public txs in one block`,
              { httpStatus: 409 },
            );
          }
          seenBlockOutpoints.add(key);
        }
        parsedPublic.push({ any, tx: any.lect1 ?? null, raw: pi.bytes, txid, txidHex });
      }
    }
    const parsedTokenCount = parsedPublic.filter((p) => p.any.family !== 'lect1').length;
    // Phase 9 Wave 2A — `Shield` (`LECT1 kind=3`) block-local pre-checks: three-layer
    // UNIQUE(cm) (in-block Set + mined `nct_leaves` + `shield_txs`/`shielded_minted`/
    // pending mint). Any collision rejects the WHOLE block with 409 DUPLICATE_CM.
    const parsedShieldTxs: Array<{ tx: Lect1Tx; txid: Uint8Array; txidHex: string }> = [];
    for (const p of parsedPublic) {
      if (p.tx && p.tx.kind === LECT1_KIND_SHIELD) parsedShieldTxs.push({ tx: p.tx, txid: p.txid, txidHex: p.txidHex });
    }
    if (parsedShieldTxs.length > 0) {
      const blockLeafCms = new Set<string>();
      for (const it of shieldedItems) {
        for (const a of it.sb.actions) {
          const hex = toHex(a.cmOut);
          if (blockLeafCms.has(hex)) {
            throw new LecError('E-1104', `DUPLICATE_CM: shielded cm_out ${hex.slice(0, 16)}… repeats inside one block`, { httpStatus: 409 });
          }
          blockLeafCms.add(hex);
          if (nctLeafExists(this.sql, a.cmOut)) {
            throw new LecError('E-1104', `DUPLICATE_CM: shielded cm_out ${hex.slice(0, 16)}… is already an NCT leaf`, { httpStatus: 409 });
          }
        }
      }
      for (const rec of parsedMints) {
        if (blockLeafCms.has(rec.cmHex)) {
          throw new LecError('E-1104', `DUPLICATE_CM: shielded mint cm ${rec.cmHex.slice(0, 16)}… repeats inside one block`, { httpStatus: 409 });
        }
        blockLeafCms.add(rec.cmHex);
      }
      for (const st of parsedShieldTxs) {
        const cm = st.tx.cmOut!;
        const hex = toHex(cm);
        if (blockLeafCms.has(hex)) {
          throw new LecError('E-1104', `DUPLICATE_CM: shield cm ${hex.slice(0, 16)}… collides with another leaf in the same block`, { httpStatus: 409 });
        }
        blockLeafCms.add(hex);
        const taken = this.cmTakenForNewPending(cm);
        if (taken !== null) {
          throw new LecError('E-1104', `DUPLICATE_CM: commitment ${hex.slice(0, 16)}… is ${taken}`, { httpStatus: 409 });
        }
        if (queryOne<{ cm: unknown }>(this.sql, `SELECT cm FROM shield_txs WHERE cm = ?1`, toBlob(cm))) {
          throw new LecError('E-1104', `DUPLICATE_CM: commitment ${hex.slice(0, 16)}… was already used by a shield tx`, { httpStatus: 409 });
        }
      }
    }
    // 2) Chain linkage + timestamp rules.
    // Phase 14C — Shielded-Only cutover (`SHIELDED_ONLY_HEIGHT`): blocks at/after `H`
    // carry MASP v3 items only; any legacy section is invalid (`E-1123`, 410).
    if (this.isShieldedOnlyNextHeight(candidate.height)) {
      if (
        parsed.length > 0 ||
        parsedPublic.length > 0 ||
        shieldedItems.length > 0 ||
        parsedMints.length > 0 ||
        parsedShieldTxs.length > 0
      ) {
        throw new LecError(
          'E-1123',
          `LEGACY_SOURCE_FORBIDDEN: block ${candidate.height} >= SHIELDED_ONLY_HEIGHT ${this.shieldedOnlyHeight()} carries legacy sections`,
          { httpStatus: 410 },
        );
      }
    }
    if (candidate.height !== meta.tip_height + 1) {
      throw new LecError('E-1105', `BAD_PARENT: height ${candidate.height} != tip+1 (${meta.tip_height + 1})`);
    }
    if (candidate.prevHash.toLowerCase() !== meta.tip_hash.toLowerCase()) {
      throw new LecError('E-1105', 'BAD_PARENT: prev_hash does not match tip');
    }
    if (!Number.isSafeInteger(candidate.timestamp)) {
      throw new LecError('E-1110', 'POW_INVALID: non-integer timestamp');
    }
    const mtp = this.medianTimePast11();
    const minTs = Math.max(meta.tip_timestamp, mtp);
    if (!(candidate.timestamp > minTs)) {
      throw new LecError('E-1110', `POW_INVALID: timestamp ${candidate.timestamp} must exceed max(parent, MTP(11)) = ${minTs}`);
    }
    if (candidate.timestamp > now + 90) {
      throw new LecError('E-1110', `POW_INVALID: timestamp ${candidate.timestamp} is more than 90s in the future`);
    }
    // Target must be a positive decimal integer string.
    if (typeof candidate.target !== 'string' || !/^\d+$/.test(candidate.target) || candidate.target === '0') {
      throw new LecError('E-1110', 'POW_INVALID: target must be a positive decimal integer');
    }

    // 2b) Canonical 316-byte header check (always supplied by /v1/block): full
    //     LEC-Light-PoW contract re-validated inside the DO (defense in depth) —
    //     header ↔ candidate/meta binding, LWMA expected target, BLAKE3 PoW,
    //     canonical header hash == candidate.hash, and the empty-block guard.
    if (candidate.header) {
      if (candidate.header.length !== CLOUD_HEADER_BYTES) {
        throw new LecError(
          'E-1103',
          `CANONICAL_HEADER: header must be exactly ${CLOUD_HEADER_BYTES} bytes, got ${candidate.header.length}`,
        );
      }
      const h = decodeLightPowHeader(candidate.header);
      if (BigInt(candidate.target) !== h.target << 192n) {
        throw new LecError('E-1110', 'POW_INVALID: candidate target != header.target << 192');
      }
      if (h.height !== BigInt(candidate.height)) {
        throw new LecError('E-1105', 'BAD_PARENT: header height != candidate height');
      }
      if (toHex(h.prevHash) !== candidate.prevHash.toLowerCase()) {
        throw new LecError('E-1105', 'BAD_PARENT: header prev_hash != candidate prevHash');
      }
      if (h.timestamp !== BigInt(candidate.timestamp)) {
        throw new LecError('E-1110', 'POW_INVALID: header timestamp != candidate timestamp');
      }
      if (h.nonce !== BigInt(candidate.nonce)) {
        throw new LecError('E-1110', 'POW_INVALID: header nonce != candidate nonce');
      }
      if (h.networkId !== meta.network_id) {
        throw new LecError('E-1110', 'POW_INVALID: header network_id mismatch');
      }
      if (h.circuitVersion !== meta.circuit_version) {
        throw new LecError('E-1109', 'CIRCUIT_VERSION_MISMATCH: header circuit_version mismatch');
      }
      const rootMatches =
        noteRootMatchesHeader(meta.note_tree_size, meta.note_root, toHex(h.noteRoot)) &&
        toHex(h.nullifierRoot) === meta.nullifier_root.toLowerCase() &&
        toHex(h.valuePoolsRoot) === meta.value_pools_root.toLowerCase() &&
        toHex(h.turnstileRoot) === meta.turnstile_root.toLowerCase() &&
        toHex(h.validatorSetRoot) === meta.validator_set_root.toLowerCase() &&
        h.noteTreeSize === BigInt(meta.note_tree_size) &&
        h.nullifierTreeSize === BigInt(meta.nullifier_tree_size) &&
        h.feeStep === BigInt(meta.fee_step);
      if (!rootMatches) {
        throw new LecError('E-1105', 'BAD_PARENT: header state commitment does not match the tip state');
      }
      const win = this.getPowWindow(LWMA1_N + 1);
      const timestamps = win.window.map((r) => BigInt(r.timestamp));
      const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), timestamps);
      if (h.target !== expectedTarget) {
        throw new LecError(
          'E-1110',
          `POW_INVALID: header target ${h.target.toString()} != LWMA expected_target ${expectedTarget.toString()}`,
        );
      }
      const pow = verifyLightPow(h, candidate.header, {
        genesisHash: meta.genesis_hash,
        chainId: meta.chain_id,
      });
      if (pow.powHashHex !== candidate.hash.toLowerCase()) {
        throw new LecError('E-1110', 'POW_INVALID: candidate hash != canonical BLAKE3 header hash');
      }
      // Phase 16F (BUG-A) — MASP v3 `LECBLK5` items (`LECM3`/`LECS3`/`LECMA1`) are real
      // block payload: count them so a MASP-only block is never treated as empty by the
      // anti-starvation guard (otherwise 3 MASP-only blocks on the Shielded-Only chain
      // would lock out every following MASP block with `E-1110 EMPTY_BLOCK_GUARD`).
      assertEmptyBlockAllowed({
        bundleCount:
          parsed.length + parsedPublic.length + shieldedItems.length + parsedMints.length + parsedMasp.length,
        consecutiveEmptyBlocks: win.consecutive_empty_blocks,
        verifiedPendingTxs: win.mempool.verified_pending,
      });
    }
    // 3) QC + transition validation.
    let nextMeta: ChainMeta = { ...meta };
    const epoch = Math.floor(candidate.height / EPOCH_BLOCKS);
    const isBoundary = candidate.height % EPOCH_BLOCKS === 0;
    let qcValidated = false;

    if (candidate.transition) {
      if (!candidate.qc) throw new LecError('E-1103', 'QC_INVALID: transition requires a bootstrap 5/7 QC');
      nextMeta = applyValidatorSetTransition(nextMeta, candidate.transition, candidate.qc, { nowSec: now });
      qcValidated = true; // the transition QC was fully validated against the pre-transition set
    }
    // Bootstrap window extension when the epoch boundary arrives with < 4 bonded validators.
    if (nextMeta.qc_phase === 'bootstrap_5_7' && epoch >= nextMeta.bootstrap_epoch_end) {
      const win = evaluateBootstrapWindow(nextMeta, epoch);
      if (win.extended) nextMeta.bootstrap_epoch_end = win.endEpoch;
    }
    let finalized = false;
    if (candidate.qc && !qcValidated) {
      const qcCheck = validateQcForMeta(candidate.qc, nextMeta);
      if (!qcCheck.ok) {
        throw new LecError('E-1103', `QC_INVALID: ${qcCheck.reason ?? 'quorum not met'} (${qcCheck.count}/${qcCheck.required})`);
      }
      qcValidated = true;
    }
    if (candidate.qc && qcValidated) {
      if (candidate.qc.checkpoint_hash.toLowerCase() !== candidate.hash.toLowerCase()) {
        throw new LecError('E-1103', 'QC_INVALID: QC checkpoint_hash must equal block hash');
      }
      if (isBoundary) finalized = true;
    }

    // 4) Duplicate / spent nullifier checks.
    const seenNf = new Set<string>();
    for (const b of parsed) {
      for (const nf of b.nullifiers) {
        const hex = toHex(nf);
        if (seenNf.has(hex)) throw new LecError('E-1104', 'NULLIFIER_SPENT: duplicate nullifier inside block');
        seenNf.add(hex);
        const spent = queryOne<{ nf: unknown }>(this.sql, `SELECT nf FROM nullifiers WHERE nf = ?1`, toBlob(nf));
        if (spent) throw new LecError('E-1104', 'NULLIFIER_SPENT: nullifier already spent');
      }
    }
    // 4b) Real shielded bundles: canonical anchor history + non-zero nullifier
    //     double-spend check (`nf == 0` dummy actions are never nullifiers).
    const shieldedSeenNf = new Set<string>();
    for (const it of shieldedItems) {
      for (const a of it.sb.actions) {
        const anchorHex = toHex(a.anchor);
        if (!isValidAnchor(this.sql, anchorHex)) {
          throw new LecError(
            'E-1105',
            `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}… is not a canonical BNCT root in valid_anchors history`,
            { httpStatus: 422 },
          );
        }
        if (a.isDummy) continue;
        const hex = toHex(a.nf);
        if (shieldedSeenNf.has(hex)) {
          throw new LecError('E-1104', 'NULLIFIER_SPENT: duplicate shielded nullifier inside block');
        }
        shieldedSeenNf.add(hex);
        const spent = queryOne<{ nf: unknown }>(
          this.sql,
          `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`,
          toBlob(a.nf),
        );
        if (spent) throw new LecError('E-1104', 'NULLIFIER_SPENT: shielded nullifier already spent on chain');
      }
    }
    // 4c) Duplicate shielded txid (same bundle twice in one block, or already mined).
    //     The non-zero nullifier checks above catch every spending bundle first; this
    //     closes the remaining all-dummy (`nf == 0`) replay with a clean 409 instead of
    //     a primary-key error inside the apply transaction.
    const shieldedSeenTxid = new Set<string>();
    for (const it of shieldedItems) {
      const sbTxid = it.v === 2 ? computeShieldedV2Txid(it.sb.raw) : computeShieldedTxid(it.sb.raw);
      const sbTxidHex = toHex(sbTxid);
      if (shieldedSeenTxid.has(sbTxidHex)) {
        throw new LecError('E-1104', 'DUPLICATE_TXID: shielded bundle appears twice in one block', { httpStatus: 409 });
      }
      shieldedSeenTxid.add(sbTxidHex);
      const mined = queryOne<{ txid: unknown }>(
        this.sql,
        `SELECT txid FROM shielded_txs WHERE txid = ?1`,
        toBlob(sbTxid),
      );
      if (mined) {
        throw new LecError('E-1104', 'DUPLICATE_TXID: shielded bundle already mined', { httpStatus: 409 });
      }
    }
    // 4d) Phase 8B Wave 7C-3 — shielded-mint uniqueness: `cm` against minted set,
    //     existing NCT leaves and the block's own bundle `cm_out` leaves; `nonce`
    //     against minted records and the block itself.
    if (parsedMints.length > 0) {
      const blockBundleLeaves = new Set<string>();
      for (const it of shieldedItems) for (const a of it.sb.actions) blockBundleLeaves.add(toHex(a.cmOut));
      const blockMintCms = new Set<string>();
      const blockMintNonces = new Set<string>();
      for (const rec of parsedMints) {
        if (blockMintCms.has(rec.cmHex)) {
          throw new LecError('E-1104', 'DUPLICATE_CM: same shielded mint commitment appears twice in one block', {
            httpStatus: 409,
          });
        }
        blockMintCms.add(rec.cmHex);
        if (blockMintNonces.has(rec.nonce.toString())) {
          throw new LecError('E-1104', 'DUPLICATE_MINT: same shielded mint nonce appears twice in one block', {
            httpStatus: 409,
          });
        }
        blockMintNonces.add(rec.nonce.toString());
        if (blockBundleLeaves.has(rec.cmHex)) {
          throw new LecError('E-1104', 'DUPLICATE_CM: shielded mint cm collides with a LECS1 cm_out leaf in the same block', {
            httpStatus: 409,
          });
        }
        const alreadyMinted = queryOne<{ cm: unknown }>(
          this.sql,
          `SELECT cm FROM shielded_minted WHERE cm = ?1`,
          toBlob(rec.cm),
        );
        if (alreadyMinted) {
          throw new LecError('E-1104', `DUPLICATE_CM: commitment ${rec.cmHex.slice(0, 16)}… was already minted`, {
            httpStatus: 409,
          });
        }
        const nonceUsed = queryOne<{ nonce: string }>(
          this.sql,
          `SELECT nonce FROM shielded_minted WHERE nonce = ?1`,
          rec.nonce.toString(),
        );
        if (nonceUsed) {
          throw new LecError('E-1104', `DUPLICATE_MINT: shielded mint nonce ${rec.nonce.toString()} was already used`, {
            httpStatus: 409,
          });
        }
        if (nctLeafExists(this.sql, rec.cm)) {
          throw new LecError('E-1104', `DUPLICATE_CM: commitment ${rec.cmHex.slice(0, 16)}… is already an NCT leaf`, {
            httpStatus: 409,
          });
        }
      }
    }

    // 4e) Phase 14C — in-block duplicate nullifier / commitment across all MASP v3 items
    //     (and against the block's legacy leaves).
    if (parsedMasp.length > 0) {
      const nfSeen = new Set<string>();
      const cmSeen = new Set<string>();
      const txSeen = new Set<string>();
      for (const it of shieldedItems) for (const a of it.sb.actions) cmSeen.add(toHex(a.cmOut));
      for (const rec of parsedMints) cmSeen.add(rec.cmHex);
      for (const st of parsedShieldTxs) cmSeen.add(toHex(st.tx.cmOut!));
      for (const m of parsedMasp) {
        // Phase 17B — duplicate MASP txid inside one block is a clean 409 (was a raw
        // SQLite PRIMARY KEY error in `masp_txs` rolled back mid-transaction).
        if (txSeen.has(m.txidHex)) {
          throw new LecError('E-1104', `DUPLICATE_TXID: MASP v3 item ${m.txidHex.slice(0, 16)}… appears twice in one block`, { httpStatus: 409 });
        }
        txSeen.add(m.txidHex);
        const nfs =
          m.kind === 'lecs3'
            ? m.lecs3.spendNullifiers
            : m.kind === 'lecma1' && m.feeBundle
              ? m.feeBundle.spendNullifiers
              : [];
        for (const nf of nfs) {
          const h = toHex(nf);
          if (nfSeen.has(h)) {
            throw new LecError('E-1104', 'NULLIFIER_SPENT: duplicate nullifier across MASP v3 items in one block', { httpStatus: 409 });
          }
          nfSeen.add(h);
        }
        // Phase 17B — include the embedded `MintNoteCircuit` output commitments of
        // `LECMA1` CREATE(has_mint) / MINT in the in-block duplicate-CM gate (previously
        // only `feeBundle.outputCms` was scanned, so two mint bundles sharing a cm slipped
        // past the clean 409 and hit the `nct_leaves_cm_unique` index mid-transaction).
        const cms =
          m.kind === 'lecs3'
            ? m.lecs3.outputCms
            : m.kind === 'lecm3'
              ? [...m.lecm3.cmOut]
              : m.kind === 'lecma1'
                ? [...(m.feeBundle ? m.feeBundle.outputCms : []), ...(m.mint ? m.mint.cmOut : [])]
                : [];
        for (const cm of cms) {
          const h = toHex(cm);
          if (cmSeen.has(h)) {
            throw new LecError('E-1104', `DUPLICATE_CM: commitment ${h.slice(0, 16)}… repeats inside one block`, { httpStatus: 409 });
          }
          cmSeen.add(h);
        }
      }
    }
    // 5) Apply atomically.
    return this.ctx.storage.transactionSync(() => {
      const prevCumWork = BigInt(meta.cumulative_work || '0');
      const target = BigInt(candidate.target);
      const work = (1n << 256n) / (target + 1n);
      const cumulative = (prevCumWork + work).toString(10);
      const header =
        candidate.header && candidate.header.length === 316
          ? candidate.header
          : new Uint8Array(316).fill(0);
      const blockHashBytes = fromHex(candidate.hash);
      const prevHashBytes = fromHex(candidate.prevHash);
      const cumBytes = fromHex((prevCumWork + work).toString(16).padStart(32, '0'));
      const finality: FinalityState = finalized ? 'FINALIZED_QC' : 'POW_UNFINALIZED';
      const blockQcPhase = nextMeta.qc_phase;

      this.sql.exec(
        `INSERT INTO blocks (height, hash, prev_hash, header, ts, epoch, tx_count, action_count, cumulative_work, finality, qc_phase, body_root, block_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`,
        candidate.height,
        toBlob(blockHashBytes),
        toBlob(prevHashBytes),
        toBlob(header),
        candidate.timestamp,
        epoch,
        // Phase 8B Wave 3: a shielded bundle counts as one tx and its action weight
        // (`kind`) is added to `action_count`; a LECSM1 mint counts as one tx so the
        // empty-block streak resets on a mint block; legacy blocks keep the exact
        // pre-Wave-3 numbers.
        parsed.length + parsedPublic.length + parsedShielded.length + parsedMints.length + parsedMasp.length,
        // Phase 16F (BUG-A) — each MASP v3 `LECBLK5` item counts as one action so the
        // empty-block streak (`action_count > 0`) resets on MASP-only blocks.
        actionWeight +
          shieldedWeight +
          parsedMints.length +
          parsedShieldTxs.length +
          parsedTokenCount +
          parsedMasp.length,
        toBlob(cumBytes),
        finality,
        blockQcPhase,
        computedBodyRoot,
        toBlob(fromHex(computedBlockId)),
      );

      // Phase 9B Wave 2B — `public_undo` journal: every transparent outpoint created /
      // spent by LECT1 txs or `Unshield` payouts in this block (Jack #755).
      const publicUndoSpent: string[] = [];
      const publicUndoCreated: string[] = [];
      // Phase 8 Wave 2A — apply LECT1 public txs atomically inside this transaction.
      // Any invalid tx throws and rolls back the whole block admission (atomic LECBLK2).
      if (parsedPublic.length > 0) {
        const faucetEnabledHere = isFaucetEnabled({
          TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
          CHAIN_ID: this.env.CHAIN_ID,
          NETWORK_ID: this.env.NETWORK_ID,
        });
        const expectedFaucet = candidate.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
        const spentOutpoints: string[] = publicUndoSpent;
        for (const pt of parsedPublic) {
          const existing = queryOne<{ txid: unknown }>(
            this.sql,
            `SELECT txid FROM public_txs WHERE txid = ?1`,
            toBlob(pt.txid),
          );
          if (existing) {
            throw new LecError('E-1104', `DUPLICATE_TXID: public tx ${pt.txidHex} already mined`, { httpStatus: 409 });
          }
          // Phase 10 Wave 2A — LECTK1 (kind 4) / LECAMM1 (kind 5): apply through the
          // shared LedgerPort inside this same transaction (any throw rolls back).
          if (pt.any.family !== 'lect1') {
            const anyTok = pt.any;
            const tokCtx = {
              height: candidate.height,
              nowSec: now,
              operatorPubkeyHex: expectedFaucet ? expectedFaucet.toLowerCase() : null,
              txidHex: pt.txidHex,
            };
            const ledger = new SqlLedgerPort(this.sql, candidate.height);
            if (anyTok.family === 'lectk1') {
              const txK = anyTok.lectk1!;
              if (txK.expiryHeight !== 0n && BigInt(candidate.height) > txK.expiryHeight) {
                throw new LecError(
                  'E-1103',
                  `LECTK1_EXPIRED: token tx ${pt.txidHex} expired at height ${txK.expiryHeight.toString()}`,
                );
              }
              const res = applyLectK1Op(ledger, txK, tokCtx);
              this.sql.exec(
                `INSERT INTO asset_ops (txid, op, asset_id, actor_pkh, height, raw, received_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
                toBlob(pt.txid),
                txK.op,
                toBlob(fromHex(res.assetId)),
                toBlob(fromHex(res.actorPkh)),
                candidate.height,
                toBlob(pt.raw),
                now,
              );
              if (txK.nonce !== 0n) {
                this.sql.exec(
                  `INSERT OR REPLACE INTO asset_nonces (signer_pkh, nonce, txid, height) VALUES (?1, ?2, ?3, ?4)`,
                  toBlob(publicAccountId(txK.signerPk)),
                  txK.nonce.toString(),
                  toBlob(pt.txid),
                  candidate.height,
                );
              }
            } else {
              const txA = anyTok.lecamm1!;
              if (BigInt(candidate.height) > txA.expiryHeight) {
                throw new LecError(
                  'E-1103',
                  `LECAMM_EXPIRED: AMM tx ${pt.txidHex} deadline ${txA.expiryHeight.toString()} < height ${candidate.height}`,
                );
              }
              const res = applyLecAmm1Op(ledger, txA, tokCtx);
              this.sql.exec(
                `INSERT INTO amm_ops (txid, op, pair_id, actor_pkh, height, amount_in_a, amount_in_b, amount_out_a, amount_out_b, lp_delta, raw, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)`,
                toBlob(pt.txid),
                txA.op,
                toBlob(fromHex(res.pairId)),
                toBlob(fromHex(res.actorPkh)),
                candidate.height,
                Number(res.amountInA ?? 0n),
                Number(res.amountInB ?? 0n),
                Number(res.amountOutA ?? 0n),
                Number(res.amountOutB ?? 0n),
                Number(res.lpDelta ?? 0n),
                toBlob(pt.raw),
                now,
              );
              if (txA.nonce !== 0n) {
                this.sql.exec(
                  `INSERT OR REPLACE INTO asset_nonces (signer_pkh, nonce, txid, height) VALUES (?1, ?2, ?3, ?4)`,
                  toBlob(txA.signerPkh),
                  txA.nonce.toString(),
                  toBlob(pt.txid),
                  candidate.height,
                );
              }
            }
            this.sql.exec(
              `INSERT INTO public_txs (txid, kind, height, raw, fee_lem, received_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)`,
              toBlob(pt.txid),
              anyTok.publicKind,
              candidate.height,
              toBlob(pt.raw),
              now,
            );
            for (const inp of anyTok.inputs) spentOutpoints.push(outpointKey(toHex(inp.prevTxid), inp.prevVout));
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, toBlob(pt.txid));
            this.sql.exec(`DELETE FROM pending_public_inputs WHERE txid = ?1`, toBlob(pt.txid));
            continue;
          }
          const tx = pt.tx!;
          if (tx.expiryHeight !== 0n && BigInt(candidate.height) > tx.expiryHeight) {
            throw new LecError(
              'E-1103',
              `LECT1_EXPIRED: public tx ${pt.txidHex} expired at height ${tx.expiryHeight.toString()}`,
            );
          }
          if (tx.kind === LECT1_KIND_MINT) {
            if (!faucetEnabledHere) {
              throw new LecError('E-1103', 'FAUCET_DISABLED: mint tx in block but the testnet faucet is disabled');
            }
            if (!expectedFaucet) {
              throw new LecError(
                'E-1103',
                'FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot validate a mint without the pinned faucet operator pubkey',
              );
            }
            if (toHex(tx.faucetPk!) !== expectedFaucet.toLowerCase()) {
              throw new LecError('E-1103', 'MINT_OPERATOR_MISMATCH: faucet_pk does not match the pinned operator key');
            }
            const nonceKey = (tx.mintNonce ?? 0n).toString();
            const burned = queryOne<{ txid: unknown }>(
              this.sql,
              `SELECT txid FROM public_mints WHERE mint_nonce = ?1`,
              nonceKey,
            );
            if (burned && toHex(toBytes(burned.txid)) !== pt.txidHex) {
              throw new LecError(
                'E-1104',
                `DUPLICATE_MINT: mint_nonce ${nonceKey} already bound to another mint tx`,
                { httpStatus: 409 },
              );
            }
            this.sql.exec(
              `INSERT INTO public_mints (mint_nonce, txid, height, created_at) VALUES (?1, ?2, ?3, ?4)
               ON CONFLICT(mint_nonce) DO NOTHING`,
              nonceKey,
              toBlob(pt.txid),
              candidate.height,
              now,
            );
            for (let vout = 0; vout < tx.outputs.length; vout++) {
              const o = tx.outputs[vout]!;
              if (o.valueLem > BigInt(Number.MAX_SAFE_INTEGER)) {
                throw new LecError('E-1106', 'VALUE_OVERFLOW: output exceeds safe integer');
              }
              this.sql.exec(
                `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL)`,
                toBlob(pt.txid),
                vout,
                toBlob(o.accountId),
                Number(o.valueLem),
                candidate.height,
              );
              publicUndoCreated.push(outpointKey(pt.txidHex, vout));
            }
          } else {
            let inSum = 0n;
            let outSum = 0n;
            const lockLem = tx.kind === LECT1_KIND_SHIELD ? (tx.shieldValueLem ?? 0n) : 0n;
            for (const inp of tx.inputs) {
              const prevHex = toHex(inp.prevTxid);
              const key = outpointKey(prevHex, inp.prevVout);
              const utxo = queryOne<{ account_id: unknown; value_lem: number; spent_at: number | null }>(
                this.sql,
                `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
                toBlob(inp.prevTxid),
                inp.prevVout,
              );
              if (!utxo) {
                throw new LecError('E-1104', `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
              }
              if (utxo.spent_at !== null) {
                throw new LecError('E-1104', `NULLIFIER_SPENT: outpoint ${key} already spent`, { httpStatus: 409 });
              }
              if (toHex(toBytes(utxo.account_id)).toLowerCase() !== toHex(publicAccountId(inp.spenderPk))) {
                throw new LecError(
                  'E-1103',
                  `INPUT_OWNER_MISMATCH: spender_pk of input ${key} does not own that UTXO`,
                  { httpStatus: 422 },
                );
              }
              this.sql.exec(
                `UPDATE public_utxos SET spent_at = ?1, spent_txid = ?2 WHERE txid = ?3 AND vout = ?4 AND spent_at IS NULL`,
                now,
                toBlob(pt.txid),
                toBlob(inp.prevTxid),
                inp.prevVout,
              );
              spentOutpoints.push(key);
              inSum += BigInt(Number(utxo.value_lem));
            }
            for (const o of tx.outputs) outSum += o.valueLem;
            if (inSum !== outSum + lockLem + (tx.kind === LECT1_KIND_SHIELD ? LECT1_SHIELD_FEE_LEM : 0n)) {
              throw new LecError(
                'E-1103',
                tx.kind === LECT1_KIND_SHIELD
                  ? `VALUE_CONSERVATION: Σin ${inSum.toString()} != Σout ${outSum.toString()} + shield ${lockLem.toString()} + fee 0 (fee must be 0 in testnet v1)`
                  : `VALUE_CONSERVATION: Σin ${inSum.toString()} != Σout ${outSum.toString()} (fee must be 0 in testnet v1)`,
              );
            }
            if (inSum > MAX_SUPPLY_LEM) {
              throw new LecError('E-1106', 'VALUE_OVERFLOW: amount exceeds MAX_SUPPLY');
            }
            for (let vout = 0; vout < tx.outputs.length; vout++) {
              const o = tx.outputs[vout]!;
              if (o.valueLem > BigInt(Number.MAX_SAFE_INTEGER)) {
                throw new LecError('E-1106', 'VALUE_OVERFLOW: output exceeds safe integer');
              }
              this.sql.exec(
                `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL)`,
                toBlob(pt.txid),
                vout,
                toBlob(o.accountId),
                Number(o.valueLem),
                candidate.height,
              );
              publicUndoCreated.push(outpointKey(pt.txidHex, vout));
            }
          }
          this.sql.exec(
            `INSERT INTO public_txs (txid, kind, height, raw, fee_lem, received_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)`,
            toBlob(pt.txid),
            tx.kind,
            candidate.height,
            toBlob(pt.raw),
            now,
          );
          if (tx.kind === LECT1_KIND_SHIELD) {
            // Phase 9 Wave 2A — debit public, credit shielded pool atomically: one
            // `shield_txs` row per admitted deposit (value_lem stored only after the
            // ≤ MAX_SAFE_INTEGER check, exact same convention as public_utxos).
            const lockLem = tx.shieldValueLem!;
            if (lockLem > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError('E-1106', 'VALUE_OVERFLOW: shield_value_lem exceeds safe integer');
            }
            this.sql.exec(
              `INSERT INTO shield_txs (txid, cm, height, block_hash, value_lem, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
              toBlob(pt.txid),
              toBlob(tx.cmOut!),
              candidate.height,
              toBlob(blockHashBytes),
              Number(lockLem),
              now,
            );
            this.sql.exec(`DELETE FROM pending_cm WHERE cm = ?1`, toBlob(tx.cmOut!));
          }
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, toBlob(pt.txid));
          this.sql.exec(`DELETE FROM pending_public_inputs WHERE txid = ?1`, toBlob(pt.txid));
        }
        // Evict pending public txs that conflict with the now-spent outpoints.
        for (const key of spentOutpoints) {
          const conflicts = queryAll<{ txid: unknown }>(
            this.sql,
            `SELECT DISTINCT txid FROM pending_public_inputs WHERE outpoint = ?1`,
            key,
          );
          for (const c of conflicts) {
            const cHex = toHex(toBytes(c.txid));
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, toBlob(toBytes(c.txid)));
            this.sql.exec(`DELETE FROM pending_public_inputs WHERE txid = ?1`, toBlob(toBytes(c.txid)));
            this.sql.exec(`DELETE FROM pending_cm WHERE ref = ?1`, `t:${cHex}`);
          }
        }
      }
      // Purge expired pending public txs and stale outpoint reservations.
      this.sql.exec(`DELETE FROM pending_public_txs WHERE expiry_height > 0 AND expiry_height < ?1`, candidate.height);
      this.sql.exec(
        `DELETE FROM pending_public_inputs WHERE expires_at <= ?1 OR txid NOT IN (SELECT txid FROM pending_public_txs)`,
        now,
      );
      // Phase 14C — first block at `SHIELDED_ONLY_HEIGHT`: purge the legacy mempool
      // (no legacy tx can ever be included again).
      if (this.isShieldedOnlyNextHeight(candidate.height) && candidate.height === this.shieldedOnlyHeight()) {
        this.purgeLegacyMempoolForShieldedOnly();
      }

      // Nullifiers + mempool cleanup.
      let leafIndex = nextMeta.nullifier_tree_size;
      const txids: Uint8Array[] = [];
      for (const b of parsed) {
        const bTxid = computeTxid(b);
        txids.push(bTxid);
        for (const nf of b.nullifiers) {
          this.sql.exec(
            `INSERT INTO nullifiers (nf, height, epoch, leaf_index) VALUES (?1, ?2, ?3, ?4)`,
            toBlob(nf),
            candidate.height,
            epoch,
            leafIndex++,
          );
          this.sql.exec(`DELETE FROM pending_nullifiers WHERE nf = ?1`, toBlob(nf));
        }
        this.sql.exec(`DELETE FROM pending_txs WHERE txid = ?1`, toBlob(bTxid));
        // Archive outbox row for the block bundle (UNIQUE(kind, ref_id)).
        const exp = sha256(b.raw);
        this.sql.exec(
          `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
           VALUES (?1, ?2, ?3, ?4, ?5, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
          `block:${candidate.height}:${b.kind}`,
          String(candidate.height),
          toBlob(b.raw),
          toBlob(exp),
          b.raw.length,
        );
      }

      // Phase 8B Wave 2 — apply real shielded bundles: append cm_out leaves to the
      // depth-32 Poseidon1-BN254 NCT, journal the undo snapshot, insert non-zero
      // nullifiers, checkpoint completed 2^16 subtrees, commit the new anchor.
      let shieldedLeafCount = 0;
      let shieldedRootHex: string | null = null;
      const shieldedNfHex: string[] = [];
      // Phase 8B Wave 7C-3 — canonical leaf order: every LECS1 bundle `cm_out` leaf in
      // bundle/action order, then every LECSM1 shielded-mint `cm` leaf in wire order,
      // then Phase 9 Wave 2A every `Shield` (`LECT1 kind=3`) `cm_out` leaf in tx order.
      const leavesToAppend: bigint[] = [];
      // Phase 9B Wave 2B — wire order across v1 (`LECS1`) and v2 (`LECS2`) bundles.
      for (const it of shieldedItems) for (const a of it.sb.actions) leavesToAppend.push(a.cmOutFr);
      for (const rec of parsedMints) leavesToAppend.push(rec.cmFr);
      for (const st of parsedShieldTxs) leavesToAppend.push(le32ToFrCanonical(st.tx.cmOut!)!);
      // Phase 14C — MASP v3 leaves in wire order: LECS3 outputs (`masp_tx`), LECM3 mint
      // outputs (`mint_v3`), LECMA1 fee-bundle change outputs (`masp_tx`).
      const maspLeafRecords: Array<{ cm: Uint8Array; cmFr: bigint; source: NctLeafSource; txid: Uint8Array }> = [];
      for (const m of parsedMasp) {
        if (m.kind === 'lecs3') {
          for (const a of m.lecs3.actions) {
            maspLeafRecords.push({ cm: a.cmOut, cmFr: a.cmOutFr, source: 'masp_tx', txid: m.txidBytes });
          }
        } else if (m.kind === 'lecm3') {
          for (let i = 0; i < 2; i++) {
            maspLeafRecords.push({ cm: m.lecm3.cmOut[i]!, cmFr: m.lecm3.cmOutFr[i]!, source: 'mint_v3', txid: m.txidBytes });
          }
        } else if (m.kind === 'lecma1') {
          if (m.feeBundle) {
            for (const a of m.feeBundle.actions) {
              maspLeafRecords.push({ cm: a.cmOut, cmFr: a.cmOutFr, source: 'masp_tx', txid: m.txidBytes });
            }
          }
          if (m.mint) {
            for (let i = 0; i < 2; i++) {
              maspLeafRecords.push({
                cm: m.mint.cmOut[i]!,
                cmFr: m.mint.cmOutFr[i]!,
                source: 'mint_v3',
                txid: m.txidBytes,
              });
            }
          }
        }
      }
      for (const r of maspLeafRecords) leavesToAppend.push(r.cmFr);
      // Cross-flow pending reservations held for any leaf admitted in this block are
      // evicted (and the admitted reservations dropped) inside the same transaction.
      {
        const admittedCms = new Set<string>();
        for (const it of shieldedItems) for (const a of it.sb.actions) admittedCms.add(toHex(a.cmOut));
        for (const rec of parsedMints) admittedCms.add(rec.cmHex);
        for (const st of parsedShieldTxs) admittedCms.add(toHex(st.tx.cmOut!));
        for (const r of maspLeafRecords) admittedCms.add(toHex(r.cm));
        this.evictPendingCmConflicts(admittedCms);
      }
      if (leavesToAppend.length > 0) {
        const stored = loadNctState(this.sql);
        const prevState: NctState = { treeSize: stored.treeSize, frontier: stored.frontier.slice() };
        const snap = snapshotNctState(prevState);
        const appended = appendNctLeaves(prevState, leavesToAppend);
        shieldedLeafCount = leavesToAppend.length;
        shieldedRootHex = writeNctState(this.sql, appended.state, candidate.height);
        for (const sub of appended.completedSubtrees) {
          recordNctSubtree(this.sql, sub, candidate.height, candidate.hash.toLowerCase());
        }
        // `nct_leaves` provenance rows (same canonical leaf order as the tree append).
        let leafPos = prevState.treeSize;
        for (const it of shieldedItems) {
          const sbTxid = it.v === 2 ? computeShieldedV2Txid(it.sb.raw) : computeShieldedTxid(it.sb.raw);
          for (const a of it.sb.actions) {
            recordNctLeaf(this.sql, {
              leafIndex: leafPos++,
              cm: a.cmOut,
              height: candidate.height,
              source: 'shielded_tx',
              txid: sbTxid,
            });
          }
        }
        for (const rec of parsedMints) {
          recordNctLeaf(this.sql, {
            leafIndex: leafPos++,
            cm: rec.cm,
            height: candidate.height,
            source: 'mint',
            txid: shieldedMintTxid(rec.raw),
          });
        }
        for (const st of parsedShieldTxs) {
          recordNctLeaf(this.sql, {
            leafIndex: leafPos++,
            cm: st.tx.cmOut!,
            height: candidate.height,
            source: 'shield',
            txid: st.txid,
          });
        }
        // Phase 14C — MASP v3 leaf provenance rows (`masp_tx` / `mint_v3`).
        for (const r of maspLeafRecords) {
          recordNctLeaf(this.sql, {
            leafIndex: leafPos++,
            cm: r.cm,
            height: candidate.height,
            source: r.source,
            txid: r.txid,
          });
        }
        const addedNfBytes: Uint8Array[] = [];
        for (const it of shieldedItems) {
          for (const a of it.sb.actions) {
            if (a.isDummy) continue;
            addedNfBytes.push(a.nf);
            shieldedNfHex.push(toHex(a.nf));
          }
        }
        this.sql.exec(
          `INSERT INTO nct_undo (height, prev_tree_size, prev_frontier_blob, prev_note_root, prev_nullifier_root, added_nfs_blob)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6)
           ON CONFLICT(height) DO UPDATE SET prev_tree_size = excluded.prev_tree_size,
             prev_frontier_blob = excluded.prev_frontier_blob, prev_note_root = excluded.prev_note_root,
             prev_nullifier_root = excluded.prev_nullifier_root, added_nfs_blob = excluded.added_nfs_blob`,
          candidate.height,
          snap.prevTreeSize,
          toBlob(snap.prevFrontierBlob),
          meta.note_root.toLowerCase(),
          meta.nullifier_root.toLowerCase(),
          addedNfBytes.length === 0 ? null : toBlob(encodeAddedNullifiers(addedNfBytes)),
        );
        for (const it of shieldedItems) {
          const sb = it.sb;
          const sbTxid = it.v === 2 ? computeShieldedV2Txid(sb.raw) : computeShieldedTxid(sb.raw);
          const sbTxidHex = toHex(sbTxid);
          for (const a of sb.actions) {
            if (a.isDummy) continue;
            this.sql.exec(
              `INSERT INTO shielded_nullifiers (nf, height, block_hash, leaf_index) VALUES (?1, ?2, ?3, ?4)`,
              toBlob(a.nf),
              candidate.height,
              toBlob(blockHashBytes),
              leafIndex++,
            );
            // Evict any OTHER pending shielded bundle that still held the reservation
            // for this now-spent nullifier, then drop the reservation row.
            const holder = queryOne<{ txid: unknown }>(
              this.sql,
              `SELECT txid FROM pending_shielded_nullifiers WHERE nf = ?1`,
              toBlob(a.nf),
            );
            if (holder) {
              const holderTxid = toBytes(holder.txid);
              if (toHex(holderTxid) !== sbTxidHex) {
                this.evictPendingHolder(holderTxid);
              }
            }
            this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf = ?1`, toBlob(a.nf));
          }
          this.sql.exec(
            `INSERT INTO shielded_txs (txid, kind, height, raw, received_at, bundle_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
            toBlob(sbTxid),
            sb.kind,
            candidate.height,
            toBlob(sb.raw),
            now,
            it.v,
          );
          this.sql.exec(`DELETE FROM shielded_pending WHERE txid = ?1`, toBlob(sbTxid));
          if (it.v === 2 && it.sb.unshieldAmountLem > 0n) {
            // Phase 9B Wave 2B (D-12, Jack #755) — atomic `Unshield` (z→t) apply inside the
            // same `transactionSync`: mint the transparent payout UTXO to
            // `recipient_pkh_32[0..20]` (`unshield_amount − fee`), record `unshield_txs`.
            // Derived sums then update automatically: pool −= unshield_amount,
            // transparent += unshield_amount − fee, total_unshielded_out += amount,
            // burned += fee.
            const payout = it.sb.unshieldAmountLem - sb.feeLem;
            if (payout < 1n || payout > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError('E-1106', 'VALUE_OVERFLOW: unshield payout out of range');
            }
            if (it.sb.unshieldAmountLem > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError('E-1106', 'VALUE_OVERFLOW: unshield_amount_lem exceeds safe integer');
            }
            const accountId = it.sb.recipientPkh32.slice(0, 20);
            this.sql.exec(
              `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid)
               VALUES (?1, 0, ?2, ?3, ?4, NULL, NULL)`,
              toBlob(sbTxid),
              toBlob(accountId),
              Number(payout),
              candidate.height,
            );
            publicUndoCreated.push(outpointKey(sbTxidHex, 0));
            this.sql.exec(
              `INSERT INTO unshield_txs (txid, bundle_kind, height, block_hash, ext_data_hash, recipient_pkh, unshield_amount_lem, fee_lem, payout_value_lem, deadline_height, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
              toBlob(sbTxid),
              sb.kind,
              candidate.height,
              toBlob(blockHashBytes),
              toBlob(it.sb.extDataHashBytes),
              toBlob(it.sb.recipientPkh32),
              Number(it.sb.unshieldAmountLem),
              Number(sb.feeLem),
              Number(payout),
              Number(it.sb.deadlineHeight),
              now,
            );
          }
          this.sql.exec(
            `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
             VALUES (?1, ?2, ?3, ?4, ?5, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
            `${it.v === 2 ? 'shielded2' : 'shielded'}:${candidate.height}:${sb.kind}`,
            String(candidate.height),
            toBlob(sb.raw),
            toBlob(sha256(sb.raw)),
            sb.raw.length,
          );
        }
        // Phase 8B Wave 7C-3 — apply `LECSM1` shielded mints: insert into the canonical
        // `shielded_minted` set, drain the pending reservation, archive with an indexed
        // ref (`shielded_mint:${height}:${idx}`) and account the real minted supply.
        let mintIdx = 0;
        for (const rec of parsedMints) {
          this.sql.exec(
            `INSERT INTO shielded_minted (cm, height, mint_index, block_hash, value_lem, nonce, faucet_pk, record, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
            toBlob(rec.cm),
            candidate.height,
            mintIdx,
            toBlob(blockHashBytes),
            Number(rec.valueLem),
            rec.nonce.toString(),
            toBlob(rec.faucetPk),
            toBlob(rec.raw),
            now,
          );
          this.sql.exec(
            `DELETE FROM shielded_mints_pending WHERE cm = ?1 OR nonce = ?2`,
            toBlob(rec.cm),
            rec.nonce.toString(),
          );
          this.sql.exec(
            `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
             VALUES (?1, ?2, ?3, ?4, ?5, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
            `shielded_mint:${candidate.height}:${String(mintIdx).padStart(2, '0')}`,
            String(candidate.height),
            toBlob(rec.raw),
            toBlob(sha256(rec.raw)),
            rec.raw.length,
          );
          mintIdx += 1;
        }
        recordValidAnchor(this.sql, shieldedRootHex, candidate.height, appended.state.treeSize);
      }
      // Phase 14C — apply MASP v3 state (nullifiers, LECM3 faucet vouchers, LECMA1
      // create/mint/burn accounting, undo journals, `masp_txs`) in the SAME transaction.
      if (parsedMasp.length > 0) {
        const nfRef = { v: leafIndex };
        const removedCms = new Set<string>();
        this.applyMaspItems(parsedMasp, {
          height: candidate.height,
          now,
          blockHashBytes,
          nextNfIndex: nfRef,
          removedPendingCms: removedCms,
        });
        leafIndex = nfRef.v;
        // Evict any OTHER pending MASP v3 flow that still held a reservation on an
        // admitted commitment (its `masp:txid` ref is not one of the items just applied
        // — those were already dropped by `applyMaspItems`), then drop the reservations.
        const admittedMaspCms = new Set<string>();
        for (const r of maspLeafRecords) admittedMaspCms.add(toHex(r.cm));
        const leftoverCmRows = queryAll<{ cm: unknown; ref: string }>(
          this.sql,
          `SELECT cm, ref FROM masp_pending_cm`,
        );
        for (const r of leftoverCmRows) {
          if (!admittedMaspCms.has(toHex(toBytes(r.cm)))) continue;
          const ref = String(r.ref);
          if (ref.startsWith('masp:')) {
            const holderHex = ref.slice('masp:'.length);
            if (isHexOfLength(holderHex, 32)) this.evictPendingHolder(fromHex(holderHex));
          }
        }
        for (const r of maspLeafRecords) {
          this.sql.exec(`DELETE FROM masp_pending_cm WHERE cm = ?1`, toBlob(r.cm));
        }
        this.dataWrites += 4 + parsedMasp.length * 3;
      }
      // Phase 9B Wave 2B (D-13, Jack #755) — explicit reverse journal for public UTXOs:
      // written for every block that creates/spends transparent outpoints (LECT1 txs +
      // unshield payouts). Consumed first by the reorg unwind.
      if (publicUndoCreated.length > 0 || publicUndoSpent.length > 0) {
        this.sql.exec(
          `INSERT OR REPLACE INTO public_undo (height, created_outpoints_blob, spent_outpoints_blob) VALUES (?1, ?2, ?3)`,
          candidate.height,
          toBlob(encodeOutpointKeysBlob(publicUndoCreated)),
          toBlob(encodeOutpointKeysBlob(publicUndoSpent)),
        );
      }

      // epoch_finality row when a boundary QC finalized this epoch.
      if (finalized && candidate.qc) {
        this.sql.exec(
          `INSERT INTO epoch_finality (epoch, checkpoint_height, checkpoint_hash, roots, qc_bitmap, qc_sig, qc_phase, finalized_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(epoch) DO NOTHING`,
          epoch,
          candidate.height,
          toBlob(blockHashBytes),
          toBlob(
            sha256(
              utf8Encode(
                `${canonicalNoteRoot(nextMeta.note_tree_size, nextMeta.note_root)}:${nextMeta.nullifier_root}`,
              ),
            ),
          ),
          toBlob(fromHex(candidate.qc.signer_bitmap)),
          toBlob(fromHex(candidate.qc.aggregate_sig || '00')),
          candidate.qc.phase,
          now,
        );
        nextMeta.finalized_height = candidate.height;
        nextMeta.finalized_hash = candidate.hash.toLowerCase();
        nextMeta.finalized_epoch = epoch;
      }

      nextMeta.tip_height = candidate.height;
      nextMeta.tip_hash = candidate.hash.toLowerCase();
      nextMeta.tip_prev_hash = candidate.prevHash.toLowerCase();
      nextMeta.tip_timestamp = candidate.timestamp;
      nextMeta.epoch = epoch;
      nextMeta.note_tree_size = nextMeta.note_tree_size + actionWeight;
      nextMeta.note_root = canonicalNoteRoot(nextMeta.note_tree_size, nextMeta.note_root);
      nextMeta.nullifier_tree_size = leafIndex;
      nextMeta.nullifier_root = toHex(sha256(utf8Encode(`${nextMeta.nullifier_root}:${actionWeight}`)));
      if (leavesToAppend.length > 0 && shieldedRootHex !== null) {
        // Real BN254 NCT state commits to the chain's canonical note_root; the
        // tree size counts the appended shielded cm_out / mint leaves on top of the
        // legacy action accounting so non-shielded blocks stay byte-identical.
        nextMeta.note_tree_size = nextMeta.note_tree_size + shieldedLeafCount;
        nextMeta.note_root = shieldedRootHex;
        if (shieldedNfHex.length > 0) {
          nextMeta.nullifier_root = toHex(
            sha256(utf8Encode(`${nextMeta.nullifier_root}:shield:${shieldedNfHex.join(',')}`)),
          );
        }
      }
      nextMeta.cumulative_work = cumulative;
      nextMeta.quota_day = utcDay(now);
      // Real public-UTXO / value-pool commitment.
      //  - V1 (blocks 0..N with no shield): `value_pools_root` = canonical sorted root
      //    of the live public UTXO set (legacy zero genesis root kept while no public tx).
      //  - V2 (from the first admitted shield block onward, D-15): composite commitment
      //    over utxo_set_root || transparent_supply || shielded_pool_supply ||
      //    total_shielded_in || total_unshielded_out. The first shield block's own
      //    header still carries the parent's V1 root (headers always commit parent state).
      const utxoRootHexNow = this.publicUtxoRootHex();
      const transparentSupplyNow = this.publicUtxoSupplyLem();
      const poolSupplyNow = this.shieldedPoolSupplyLem();
      const shieldInNow = this.shieldedInLem();
      const unshieldOutNow = this.unshieldedOutLem();
      const ammLecReserveNow = this.ammLecReserveLem();
      const totalBurnedNow = this.totalBurnedLem();
      if (meta.value_pools_v3 === true || parsedTokenCount > 0) {
        nextMeta.value_pools_v3 = true;
        nextMeta.value_pools_root = this.valuePoolsRootV3Hex(
          utxoRootHexNow,
          transparentSupplyNow,
          poolSupplyNow,
          shieldInNow,
          unshieldOutNow,
          ammLecReserveNow,
          totalBurnedNow,
        );
      } else if (
        meta.value_pools_v2 === true ||
        parsedShieldTxs.length > 0 ||
        parsedShieldedV2.some((sb) => sb.unshieldAmountLem > 0n)
      ) {
        nextMeta.value_pools_v2 = true;
        nextMeta.value_pools_root = this.valuePoolsRootV2Hex(
          utxoRootHexNow,
          transparentSupplyNow,
          poolSupplyNow,
          shieldInNow,
          unshieldOutNow,
        );
      } else if (parsedPublic.length > 0 || meta.value_pools_root.toLowerCase() !== ZERO_NOTE_ROOT_HEX) {
        nextMeta.value_pools_root = utxoRootHexNow;
      }
      nextMeta.public_utxo_supply_lem = transparentSupplyNow.toString();
      nextMeta.faucet_minted_lem = this.faucetMintedLem().toString();
      nextMeta.shielded_pool_supply_lem = poolSupplyNow.toString();
      nextMeta.amm_lec_reserve_lem = ammLecReserveNow.toString();
      nextMeta.total_burned_lem = totalBurnedNow.toString();
      this.recordNoteRootSeen(nextMeta.note_root, candidate.height);
      this.writeMeta(nextMeta);

      const unshieldExitCount = parsedShieldedV2.filter((sb) => sb.unshieldAmountLem > 0n).length;
      this.dataWrites +=
        6 +
        actionWeight +
        parsedPublic.length +
        (shieldedItems.length > 0 ? 4 + shieldedItems.length : 0) +
        (parsedMints.length > 0 ? 4 + parsedMints.length : 0) +
        (parsedShieldTxs.length > 0 ? 4 + parsedShieldTxs.length : 0) +
        (unshieldExitCount > 0 ? 2 * unshieldExitCount : 0) +
        (parsedTokenCount > 0 ? 4 + parsedTokenCount * 6 : 0);
      return {
        ok: true as const,
        height: candidate.height,
        hash: candidate.hash.toLowerCase(),
        actionWeight,
        bundleCount: parsed.length,
        publicTxCount: parsedPublic.length,
        shieldedBundleCount: shieldedItems.length,
        shieldedLeafCount,
        shieldedMintCount: parsedMints.length,
        shieldTxCount: parsedShieldTxs.length,
        qcPhase: nextMeta.qc_phase,
        finalized,
        finalizedEpoch: finalized ? epoch : null,
        cumulativeWork: cumulative,
        bodyRoot: computedBodyRoot,
        blockId: computedBlockId,
      };
    });
  }

  /**
   * LWMA/PoW window for the edge verifier and miners: tip snapshot + the last
   * `count ≤ 61` blocks' timestamps/compact targets (decoded from the stored 316-byte
   * canonical headers), verified-pending mempool count and the consecutive-empty streak.
   */
  getPowWindow(maxCount: number = LWMA1_N + 1) {
    const m = this.readMeta();
    const limit = Math.max(1, Math.min(Math.floor(maxCount), LWMA1_N + 1));
    const rowsDesc = queryAll<{ height: number; ts: number; header: unknown }>(
      this.sql,
      `SELECT height, ts, header FROM blocks ORDER BY height DESC LIMIT ${limit}`,
    );
    const rows = rowsDesc.slice().reverse();
    const window = rows.map((r) => {
      const h = decodeLightPowHeader(toBytes(r.header));
      if (h.height !== BigInt(r.height)) {
        throw new LecError(
          'E-1110',
          `POW_INVALID: stored header height ${h.height.toString()} != block height ${r.height}`,
        );
      }
      return { height: Number(r.height), timestamp: Number(r.ts), target: h.target.toString() };
    });
    let tipTarget: bigint;
    if (m.tip_height === 0) {
      tipTarget = BigInt(this.env.LIGHT_POW_GENESIS_TARGET ?? GENESIS_TARGET_U64.toString());
      if (tipTarget < 1n || tipTarget > MAX_TARGET_U64) {
        throw new LecError('E-1110', 'POW_INVALID: LIGHT_POW_GENESIS_TARGET is outside [1, MAX_TARGET]');
      }
    } else {
      const last = window[window.length - 1];
      if (!last || last.height !== m.tip_height) {
        throw new LecError('E-1110', 'POW_INVALID: tip block header missing from window');
      }
      tipTarget = BigInt(last.target);
    }
    const pending = queryOne<{ c: number; oldest: number | null }>(
      this.sql,
      `SELECT COUNT(*) AS c, MIN(received_at) AS oldest FROM pending_txs WHERE verified = 1`,
    );
    // Phase 16F (BUG-A) — a historical MASP-only block admitted before the guard fix may
    // still carry `action_count = 0`; treat any block with a mined `masp_txs` row as
    // non-empty too so the streak reflects reality on pre-fix chains.
    const lastNonEmpty = queryOne<{ h: number | null }>(
      this.sql,
      `SELECT MAX(b.height) AS h FROM blocks b
       WHERE b.height <= ?1
         AND (b.action_count > 0 OR EXISTS (SELECT 1 FROM masp_txs t WHERE t.height = b.height))`,
      m.tip_height,
    );
    const lastNeHeight = Number(lastNonEmpty?.h ?? 0);
    const consecutiveEmpty = Math.max(0, m.tip_height - lastNeHeight);
    return {
      tip: {
        height: m.tip_height,
        hash: m.tip_hash,
        prev_hash: m.tip_prev_hash,
        timestamp: m.tip_timestamp,
        note_root: canonicalNoteRoot(m.note_tree_size, m.note_root),
        nullifier_root: m.nullifier_root,
        value_pools_root: m.value_pools_root,
        turnstile_root: m.turnstile_root,
        validator_set_root: m.validator_set_root,
        note_tree_size: m.note_tree_size,
        nullifier_tree_size: m.nullifier_tree_size,
        fee_step: m.fee_step,
        epoch: m.epoch,
        tip_target: tipTarget.toString(),
        cumulative_work: m.cumulative_work,
      },
      chain: {
        chain_id: m.chain_id,
        network_id: m.network_id,
        genesis_hash: m.genesis_hash,
        circuit_version: m.circuit_version,
      },
      window,
      mempool: {
        verified_pending:
          Number(pending?.c ?? 0) +
          this.verifiedPublicPendingCount(m.tip_height) +
          this.getPendingShieldedHex(this.nowSec()).length +
          this.getPendingMaspHex(this.nowSec()).length,
        oldest_received_at:
          pending?.oldest !== null && pending?.oldest !== undefined ? Number(pending.oldest) : null,
      },
      consecutive_empty_blocks: consecutiveEmpty,
    };
  }

  // ─────────── Sync: export, dry-run fork choice, reorg ───────────

  private blockRow(height: number): {
    height: number;
    hash: Uint8Array;
    prev_hash: Uint8Array;
    header: Uint8Array;
    ts: number;
    cumulative_work: string;
    action_count: number;
  } | null {
    const r = queryOne<{
      height: number;
      hash: unknown;
      prev_hash: unknown;
      header: unknown;
      ts: number;
      cumulative_work: unknown;
      action_count: number;
    }>(
      this.sql,
      `SELECT height, hash, prev_hash, header, ts, cumulative_work, action_count FROM blocks WHERE height = ?1`,
      height,
    );
    if (!r) return null;
    return {
      height: Number(r.height),
      hash: toBytes(r.hash),
      prev_hash: toBytes(r.prev_hash),
      header: toBytes(r.header),
      ts: Number(r.ts),
      cumulative_work: cumulativeFromBytes(r.cumulative_work),
      action_count: Number(r.action_count),
    };
  }

  /**
   * Reconstructed chain state after block `height` (0 = genesis): the pre-state encoded in
   * block `height+1`'s canonical header, or the live meta when `height` is the tip.
   */
  private stateAt(
    height: number,
    meta: ChainMeta,
  ): {
    hash: string;
    prevHash: string;
    timestamp: number;
    note_root: string;
    nullifier_root: string;
    value_pools_root: string;
    turnstile_root: string;
    validator_set_root: string;
    note_tree_size: number;
    nullifier_tree_size: number;
    fee_step: number;
    cumulative_work: string;
    target: bigint;
  } {
    const genesisTarget = BigInt(this.env.LIGHT_POW_GENESIS_TARGET ?? GENESIS_TARGET_U64.toString());
    if (height === meta.tip_height) {
      let target = genesisTarget;
      if (meta.tip_height > 0) {
        const tipRow = this.blockRow(meta.tip_height);
        if (!tipRow) throw new LecError('E-1102', `state@${height}: tip block missing`);
        target = decodeLightPowHeader(tipRow.header).target;
      }
      return {
        hash: meta.tip_hash,
        prevHash: meta.tip_prev_hash,
        timestamp: meta.tip_timestamp,
        note_root: canonicalNoteRoot(meta.note_tree_size, meta.note_root),
        nullifier_root: meta.nullifier_root,
        value_pools_root: meta.value_pools_root,
        turnstile_root: meta.turnstile_root,
        validator_set_root: meta.validator_set_root,
        note_tree_size: meta.note_tree_size,
        nullifier_tree_size: meta.nullifier_tree_size,
        fee_step: meta.fee_step,
        cumulative_work: meta.cumulative_work,
        target,
      };
    }
    const nextRow = this.blockRow(height + 1);
    if (!nextRow) throw new LecError('E-1102', `state@${height}: block ${height + 1} missing`);
    const pre = decodeLightPowHeader(nextRow.header);
    if (height === 0) {
      return {
        hash: meta.genesis_hash,
        prevHash: '00'.repeat(32),
        timestamp: 0,
        note_root: canonicalNoteRoot(Number(pre.noteTreeSize), toHex(pre.noteRoot)),
        nullifier_root: toHex(pre.nullifierRoot),
        value_pools_root: toHex(pre.valuePoolsRoot),
        turnstile_root: toHex(pre.turnstileRoot),
        validator_set_root: toHex(pre.validatorSetRoot),
        note_tree_size: Number(pre.noteTreeSize),
        nullifier_tree_size: Number(pre.nullifierTreeSize),
        fee_step: Number(pre.feeStep),
        cumulative_work: '0',
        target: genesisTarget,
      };
    }
    const row = this.blockRow(height);
    if (!row) throw new LecError('E-1102', `state@${height}: block ${height} missing`);
    return {
      hash: toHex(row.hash),
      prevHash: toHex(row.prev_hash),
      timestamp: row.ts,
      note_root: canonicalNoteRoot(Number(pre.noteTreeSize), toHex(pre.noteRoot)),
      nullifier_root: toHex(pre.nullifierRoot),
      value_pools_root: toHex(pre.valuePoolsRoot),
      turnstile_root: toHex(pre.turnstileRoot),
      validator_set_root: toHex(pre.validatorSetRoot),
      note_tree_size: Number(pre.noteTreeSize),
      nullifier_tree_size: Number(pre.nullifierTreeSize),
      fee_step: Number(pre.feeStep),
      cumulative_work: row.cumulative_work,
      target: decodeLightPowHeader(row.header).target,
    };
  }

  /** Export the canonical chain (optionally heights `from..to`, default `1..tip`) with canonical headers + bundles for peer sync. */
  getSyncBlocks(fromHeight?: number, toHeight?: number): SyncBlockView[] {
    const lo = Number.isSafeInteger(fromHeight) && (fromHeight as number) > 0 ? (fromHeight as number) : 1;
    const hi =
      Number.isSafeInteger(toHeight) && (toHeight as number) >= lo ? (toHeight as number) : Number.MAX_SAFE_INTEGER;
    const rows = queryAll<{
      height: number;
      hash: unknown;
      prev_hash: unknown;
      header: unknown;
      ts: number;
      cumulative_work: unknown;
    }>(
      this.sql,
      `SELECT height, hash, prev_hash, header, ts, cumulative_work FROM blocks
       WHERE height >= ?1 AND height <= ?2 ORDER BY height ASC`,
      lo,
      hi,
    );
    const out: SyncBlockView[] = [];
    for (const r of rows) {
      const height = Number(r.height);
      const bundles = queryAll<{ payload: unknown }>(
        this.sql,
        `SELECT payload FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1 ORDER BY kind ASC`,
        String(height),
      );
      const publicTxs = queryAll<{ raw: unknown }>(
        this.sql,
        `SELECT raw FROM public_txs WHERE height = ?1 ORDER BY rowid ASC`,
        height,
      );
      const shielded = queryAll<{ raw: unknown }>(
        this.sql,
        `SELECT raw FROM shielded_txs WHERE height = ?1 ORDER BY rowid ASC`,
        height,
      );
      const shieldedMints = queryAll<{ record: unknown }>(
        this.sql,
        `SELECT record FROM shielded_minted WHERE height = ?1 ORDER BY mint_index ASC`,
        height,
      );
      const maspItems = queryAll<{ raw: unknown }>(
        this.sql,
        `SELECT raw FROM masp_txs WHERE height = ?1 ORDER BY rowid ASC`,
        height,
      );
      const hashHex = toHex(toBytes(r.hash));
      // Phase 8B Wave 4 — export the body_root + body-committed block_id. Legacy blocks
      // (mined before the commitment existed) derive body_root deterministically from
      // their stored body; no header or hash is changed.
      const bodyRoot = this.blockBodyRootHex(height);
      out.push({
        height,
        hash: hashHex,
        prev_hash: toHex(toBytes(r.prev_hash)),
        timestamp: Number(r.ts),
        cumulative_work: cumulativeFromBytes(r.cumulative_work),
        header_hex: toHex(toBytes(r.header)),
        bundles: bundles.map((b) => ({ bytes_hex: toHex(toBytes(b.payload)) })),
        ...(publicTxs.length > 0
          ? { public_txs: publicTxs.map((p) => ({ bytes_hex: toHex(toBytes(p.raw)) })) }
          : {}),
        ...(shielded.length > 0
          ? { shielded_bundles: shielded.map((s) => ({ bytes_hex: toHex(toBytes(s.raw)) })) }
          : {}),
        ...(shieldedMints.length > 0
          ? { shielded_mints: shieldedMints.map((m) => ({ bytes_hex: toHex(toBytes(m.record)) })) }
          : {}),
        ...(maspItems.length > 0
          ? { masp_items: maspItems.map((m) => ({ bytes_hex: toHex(toBytes(m.raw)) })) }
          : {}),
        body_root: bodyRoot,
        block_id: this.blockIdHexFor(hashHex, bodyRoot),
      });
    }
    return out;
  }

  /** List orphaned blocks kept for audit (newest first). */
  listOrphanBlocks(limit = 100): Array<{
    hash: string;
    height: number;
    prev_hash: string;
    ts: number;
    cumulative_work: string;
    orphaned_at: number;
    reason: string;
  }> {
    const rows = queryAll<{
      hash: unknown;
      height: number;
      prev_hash: unknown;
      ts: number;
      cumulative_work: string;
      orphaned_at: number;
      reason: string;
    }>(
      this.sql,
      `SELECT hash, height, prev_hash, ts, cumulative_work, orphaned_at, reason FROM orphan_blocks ORDER BY orphaned_at DESC, height DESC LIMIT ?1`,
      Math.max(1, Math.min(1000, Math.floor(limit))),
    );
    return rows.map((r) => ({
      hash: toHex(toBytes(r.hash)),
      height: Number(r.height),
      prev_hash: toHex(toBytes(r.prev_hash)),
      ts: Number(r.ts),
      cumulative_work: String(r.cumulative_work),
      orphaned_at: Number(r.orphaned_at),
      reason: String(r.reason),
    }));
  }

  /**
   * Converge this node to a peer's branch (`height 1..branchTip`, full canonical chain).
   *
   *  1. whole branch is re-verified (canonical header / PoW / LWMA / timestamp / shape / nullifiers)
   *     against a dry-run simulation that starts at the common ancestor with the local chain;
   *  2. **sticky finalized**: a branch that forks below `meta.finalized_height` is HARD-REJECTED
   *     (`E-1105 FINALIZED_REORG_REJECTED`) before any state change;
   *  3. fork choice: `chooseForkTip` on `cumulative_work` (heaviest wins; equal work breaks
   *     deterministically on the lexicographically smaller block hash);
   *  4. on a winning branch: local blocks above the fork go to `orphan_blocks` (never silently
   *     deleted), their bundles are returned to `pending_txs` + `pending_nullifiers`, their
   *     nullifiers are freed, then the branch suffix is admitted through `admitBlock`.
   *
   * Phase 8B Wave 4 (consensus hardening):
   *  - **body commitment**: the common-ancestor scan compares the PoW hash AND the canonical
   *    `body_root` of every height (`body_root` over bundles + public txs + shielded
   *    bundles). Two blocks with identical headers but different bodies (empty vs shielded)
   *    are NEVER treated as a common ancestor; the fork starts below them.
   *  - **fail-closed `LECS1`**: a peer-synced shielded bundle must carry `proof_verified: true`
   *    (set only by the Worker layer after a real `ShieldedVerifier.verifyBundle` Groth16
   *    check through `lec-groth16-gate.wasm`) or already be locally verified in
   *    `shielded_pending`/`shielded_txs`; otherwise `E-1103 SHIELDED_NOT_VERIFIED` with
   *    zero state mutation.
   *  - **`LECT1` public txs**: carried in the branch, Ed25519-verified by the DO fetch handler
   *    (`publicSigsVerified`), dry-run against a virtual UTXO overlay and applied atomically.
   */
  syncBranch(
    branch: SyncBlockInput[],
    nowSec?: number,
    opts: {
      publicSigsVerified?: boolean;
      faucetOperatorPubkey?: string | null;
      mintSigsVerified?: boolean;
      /**
       * Phase 22A — auto peer sync only: allow replacing a strictly lower local finalized
       * prefix when the peer's chain is finalized higher and the whole genesis→tip branch
       * validates (longest/heaviest-finalized bootstrap rule). `POST /v1/sync` never sets it.
       */
      allowFinalizedOverride?: { peerFinalizedHeight: number } | null;
    } = {},
  ): SyncBranchResult {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const tipBodyRoot = this.blockBodyRootHex(meta.tip_height);
    const tipBlockId = this.blockIdHexFor(meta.tip_hash.toLowerCase(), tipBodyRoot);
    const mkNoop = (
      forkHeight: number,
      chosen: 'local' | 'branch',
      reason: string,
    ): SyncBranchResult => ({
      ok: true,
      action: 'noop',
      chosen,
      forkHeight,
      previousHeight: meta.tip_height,
      previousHash: meta.tip_hash,
      height: meta.tip_height,
      hash: meta.tip_hash,
      cumulativeWork: meta.cumulative_work,
      appliedBlocks: 0,
      orphanedBlocks: 0,
      orphanedTipHashes: [],
      requeuedTxs: 0,
      reason,
      bodyRoot: tipBodyRoot,
      blockId: tipBlockId,
    });
    if (!Array.isArray(branch) || branch.length === 0) return mkNoop(meta.tip_height, 'local', 'empty branch');
    if (branch.length > MAX_SYNC_BRANCH_BLOCKS) {
      throw new LecError(
        'E-1106',
        `SYNC_BRANCH: branch too large (${branch.length} blocks > ${MAX_SYNC_BRANCH_BLOCKS})`,
      );
    }

    const domain = { genesisHash: meta.genesis_hash, chainId: meta.chain_id };
    const branchHeaders: LightPowHeader[] = [];
    const branchBytes: Uint8Array[] = [];
    const branchHashes: string[] = [];
    const branchBundleBytes: Uint8Array[][] = [];
    const branchPublicBytes: Uint8Array[][] = [];
    const branchShieldedBytes: Uint8Array[][] = [];
    const branchMintBytes: Uint8Array[][] = [];
    const branchBodyRoots: string[] = [];
    let totalBundleHexChars = 0;
    const addHexBudget = (hexLen: number): void => {
      totalBundleHexChars += hexLen;
      if (totalBundleHexChars > MAX_SYNC_BRANCH_BUNDLE_BYTES * 2) {
        throw new LecError(
          'E-1106',
          `SYNC_BRANCH: total branch bundle bytes exceed ${MAX_SYNC_BRANCH_BUNDLE_BYTES} B`,
        );
      }
    };
    for (let i = 0; i < branch.length; i++) {
      const item = branch[i]!;
      // Bundle-count + cumulative bundle-byte budget BEFORE any PoW/bundle work.
      const rawBundles = item.bundles ?? [];
      if (!Array.isArray(rawBundles) || rawBundles.length > MAX_BUNDLES_PER_BLOCK) {
        throw new LecError(
          'E-1112',
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawBundles) ? rawBundles.length : 'invalid'} bundles > ${MAX_BUNDLES_PER_BLOCK}`,
        );
      }
      const bundleBytes: Uint8Array[] = [];
      for (const b of rawBundles) {
        if (typeof b?.bytes_hex !== 'string') {
          throw new LecError('E-1103', `SYNC_BRANCH: branch block ${i + 1} bundle without bytes_hex`);
        }
        addHexBudget(b.bytes_hex.length);
        bundleBytes.push(fromHex(b.bytes_hex));
      }
      // Phase 8B Wave 4: `LECT1` public txs are part of the canonical body commitment.
      const rawPublicIn = item.public_txs ?? [];
      if (!Array.isArray(rawPublicIn) || rawPublicIn.length > PUBLIC_BLOCK_MAX_TXS) {
        throw new LecError(
          'E-1112',
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawPublicIn) ? rawPublicIn.length : 'invalid'} public txs > ${PUBLIC_BLOCK_MAX_TXS}`,
        );
      }
      const publicBytes: Uint8Array[] = [];
      for (let pi = 0; pi < rawPublicIn.length; pi++) {
        const p = rawPublicIn[pi];
        if (typeof p?.bytes_hex !== 'string') {
          throw new LecError('E-1103', `SYNC_BRANCH: branch block ${i + 1} public tx ${pi} without bytes_hex`);
        }
        if (p.bytes_hex.length > LECT1_MAX_TX_BYTES * 2) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: branch block ${i + 1} public tx ${pi} exceeds ${LECT1_MAX_TX_BYTES} B`);
        }
        addHexBudget(p.bytes_hex.length);
        publicBytes.push(fromHex(p.bytes_hex));
      }
      if (publicBytes.length > 0 && opts.publicSigsVerified !== true) {
        throw new LecError(
          'E-1103',
          `PUBLIC_TX_NOT_VERIFIED: branch block ${i + 1} carries public txs whose Ed25519 signatures were not verified by the DO sync handler`,
        );
      }
      const rawShieldedIn = item.shielded_bundles ?? [];
      if (!Array.isArray(rawShieldedIn) || rawShieldedIn.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
        throw new LecError(
          'E-1112',
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawShieldedIn) ? rawShieldedIn.length : 'invalid'} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`,
        );
      }
      const shieldedBytes: Uint8Array[] = [];
      for (let si = 0; si < rawShieldedIn.length; si++) {
        const s = rawShieldedIn[si];
        if (typeof s?.bytes_hex !== 'string') {
          throw new LecError('E-1103', `SYNC_BRANCH: branch block ${i + 1} shielded bundle without bytes_hex`);
        }
        addHexBudget(s.bytes_hex.length);
        const rawSb = fromHex(s.bytes_hex);
        // Phase 8B Wave 4 — fail-closed Groth16 attestation: `proof_verified: true` is
        // set ONLY by the Worker layer after a real `ShieldedVerifier.verifyBundle`
        // check. A bundle already verified locally (edge `/v1/submit` →
        // `shielded_pending.verified = 1`, or already mined in `shielded_txs`) is also
        // accepted. Anything else is rejected BEFORE any state is touched.
        if (s.proof_verified !== true) {
          let txidBlob: ArrayBuffer | null = null;
          try {
            if (hasShieldedV2Magic(rawSb)) {
              parseShieldedBundleV2(rawSb);
              txidBlob = toBlob(computeShieldedV2Txid(rawSb));
            } else {
              parseShieldedBundle(rawSb);
              txidBlob = toBlob(computeShieldedTxid(rawSb));
            }
          } catch {
            txidBlob = null;
          }
          const pendingOk = txidBlob
            ? queryOne<{ txid: unknown }>(
                this.sql,
                `SELECT txid FROM shielded_pending WHERE txid = ?1 AND verified = 1`,
                txidBlob,
              )
            : null;
          const minedOk = pendingOk
            ? null
            : txidBlob
              ? queryOne<{ txid: unknown }>(this.sql, `SELECT txid FROM shielded_txs WHERE txid = ?1`, txidBlob)
              : null;
          if (!pendingOk && !minedOk) {
            throw new LecError(
              'E-1103',
              `SHIELDED_NOT_VERIFIED: branch block ${i + 1} shielded bundle ${si} has no Worker Groth16 attestation (proof_verified) and is not locally verified`,
            );
          }
        }
        shieldedBytes.push(rawSb);
      }
      // Phase 8B Wave 7C-3 — `LECSM1` shielded-mint records in a peer branch block.
      const rawMintsIn = item.shielded_mints ?? [];
      if (!Array.isArray(rawMintsIn) || rawMintsIn.length > SHIELDED_MAX_MINTS_WIRE) {
        throw new LecError(
          'E-1112',
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawMintsIn) ? rawMintsIn.length : 'invalid'} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`,
        );
      }
      const mintBytes: Uint8Array[] = [];
      if (rawMintsIn.length > 0) {
        const faucetEnabledHere = isFaucetEnabled({
          TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
          CHAIN_ID: this.env.CHAIN_ID,
          NETWORK_ID: this.env.NETWORK_ID,
        });
        if (!faucetEnabledHere) {
          throw new LecError('E-1103', `FAUCET_DISABLED: branch block ${i + 1} carries a shielded mint but the testnet faucet is disabled`);
        }
        const expectedFaucet = opts.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
        if (!expectedFaucet) {
          throw new LecError(
            'E-1103',
            `FAUCET_OPERATOR_KEY_UNCONFIGURED: branch block ${i + 1} shielded mint cannot be validated without the pinned faucet operator pubkey`,
          );
        }
        for (let mi = 0; mi < rawMintsIn.length; mi++) {
          const mm = rawMintsIn[mi];
          if (typeof mm?.bytes_hex !== 'string') {
            throw new LecError('E-1103', `SYNC_BRANCH: branch block ${i + 1} shielded mint ${mi} without bytes_hex`);
          }
          addHexBudget(mm.bytes_hex.length);
          const rawMint = fromHex(mm.bytes_hex);
          const rec = parseShieldedMintRecord(rawMint);
          if (rec.faucetPkHex !== expectedFaucet.toLowerCase()) {
            throw new LecError('E-1103', `MINT_OPERATOR_MISMATCH: branch block ${i + 1} shielded mint ${mi} faucet_pk does not match the pinned operator key`);
          }
          if (mm.sig_verified !== true && opts.mintSigsVerified !== true) {
            throw new LecError(
              'E-1103',
              `MINT_SIG_NOT_VERIFIED: branch block ${i + 1} shielded mint ${mi} has no verified Ed25519 attestation`,
            );
          }
          mintBytes.push(rawMint);
        }
      }
      // Phase 16C (D-1) — `SHIELDED_ONLY_HEIGHT` cutover guard inside `syncBranch`,
      // mirroring `admitBlock` (`E-1123 LEGACY_SOURCE_FORBIDDEN`): no peer branch may
      // smuggle legacy bundles / public txs / shielded bundles / shielded mints at or
      // above the immutable cutover height.
      const branchBlockHeight = i + 1;
      const cutoverHeight = this.shieldedOnlyHeight();
      const hasLegacySections =
        bundleBytes.length > 0 ||
        publicBytes.length > 0 ||
        shieldedBytes.length > 0 ||
        mintBytes.length > 0;
      if (cutoverHeight > 0 && branchBlockHeight >= cutoverHeight) {
        if (hasLegacySections) {
          throw new LecError(
            'E-1123',
            `LEGACY_SOURCE_FORBIDDEN: branch block ${branchBlockHeight} >= SHIELDED_ONLY_HEIGHT ${cutoverHeight} carries legacy sections`,
            { httpStatus: 410 },
          );
        }
      }
      // Canonical body commitment over the complete branch body (wire order).
      // Phase 14C — MASP v3 branch blocks (`LECBLK5`) are not simulated in the peer-branch
      // dry-run in this wave: fail closed instead of silently dropping items.
      const rawMaspIn = (item as { masp_items?: unknown }).masp_items;
      if (rawMaspIn !== undefined && (!Array.isArray(rawMaspIn) || rawMaspIn.length > 0)) {
        if (cutoverHeight > 0 && branchBlockHeight >= cutoverHeight) {
          // A branch crossing `SHIELDED_ONLY_HEIGHT` with real post-cutover MASP v3 items
          // cannot be validated/applied by `syncBranch`: refuse explicitly (fail closed).
          throw new LecError(
            'E-1116',
            `SHIELDED_ONLY_CHAIN: branch block ${branchBlockHeight} >= SHIELDED_ONLY_HEIGHT ${cutoverHeight} carries MASP v3 items (LECBLK5) — peer-branch sync for v3 items is disabled; fail closed, use POST /v1/block`,
            { httpStatus: 410 },
          );
        }
        throw new LecError(
          'E-1103',
          `SYNC_BRANCH: branch block ${i + 1} carries MASP v3 items (LECBLK5) — peer-branch sync for v3 items is not enabled in Phase 14C; use POST /v1/block`,
        );
      }
      const bodyRoot = computeBodyRootHex(bundleBytes, publicBytes, shieldedBytes, mintBytes);
      if (item.body_root !== undefined) {
        if (typeof item.body_root !== 'string' || !/^[0-9a-f]{64}$/i.test(item.body_root)) {
          throw new LecError('E-1103', `BODY_ROOT_INVALID: branch block ${i + 1} body_root must be 32-byte hex`);
        }
        if (item.body_root.toLowerCase() !== bodyRoot) {
          throw new LecError(
            'E-1103',
            `BODY_ROOT_MISMATCH: branch block ${i + 1} declared body_root ${item.body_root.toLowerCase().slice(0, 16)}… != computed ${bodyRoot.slice(0, 16)}…`,
          );
        }
      }
      const raw = fromHex(item.header_hex ?? '');
      if (raw.length !== CLOUD_HEADER_BYTES) {
        throw new LecError('E-1103', `CANONICAL_HEADER: branch block ${i + 1} header must be ${CLOUD_HEADER_BYTES} B, got ${raw.length}`);
      }
      const h = decodeLightPowHeader(raw);
      if (h.height !== BigInt(i + 1)) {
        throw new LecError('E-1105', `BAD_PARENT: branch block at index ${i} has height ${h.height.toString()} != ${i + 1}`);
      }
      const expectedPrev = i === 0 ? meta.genesis_hash.toLowerCase() : branchHashes[i - 1]!;
      if (toHex(h.prevHash) !== expectedPrev) {
        throw new LecError(
          'E-1105',
          i === 0
            ? 'GENESIS_MISMATCH: branch block 1 prev_hash does not match this node genesis_hash'
            : `BAD_PARENT: branch block ${i + 1} prev_hash does not chain to block ${i}`,
        );
      }
      const pow = verifyLightPow(h, raw, domain);
      branchHeaders.push(h);
      branchBytes.push(raw);
      branchHashes.push(pow.powHashHex);
      branchBundleBytes.push(bundleBytes);
      branchPublicBytes.push(publicBytes);
      branchShieldedBytes.push(shieldedBytes);
      branchMintBytes.push(mintBytes);
      branchBodyRoots.push(bodyRoot);
    }

    // Common ancestor with the local canonical chain: the PoW header hash AND the
    // canonical body_root must both match at a height. Two blocks with identical
    // headers but different bodies (empty vs shielded) have the same PoW hash but
    // different body_root ⇒ never a common ancestor (the fork starts below them).
    const localRows = queryAll<{ height: number; hash: unknown }>(
      this.sql,
      `SELECT height, hash FROM blocks ORDER BY height ASC`,
    );
    const localHashes = new Map<number, string>();
    for (const r of localRows) localHashes.set(Number(r.height), toHex(toBytes(r.hash)));
    let forkHeight = 0;
    const maxCommon = Math.min(meta.tip_height, branch.length);
    const localBodyRoots = new Map<number, string>();
    for (let h = 1; h <= maxCommon; h++) {
      const localHash = localHashes.get(h);
      if (localHash !== branchHashes[h - 1]) break;
      let localBodyRoot = localBodyRoots.get(h);
      if (localBodyRoot === undefined) {
        localBodyRoot = this.blockBodyRootHex(h);
        localBodyRoots.set(h, localBodyRoot);
      }
      if (localBodyRoot !== branchBodyRoots[h - 1]) break;
      forkHeight = h;
    }

    // Sticky finalized: never roll back below (or fork away from) the latest finalized checkpoint.
    // Phase 22A — the ONLY exception is the trusted auto peer-sync path (`allowFinalizedOverride`):
    // a bootstrap node whose finalized prefix is strictly lower may adopt a heavier branch that
    // is finalized higher on the peer side, and only when the whole genesis→tip branch passed
    // every check above. The override re-anchors finality at the fork point (below); the node
    // never adopts the peer's QC/finalized_height as its own.
    const finalizedH = meta.finalized_height;
    let finalizedOverrideApplied = false;
    if (finalizedH > 0) {
      if (branch.length < finalizedH) {
        throw new LecError(
          'E-1105',
          `FINALIZED_REORG_REJECTED: branch height ${branch.length} is below finalized height ${finalizedH}`,
        );
      }
      const atFinalized = branchHashes[finalizedH - 1]!;
      // Phase 24F (F-24E-07) — the finalized checkpoint must match on BOTH the PoW header
      // hash AND the canonical body_root. Header-only comparison let a branch with the same
      // header but a different body at/below `finalizedH` pass silently (forkHeight <
      // finalizedH, same pow hash, different block contents).
      const localFinalizedBodyRoot = this.blockBodyRootHex(finalizedH).toLowerCase();
      const branchFinalizedBodyRoot = (branchBodyRoots[finalizedH - 1] ?? '').toLowerCase();
      const finalizedHashMismatch = atFinalized !== meta.finalized_hash.toLowerCase();
      if (finalizedHashMismatch || branchFinalizedBodyRoot !== localFinalizedBodyRoot) {
        const override = opts.allowFinalizedOverride ?? null;
        const allowed =
          override !== null && override.peerFinalizedHeight > finalizedH && branch.length > finalizedH;
        if (!allowed) {
          const detail = finalizedHashMismatch
            ? `branch block ${finalizedH} ${atFinalized.slice(0, 16)}… != finalized checkpoint ${meta.finalized_hash.slice(0, 16)}…`
            : `branch block ${finalizedH} body_root ${branchFinalizedBodyRoot.slice(0, 16)}… != finalized checkpoint body_root ${localFinalizedBodyRoot.slice(0, 16)}…`;
          throw new LecError(
            'E-1105',
            `FINALIZED_REORG_REJECTED: ${detail} (fork at ${forkHeight} < finalized ${finalizedH})`,
          );
        }
        finalizedOverrideApplied = true;
      }
    }

    // Dry-run state at the fork point.
    const st = this.stateAt(forkHeight, meta);
    let simMeta: ChainMeta = {
      ...meta,
      tip_height: forkHeight,
      tip_hash: st.hash,
      tip_prev_hash: st.prevHash,
      tip_timestamp: st.timestamp,
      note_root: st.note_root,
      nullifier_root: st.nullifier_root,
      value_pools_root: st.value_pools_root,
      turnstile_root: st.turnstile_root,
      validator_set_root: st.validator_set_root,
      note_tree_size: st.note_tree_size,
      nullifier_tree_size: st.nullifier_tree_size,
      fee_step: st.fee_step,
      cumulative_work: st.cumulative_work,
      epoch: Math.floor(forkHeight / EPOCH_BLOCKS),
    };
    // Phase 22A — when a strictly-higher peer-finalized branch replaced the local finalized
    // prefix, re-anchor local finality at the fork point so `finalized_hash` never points at
    // an orphaned block; this node re-finalizes the new tip with its own validator keys.
    if (finalizedOverrideApplied) {
      simMeta.finalized_height = forkHeight;
      simMeta.finalized_hash = st.hash.toLowerCase();
      simMeta.finalized_epoch = Math.floor(forkHeight / EPOCH_BLOCKS);
    }
    // Phase 9 Wave 2A — fork-height value-pool state for the V2 composite root:
    // derived ONLY from tables at height ≤ forkHeight (a reorg below the first shield
    // block restores `value_pools_v2 = false` and the V1 UTXO-set root).
    const forkShieldRow = queryOne<{ total: number | null; c: number }>(
      this.sql,
      `SELECT COALESCE(SUM(value_lem), 0) AS total, COUNT(*) AS c FROM shield_txs WHERE height <= ?1`,
      forkHeight,
    );
    let simShieldedIn = BigInt(Number(forkShieldRow?.total ?? 0));
    let simShieldedFaucetMinted = BigInt(
      Number(
        queryOne<{ total: number | null }>(
          this.sql,
          `SELECT COALESCE(SUM(value_lem), 0) AS total FROM shielded_minted WHERE height <= ?1`,
          forkHeight,
        )?.total ?? 0,
      ),
    );
    const simUnshieldedOutForkRow = queryOne<{ total: number | null; fee: number | null; c: number }>(
      this.sql,
      `SELECT COALESCE(SUM(unshield_amount_lem), 0) AS total, COALESCE(SUM(fee_lem), 0) AS fee, COUNT(*) AS c FROM unshield_txs WHERE height <= ?1`,
      forkHeight,
    );
    let simUnshieldedOut = BigInt(Number(simUnshieldedOutForkRow?.total ?? 0));
    let simUnshieldFeesBurned = BigInt(Number(simUnshieldedOutForkRow?.fee ?? 0));
    let simValuePoolsV2 = Number(forkShieldRow?.c ?? 0) > 0 || Number(simUnshieldedOutForkRow?.c ?? 0) > 0;
    simMeta.value_pools_v2 = simValuePoolsV2;
    const forkMeta: ChainMeta = { ...simMeta };
    let simTarget = st.target;
    const winRows = queryAll<{ height: number; ts: number }>(
      this.sql,
      `SELECT height, ts FROM blocks WHERE height <= ?1 ORDER BY height DESC LIMIT ?2`,
      forkHeight,
      LWMA1_N + 1,
    )
      .slice()
      .reverse();
    const simTimestamps: bigint[] = winRows.map((r) => BigInt(r.ts));

    const forkNullifiers = new Set<string>();
    for (const r of queryAll<{ nf: unknown }>(this.sql, `SELECT nf FROM nullifiers WHERE height <= ?1`, forkHeight)) {
      forkNullifiers.add(toHex(toBytes(r.nf)));
    }

    // Local blocks that would be orphaned by a winning branch (kept for audit + tx re-injection).
    const orphanedAsc: number[] = [];
    for (let h = forkHeight + 1; h <= meta.tip_height; h++) orphanedAsc.push(h);
    const orphanBundles = new Map<number, Uint8Array[]>();
    for (const h of orphanedAsc) {
      const rows = queryAll<{ payload: unknown }>(
        this.sql,
        `SELECT payload FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1 ORDER BY kind ASC`,
        String(h),
      );
      if (rows.length > 0) orphanBundles.set(h, rows.map((r) => toBytes(r.payload)));
    }

    // Predicted pending pool after reorg (existing verified pending + orphaned txs re-injected).
    interface PoolEntry {
      txid: string;
      nfs: string[];
    }
    const pendingPool: PoolEntry[] = [];
    for (const r of queryAll<{ txid: unknown; payload: unknown }>(
      this.sql,
      `SELECT txid, payload FROM pending_txs WHERE verified = 1`,
    )) {
      try {
        const b = parseBundle(toBytes(r.payload));
        const nfs = b.nullifiers.map((nf) => toHex(nf));
        if (!nfs.some((n) => forkNullifiers.has(n))) {
          pendingPool.push({ txid: toHex(toBytes(r.txid)), nfs });
        }
      } catch {
        /* unparsable pending row cannot be part of a block */
      }
    }
    for (const h of orphanedAsc) {
      for (const bytes of orphanBundles.get(h) ?? []) {
        try {
          const b = parseBundle(bytes);
          const txid = toHex(computeTxid(b));
          const nfs = b.nullifiers.map((nf) => toHex(nf));
          if (nfs.some((n) => forkNullifiers.has(n))) continue;
          if (!pendingPool.some((e) => e.txid === txid)) pendingPool.push({ txid, nfs });
        } catch {
          /* malformed outbox payload is skipped */
        }
      }
    }

    // Dry-run the suffix (forkHeight+1 .. branch.length).
    const spentSuffix = new Set<string>();
    // Phase 8B Wave 2 — dry-run shielded NCT state anchored at forkHeight.
    // If orphaned blocks above the fork touched the NCT, the lowest orphan undo
    // row's snapshot is the exact frontier state at forkHeight; otherwise the
    // current NCT state already is the state at forkHeight.
    const storedNctFork = loadNctState(this.sql);
    let simNct: NctState = { treeSize: storedNctFork.treeSize, frontier: storedNctFork.frontier.slice() };
    if (forkHeight < meta.tip_height) {
      const undoRow = queryOne<{ prev_tree_size: number; prev_frontier_blob: unknown }>(
        this.sql,
        `SELECT prev_tree_size, prev_frontier_blob FROM nct_undo WHERE height > ?1 ORDER BY height ASC LIMIT 1`,
        forkHeight,
      );
      if (undoRow) {
        simNct = {
          treeSize: Number(undoRow.prev_tree_size),
          frontier: decodeNctFrontier(toBytes(undoRow.prev_frontier_blob)),
        };
      }
    }
    const simAnchors = new Set<string>([EMPTY_NCT_ROOT_HEX]);
    for (const r of queryAll<{ anchor: string }>(
      this.sql,
      `SELECT anchor FROM valid_anchors WHERE height <= ?1`,
      forkHeight,
    )) {
      simAnchors.add(String(r.anchor).toLowerCase());
    }
    const simShieldedNf = new Set<string>();
    for (const r of queryAll<{ nf: unknown }>(
      this.sql,
      `SELECT nf FROM shielded_nullifiers WHERE height <= ?1`,
      forkHeight,
    )) {
      simShieldedNf.add(toHex(toBytes(r.nf)));
    }
    // Phase 8B Wave 7C-3 — dry-run shielded-mint set + NCT leaf set at forkHeight.
    const simShieldedMintCms = new Set<string>();
    for (const r of queryAll<{ cm: unknown }>(
      this.sql,
      `SELECT cm FROM shielded_minted WHERE height <= ?1`,
      forkHeight,
    )) {
      simShieldedMintCms.add(toHex(toBytes(r.cm)));
    }
    const simShieldedMintNonces = new Set<string>();
    for (const r of queryAll<{ nonce: string }>(
      this.sql,
      `SELECT nonce FROM shielded_minted WHERE height <= ?1`,
      forkHeight,
    )) {
      simShieldedMintNonces.add(String(r.nonce));
    }
    const simLeafCms = new Set<string>();
    for (const r of queryAll<{ cm: unknown }>(
      this.sql,
      `SELECT cm FROM nct_leaves WHERE height <= ?1`,
      forkHeight,
    )) {
      simLeafCms.add(toHex(toBytes(r.cm)));
    }
    // Phase 8B Wave 4 — dry-run `LECT1` public state at forkHeight: virtual UTXO overlay
    // (the fork-height UTXO set = live rows of height ≤ forkHeight not spent by a surviving
    // tx), surviving-chain txids and burned mint nonces, so every suffix header's
    // `value_pools_root` commitment is checked against the branch's public txs.
    interface SimUtxo {
      txid: Uint8Array;
      vout: number;
      valueLem: bigint;
      accountId: Uint8Array;
    }
    const orphanPublicTxids = new Set<string>();
    for (const r of queryAll<{ txid: unknown }>(this.sql, `SELECT txid FROM public_txs WHERE height > ?1`, forkHeight)) {
      orphanPublicTxids.add(toHex(toBytes(r.txid)));
    }
    const simPublicUtxos = new Map<string, SimUtxo>();
    const simSpentPublicKeys = new Set<string>();
    for (const r of queryAll<{
      txid: unknown;
      vout: number;
      value_lem: number;
      account_id: unknown;
      spent_txid: unknown | null;
    }>(
      this.sql,
      `SELECT txid, vout, value_lem, account_id, spent_txid FROM public_utxos WHERE height <= ?1`,
      forkHeight,
    )) {
      const txid = toBytes(r.txid);
      const vout = Number(r.vout);
      const key = outpointKey(toHex(txid), vout);
      const spentTxid = r.spent_txid === null || r.spent_txid === undefined ? null : toHex(toBytes(r.spent_txid));
      if (spentTxid !== null && !orphanPublicTxids.has(spentTxid)) {
        simSpentPublicKeys.add(key);
        continue;
      }
      simPublicUtxos.set(key, {
        txid,
        vout,
        valueLem: BigInt(Number(r.value_lem)),
        accountId: toBytes(r.account_id),
      });
    }
    const simMinedPublicTxids = new Set<string>();
    for (const r of queryAll<{ txid: unknown }>(this.sql, `SELECT txid FROM public_txs WHERE height <= ?1`, forkHeight)) {
      simMinedPublicTxids.add(toHex(toBytes(r.txid)));
    }
    const simMintNonces = new Map<string, string>();
    for (const r of queryAll<{ mint_nonce: string; txid: unknown }>(
      this.sql,
      `SELECT mint_nonce, txid FROM public_mints`,
    )) {
      simMintNonces.set(String(r.mint_nonce), toHex(toBytes(r.txid)));
    }
    const faucetEnabledHere = isFaucetEnabled({
      TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
      CHAIN_ID: this.env.CHAIN_ID,
      NETWORK_ID: this.env.NETWORK_ID,
    });
    const expectedFaucet = opts.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
    // Phase 10 Wave 2A — token/AMM dry-run ledger at forkHeight (undo-replayed in memory).
    const simTokenTxAtFork = queryOne<{ c: number }>(
      this.sql,
      `SELECT COUNT(*) AS c FROM public_txs WHERE kind IN (4,5) AND height <= ?1`,
      forkHeight,
    );
    let simValuePoolsV3 = Number(simTokenTxAtFork?.c ?? 0) > 0;
    simMeta.value_pools_v3 = simValuePoolsV3;
    const simUtxoAccess = {
      get: (qTxid: string, qVout: number) => {
        const key = outpointKey(qTxid, qVout);
        const u = simPublicUtxos.get(key);
        if (u) return { accountIdHex: toHex(u.accountId), valueLem: u.valueLem, spent: false };
        if (simSpentPublicKeys.has(key)) return { accountIdHex: DEAD_PKH_HEX, valueLem: 0n, spent: true };
        return null;
      },
      spend: (qTxid: string, qVout: number) => {
        const key = outpointKey(qTxid, qVout);
        simPublicUtxos.delete(key);
        simSpentPublicKeys.add(key);
      },
      insert: (qTxid: string, qVout: number, accountIdHex: string, valueLem: bigint) => {
        simPublicUtxos.set(outpointKey(qTxid, qVout), {
          txid: fromHex(qTxid),
          vout: qVout,
          valueLem,
          accountId: fromHex(accountIdHex),
        });
      },
    };
    const simLedger = memoryLedgerFromSql(this.sql, simUtxoAccess, { forkHeight });
    // forkMeta was captured before the token journals were replayed — align its V3 fields
    // with the actual fork-height state so a post-rollback admit replay matches headers.
    forkMeta.value_pools_v3 = simValuePoolsV3;
    forkMeta.amm_lec_reserve_lem = simLedger.ammLecReserveLem().toString();
    forkMeta.total_burned_lem = (simLedger.totalBurnedLem() + simUnshieldFeesBurned).toString();
    const simTokenNonces = new Map<string, string>();
    for (const r of queryAll<{ signer_pkh: unknown; nonce: string; txid: unknown }>(
      this.sql,
      `SELECT signer_pkh, nonce, txid FROM asset_nonces WHERE height <= ?1`,
      forkHeight,
    )) {
      simTokenNonces.set(`${toHex(toBytes(r.signer_pkh))}:${String(r.nonce)}`, toHex(toBytes(r.txid)));
    }
    interface PlanEntry {
      height: number;
      header: LightPowHeader;
      bytes: Uint8Array;
      hashHex: string;
      bundles: Uint8Array[];
      publicTxs: Uint8Array[];
      shieldedBundles: Uint8Array[];
      shieldedMints: Uint8Array[];
      bodyRoot: string;
      qc: QuorumCertificate | null;
      transition: ValidatorSetTransition | null;
    }
    const plan: PlanEntry[] = [];
    const lastNonEmptyRow = queryOne<{ h: number | null }>(
      this.sql,
      `SELECT MAX(b.height) AS h FROM blocks b
       WHERE b.height <= ?1
         AND (b.action_count > 0 OR EXISTS (SELECT 1 FROM masp_txs t WHERE t.height = b.height))`,
      forkHeight,
    );
    let streak = Math.max(0, forkHeight - Number(lastNonEmptyRow?.h ?? 0));
    for (let i = forkHeight + 1; i <= branch.length; i++) {
      const item = branch[i - 1]!;
      const h = branchHeaders[i - 1]!;
      const raw = branchBytes[i - 1]!;
      const hashHex = branchHashes[i - 1]!;
      const prevHashHex = toHex(h.prevHash);
      // Phase 16C (D-1) — defense-in-depth cutover ban in the dry-run (mirrors the
      // parse-loop guard and `admitBlock`): no legacy section at/above `H`.
      if (this.isShieldedOnlyNextHeight(i)) {
        const legacyCount =
          branchBundleBytes[i - 1]!.length +
          branchPublicBytes[i - 1]!.length +
          branchShieldedBytes[i - 1]!.length +
          branchMintBytes[i - 1]!.length;
        if (legacyCount > 0) {
          throw new LecError(
            'E-1123',
            `LEGACY_SOURCE_FORBIDDEN: branch block ${i} >= SHIELDED_ONLY_HEIGHT ${this.shieldedOnlyHeight()} carries legacy sections`,
            { httpStatus: 410 },
          );
        }
      }
      if (prevHashHex !== simMeta.tip_hash.toLowerCase()) {
        throw new LecError('E-1105', `BAD_PARENT: branch block ${i} prev_hash does not match simulated parent ${simMeta.tip_hash.slice(0, 16)}…`);
      }
      if (h.networkId !== simMeta.network_id) {
        throw new LecError('E-1110', `POW_INVALID: branch block ${i} network_id ${h.networkId} != chain ${simMeta.network_id}`);
      }
      if (h.circuitVersion !== simMeta.circuit_version) {
        throw new LecError('E-1109', `CIRCUIT_VERSION_MISMATCH: branch block ${i} circuit_version != active ${simMeta.circuit_version}`);
      }
      const rootsMatch =
        noteRootMatchesHeader(simMeta.note_tree_size, simMeta.note_root, toHex(h.noteRoot)) &&
        toHex(h.nullifierRoot) === simMeta.nullifier_root.toLowerCase() &&
        toHex(h.valuePoolsRoot) === simMeta.value_pools_root.toLowerCase() &&
        toHex(h.turnstileRoot) === simMeta.turnstile_root.toLowerCase() &&
        toHex(h.validatorSetRoot) === simMeta.validator_set_root.toLowerCase() &&
        h.noteTreeSize === BigInt(simMeta.note_tree_size) &&
        h.nullifierTreeSize === BigInt(simMeta.nullifier_tree_size) &&
        h.feeStep === BigInt(simMeta.fee_step);
      if (!rootsMatch) {
        throw new LecError('E-1105', `BAD_PARENT: branch block ${i} header state commitment does not match the simulated parent state`);
      }
      const expectedTarget = lwma1NextTarget(simTarget, simTimestamps);
      if (h.target !== expectedTarget) {
        throw new LecError(
          'E-1110',
          `POW_INVALID: branch block ${i} target ${h.target.toString()} != LWMA expected_target ${expectedTarget.toString()}`,
        );
      }
      validateBlockTimestamp({
        timestamp: h.timestamp,
        parentTimestamp: BigInt(simMeta.tip_timestamp),
        recentTimestampsAsc: simTimestamps,
        nowSec: now,
      });

      const bundles: Uint8Array[] = branchBundleBytes[i - 1]!;
      if (bundles.length > MAX_BUNDLES_PER_BLOCK) {
        throw new LecError('E-1112', `branch block ${i} carries ${bundles.length} bundles > ${MAX_BUNDLES_PER_BLOCK}`);
      }
      const parsed = bundles.map((b) => parseBundle(b));
      for (const p of parsed) {
        if (p.circuitVersion !== simMeta.circuit_version) {
          throw new LecError('E-1109', `CIRCUIT_VERSION_MISMATCH: branch block ${i} bundle circuit_version ${p.circuitVersion} != active ${simMeta.circuit_version}`);
        }
      }
      const actionWeight = assertBlockShape(parsed);
      const shieldedBytes: Uint8Array[] = branchShieldedBytes[i - 1]!;
      const parsedShielded: ParsedShieldedBundle[] = [];
      const parsedShieldedV2: ParsedShieldedBundleV2[] = [];
      const shieldedItems: Array<{ v: 1; sb: ParsedShieldedBundle } | { v: 2; sb: ParsedShieldedBundleV2 }> = [];
      for (const b of shieldedBytes) {
        if (hasShieldedV2Magic(b)) {
          const sb = parseShieldedBundleV2(b);
          parsedShieldedV2.push(sb);
          shieldedItems.push({ v: 2, sb });
        } else {
          const sb = parseShieldedBundle(b);
          parsedShielded.push(sb);
          shieldedItems.push({ v: 1, sb });
        }
      }
      const poolAtBlockStart = simShieldedFaucetMinted + simShieldedIn - simUnshieldedOut;
      let blockExitDebit = 0n;
      let shieldWeight = 0;
      for (const it of shieldedItems) {
        if (it.v === 2) {
          const policy = checkShieldedV2Policy(it.sb);
          if (!policy.ok) throw new LecError('E-1103', policy.message);
          if (it.sb.deadlineHeight !== 0n && BigInt(i) > it.sb.deadlineHeight) {
            throw new LecError(
              'E-1103',
              `DEADLINE_EXPIRED: branch block ${i} LECS2 deadline_height ${it.sb.deadlineHeight.toString()} < block height ${i}`,
              { httpStatus: 400 },
            );
          }
          if (policy.unshieldAmountLem > 0n) {
            blockExitDebit += policy.unshieldAmountLem;
            if (blockExitDebit > poolAtBlockStart) {
              throw new LecError(
                'E-1115',
                `TURNSTILE_VIOLATION: branch block ${i} unshield_amount_lem exceeds shielded_pool_supply_lem ${poolAtBlockStart.toString()}`,
                { httpStatus: 409 },
              );
            }
          }
        } else {
          const policy = checkShieldedPolicy(it.sb);
          if (!policy.ok) throw new LecError('E-1103', policy.message);
        }
        for (const a of it.sb.actions) {
          const anchorHex = toHex(a.anchor);
          if (!simAnchors.has(anchorHex)) {
            throw new LecError(
              'E-1105',
              `BAD_ANCHOR: branch block ${i} anchor ${anchorHex.slice(0, 16)}… is not a canonical BNCT root in valid_anchors history`,
              { httpStatus: 422 },
            );
          }
          if (a.isDummy) continue;
          const hex = toHex(a.nf);
          if (simShieldedNf.has(hex)) {
            throw new LecError('E-1104', `NULLIFIER_SPENT: branch block ${i} re-spends a shielded nullifier`);
          }
        }
        shieldWeight += it.sb.actionWeight;
      }
      if (shieldWeight > SHIELDED_MAX_ACTION_WEIGHT) {
        throw new LecError(
          'E-1112',
          `shielded action weight ${shieldWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`,
        );
      }
      // Phase 8B Wave 7C-3 — dry-run `LECSM1` shielded mints of this branch block.
      const mintBytes: Uint8Array[] = branchMintBytes[i - 1]!;
      const parsedMints = mintBytes.map((b) => parseShieldedMintRecord(b));
      {
        const seenCms = new Set<string>();
        const seenNonces = new Set<string>();
        for (const rec of parsedMints) {
          if (seenCms.has(rec.cmHex)) {
            throw new LecError('E-1104', `DUPLICATE_CM: branch block ${i} repeats a shielded mint commitment`, { httpStatus: 409 });
          }
          seenCms.add(rec.cmHex);
          if (seenNonces.has(rec.nonce.toString())) {
            throw new LecError('E-1104', `DUPLICATE_MINT: branch block ${i} repeats a shielded mint nonce`, { httpStatus: 409 });
          }
          seenNonces.add(rec.nonce.toString());
          if (simShieldedMintCms.has(rec.cmHex) || simLeafCms.has(rec.cmHex)) {
            throw new LecError('E-1104', `DUPLICATE_CM: branch block ${i} shielded mint commitment already exists`, { httpStatus: 409 });
          }
          if (simShieldedMintNonces.has(rec.nonce.toString())) {
            throw new LecError('E-1104', `DUPLICATE_MINT: branch block ${i} shielded mint nonce ${rec.nonce.toString()} already used`, { httpStatus: 409 });
          }
        }
        for (const it of shieldedItems) {
          for (const a of it.sb.actions) {
            if (seenCms.has(toHex(a.cmOut))) {
              throw new LecError('E-1104', `DUPLICATE_CM: branch block ${i} shielded mint cm collides with a LECS1 cm_out leaf`, { httpStatus: 409 });
            }
          }
        }
      }
      // Phase 8B Wave 4 — dry-run the block's `LECT1` public txs against the virtual
      // fork-height UTXO overlay (mirrors `admitBlock`; signatures were verified by the
      // DO `/internal/sync` handler before `syncBranch` was called).
      const publicBytes: Uint8Array[] = branchPublicBytes[i - 1]!;
      const parsedPublic: Array<{ tx: Lect1Tx | null; raw: Uint8Array; txid: Uint8Array; txidHex: string }> = [];
      let blockTokenTxCount = 0;
      // Phase 9 Wave 2A — `Shield` (kind 3) dry-run state for this block.
      const parsedShieldTxsLocal: Array<{
        tx: Lect1Tx;
        txid: Uint8Array;
        txidHex: string;
        cmHex: string;
        cmFr: bigint;
        valueLem: bigint;
      }> = [];
      const blockShieldCms = new Set<string>();
      const blockBundleCms = new Set<string>();
      for (const it of shieldedItems) for (const a of it.sb.actions) blockBundleCms.add(toHex(a.cmOut));
      const blockMintCms = new Set<string>();
      for (const rec of parsedMints) blockMintCms.add(rec.cmHex);
      for (let pi = 0; pi < publicBytes.length; pi++) {
        const rawPt = publicBytes[pi]!;
        const anyTx = parsePublicTxAny(rawPt);
        const txid = anyTx.txid;
        const txidHex = anyTx.txidHex;
        if (toHex(anyTx.genesisHash) !== simMeta.genesis_hash.toLowerCase()) {
          throw new LecError('E-1103', `GENESIS_MISMATCH: branch block ${i} public tx ${pi} genesis_hash does not match this chain`);
        }
        if (parsedPublic.some((p) => p.txidHex === txidHex)) {
          throw new LecError('E-1104', `DUPLICATE_TXID: public tx ${txidHex} appears twice in branch block ${i}`, { httpStatus: 409 });
        }
        if (simMinedPublicTxids.has(txidHex)) {
          throw new LecError('E-1104', `DUPLICATE_TXID: public tx ${txidHex} already mined on the surviving chain`, { httpStatus: 409 });
        }
        if (anyTx.family !== 'lect1') {
          const tok = anyTx.family === 'lectk1' ? anyTx.lectk1! : anyTx.lecamm1!;
          if (toHex(tok.chainIdHash) !== toHex(chainIdHashOf(simMeta.chain_id))) {
            throw new LecError('E-1103', 'CHAIN_ID_MISMATCH: branch token tx chain_id_hash does not match this chain');
          }
          if (anyTx.family === 'lecamm1') {
            if (anyTx.expiryHeight < BigInt(i)) {
              throw new LecError('E-1103', `LECAMM_EXPIRED: branch block ${i} AMM tx deadline ${anyTx.expiryHeight.toString()} expired`);
            }
          } else if (anyTx.expiryHeight !== 0n && BigInt(i) > anyTx.expiryHeight) {
            throw new LecError('E-1103', `LECTK1_EXPIRED: branch block ${i} token tx expired at height ${anyTx.expiryHeight.toString()}`);
          }
          if (tok.nonce !== 0n) {
            const nonceKey = `${toHex(tok.signerPkh)}:${tok.nonce.toString()}`;
            const bound = simTokenNonces.get(nonceKey);
            if (bound !== undefined && bound !== txidHex) {
              throw new LecError('E-1104', `DUPLICATE_NONCE: branch block ${i} reuses a mined (signer, nonce) pair`, { httpStatus: 409 });
            }
          }
          const dryCtx = {
            height: i,
            nowSec: now,
            operatorPubkeyHex: expectedFaucet ? expectedFaucet.toLowerCase() : null,
            txidHex,
          };
          if (anyTx.family === 'lectk1') applyLectK1Op(simLedger, anyTx.lectk1!, dryCtx);
          else applyLecAmm1Op(simLedger, anyTx.lecamm1!, dryCtx);
          if (tok.nonce !== 0n) simTokenNonces.set(`${toHex(tok.signerPkh)}:${tok.nonce.toString()}`, txidHex);
          blockTokenTxCount++;
          parsedPublic.push({ tx: null, raw: rawPt, txid, txidHex });
          continue;
        }
        const tx = anyTx.lect1!;
        if (tx.expiryHeight !== 0n && BigInt(i) > tx.expiryHeight) {
          throw new LecError(
            'E-1103',
            `LECT1_EXPIRED: branch block ${i} public tx ${txidHex} expired at height ${tx.expiryHeight.toString()}`,
          );
        }
        if (tx.kind === LECT1_KIND_MINT) {
          if (!faucetEnabledHere) {
            throw new LecError('E-1103', `FAUCET_DISABLED: branch block ${i} carries a mint tx but the testnet faucet is disabled`);
          }
          if (!expectedFaucet) {
            throw new LecError(
              'E-1103',
              `FAUCET_OPERATOR_KEY_UNCONFIGURED: branch block ${i} mint cannot be validated without the pinned faucet operator pubkey`,
            );
          }
          if (toHex(tx.faucetPk!) !== expectedFaucet.toLowerCase()) {
            throw new LecError('E-1103', `MINT_OPERATOR_MISMATCH: branch block ${i} faucet_pk does not match the pinned operator key`);
          }
          const nonceKey = (tx.mintNonce ?? 0n).toString();
          const burned = simMintNonces.get(nonceKey);
          if (burned !== undefined && burned !== txidHex) {
            throw new LecError(
              'E-1104',
              `DUPLICATE_MINT: mint_nonce ${nonceKey} already bound to another mint tx`,
              { httpStatus: 409 },
            );
          }
          simMintNonces.set(nonceKey, txidHex);
          for (let vout = 0; vout < tx.outputs.length; vout++) {
            const o = tx.outputs[vout]!;
            if (o.valueLem > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError('E-1106', 'VALUE_OVERFLOW: output exceeds safe integer');
            }
            simPublicUtxos.set(outpointKey(txidHex, vout), { txid, vout, valueLem: o.valueLem, accountId: o.accountId });
          }
        } else {
          let inSum = 0n;
          let outSum = 0n;
          const lockLem = tx.kind === LECT1_KIND_SHIELD ? (tx.shieldValueLem ?? 0n) : 0n;
          const spendKeys: string[] = [];
          for (const inp of tx.inputs) {
            const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
            const utxo = simPublicUtxos.get(key);
            if (!utxo) {
              if (simSpentPublicKeys.has(key)) {
                throw new LecError('E-1104', `NULLIFIER_SPENT: outpoint ${key} already spent`, { httpStatus: 409 });
              }
              throw new LecError('E-1104', `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
            }
            if (toHex(utxo.accountId).toLowerCase() !== toHex(publicAccountId(inp.spenderPk))) {
              throw new LecError(
                'E-1103',
                `INPUT_OWNER_MISMATCH: spender_pk of input ${key} does not own that UTXO`,
                { httpStatus: 422 },
              );
            }
            if (spendKeys.includes(key)) {
              throw new LecError('E-1104', `NULLIFIER_SPENT: duplicate outpoint ${key} inside one public tx`, { httpStatus: 409 });
            }
            spendKeys.push(key);
            inSum += utxo.valueLem;
          }
          for (const o of tx.outputs) outSum += o.valueLem;
          if (inSum !== outSum + lockLem) {
            throw new LecError(
              'E-1103',
              tx.kind === LECT1_KIND_SHIELD
                ? `VALUE_CONSERVATION: Σin ${inSum.toString()} != Σout ${outSum.toString()} + shield ${lockLem.toString()} + fee 0 (fee must be 0 in testnet v1)`
                : `VALUE_CONSERVATION: Σin ${inSum.toString()} != Σout ${outSum.toString()} (fee must be 0 in testnet v1)`,
            );
          }
          if (inSum > MAX_SUPPLY_LEM) {
            throw new LecError('E-1106', 'VALUE_OVERFLOW: amount exceeds MAX_SUPPLY');
          }
          for (const key of spendKeys) {
            simPublicUtxos.delete(key);
            simSpentPublicKeys.add(key);
          }
          for (let vout = 0; vout < tx.outputs.length; vout++) {
            const o = tx.outputs[vout]!;
            if (o.valueLem > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError('E-1106', 'VALUE_OVERFLOW: output exceeds safe integer');
            }
            simPublicUtxos.set(outpointKey(txidHex, vout), { txid, vout, valueLem: o.valueLem, accountId: o.accountId });
          }
          if (tx.kind === LECT1_KIND_SHIELD) {
            const cm = tx.cmOut!;
            const cmHex = toHex(cm);
            if (blockShieldCms.has(cmHex) || blockBundleCms.has(cmHex) || blockMintCms.has(cmHex)) {
              throw new LecError('E-1104', `DUPLICATE_CM: branch block ${i} shield cm ${cmHex.slice(0, 16)}… collides with another leaf in the same block`, { httpStatus: 409 });
            }
            blockShieldCms.add(cmHex);
            if (simLeafCms.has(cmHex) || simShieldedMintCms.has(cmHex)) {
              throw new LecError('E-1104', `DUPLICATE_CM: branch block ${i} shield cm ${cmHex.slice(0, 16)}… already exists on the surviving chain`, { httpStatus: 409 });
            }
            parsedShieldTxsLocal.push({ tx, txid, txidHex, cmHex, cmFr: le32ToFrCanonical(cm)!, valueLem: lockLem });
          }
        }
        parsedPublic.push({ tx, raw: rawPt, txid, txidHex });
      }
      for (const p of parsedPublic) simMinedPublicTxids.add(p.txidHex);
      let simShieldLeafCount = 0;
      let simShieldRootHex: string | null = null;
      const simShieldNfHex: string[] = [];
      if (shieldedItems.length > 0 || parsedMints.length > 0 || parsedShieldTxsLocal.length > 0) {
        const simLeaves: bigint[] = [];
        const simAddedNf = new Set<string>();
        for (const it of shieldedItems) {
          for (const a of it.sb.actions) {
            simLeaves.push(a.cmOutFr);
            if (!a.isDummy) {
              const hex = toHex(a.nf);
              if (simAddedNf.has(hex)) {
                throw new LecError('E-1104', `NULLIFIER_SPENT: duplicate shielded nullifier inside branch block ${i}`);
              }
              simAddedNf.add(hex);
              simShieldedNf.add(hex);
              simShieldNfHex.push(hex);
            }
          }
        }
        // Canonical leaf order: LECS1/LECS2 bundle cm_out leaves in wire order first, then
        // mints in wire order, then Phase 9 Wave 2A shield cm_out leaves in tx order.
        for (const it of shieldedItems) for (const a of it.sb.actions) simLeafCms.add(toHex(a.cmOut));
        for (const rec of parsedMints) {
          simLeaves.push(rec.cmFr);
          simShieldedMintCms.add(rec.cmHex);
          simShieldedMintNonces.add(rec.nonce.toString());
          simLeafCms.add(rec.cmHex);
          simShieldedFaucetMinted += rec.valueLem;
        }
        for (const st of parsedShieldTxsLocal) {
          simLeaves.push(st.cmFr);
          simLeafCms.add(st.cmHex);
          simShieldedIn += st.valueLem;
        }
        const simOut = appendNctLeaves(simNct, simLeaves);
        simNct = simOut.state;
        simShieldLeafCount = simLeaves.length;
        simShieldRootHex = nctRootHex(simNct);
        simAnchors.add(simShieldRootHex);
      }
      // Phase 9B Wave 2B — apply v2 `Unshield` exits of this branch block: payout UTXO
      // to `recipient_pkh_32[0..20]`, pool debit, burned fee (mirrors `admitBlock`).
      for (const it of shieldedItems) {
        if (it.v !== 2 || it.sb.unshieldAmountLem === 0n) continue;
        const payout = it.sb.unshieldAmountLem - it.sb.feeLem;
        simUnshieldedOut += it.sb.unshieldAmountLem;
        simUnshieldFeesBurned += it.sb.feeLem;
        const sbTxid = computeShieldedV2Txid(it.sb.raw);
        simPublicUtxos.set(outpointKey(toHex(sbTxid), 0), {
          txid: sbTxid,
          vout: 0,
          valueLem: payout,
          accountId: it.sb.recipientPkh32.slice(0, 20),
        });
      }
      const seenNf = new Set<string>();
      for (const p of parsed) {
        for (const nf of p.nullifiers) {
          const hex = toHex(nf);
          if (seenNf.has(hex)) throw new LecError('E-1104', `NULLIFIER_SPENT: duplicate nullifier inside branch block ${i}`);
          if (forkNullifiers.has(hex) || spentSuffix.has(hex)) {
            throw new LecError('E-1104', `NULLIFIER_SPENT: branch block ${i} spends a nullifier already spent on the surviving chain`);
          }
          seenNf.add(hex);
        }
      }
      const verifiedPending =
        pendingPool.filter((e) => !e.nfs.some((n) => forkNullifiers.has(n) || spentSuffix.has(n))).length +
        this.verifiedPublicPendingCount(forkHeight) +
        this.getPendingShieldedHex(now).length +
        // Phase 24F (F-24E-06) — dry-run must be side-effect free: `readOnly: true`
        // skips purge/evict writes while scanning the MASP pending queue.
        this.getPendingMaspHex(now, MAX_MASP_PROOFS_PER_BLOCK, { readOnly: true }).length;
      // Phase 16F (BUG-A) — MASP v3 branch blocks (`masp_items`) are rejected earlier in
      // this dry-run (fail-closed E-1116 / E-1103), so `parsed`/`parsedPublic`/shielded/mint
      // counts below are the complete action set of any branch block that reaches here.
      assertEmptyBlockAllowed({
        bundleCount: parsed.length + parsedPublic.length + shieldedItems.length + parsedMints.length,
        consecutiveEmptyBlocks: streak,
        verifiedPendingTxs: verifiedPending,
      });

      // QC / validator-transition handling mirrors admitBlock exactly.
      let nextMeta: ChainMeta = { ...simMeta };
      const epoch = Math.floor(i / EPOCH_BLOCKS);
      const isBoundary = i % EPOCH_BLOCKS === 0;
      const qc = item.qc ?? null;
      const transition = item.transition ?? null;
      let qcValidated = false;
      if (transition) {
        if (!qc) throw new LecError('E-1103', 'QC_INVALID: transition requires a bootstrap 5/7 QC');
        nextMeta = applyValidatorSetTransition(nextMeta, transition, qc, { nowSec: now });
        qcValidated = true;
      }
      if (nextMeta.qc_phase === 'bootstrap_5_7' && epoch >= nextMeta.bootstrap_epoch_end) {
        const win = evaluateBootstrapWindow(nextMeta, epoch);
        if (win.extended) nextMeta.bootstrap_epoch_end = win.endEpoch;
      }
      let finalized = false;
      if (qc && !qcValidated) {
        const qcCheck = validateQcForMeta(qc, nextMeta);
        if (!qcCheck.ok) {
          throw new LecError('E-1103', `QC_INVALID: ${qcCheck.reason ?? 'quorum not met'} (${qcCheck.count}/${qcCheck.required})`);
        }
        qcValidated = true;
      }
      if (qc && qcValidated) {
        if (qc.checkpoint_hash.toLowerCase() !== hashHex) {
          throw new LecError('E-1103', 'QC_INVALID: QC checkpoint_hash must equal block hash');
        }
        if (isBoundary) finalized = true;
      }

      const nullCount = parsed.reduce((acc, p) => acc + p.nullifiers.length, 0);
      const cumulative = (BigInt(simMeta.cumulative_work || '0') + workForTarget(h.target)).toString(10);
      nextMeta.tip_height = i;
      nextMeta.tip_hash = hashHex;
      nextMeta.tip_prev_hash = prevHashHex;
      nextMeta.tip_timestamp = Number(h.timestamp);
      nextMeta.epoch = epoch;
      nextMeta.note_tree_size = simMeta.note_tree_size + actionWeight;
      nextMeta.note_root = canonicalNoteRoot(nextMeta.note_tree_size, nextMeta.note_root);
      nextMeta.nullifier_tree_size = simMeta.nullifier_tree_size + nullCount;
      nextMeta.nullifier_root = toHex(sha256(utf8Encode(`${simMeta.nullifier_root}:${actionWeight}`)));
      if ((shieldedItems.length > 0 || parsedMints.length > 0 || parsedShieldTxsLocal.length > 0) && simShieldRootHex !== null) {
        nextMeta.note_tree_size = nextMeta.note_tree_size + simShieldLeafCount;
        nextMeta.note_root = simShieldRootHex;
        if (simShieldNfHex.length > 0) {
          nextMeta.nullifier_root = toHex(
            sha256(utf8Encode(`${nextMeta.nullifier_root}:shield:${simShieldNfHex.join(',')}`)),
          );
        }
      }
      // Phase 8B Wave 4 + Phase 9 Wave 2A — value-pool commitment after this block's
      // LECT1 txs: V1 UTXO-set root until the first shield block, then the V2 composite
      // (mirrors `admitBlock`).
      let transparentNow = 0n;
      for (const u of simPublicUtxos.values()) transparentNow += u.valueLem;
      const poolNow = simShieldedFaucetMinted + simShieldedIn - simUnshieldedOut;
      const totalBurnedNow = simLedger.totalBurnedLem() + simUnshieldFeesBurned;
      if (simValuePoolsV3 || blockTokenTxCount > 0) {
        simValuePoolsV3 = true;
        const utxoRootNow = publicUtxoRoot([...simPublicUtxos.values()]);
        nextMeta.value_pools_v3 = true;
        nextMeta.value_pools_root = computeValuePoolsRootV3(
          utxoRootNow,
          transparentNow,
          poolNow,
          simShieldedIn,
          simUnshieldedOut,
          simLedger.ammLecReserveLem(),
          totalBurnedNow,
        );
      } else if (
        simValuePoolsV2 ||
        parsedShieldTxsLocal.length > 0 ||
        parsedShieldedV2.some((sb) => sb.unshieldAmountLem > 0n)
      ) {
        simValuePoolsV2 = true;
        const utxoRootNow = publicUtxoRoot([...simPublicUtxos.values()]);
        nextMeta.value_pools_v2 = true;
        nextMeta.value_pools_root = computeValuePoolsRootV2(
          utxoRootNow,
          transparentNow,
          poolNow,
          simShieldedIn,
          simUnshieldedOut,
        );
      } else if (parsedPublic.length > 0 || simMeta.value_pools_root.toLowerCase() !== ZERO_NOTE_ROOT_HEX) {
        nextMeta.value_pools_root = publicUtxoRoot([...simPublicUtxos.values()]);
      }
      nextMeta.public_utxo_supply_lem = transparentNow.toString();
      nextMeta.shielded_pool_supply_lem = poolNow.toString();
      nextMeta.total_burned_lem = totalBurnedNow.toString();
      nextMeta.cumulative_work = cumulative;
      if (finalized && qc) {
        nextMeta.finalized_height = i;
        nextMeta.finalized_hash = hashHex;
        nextMeta.finalized_epoch = epoch;
      }
      for (const nf of seenNf) spentSuffix.add(nf);
      if (
        parsed.length > 0 ||
        parsedPublic.length > 0 ||
        shieldedItems.length > 0 ||
        parsedMints.length > 0 ||
        parsedShieldTxsLocal.length > 0
      ) {
        streak = 0;
      } else streak += 1;
      simMeta = nextMeta;
      simTarget = h.target;
      simTimestamps.push(h.timestamp);
      plan.push({
        height: i,
        header: h,
        bytes: raw,
        hashHex,
        bundles,
        publicTxs: publicBytes,
        shieldedBundles: shieldedBytes,
        shieldedMints: mintBytes,
        bodyRoot: branchBodyRoots[i - 1]!,
        qc,
        transition,
      });
    }

    // Fork choice: heaviest cumulative work, deterministic tie-break on lower block hash.
    const localTip: ForkCandidate = {
      hash: meta.tip_hash.toLowerCase(),
      height: meta.tip_height,
      cumulativeWork: BigInt(meta.cumulative_work || '0'),
      stickyFinalized: true,
    };
    const branchTip: ForkCandidate = {
      hash: simMeta.tip_hash.toLowerCase(),
      height: branch.length,
      cumulativeWork: BigInt(simMeta.cumulative_work || '0'),
      stickyFinalized: true,
    };
    const chosen = chooseForkTip([localTip, branchTip]);
    if (branchTip.hash === localTip.hash && branchTip.height === localTip.height) {
      return mkNoop(forkHeight, 'local', 'branch tip identical to local tip');
    }
    if (chosen !== branchTip) {
      return mkNoop(
        forkHeight,
        'local',
        `local tip wins fork choice (work ${localTip.cumulativeWork.toString()} >= branch ${branchTip.cumulativeWork.toString()}; equal work breaks on lower hash)`,
      );
    }

    // ── Apply: orphan local blocks (audit + mempool re-injection) → rollback meta → admit suffix.
    const previousHeight = meta.tip_height;
    const previousHash = meta.tip_hash;
    const orphanedTipHashes: string[] = [];
    let requeuedTxs = 0;
    let requeuedShielded = 0;
    let requeuedMasp = 0;
    let shieldRequeued = 0;
    let shieldRequeueDropped = 0;
    this.ctx.storage.transactionSync(() => {
      for (const h of orphanedAsc) {
        const row = this.blockRow(h);
        if (!row) continue;
        const hashHex = toHex(row.hash);
        orphanedTipHashes.push(hashHex);
        this.sql.exec(
          `INSERT INTO orphan_blocks (hash, height, prev_hash, header, ts, cumulative_work, orphaned_at, reason)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(hash) DO NOTHING`,
          toBlob(row.hash),
          h,
          toBlob(row.prev_hash),
          toBlob(row.header),
          row.ts,
          row.cumulative_work,
          now,
          `REORG: branch tip ${branchTip.hash.slice(0, 16)}… (work ${branchTip.cumulativeWork.toString()}) beats local tip ${localTip.hash.slice(0, 16)}… (work ${localTip.cumulativeWork.toString()})`,
        );
        for (const bytes of orphanBundles.get(h) ?? []) {
          let b: ParsedBundle;
          try {
            b = parseBundle(bytes);
          } catch {
            continue;
          }
          const nfs = b.nullifiers;
          if (nfs.some((nf) => forkNullifiers.has(toHex(nf)) || spentSuffix.has(toHex(nf)))) continue; // conflicts with the surviving chain
          const txidBytes = computeTxid(b);
          const txidHex = toHex(txidBytes);
          const already = queryOne<{ txid: unknown }>(this.sql, `SELECT txid FROM pending_txs WHERE txid = ?1`, toBlob(txidBytes));
          this.sql.exec(
            `INSERT INTO pending_txs (txid, wtxid, received_at, fee_lem, payload, verified) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(txid) DO UPDATE SET received_at = excluded.received_at, verified = MAX(verified, excluded.verified)`,
            toBlob(txidBytes),
            toBlob(sha256(bytes)),
            now,
            0,
            toBlob(bytes),
            1,
          );
          for (const nf of nfs) {
            this.sql.exec(
              `INSERT INTO pending_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              toBlob(nf),
              toBlob(txidBytes),
              now + 3600,
            );
          }
          if (!already) requeuedTxs += 1;
          this.dataWrites += 1 + nfs.length;
          void txidHex;
        }
        this.sql.exec(`DELETE FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1`, String(h));
        this.sql.exec(`DELETE FROM nullifiers WHERE height = ?1`, h);
        this.sql.exec(`DELETE FROM blocks WHERE height = ?1`, h);
        this.dataWrites += 4;
      }
      // Phase 8 Wave 2A — unwind public UTXOs created/spent above the fork and requeue
      // valid LECT1 txs (Jack #683). A mint nonce stays bound to its txid in `public_mints`
      // so a requeued mint can be re-mined but no other tx can reuse the nonce.
      const orphanPublicRows = queryAll<{ txid: unknown; kind: number; raw: unknown }>(
        this.sql,
        `SELECT txid, kind, raw FROM public_txs WHERE height > ?1 ORDER BY height ASC, rowid ASC`,
        forkHeight,
      );
      // Phase 9B Wave 2B (D-14, Jack #755) — `public_undo`-driven unwind (primary):
      // restore outpoints spent above the fork, delete outpoints created above it.
      const publicUndoRows = queryAll<{ height: number; created_outpoints_blob: unknown; spent_outpoints_blob: unknown }>(
        this.sql,
        `SELECT height, created_outpoints_blob, spent_outpoints_blob FROM public_undo WHERE height > ?1 ORDER BY height DESC`,
        forkHeight,
      );
      for (const row of publicUndoRows) {
        for (const op of decodeOutpointKeysBlob(toBytes(row.spent_outpoints_blob))) {
          this.sql.exec(
            `UPDATE public_utxos SET spent_at = NULL, spent_txid = NULL WHERE txid = ?1 AND vout = ?2`,
            toBlob(op.txid),
            op.vout,
          );
        }
        for (const op of decodeOutpointKeysBlob(toBytes(row.created_outpoints_blob))) {
          this.sql.exec(`DELETE FROM public_utxos WHERE txid = ?1 AND vout = ?2`, toBlob(op.txid), op.vout);
        }
      }
      this.sql.exec(`DELETE FROM public_undo WHERE height > ?1`, forkHeight);
      this.sql.exec(
        `UPDATE public_utxos SET spent_at = NULL, spent_txid = NULL WHERE spent_txid IN (SELECT txid FROM public_txs WHERE height > ?1)`,
        forkHeight,
      );
      this.sql.exec(`DELETE FROM public_utxos WHERE height > ?1`, forkHeight);
      this.sql.exec(`DELETE FROM public_txs WHERE height > ?1`, forkHeight);
      // Phase 9 Wave 2A — orphaned `Shield` accounting rows are rolled back with the
      // public UTXOs (re-inserted by `admitBlock` replay if the surviving branch wins).
      this.sql.exec(`DELETE FROM shield_txs WHERE height > ?1`, forkHeight);
      // Phase 9B Wave 2B — orphaned `Unshield` rows (pool supply / burned fee restored
      // by the derived sums after this delete).
      this.sql.exec(`DELETE FROM unshield_txs WHERE height > ?1`, forkHeight);
      // Phase 10 Wave 2A — reverse-replay asset_undo / amm_undo above the fork and drop
      // token index rows > fork (assets/balances/pools/LPs restored to fork state).
      this.rollbackTokenLedger(forkHeight);
      this.sql.exec(`DELETE FROM finality_checkpoints WHERE height > ?1`, forkHeight);
      this.sql.exec(`DELETE FROM note_roots_seen WHERE height > ?1`, forkHeight);
      // Rebuild mempool reservations from surviving pending public txs.
      this.sql.exec(`DELETE FROM pending_public_inputs`);
      const survivingPending = queryAll<{ txid: unknown; payload: unknown; received_at: number; expiry_height: number; kind: number; mint_nonce: string | null }>(
        this.sql,
        `SELECT txid, payload, received_at, expiry_height, kind, mint_nonce FROM pending_public_txs ORDER BY received_at ASC`,
      );
      for (const row of survivingPending) {
        const txidBlob = toBlob(toBytes(row.txid));
        let anySurv: AnyPublicTx;
        try {
          anySurv = parsePublicTxAny(toBytes(row.payload));
        } catch {
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
          continue;
        }
        if (anySurv.family !== 'lect1') {
          if (anySurv.expiryHeight !== 0n && BigInt(forkHeight) > anySurv.expiryHeight) {
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
            continue;
          }
          let validTok = true;
          const keysTok: string[] = [];
          for (const inp of anySurv.inputs) {
            const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
            const u = queryOne<{ spent_at: number | null }>(
              this.sql,
              `SELECT spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
              toBlob(inp.prevTxid),
              inp.prevVout,
            );
            if (!u || u.spent_at !== null) {
              validTok = false;
              break;
            }
            keysTok.push(key);
          }
          if (!validTok) {
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
            continue;
          }
          for (const key of keysTok) {
            this.sql.exec(
              `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              key,
              txidBlob,
              now + 3600,
            );
          }
          continue;
        }
        const t = anySurv.lect1!;
        if (t.expiryHeight !== 0n && BigInt(forkHeight) > t.expiryHeight) {
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
          continue;
        }
        if (t.kind === LECT1_KIND_SHIELD) {
          const cmHex = toHex(t.cmOut!);
          if (simLeafCms.has(cmHex) || simShieldedMintCms.has(cmHex)) {
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
            continue;
          }
        }
        let valid = true;
        const keys: string[] = [];
        for (const inp of t.inputs) {
          const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
          const u = queryOne<{ spent_at: number | null }>(
            this.sql,
            `SELECT spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
            toBlob(inp.prevTxid),
            inp.prevVout,
          );
          if (!u || u.spent_at !== null) {
            valid = false;
            break;
          }
          keys.push(key);
        }
        if (!valid) {
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
          continue;
        }
        for (const key of keys) {
          this.sql.exec(
            `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
            key,
            txidBlob,
            now + 3600,
          );
        }
      }
      // Requeue orphaned public txs that are valid on the surviving state.
      for (const row of orphanPublicRows) {
        const rawOrphan = toBytes(row.raw);
        let anyOrphan: AnyPublicTx;
        try {
          anyOrphan = parsePublicTxAny(rawOrphan);
        } catch {
          continue;
        }
        if (anyOrphan.family !== 'lect1') {
          if (this.requeueOrphanTokenTx(anyOrphan, forkHeight, now, expectedFaucet ? expectedFaucet.toLowerCase() : null)) {
            requeuedTxs += 1;
          }
          continue;
        }
        const t = anyOrphan.lect1!;
        const txidBytes = toBytes(row.txid);
        const txidHex = toHex(txidBytes);
        if (queryOne(this.sql, `SELECT txid FROM public_txs WHERE txid = ?1`, toBlob(txidBytes))) continue;
        if (queryOne(this.sql, `SELECT txid FROM pending_public_txs WHERE txid = ?1`, toBlob(txidBytes))) continue;
        if (t.expiryHeight !== 0n && BigInt(forkHeight) > t.expiryHeight) continue;
        if (t.kind === LECT1_KIND_MINT) {
          const nonceKey = (t.mintNonce ?? 0n).toString();
          const burned = queryOne<{ txid: unknown }>(
            this.sql,
            `SELECT txid FROM public_mints WHERE mint_nonce = ?1`,
            nonceKey,
          );
          if (burned && toHex(toBytes(burned.txid)) !== txidHex) continue;
          const pendNonce = queryOne<{ txid: unknown }>(
            this.sql,
            `SELECT txid FROM pending_public_txs WHERE mint_nonce = ?1`,
            nonceKey,
          );
          if (pendNonce && toHex(toBytes(pendNonce.txid)) !== txidHex) continue;
          this.sql.exec(
            `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
             VALUES (?1, 2, ?2, ?3, ?4, 1, ?5)`,
            toBlob(txidBytes),
            now,
            Number(t.expiryHeight),
            toBlob(toBytes(row.raw)),
            nonceKey,
          );
          requeuedTxs += 1;
        } else {
          const isShieldTx = t.kind === LECT1_KIND_SHIELD;
          const lockLem = isShieldTx ? (t.shieldValueLem ?? 0n) : 0n;
          let ok = true;
          let dropReason: string | null = null;
          let inSum = 0n;
          const keys: string[] = [];
          for (const inp of t.inputs) {
            const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
            const u = queryOne<{ value_lem: number; spent_at: number | null }>(
              this.sql,
              `SELECT value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
              toBlob(inp.prevTxid),
              inp.prevVout,
            );
            if (!u || u.spent_at !== null) {
              ok = false;
              dropReason = !u ? 'input_unknown' : 'input_spent_on_winning_branch';
              break;
            }
            const res = queryOne<{ txid: unknown; expires_at: number }>(
              this.sql,
              `SELECT txid, expires_at FROM pending_public_inputs WHERE outpoint = ?1`,
              key,
            );
            if (res && Number(res.expires_at) > now && toHex(toBytes(res.txid)) !== txidHex) {
              ok = false;
              dropReason = 'input_reserved_by_other_pending';
              break;
            }
            keys.push(key);
            inSum += BigInt(Number(u.value_lem));
          }
          let outSum = 0n;
          for (const o of t.outputs) outSum += o.valueLem;
          if (ok && inSum !== outSum + lockLem) {
            ok = false;
            dropReason = 'value_conservation';
          }
          if (ok && isShieldTx) {
            // Phase 9 Wave 2A (Jack #740 / D-17) — conditional requeue: only if the
            // commitment is absent from the winning branch and its inputs are unspent.
            const cm = t.cmOut!;
            const cmHex = toHex(cm);
            if (simLeafCms.has(cmHex) || simShieldedMintCms.has(cmHex)) {
              ok = false;
              dropReason = 'cm_in_winning_branch';
            } else {
              const cmRes = queryOne<{ ref: string }>(
                this.sql,
                `SELECT ref FROM pending_cm WHERE cm = ?1`,
                toBlob(cm),
              );
              if (cmRes && String(cmRes.ref) !== `t:${txidHex}`) {
                ok = false;
                dropReason = 'cm_reserved_by_other_pending';
              }
            }
          }
          if (!ok) {
            if (isShieldTx) {
              shieldRequeueDropped += 1;
              console.log(
                JSON.stringify({
                  event: 'shield_requeue_dropped',
                  txid: txidHex,
                  reason: dropReason ?? 'invalid',
                }),
              );
            }
            continue;
          }
          this.sql.exec(
            `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL)`,
            toBlob(txidBytes),
            t.kind,
            now,
            Number(t.expiryHeight),
            toBlob(toBytes(row.raw)),
          );
          for (const key of keys) {
            this.sql.exec(
              `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              key,
              toBlob(txidBytes),
              now + 3600,
            );
          }
          if (isShieldTx) {
            this.reservePendingCm(t.cmOut!, 'shield', `t:${txidHex}`, now);
            shieldRequeued += 1;
          }
          requeuedTxs += 1;
        }
      }
      this.sql.exec(`DELETE FROM epoch_finality WHERE checkpoint_height > ?1`, forkHeight);
      // Phase 8B Wave 3 — requeue orphaned `LECS1` shielded bundles whose anchors are
      // still canonical and whose nullifiers are unspent on the surviving branch
      // (mirror of the LECB1 bundle requeue above), then roll back the shielded state.
      const orphanShieldedRows = queryAll<{ txid: unknown; raw: unknown }>(
        this.sql,
        `SELECT txid, raw FROM shielded_txs WHERE height > ?1 ORDER BY height ASC, rowid ASC`,
        forkHeight,
      );
      for (const r of orphanShieldedRows) {
        const rawOrphanSb = toBytes(r.raw);
        const txidBlob = toBlob(toBytes(r.txid));
        const txidHex = toHex(toBytes(r.txid));
        if (hasShieldedV2Magic(rawOrphanSb)) {
          // Phase 9B Wave 2B — conditional requeue of an orphaned `LECS2` bundle:
          // anchors canonical, nullifiers unspent on the winning branch, txid absent,
          // and for an exit the payout outpoint must not exist on the surviving state.
          let sb2: ParsedShieldedBundleV2;
          try {
            sb2 = parseShieldedBundleV2(rawOrphanSb);
          } catch {
            continue;
          }
          const policy2 = checkShieldedV2Policy(sb2);
          if (!policy2.ok) continue;
          if (sb2.actions.some((a) => !simAnchors.has(toHex(a.anchor)))) continue;
          if (policy2.spendNullifiers.some((nf) => simShieldedNf.has(toHex(nf)))) {
            console.log(JSON.stringify({ event: 'unshield_requeue_dropped', txid: txidHex, reason: 'nullifier_spent_on_winning_branch' }));
            continue;
          }
          if (sb2.unshieldAmountLem > 0n) {
            if (
              simPublicUtxos.has(outpointKey(txidHex, 0)) ||
              queryOne<{ txid: unknown }>(this.sql, `SELECT txid FROM unshield_txs WHERE txid = ?1`, txidBlob)
            ) {
              console.log(JSON.stringify({ event: 'unshield_requeue_dropped', txid: txidHex, reason: 'payout_in_winning_branch' }));
              continue;
            }
          }
          const alreadyPending2 = queryOne<{ txid: unknown }>(
            this.sql,
            `SELECT txid FROM shielded_pending WHERE txid = ?1`,
            txidBlob,
          );
          if (!alreadyPending2) {
            this.sql.exec(
              `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified, bundle_version) VALUES (?1, ?2, ?3, ?4, ?5, 1, 2)`,
              txidBlob,
              sb2.kind,
              sb2.feeLem.toString(10),
              toBlob(rawOrphanSb),
              now,
            );
            requeuedShielded += 1;
          }
          for (const nf of policy2.spendNullifiers) {
            const res = queryOne<{ txid: unknown; expires_at: number }>(
              this.sql,
              `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
              toBlob(nf),
            );
            if (res && Number(res.expires_at) > now && toHex(toBytes(res.txid)) !== txidHex) continue;
            this.sql.exec(
              `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              toBlob(nf),
              txidBlob,
              now + 3600,
            );
          }
          for (const a of sb2.actions) {
            if (simLeafCms.has(toHex(a.cmOut)) || simShieldedMintCms.has(toHex(a.cmOut))) continue;
            this.reservePendingCm(a.cmOut, 'shielded_tx', `stx:${txidHex}`, now);
          }
          this.dataWrites += 1 + policy2.spendNullifiers.length;
          continue;
        }
        let sb: ParsedShieldedBundle;
        try {
          sb = parseShieldedBundle(rawOrphanSb);
        } catch {
          continue;
        }
        const policy = checkShieldedPolicy(sb);
        if (!policy.ok) continue;
        if (sb.actions.some((a) => !simAnchors.has(toHex(a.anchor)))) continue;
        if (policy.spendNullifiers.some((nf) => simShieldedNf.has(toHex(nf)))) continue;
        const alreadyPending = queryOne<{ txid: unknown }>(
          this.sql,
          `SELECT txid FROM shielded_pending WHERE txid = ?1`,
          txidBlob,
        );
        if (!alreadyPending) {
          this.sql.exec(
            `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified, bundle_version) VALUES (?1, ?2, ?3, ?4, ?5, 1, 1)`,
            txidBlob,
            sb.kind,
            sb.feeLem.toString(10),
            toBlob(rawOrphanSb),
            now,
          );
          requeuedShielded += 1;
        }
        for (const nf of policy.spendNullifiers) {
          const res = queryOne<{ txid: unknown; expires_at: number }>(
            this.sql,
            `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
            toBlob(nf),
          );
          if (res && Number(res.expires_at) > now && toHex(toBytes(res.txid)) !== txidHex) continue;
          this.sql.exec(
            `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
            toBlob(nf),
            txidBlob,
            now + 3600,
          );
        }
        this.dataWrites += 1 + policy.spendNullifiers.length;
      }
      // Phase 8B Wave 7C-3 — requeue orphaned shielded mints (`LECSM1`) whose cm is
      // not already minted / leaf on the surviving branch, then drop the orphaned
      // `shielded_minted` rows (mirror of the shielded bundle requeue + `rollbackShieldedState`).
      const orphanMintRows = queryAll<{
        cm: unknown;
        value_lem: number;
        nonce: string;
        faucet_pk: unknown;
        record: unknown;
      }>(
        this.sql,
        `SELECT cm, value_lem, nonce, faucet_pk, record FROM shielded_minted
          WHERE height > ?1 ORDER BY height ASC, mint_index ASC`,
        forkHeight,
      );
      for (const r of orphanMintRows) {
        const cmBlob = toBlob(toBytes(r.cm));
        const recBlob = toBlob(toBytes(r.record));
        const existsMinted = queryOne<{ cm: unknown }>(
          this.sql,
          `SELECT cm FROM shielded_minted WHERE height <= ?1 AND (cm = ?2 OR nonce = ?3)`,
          forkHeight,
          cmBlob,
          String(r.nonce),
        );
        if (existsMinted) continue;
        this.sql.exec(
          `INSERT OR IGNORE INTO shielded_mints_pending (nonce, cm, value_lem, faucet_pk, record, received_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
          String(r.nonce),
          cmBlob,
          Number(r.value_lem),
          toBlob(toBytes(r.faucet_pk)),
          recBlob,
          now,
        );
        this.dataWrites += 1;
        requeuedShielded += 1;
      }
      this.sql.exec(`DELETE FROM shielded_minted WHERE height > ?1`, forkHeight);
      // Phase 8B Wave 2 — atomically roll back shielded NCT state / nullifiers /
      // subtrees / anchors above the fork using `nct_undo` (restores the NCT frontier).
      // Phase 8B Wave 4 fix: the post-fork meta MUST be the exact state at `forkHeight`
      // (`stateAt(forkHeight)` : pre-state of local block forkHeight+1). The lowest orphan
      // undo row is at the first orphaned SHIELDED block `h >= forkHeight+1`; when empty
      // blocks sit between the fork and `h`, its `prev_nullifier_root` is the root BEFORE
      // block `h` (already advanced by those empty blocks: every block hashes
      // `nullifier_root:actionWeight`), not the state at `forkHeight`. So `forkMeta`
      // (note_root/nullifier_root/value_pools_root from `stateAt`) is authoritative and the
      // undo snapshot is used only for the NCT frontier restore.
      // Phase 9 Wave 2A — drop every stale `pending_cm` reservation whose pending row
      // no longer exists (orphaned by this reorg); surviving + requeued rows stay.
      this.purgeExpiredPendingCm(now);
      rollbackShieldedState(this.sql, forkHeight);
      // Phase 14C — capture orphaned MASP v3 items (`masp_txs` above the fork) before
      // the rollback deletes those rows: includable ones are re-queued into
      // `masp_pending` below (mirror of the shielded-bundle requeue).
      const orphanMaspRows = queryAll<{ txid_hex: string; raw: unknown; signer_pk_hex: string | null }>(
        this.sql,
        `SELECT txid_hex, raw, signer_pk_hex FROM masp_txs WHERE height > ?1 ORDER BY height ASC, rowid ASC`,
        forkHeight,
      );
      // Phase 14C — roll back every MASP v3 table above the fork (pool undo restore /
      // created-asset delete / mint·burn·nonce·tx rows). Runs after the shielded rollback
      // (nullifiers + leaves) inside the same unwind transaction.
      this.rollbackMaspState(forkHeight);
      // Recompute the real public supply fields on the unwound state.
      forkMeta.public_utxo_supply_lem = this.publicUtxoSupplyLem().toString();
      forkMeta.faucet_minted_lem = this.faucetMintedLem().toString();
      forkMeta.shielded_pool_supply_lem = this.shieldedPoolSupplyLem().toString();
      forkMeta.total_burned_lem = this.totalBurnedLem().toString();
      this.replaceMeta(forkMeta);
      // Phase 14C — requeue orphaned MASP v3 items that are still includable on the
      // surviving branch: canonical anchors, nullifiers unspent, commitments not already
      // leaves, deadline still open at the fork height + 1 (`parseMaspItem` is fail-closed).
      for (const r of orphanMaspRows) {
        const raw = toBytes(r.raw);
        if (raw.length === 0 || raw.length > MAX_MASP_ITEM_BYTES) continue;
        let item: ParsedMaspItem;
        try {
          item = this.parseMaspItem(raw, { atHeight: forkHeight + 1, now });
        } catch {
          continue;
        }
        if (item.txidHex !== String(r.txid_hex).toLowerCase()) continue;
        const { nfs, cms } = this.maspItemNullifiersAndCms(item);
        if (nfs.some((nf) => simShieldedNf.has(toHex(nf)))) continue;
        if (cms.some((cm) => simLeafCms.has(toHex(cm)) || simShieldedMintCms.has(toHex(cm)))) continue;
        if (
          queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1`, item.txidHex) ||
          queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, item.txidHex)
        ) {
          continue;
        }
        // Phase 24F (F-24E-05) — prefer the signer recorded with the mined `masp_txs`
        // row; fall back to the post-rollback derivation only for pre-migration rows
        // whose `signer_pk_hex` is still NULL. And never requeue a LECMA1 op that needs
        // mint authority when the signer it was signed with no longer matches the
        // surviving chain's authority (it could never be included again).
        const recordedSignerHex = r.signer_pk_hex ? String(r.signer_pk_hex).toLowerCase() : null;
        const requeueSignerHex = recordedSignerHex ?? this.maspPendingSignerHex(item);
        if (item.kind === 'lecma1' && item.lecma1.op !== LECMA1_OP_CREATE_ASSET) {
          const assetIdHex = toHex((item.lecma1.body as { assetId: Uint8Array }).assetId);
          const authorityHex = this.maspAssetRow(assetIdHex)?.mint_authority_pk ?? null;
          if (authorityHex === null || requeueSignerHex === null || requeueSignerHex !== authorityHex.toLowerCase()) {
            continue;
          }
        }
        const pendingCount = Number(
          queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM masp_pending WHERE verified = 1`)?.c ?? 0,
        );
        if (pendingCount >= 256) break;
        this.sql.exec(
          `INSERT INTO masp_pending (txid_hex, kind, raw, received_at, verified, signer_pk_hex) VALUES (?1, ?2, ?3, ?4, 1, ?5)`,
          item.txidHex,
          item.kind,
          toBlob(raw),
          now,
          requeueSignerHex,
        );
        for (const cm of cms) {
          this.sql.exec(
            `INSERT INTO masp_pending_cm (cm, ref, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(cm) DO UPDATE SET ref = excluded.ref, expires_at = excluded.expires_at`,
            toBlob(cm),
            `masp:${item.txidHex}`,
            now + 3600,
          );
        }
        for (const nf of nfs) {
          this.sql.exec(
            `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
            toBlob(nf),
            toBlob(item.txidBytes),
            now + 3600,
          );
        }
        requeuedMasp += 1;
        this.dataWrites += 1 + cms.length + nfs.length;
      }
    });

    let appliedBlocks = 0;
    for (const p of plan) {
      const candidate: BlockCandidateInput = {
        height: p.height,
        hash: p.hashHex,
        prevHash: toHex(p.header.prevHash),
        timestamp: Number(p.header.timestamp),
        target: (p.header.target << 192n).toString(),
        nonce: p.header.nonce.toString(),
        header: p.bytes,
        bundles: p.bundles.map((bytes) => ({ bytes, proofVerified: true })),
        publicTxs: p.publicTxs.map((bytes) => ({ bytes, sigVerified: true })),
        shieldedBundles: p.shieldedBundles.map((bytes) => ({ bytes, proofVerified: true })),
        shieldedMints: p.shieldedMints.map((bytes) => ({ bytes, sigVerified: true })),
        bodyRoot: p.bodyRoot,
        faucetOperatorPubkey: opts.faucetOperatorPubkey ?? null,
        qc: p.qc,
        transition: p.transition,
      };
      this.admitBlock(candidate, now);
      appliedBlocks += 1;
    }

    // Drop any pending tx whose nullifier became spent on the new canonical branch.
    const spentPending = queryAll<{ txid: unknown }>(
      this.sql,
      `SELECT DISTINCT txid FROM pending_nullifiers WHERE nf IN (SELECT nf FROM nullifiers)`,
    );
    for (const r of spentPending) {
      const txidBlob = toBlob(toBytes(r.txid));
      this.sql.exec(`DELETE FROM pending_txs WHERE txid = ?1`, txidBlob);
      this.sql.exec(`DELETE FROM pending_nullifiers WHERE txid = ?1`, txidBlob);
    }
    this.sql.exec(`DELETE FROM pending_nullifiers WHERE nf IN (SELECT nf FROM nullifiers)`);
    // Phase 8B Wave 3 — same cleanup for the shielded mempool: drop pending shielded
    // bundles whose nullifiers are now spent on the surviving chain (and any bundle
    // the suffix just mined).
    const spentShieldedPending = queryAll<{ txid: unknown }>(
      this.sql,
      `SELECT DISTINCT txid FROM pending_shielded_nullifiers WHERE nf IN (SELECT nf FROM shielded_nullifiers)`,
    );
    for (const r of spentShieldedPending) {
      const txidBlob = toBlob(toBytes(r.txid));
      this.sql.exec(`DELETE FROM shielded_pending WHERE txid = ?1`, txidBlob);
      this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE txid = ?1`, txidBlob);
    }
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf IN (SELECT nf FROM shielded_nullifiers)`);
    this.sql.exec(`DELETE FROM shielded_pending WHERE txid IN (SELECT txid FROM shielded_txs)`);
    // Phase 14C — drop MASP v3 pending rows that conflict with the new canonical branch
    // (nullifier spent / commitment already an NCT leaf / txid just mined by the suffix)
    // and release their reservations so the work list never offers an un-includable item.
    const maspPendingAfter = queryAll<{ txid_hex: string; raw: unknown }>(
      this.sql,
      `SELECT txid_hex, raw FROM masp_pending`,
    );
    for (const r of maspPendingAfter) {
      const hex = String(r.txid_hex).toLowerCase();
      if (!isHexOfLength(hex, 32)) {
        this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, r.txid_hex);
        continue;
      }
      if (queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, hex)) {
        this.evictPendingHolder(fromHex(hex));
        continue;
      }
      let nfs: Uint8Array[];
      let cms: Uint8Array[];
      try {
        const item = this.parseMaspItem(toBytes(r.raw), {
          atHeight: this.readMeta().tip_height + 1,
          now,
        });
        const parsed = this.maspItemNullifiersAndCms(item);
        nfs = parsed.nfs;
        cms = parsed.cms;
      } catch {
        this.evictPendingHolder(fromHex(hex));
        continue;
      }
      const spent = nfs.some(
        (nf) =>
          queryOne<{ nf: unknown }>(this.sql, `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`, toBlob(nf)) !== null,
      );
      const leaf = cms.some((cm) => nctLeafExists(this.sql, cm));
      if (spent || leaf) this.evictPendingHolder(fromHex(hex));
    }
    requeuedTxs += requeuedShielded;
    requeuedTxs += requeuedMasp;

    const after = this.readMeta();
    const afterBodyRoot = this.blockBodyRootHex(after.tip_height);
    return {
      ok: true,
      action: orphanedAsc.length > 0 ? 'reorged' : 'extended',
      chosen: 'branch',
      forkHeight,
      previousHeight,
      previousHash,
      height: after.tip_height,
      hash: after.tip_hash,
      cumulativeWork: after.cumulative_work,
      appliedBlocks,
      orphanedBlocks: orphanedAsc.length,
      orphanedTipHashes,
      requeuedTxs,
      reason: null,
      bodyRoot: afterBodyRoot,
      blockId: this.blockIdHexFor(after.tip_hash.toLowerCase(), afterBodyRoot),
      shieldRequeued,
      shieldRequeueDropped,
      ...(finalizedOverrideApplied ? { finalizedOverride: true } : {}),
    };
  }

  // ─────────── Read views for the explorer: compact / header / value-pools ───────────

  getCompactPage(start: number, count: number) {
    const m = this.readMeta();
    const from = Math.max(0, Math.floor(start));
    const lim = Math.min(Math.max(1, Math.floor(count)), 64);
    const end = Math.min(m.tip_height, from + lim - 1);
    // Phase 8B Wave 3 — per-block `LECS1` shielded bundle / leaf counts (one grouped read).
    const shieldedByHeight = new Map<number, { bundles: number; leaves: number }>();
    if (end >= 1) {
      const sRows = queryAll<{ height: number; c: number; s: number }>(
        this.sql,
        `SELECT height, COUNT(*) AS c, COALESCE(SUM(kind), 0) AS s FROM shielded_txs
         WHERE height >= ?1 AND height <= ?2 GROUP BY height`,
        Math.max(1, from),
        end,
      );
      for (const r of sRows) {
        shieldedByHeight.set(Number(r.height), { bundles: Number(r.c), leaves: Number(r.s) });
      }
    }
    const blocks: Array<Record<string, unknown>> = [];
    for (let h = from; h <= end; h++) {
      if (h === 0) {
        const st = this.stateAt(0, m);
        blocks.push({
          height: 0,
          hash: m.genesis_hash,
          prev_hash: '00'.repeat(32),
          timestamp: 0,
          finality: 'FINALIZED_QC',
          finality_state: 'FINALIZED_QC',
          shielded_bundle_count: 0,
          shielded_leaf_count: 0,
          shield_tx_count: 0,
          body_root: EMPTY_BODY_ROOT_HEX,
          block_id: this.blockIdHexFor(m.genesis_hash.toLowerCase(), EMPTY_BODY_ROOT_HEX),
          metadata: {
            note_tree_size: st.note_tree_size,
            nullifier_tree_size: st.nullifier_tree_size,
            note_root: st.note_root,
            nullifier_root: st.nullifier_root,
            value_pools_root: st.value_pools_root,
            turnstile_root: st.turnstile_root,
            validator_set_root: st.validator_set_root,
          },
          txs: [],
        });
        continue;
      }
      const row = this.blockRow(h);
      if (!row) continue;
      const post = this.stateAt(h, m);
      const finality = h <= m.finalized_height ? 'FINALIZED_QC' : 'POW_UNFINALIZED';
      const txs: Array<Record<string, unknown>> = [];
      const bundleRows = queryAll<{ payload: unknown }>(
        this.sql,
        `SELECT payload FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1 ORDER BY kind ASC`,
        String(h),
      );
      for (const br of bundleRows) {
        try {
          const b = parseBundle(toBytes(br.payload));
          txs.push({
            txid: toHex(computeTxid(b)),
            wtxid: toHex(sha256(b.raw)),
            fee_lem: 0,
            action_slots: b.kind,
            actions: b.actions.map((a) => ({
              cmx: toHex(a.slice(0, 32)),
              nullifier: toHex(a.slice(32, 64)),
              ephemeral_key: toHex(a.slice(128, 160)),
              view_tag: a[160],
            })),
          });
        } catch {
          /* malformed archive payload is omitted from the feed */
        }
      }
      // Phase 8 Wave 2A — public LECT1 txs in a wallet/explorer-compatible shape:
      // `action_slots: 0, actions: []` keeps wallet WASM `scan_compact_page` green.
      const publicRows = queryAll<{ txid: unknown; kind: number; raw: unknown }>(
        this.sql,
        `SELECT txid, kind, raw FROM public_txs WHERE height = ?1 ORDER BY rowid ASC`,
        h,
      );
      for (const pr of publicRows) {
        try {
          const raw = toBytes(pr.raw);
          const pt = parseLect1Tx(raw);
          txs.push({
            txid: toHex(toBytes(pr.txid)),
            wtxid: toHex(sha256(raw)),
            fee_lem: 0,
            action_slots: 0,
            actions: [],
            nullifiers: [],
            kind: 'public',
            transparent: { vin_count: pt.inputs.length, vout_count: pt.outputs.length },
            public: {
              type: lect1KindName(pt.kind),
              in_count: pt.inputs.length,
              out_count: pt.outputs.length,
              inputs: pt.inputs.map((i) => ({ txid: toHex(i.prevTxid), vout: i.prevVout })),
              outputs: pt.outputs.map((o) => ({ value_lem: Number(o.valueLem), account_id: toHex(o.accountId) })),
              ...(pt.kind === LECT1_KIND_SHIELD
                ? { shield_value_lem: Number(pt.shieldValueLem ?? 0n), cm_out: toHex(pt.cmOut!) }
                : {}),
            },
          });
        } catch {
          /* malformed public tx payload is omitted from the feed */
        }
      }
      blocks.push({
        height: h,
        hash: toHex(row.hash),
        prev_hash: toHex(row.prev_hash),
        timestamp: row.ts,
        finality,
        finality_state: finality,
        shielded_bundle_count: shieldedByHeight.get(h)?.bundles ?? 0,
        shielded_leaf_count: (shieldedByHeight.get(h)?.leaves ?? 0) + (this.shieldCountAtHeight(h) ?? 0),
        shield_tx_count: this.shieldCountAtHeight(h) ?? 0,
        // Phase 8B Wave 4 — body commitment + body-committed block identifier.
        ...(() => {
          const bodyRoot = this.blockBodyRootHex(h);
          return { body_root: bodyRoot, block_id: this.blockIdHexFor(toHex(row.hash), bodyRoot) };
        })(),
        metadata: {
          note_tree_size: post.note_tree_size,
          nullifier_tree_size: post.nullifier_tree_size,
          note_root: post.note_root,
          nullifier_root: post.nullifier_root,
          value_pools_root: post.value_pools_root,
          turnstile_root: post.turnstile_root,
          validator_set_root: post.validator_set_root,
        },
        txs,
      });
    }
    return {
      snapshot: {
        height: m.tip_height,
        hash: m.tip_hash,
        tree_size: m.note_tree_size,
        checkpoint_epoch: m.finalized_epoch,
        provenance: 'state',
      },
      start: from,
      count: blocks.length,
      blocks,
    };
  }

  getHeaderView(height: number) {
    const m = this.readMeta();
    if (!Number.isSafeInteger(height) || height < 0 || height > m.tip_height) return null;
    if (height === 0) {
      const st = this.stateAt(0, m);
      return {
        snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: 'state' },
        height: 0,
        hash: m.genesis_hash,
        prev_hash: '00'.repeat(32),
        timestamp: 0,
        epoch: 0,
        note_root: st.note_root,
        nullifier_root: st.nullifier_root,
        value_pools_root: st.value_pools_root,
        turnstile_root: st.turnstile_root,
        validator_set_root: st.validator_set_root,
        note_tree_size: st.note_tree_size,
        nullifier_tree_size: st.nullifier_tree_size,
        shielded_bundle_count: 0,
        shielded_leaf_count: 0,
        shielded_mint_count: 0,
        body_root: EMPTY_BODY_ROOT_HEX,
        block_id: this.blockIdHexFor(m.genesis_hash.toLowerCase(), EMPTY_BODY_ROOT_HEX),
        finalized_epoch: m.finalized_epoch,
        finalized_hash: m.finalized_hash,
        finality_state: 'FINALIZED_QC',
        provenance: 'state',
        cumulative_work: '0',
      };
    }
    const row = this.blockRow(height);
    if (!row) return null;
    const h = decodeLightPowHeader(row.header);
    // Wave 5 (Jack #665 P1): the canonical header encodes the PRE-block state (parent
    // commitment); `/v1/headers/:height` promises the state commitment AT height, so it
    // must match `/v1/tip` and `/v1/compact` (post-block state from stateAt(height)).
    const post = this.stateAt(height, m);
    const finality = height <= m.finalized_height ? 'FINALIZED_QC' : 'POW_UNFINALIZED';
    // Phase 8B Wave 3 — `LECS1` shielded bundles / `cm_out` leaves admitted at this height.
    const shieldedRow = queryOne<{ c: number; s: number }>(
      this.sql,
      `SELECT COUNT(*) AS c, COALESCE(SUM(kind), 0) AS s FROM shielded_txs WHERE height = ?1`,
      height,
    );
    const mintRow = queryOne<{ c: number }>(
      this.sql,
      `SELECT COUNT(*) AS c FROM shielded_minted WHERE height = ?1`,
      height,
    );
    const shieldTxCountHere = this.shieldCountAtHeight(height);
    return {
      snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: 'state' },
      height,
      hash: toHex(row.hash),
      prev_hash: toHex(row.prev_hash),
      timestamp: row.ts,
      epoch: Math.floor(height / EPOCH_BLOCKS),
      note_root: post.note_root,
      nullifier_root: post.nullifier_root,
      value_pools_root: post.value_pools_root,
      turnstile_root: post.turnstile_root,
      validator_set_root: post.validator_set_root,
      note_tree_size: post.note_tree_size,
      nullifier_tree_size: post.nullifier_tree_size,
      shielded_bundle_count: Number(shieldedRow?.c ?? 0),
      shielded_leaf_count: Number(shieldedRow?.s ?? 0) + shieldTxCountHere,
      shield_tx_count: shieldTxCountHere,
      shielded_mint_count: Number(mintRow?.c ?? 0),
      ...(() => {
        const bodyRoot = this.blockBodyRootHex(height);
        return { body_root: bodyRoot, block_id: this.blockIdHexFor(toHex(row.hash), bodyRoot) };
      })(),
      finalized_epoch: m.finalized_epoch,
      finalized_hash: m.finalized_hash,
      finality_state: finality,
      provenance: 'state',
      cumulative_work: row.cumulative_work,
      target: h.target.toString(),
      nonce: h.nonce.toString(),
    };
  }

  getValuePoolsView() {
    const m = this.readMeta();
    const vp = deriveValuePools(m.tip_height, m.bootstrap_epoch_end * EPOCH_BLOCKS);
    const publicTxCount = Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM public_txs`)?.c ?? 0);
    const ts = this.turnstileView();
    const shieldTxCount = this.shieldTxCount();
    return {
      snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: 'state' },
      transparent_supply: vp.transparent_supply,
      shielded_pool_supply: vp.shielded_pool_supply,
      lockbox_supply: vp.lockbox_supply,
      total_supply: vp.total_supply,
      cumulative_issuance: vp.cumulative_issuance,
      cumulative_fees: vp.cumulative_fees,
      // The four fields above are a height-schedule PROJECTION — never a ledger.
      projection_note: 'transparent_supply/shielded_pool_supply/lockbox_supply/cumulative_issuance are a height-schedule projection, not a UTXO ledger',
      // Phase 8 Wave 2A — real on-chain sums (the fields above stay the schedule projection).
      public_utxo_supply_lem: Number(this.publicUtxoSupplyLem()),
      testnet_faucet_minted_lem: Number(m.faucet_minted_lem ?? '0'),
      // Phase 8B Wave 7C-3 — real shielded-faucet mint supply.
      shielded_pool_supply_lem: this.shieldedPoolSupplyLem().toString(),
      shielded_mint_count: this.shieldedMintCount(),
      // Phase 9 Wave 2A — honest Turnstile fields (real tables only).
      shield_tx_count: shieldTxCount,
      public_to_shielded_count: shieldTxCount,
      shielded_faucet_minted_lem: ts.shielded_faucet_minted_lem.toString(),
      total_shielded_in_lem: ts.total_shielded_in_lem.toString(),
      total_unshielded_out_lem: ts.total_unshielded_out_lem.toString(),
      shielded_pool_balance_lem: ts.shielded_pool_balance_lem.toString(),
      tracked_issuance_lem: ts.tracked_issuance_lem.toString(),
      public_plus_shielded_lem: ts.public_plus_shielded_lem.toString(),
      turnstile_ok: ts.turnstile_ok,
      turnstile_violation: ts.turnstile_violation,
      turnstile_root_v1: ts.turnstile_root_v1,
      value_pools_v2_active: m.value_pools_v2 === true,
      value_pools_root_v2: this.valuePoolsRootV2Hex(),
      value_pools_v3_active: m.value_pools_v3 === true,
      value_pools_root_v3: m.value_pools_v3 === true ? this.valuePoolsRootV3Hex() : null,
      amm_lec_reserve_lem: this.ammLecReserveLem().toString(),
      total_burned_lem: this.totalBurnedLem().toString(),
      // Phase 9B Wave 2B — circuit v2 Unshield (z→t) counters.
      unshield_tx_count: this.unshieldTxCount(),
      unshield_pending_count: this.unshieldPendingCount(),
      unshield_fee_burned_lem: this.unshieldFeesBurnedLem().toString(),
      asset_count: Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM assets`)?.c ?? 0),
      pool_count: Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM amm_pools`)?.c ?? 0),
      public_tx_count: publicTxCount,
      public_utxo_count: this.publicUtxoEntries().length,
      turnstile_root: m.turnstile_root,
      value_pools_root: m.value_pools_root,
      height: m.tip_height,
      epoch: m.epoch,
    };
  }

  getFeeScheduleView() {
    const m = this.readMeta();
    return {
      snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: 'state' },
      step: m.fee_step,
      marginal_fee_lem: m.marginal_fee_lem,
      blocks_in_interval: m.blocks_in_interval,
    };
  }

  /**
   * Wave 5: `/v1/subtrees` page for wallet Subtree Grafting (`VERIFY_EVERY=16`).
   * Reads only the persisted `subtree_roots` table — an empty tree (tree_size 0)
   * honestly returns `entries: []`, never invented roots. `start`/`count` are
   * clamped to [0, ∞) / [1, 64].
   */
  getSubtreesPage(poolId: number, start: number, count: number) {
    const m = this.readMeta();
    const pool = Number.isSafeInteger(poolId) && poolId >= 0 ? poolId : 1;
    const from = Number.isSafeInteger(start) && start >= 0 ? start : 0;
    const lim = Number.isSafeInteger(count) ? Math.min(Math.max(1, count), 64) : 4;
    const rows = queryAll<{
      pool_id: number;
      subtree_index: number;
      root: unknown;
      completing_height: number;
      completing_hash: unknown;
      leaf_count: number;
    }>(
      this.sql,
      `SELECT pool_id, subtree_index, root, completing_height, completing_hash, leaf_count FROM subtree_roots
       WHERE pool_id = ?1 AND subtree_index >= ?2 AND subtree_index < ?3 ORDER BY subtree_index ASC LIMIT ?4`,
      pool,
      from,
      from + lim,
      lim,
    );
    const entries = rows.map((r) => ({
      pool_id: Number(r.pool_id),
      subtree_index: Number(r.subtree_index),
      root: toHex(toBytes(r.root)),
      completing_height: Number(r.completing_height),
      completing_hash: toHex(toBytes(r.completing_hash)),
      leaf_count: Number(r.leaf_count),
    }));
    return {
      snapshot: {
        height: m.tip_height,
        hash: m.tip_hash,
        tree_size: m.note_tree_size,
        checkpoint_epoch: m.finalized_epoch,
        provenance: 'state',
      },
      pool_id: pool,
      start: from,
      count: entries.length,
      entries,
    };
  }

  private medianTimePast11(): number {
    const rows = queryAll<{ ts: number }>(this.sql, `SELECT ts FROM blocks ORDER BY height DESC LIMIT 11`);
    if (rows.length === 0) return 0;
    const sorted = rows.map((r) => Number(r.ts)).sort((a, b) => a - b);
    // 11-block median; for a shorter chain use the median of what exists (strictly below max).
    return sorted[Math.floor((sorted.length - 1) / 2)] ?? 0;
  }

  // ─────────── Epoch finality ───────────

  /**
   * Phase 8 Wave 2A — per-height finality (fixes Jack #678 J-3).
   *
   *  - structural QC checks (phase, 5/7 bitmap, validator-set root) +
   *    `qc.height === checkpoint.height` and `qc.epoch === floor(height / EPOCH_BLOCKS)`;
   *  - real Ed25519 signature verification happens asynchronously BEFORE this call
   *    (DO `/internal/finalize` handler → `verifyFinalityQc`);
   *  - sticky finalized: a conflicting hash at any height `≤ finalized_height` throws
   *    `FINALITY_EQUIVOCATION`; a height below `finalized_height` throws `FINALITY_REGRESSION`;
   *  - the checkpoint must exist on the canonical chain (hash match at that height);
   *  - per-height `finality_checkpoints` row is inserted and `epoch_finality` is upserted
   *    to the highest checkpoint in that epoch, so finality advances inside an epoch;
   *  - `roots` are computed from `stateAt(checkpoint.height)`, never the current meta,
   *    and a supplied `qc.roots` must match them exactly (it is signed inside the
   *    QC digest under `LEC_QC_V2` when present — `verifyFinalityQc`).
   */
  finalizeEpoch(
    epoch: number,
    qc: QuorumCertificate,
    checkpoint: { height: number; hash: string },
    nowSec?: number,
  ): { ok: true; epoch: number; phase: QcPhase; height: number; finalized_height: number; roots: string } {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const check = validateQcForMeta(qc, meta);
    if (!check.ok) throw new LecError('E-1103', `QC_INVALID: ${check.reason} (${check.count}/${check.required})`);
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new LecError('E-1103', 'epoch must be a non-negative integer');
    if (qc.epoch !== epoch) throw new LecError('E-1103', 'QC_INVALID: qc.epoch mismatch');
    if (!Number.isSafeInteger(checkpoint.height) || checkpoint.height < 0) {
      throw new LecError('E-1103', 'QC_INVALID: checkpoint.height must be a non-negative integer');
    }
    if (!isHexOfLength(checkpoint.hash, 32)) throw new LecError('E-1103', 'QC_INVALID: checkpoint.hash must be 32-byte hex');
    const checkpointHash = checkpoint.hash.toLowerCase();
    if (qc.checkpoint_hash.toLowerCase() !== checkpointHash) {
      throw new LecError('E-1103', 'QC_INVALID: qc checkpoint_hash mismatch');
    }
    if (qc.height !== checkpoint.height) {
      throw new LecError('E-1103', `QC_INVALID: qc.height ${qc.height} != checkpoint.height ${checkpoint.height}`);
    }
    if (epoch !== Math.floor(checkpoint.height / EPOCH_BLOCKS)) {
      throw new LecError(
        'E-1103',
        `QC_INVALID: epoch ${epoch} != floor(${checkpoint.height}/${EPOCH_BLOCKS})`,
      );
    }
    // Roots must come from the state AT the checkpoint height (not the current meta).
    // Computed after the canonical-existence checks so an above-tip height reports
    // STALE_ANCHOR rather than a state-lookup failure.
    if (qc.roots !== undefined && qc.roots !== null && (typeof qc.roots !== 'string' || !isHexOfLength(qc.roots, 32))) {
      throw new LecError('E-1103', 'QC_INVALID: qc.roots must be 32-byte hex');
    }
    if (checkpoint.height > meta.tip_height) {
      throw new LecError(
        'E-1105',
        `STALE_ANCHOR_OR_BAD_PARENT: checkpoint height ${checkpoint.height} is above local tip ${meta.tip_height}`,
      );
    }
    const st = this.stateAt(checkpoint.height, meta);
    const rootsHex = toHex(sha256(utf8Encode(`${st.note_root}:${st.nullifier_root}`)));
    if (qc.roots !== undefined && qc.roots !== null && (qc.roots as string).toLowerCase() !== rootsHex) {
      throw new LecError(
        'E-1103',
        `QC_ROOTS_MISMATCH: qc.roots ${String(qc.roots).slice(0, 16)}… != stateAt(${checkpoint.height}) roots ${rootsHex.slice(0, 16)}…`,
      );
    }
    return this.ctx.storage.transactionSync(() => {
      // Sticky finalized — any checkpoint below finalized_height is FINALITY_REGRESSION;
      // a conflicting hash at the finalized height itself is FINALITY_EQUIVOCATION.
      if (meta.finalized_height > 0 && checkpoint.height < meta.finalized_height) {
        const conflicting = checkpointHash !== meta.finalized_hash.toLowerCase();
        throw new LecError(
          'E-1105',
          `FINALITY_REGRESSION: checkpoint ${checkpoint.height} is below finalized height ${meta.finalized_height}${conflicting ? ' (conflicting hash rejected)' : ''}`,
        );
      }
      if (
        meta.finalized_height > 0 &&
        checkpoint.height === meta.finalized_height &&
        checkpointHash !== meta.finalized_hash.toLowerCase()
      ) {
        throw new LecError(
          'E-1103',
          `FINALITY_EQUIVOCATION: height ${checkpoint.height} is already finalized as ${meta.finalized_hash.slice(0, 16)}… — conflicting hash ${checkpointHash.slice(0, 16)}… rejected`,
        );
      }
      // Same-height checkpoint history check.
      const cpSame = queryOne<{ hash: unknown }>(
        this.sql,
        `SELECT hash FROM finality_checkpoints WHERE height = ?1`,
        checkpoint.height,
      );
      if (cpSame && toHex(toBytes(cpSame.hash)) !== checkpointHash) {
        throw new LecError(
          'E-1103',
          `FINALITY_EQUIVOCATION: checkpoint height ${checkpoint.height} already recorded with a different hash`,
        );
      }
      if (checkpoint.height < meta.finalized_height) {
        throw new LecError(
          'E-1105',
          `FINALITY_REGRESSION: checkpoint ${checkpoint.height} is below finalized height ${meta.finalized_height}`,
        );
      }
      // The checkpoint must exist on the canonical chain.
      if (checkpoint.height > meta.tip_height) {
        throw new LecError(
          'E-1105',
          `STALE_ANCHOR_OR_BAD_PARENT: checkpoint height ${checkpoint.height} is above local tip ${meta.tip_height}`,
        );
      }
      if (checkpoint.height === 0) {
        if (checkpointHash !== meta.genesis_hash.toLowerCase()) {
          throw new LecError('E-1105', 'STALE_ANCHOR_OR_BAD_PARENT: height 0 checkpoint must be the genesis hash');
        }
      } else {
        const cpRow = this.blockRow(checkpoint.height);
        if (!cpRow || toHex(cpRow.hash) !== checkpointHash) {
          throw new LecError(
            'E-1105',
            `STALE_ANCHOR_OR_BAD_PARENT: checkpoint ${checkpoint.height} ${checkpointHash.slice(0, 16)}… is not on the canonical chain`,
          );
        }
      }
      // Per-height record (same height + same hash is idempotent).
      this.sql.exec(
        `INSERT INTO finality_checkpoints (height, hash, epoch, qc_bitmap, qc_sig, qc_phase, roots, finalized_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(height) DO NOTHING`,
        checkpoint.height,
        toBlob(fromHex(checkpointHash)),
        epoch,
        toBlob(fromHex(qc.signer_bitmap)),
        toBlob(fromHex(qc.aggregate_sig || '00')),
        qc.phase,
        toBlob(fromHex(rootsHex)),
        now,
      );
      // epoch_finality upserts to the HIGHEST checkpoint in the epoch (per-height finality).
      const existingEpoch = queryOne<{ checkpoint_height: number; checkpoint_hash: unknown }>(
        this.sql,
        `SELECT checkpoint_height, checkpoint_hash FROM epoch_finality WHERE epoch = ?1`,
        epoch,
      );
      if (existingEpoch) {
        const eh = Number(existingEpoch.checkpoint_height);
        const ehash = toHex(toBytes(existingEpoch.checkpoint_hash));
        if (eh === checkpoint.height && ehash !== checkpointHash) {
          throw new LecError(
            'E-1103',
            `FINALITY_EQUIVOCATION: epoch ${epoch} checkpoint ${checkpoint.height} hash conflict`,
          );
        }
        if (eh > checkpoint.height) {
          throw new LecError(
            'E-1103',
            `FINALITY_EQUIVOCATION: epoch ${epoch} already finalized at higher checkpoint ${eh} > ${checkpoint.height}`,
          );
        }
        if (eh < checkpoint.height) {
          this.sql.exec(
            `UPDATE epoch_finality SET checkpoint_height = ?2, checkpoint_hash = ?3, roots = ?4, qc_bitmap = ?5, qc_sig = ?6, qc_phase = ?7, finalized_at = ?8 WHERE epoch = ?1`,
            epoch,
            checkpoint.height,
            toBlob(fromHex(checkpointHash)),
            toBlob(fromHex(rootsHex)),
            toBlob(fromHex(qc.signer_bitmap)),
            toBlob(fromHex(qc.aggregate_sig || '00')),
            qc.phase,
            now,
          );
        }
      } else {
        this.sql.exec(
          `INSERT INTO epoch_finality (epoch, checkpoint_height, checkpoint_hash, roots, qc_bitmap, qc_sig, qc_phase, finalized_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
          epoch,
          checkpoint.height,
          toBlob(fromHex(checkpointHash)),
          toBlob(fromHex(rootsHex)),
          toBlob(fromHex(qc.signer_bitmap)),
          toBlob(fromHex(qc.aggregate_sig || '00')),
          qc.phase,
          now,
        );
      }
      const next: ChainMeta = { ...meta };
      if (checkpoint.height > meta.finalized_height) {
        next.finalized_height = checkpoint.height;
        next.finalized_hash = checkpointHash;
        next.finalized_epoch = epoch;
        this.writeMeta(next);
      } else if (checkpoint.height === meta.finalized_height) {
        next.finalized_hash = checkpointHash;
        next.finalized_epoch = epoch;
      }
      this.dataWrites += 2;
      return {
        ok: true as const,
        epoch,
        phase: qc.phase,
        height: checkpoint.height,
        finalized_height: Math.max(meta.finalized_height, checkpoint.height),
        roots: rootsHex,
      };
    });
  }

  // ─────────── Note bundles + archive outbox (P0-03) ───────────

  putNoteBundle(epoch: number, data: Uint8Array, nowSec?: number): { ok: true; lo_height: number; hi_height: number; sha256: string; byte_len: number } {
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new LecError('E-1103', 'epoch must be a non-negative integer');
    if (data.length > MAX_NOTE_BUNDLE_BYTES) throw new LecError('E-1106', `note bundle exceeds ${MAX_NOTE_BUNDLE_BYTES} B`);
    const lo = epoch * EPOCH_BLOCKS;
    const hi = lo + EPOCH_BLOCKS - 1;
    const digest = sha256(data);
    return this.ctx.storage.transactionSync(() => {
      const existing = queryOne<{ sha256: unknown }>(
        this.sql,
        `SELECT sha256 FROM note_bundles WHERE lo_height = ?1`,
        lo,
      );
      if (existing) {
        const stored = toHex(toBytes(existing.sha256));
        if (stored !== toHex(digest)) {
          throw new ArchiveConflictError(`ARCHIVE_CONFLICT: note_bundle epoch ${epoch} exists with a different digest`, {
            key: `note_bundle:${lo}`,
            existingSha256: stored,
            existingByteLen: null,
          });
        }
        return { ok: true as const, lo_height: lo, hi_height: hi, sha256: stored, byte_len: data.length };
      }
      this.sql.exec(
        `INSERT INTO note_bundles (lo_height, hi_height, data, sha256) VALUES (?1, ?2, ?3, ?4)`,
        lo,
        hi,
        toBlob(data),
        toBlob(digest),
      );
      this.sql.exec(
        `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
         VALUES ('note_bundle', ?1, ?2, ?3, ?4, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
        String(lo),
        toBlob(data),
        toBlob(digest),
        data.length,
      );
      this.dataWrites += 2;
      return { ok: true as const, lo_height: lo, hi_height: hi, sha256: toHex(digest), byte_len: data.length };
    });
  }

  enqueueEpochOutbox(epoch: number, payload: Uint8Array): { seq: number; sha256: string; byte_len: number } {
    if (payload.length > MAX_NOTE_BUNDLE_BYTES) throw new LecError('E-1106', `outbox payload exceeds ${MAX_NOTE_BUNDLE_BYTES} B`);
    const digest = sha256(payload);
    this.sql.exec(
      `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
       VALUES ('epoch', ?1, ?2, ?3, ?4, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
      String(epoch),
      toBlob(payload),
      toBlob(digest),
      payload.length,
    );
    const row = queryOne<{ seq: number; sha256: unknown; byte_len: number }>(
      this.sql,
      `SELECT seq, sha256, byte_len FROM archive_outbox WHERE kind = 'epoch' AND ref_id = ?1`,
      String(epoch),
    )!;
    return { seq: Number(row.seq), sha256: toHex(toBytes(row.sha256)), byte_len: Number(row.byte_len) };
  }

  outboxBackpressure(): { rows: number; bytes: number; blocked: boolean } {
    const row = queryOne<{ c: number; b: number | null }>(
      this.sql,
      `SELECT COUNT(*) AS c, COALESCE(SUM(byte_len), 0) AS b FROM archive_outbox WHERE synced = 0`,
    );
    const rows = Number(row?.c ?? 0);
    const bytes = Number(row?.b ?? 0);
    return { rows, bytes, blocked: rows > MAX_OUTBOX_ROWS_PENDING || bytes > MAX_OUTBOX_BYTES_PENDING };
  }

  private haltSync(reason: string): void {
    this.sql.exec(
      `UPDATE sync_state SET syncing = 0, lease_until = NULL, halted = 1, halt_reason = ?1 WHERE id = 1`,
      reason.slice(0, 512),
    );
  }

  /**
   * Apply the adapter read-back for an outbox row.
   *  - digest/length/predecessor mismatch ⇒ `ArchiveConflictError` (E-1113),
   *    `sync_state.halted = 1`, `synced` STAYS 0, nothing is pruned.
   *  - match ⇒ `synced = 1` and `last_ok_seq` advances (idempotent on repeat).
   */
  applyArchiveReadBack(
    kind: string,
    refId: string,
    readBack: ReadBackRow | null | undefined,
    inserted: boolean,
    rpcStatus?: string,
  ): { ok: true; synced: true; sha256: string; byte_len: number; inserted: boolean } {
    // A throw inside transactionSync rolls the transaction back (real workerd
    // semantics), so the persistent halt write must COMMIT before the conflict
    // error is re-thrown to the caller.
    let conflict: unknown = null;
    const out = this.ctx.storage.transactionSync(() => {
      const row = queryOne<{ seq: number; sha256: unknown; byte_len: number; synced: number }>(
        this.sql,
        `SELECT seq, sha256, byte_len, synced FROM archive_outbox WHERE kind = ?1 AND ref_id = ?2`,
        kind,
        refId,
      );
      if (!row) {
        throw new ArchiveConflictError(`ARCHIVE_CONFLICT: no archive_outbox row for ${kind}:${refId}`);
      }
      const expected = {
        key: `${kind}:${refId}`,
        sha256: toHex(toBytes(row.sha256)),
        byte_len: Number(row.byte_len),
      };
      try {
        if (rpcStatus === 'ARCHIVE_CONFLICT') {
          throw new ArchiveConflictError(`ARCHIVE_CONFLICT: remote archive reported digest conflict for ${expected.key}`, {
            key: expected.key,
            existingSha256: readBack?.sha256 ? normalizeHash(readBack.sha256) : null,
            existingByteLen:
              readBack?.byte_len !== null && readBack?.byte_len !== undefined ? Number(readBack.byte_len) : null,
          });
        }
        const receipt = verifyArchiveReadBack(expected, readBack, inserted);
        const alreadySynced = Number(row.synced) === 1;
        if (!alreadySynced) {
          this.sql.exec(
            `UPDATE archive_outbox SET synced = 1 WHERE kind = ?1 AND ref_id = ?2 AND synced = 0`,
            kind,
            refId,
          );
          this.sql.exec(
            `UPDATE sync_state SET syncing = 0, lease_until = NULL, last_ok_seq = ?1, halted = 0, halt_reason = NULL WHERE id = 1`,
            Number(row.seq),
          );
          this.dataWrites += 2;
        }
        return {
          ok: true as const,
          synced: true as const,
          sha256: receipt.sha256,
          byte_len: receipt.byte_len,
          inserted: alreadySynced ? false : inserted,
        };
      } catch (err) {
        if (err instanceof ArchiveConflictError) {
          this.haltSync(`ARCHIVE_CONFLICT ${expected.key}: ${err.message}`);
          this.dataWrites += 1;
          conflict = err;
          return null;
        }
        throw err;
      }
    });
    if (conflict) throw conflict;
    return out!;
  }

  /**
   * Prune `note_bundles` that are older than `hi_height < minKeepHeight`
   * ONLY when their outbox row is `synced = 1` and sync is not halted.
   * Returns the number of deleted rows (`0` while `ARCHIVE_CONFLICT` halted).
   */
  pruneSyncedNoteBundles(minKeepHeight: number): number {
    return this.ctx.storage.transactionSync(() => {
      const sync = this.syncState();
      if (sync.halted === 1) return 0;
      const rows = queryAll<{ lo_height: number }>(
        this.sql,
        `SELECT nb.lo_height FROM note_bundles nb
         WHERE nb.hi_height < ?1
           AND EXISTS (
             SELECT 1 FROM archive_outbox o
             WHERE o.kind = 'note_bundle' AND o.ref_id = CAST(nb.lo_height AS TEXT) AND o.synced = 1
           )`,
        minKeepHeight,
      );
      for (const r of rows) {
        this.sql.exec(`DELETE FROM note_bundles WHERE lo_height = ?1`, Number(r.lo_height));
      }
      if (rows.length > 0) this.dataWrites += rows.length;
      return rows.length;
    });
  }

  getBundleForHeight(height: number): {
    height: number;
    epoch: number;
    lo_height: number;
    hi_height: number;
    sha256: string;
    byte_len: number;
    data_hex: string;
  } | null {
    const row = queryOne<{ lo_height: number; hi_height: number; data: unknown; sha256: unknown }>(
      this.sql,
      `SELECT lo_height, hi_height, data, sha256 FROM note_bundles WHERE lo_height <= ?1 AND hi_height >= ?1 LIMIT 1`,
      height,
    );
    if (!row) return null;
    const data = toBytes(row.data);
    return {
      height,
      epoch: Math.floor(Number(row.lo_height) / EPOCH_BLOCKS),
      lo_height: Number(row.lo_height),
      hi_height: Number(row.hi_height),
      sha256: toHex(toBytes(row.sha256)),
      byte_len: data.length,
      data_hex: toHex(data),
    };
  }

  /**
   * Phase 17B — honest SQLite-backed block summary for `GET /v1/bundles/:height` when
   * the height exists on the canonical chain (`0 <= height <= tip_height`) but no
   * `LECB1` epoch note-bundle has been published into `note_bundles` yet.
   *
   * Nothing is invented: block hash / body root / finality / NCT size are read from the
   * real chain tables; the response explicitly says `archive_published: false`.
   * Returns `null` when the height has no block at all (above tip or missing row).
   */
  getBundleUnavailableSummary(height: number): {
    ok: true;
    archive_published: false;
    available: false;
    height: number;
    epoch: number;
    lo_height: number;
    hi_height: number;
    tip_height: number;
    block_hash: string;
    body_root: string;
    block_timestamp: number | null;
    finalized: boolean;
    shielded_note_tree_size: number;
    reason: 'ARCHIVE_NOT_PUBLISHED';
    message: string;
  } | null {
    const meta = this.readMeta();
    if (!Number.isSafeInteger(height) || height < 0 || height > meta.tip_height) return null;
    let blockHash: string;
    let bodyRoot: string;
    let blockTimestamp: number | null = null;
    if (height === 0) {
      blockHash = meta.genesis_hash.toLowerCase();
      bodyRoot = EMPTY_BODY_ROOT_HEX;
      blockTimestamp = meta.tip_height === 0 ? meta.tip_timestamp : null;
    } else {
      const row = this.blockRow(height);
      if (!row) return null;
      blockHash = toHex(row.hash);
      bodyRoot = this.blockBodyRootHex(height);
      blockTimestamp = Number(row.ts);
    }
    const epoch = Math.floor(height / EPOCH_BLOCKS);
    const lo_height = epoch * EPOCH_BLOCKS;
    const hi_height = lo_height + EPOCH_BLOCKS - 1;
    return {
      ok: true as const,
      archive_published: false as const,
      available: false as const,
      height,
      epoch,
      lo_height,
      hi_height,
      tip_height: meta.tip_height,
      block_hash: blockHash,
      body_root: bodyRoot,
      block_timestamp: blockTimestamp,
      finalized: height <= meta.finalized_height,
      shielded_note_tree_size: loadNctState(this.sql).treeSize,
      reason: 'ARCHIVE_NOT_PUBLISHED' as const,
      message: `block ${height} exists on the canonical chain, but the LECB1 note-bundle archive for epoch ${epoch} (heights ${lo_height}..${hi_height}) has not been published yet`,
    };
  }

  getArchiveReceipt(epoch: number): OutboxReceiptView | null {
    const sync = this.syncState();
    const row =
      queryOne<{ kind: string; ref_id: string; sha256: unknown; byte_len: number; synced: number }>(
        this.sql,
        `SELECT kind, ref_id, sha256, byte_len, synced FROM archive_outbox WHERE kind = 'epoch' AND ref_id = ?1`,
        String(epoch),
      ) ??
      queryOne<{ kind: string; ref_id: string; sha256: unknown; byte_len: number; synced: number }>(
        this.sql,
        `SELECT kind, ref_id, sha256, byte_len, synced FROM archive_outbox WHERE kind = 'note_bundle' AND ref_id = ?1`,
        String(epoch * EPOCH_BLOCKS),
      );
    if (!row) return null;
    return {
      epoch,
      kind: row.kind,
      ref_id: row.ref_id,
      synced: Number(row.synced) === 1,
      sha256: toHex(toBytes(row.sha256)),
      byte_len: Number(row.byte_len),
      halted: sync.halted === 1,
      halt_reason: sync.halt_reason,
    };
  }

  // ─────────── Peer cards ───────────

  async storePeerCard(card: unknown, nowSec?: number): Promise<PeerCard> {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const opts = this.peerValidationOptions(now, meta);
    const valid = await validatePeerCardWithSignature(card, opts);
    this.sql.exec(
      `INSERT INTO peer_cards (node_id, card, operator_id, valid_until, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
       ON CONFLICT(node_id) DO UPDATE SET card = excluded.card, operator_id = excluded.operator_id,
         valid_until = excluded.valid_until, updated_at = excluded.updated_at`,
      valid.node_id,
      JSON.stringify(valid),
      valid.operator_id,
      valid.valid_until,
      now,
    );
    this.dataWrites++;
    return valid;
  }

  listPeerCards(nowSec?: number): PeerCard[] {
    const now = nowSec ?? this.nowSec();
    this.sql.exec(`DELETE FROM peer_cards WHERE valid_until < ?1`, now);
    const rows = queryAll<{ card: string }>(
      this.sql,
      `SELECT card FROM peer_cards WHERE valid_until >= ?1 ORDER BY valid_until DESC LIMIT ?2`,
      now,
      PEERS_MAX,
    );
    const meta = this.readMeta();
    const opts = this.peerValidationOptions(now, meta);
    const cards: PeerCard[] = [];
    for (const r of rows) {
      try {
        cards.push(validatePeerCard(JSON.parse(r.card), opts));
      } catch {
        // Expired/invalid cards are never served.
      }
    }
    return cards;
  }

  private peerValidationOptions(now: number, meta: ChainMeta) {
    return {
      now,
      genesisHash: meta.genesis_hash,
      chainId: meta.chain_id,
      expectedNetworkId: meta.network_id,
      verifiedOperators: this.env.VERIFIED_OPERATORS
        ? this.env.VERIFIED_OPERATORS.split(',').map((s) => s.trim()).filter(Boolean)
        : undefined,
    };
  }

  /**
   * Wave 5: live chain state needed by the edge to auto-sign this node's fresh
   * `PeerCard` on `GET /v1/peers` (never fabricated: read straight from chain_meta).
   */
  getPeerSigningState() {
    const m = this.readMeta();
    return {
      height: m.tip_height,
      finalized_height: m.finalized_height,
      finalized_hash: m.finalized_hash,
      head_hash: m.tip_hash,
      pvk_sha256: m.pvk_sha256,
      genesis_hash: m.genesis_hash,
      chain_id: m.chain_id,
      network_id: m.network_id,
      circuit_version: m.circuit_version,
      storage_backend: (this.env.LEC_STORAGE as StorageKind) ?? 'do',
    };
  }

  // ─────────── Phase 22A — node-to-node automatic peer sync ───────────

  /** Read the single `peer_sync_state` row without ever creating one. */
  private readPeerSyncRow(): PeerSyncRow {
    const r = queryOne<{
      state: string;
      last_attempt_at: number | null;
      last_attempt_peer: string | null;
      last_sync_at: number | null;
      last_sync_peer: string | null;
      last_sync_height: number | null;
      last_sync_peer_height: number | null;
      last_error: string | null;
      last_error_at: number | null;
      consecutive_failures: number;
      next_attempt_at: number;
      peer_count: number;
      peers_json: string;
    }>(
      this.sql,
      `SELECT state, last_attempt_at, last_attempt_peer, last_sync_at, last_sync_peer, last_sync_height,
              last_sync_peer_height, last_error, last_error_at, consecutive_failures, next_attempt_at,
              peer_count, peers_json
         FROM peer_sync_state WHERE id = 1`,
    );
    let peers: PeerSyncPeerView[] = [];
    if (r?.peers_json) {
      try {
        const parsed = JSON.parse(r.peers_json) as unknown;
        if (Array.isArray(parsed)) {
          peers = parsed
            .filter((p): p is Record<string, unknown> => p !== null && typeof p === 'object' && !Array.isArray(p))
            .map((p) => ({
              url: typeof p.url === 'string' ? p.url : '',
              ok: p.ok === true,
              height: typeof p.height === 'number' ? p.height : null,
              finalized_height: typeof p.finalized_height === 'number' ? p.finalized_height : null,
              error: typeof p.error === 'string' ? p.error : null,
            }));
        }
      } catch {
        peers = [];
      }
    }
    if (!r) {
      return {
        state: 'disabled',
        last_attempt_at: null,
        last_attempt_peer: null,
        last_sync_at: null,
        last_sync_peer: null,
        last_sync_height: null,
        last_sync_peer_height: null,
        last_error: null,
        last_error_at: null,
        consecutive_failures: 0,
        next_attempt_at: 0,
        peer_count: 0,
        peers: [],
      };
    }
    const st: PeerSyncStateName =
      r.state === 'synced' || r.state === 'syncing' || r.state === 'behind' || r.state === 'error'
        ? r.state
        : 'disabled';
    return {
      state: st,
      last_attempt_at: r.last_attempt_at,
      last_attempt_peer: r.last_attempt_peer,
      last_sync_at: r.last_sync_at,
      last_sync_peer: r.last_sync_peer,
      last_sync_height: r.last_sync_height,
      last_sync_peer_height: r.last_sync_peer_height,
      last_error: r.last_error,
      last_error_at: r.last_error_at,
      consecutive_failures: Number(r.consecutive_failures ?? 0),
      next_attempt_at: Number(r.next_attempt_at ?? 0),
      peer_count: Number(r.peer_count ?? 0),
      peers,
    };
  }

  private writePeerSyncRow(row: PeerSyncRow): void {
    this.sql.exec(
      `INSERT INTO peer_sync_state (id, state, last_attempt_at, last_attempt_peer, last_sync_at, last_sync_peer,
         last_sync_height, last_sync_peer_height, last_error, last_error_at, consecutive_failures, next_attempt_at,
         peer_count, peers_json)
       VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
       ON CONFLICT(id) DO UPDATE SET
         state = excluded.state,
         last_attempt_at = excluded.last_attempt_at,
         last_attempt_peer = excluded.last_attempt_peer,
         last_sync_at = excluded.last_sync_at,
         last_sync_peer = excluded.last_sync_peer,
         last_sync_height = excluded.last_sync_height,
         last_sync_peer_height = excluded.last_sync_peer_height,
         last_error = excluded.last_error,
         last_error_at = excluded.last_error_at,
         consecutive_failures = excluded.consecutive_failures,
         next_attempt_at = excluded.next_attempt_at,
         peer_count = excluded.peer_count,
         peers_json = excluded.peers_json`,
      row.state,
      row.last_attempt_at,
      row.last_attempt_peer,
      row.last_sync_at,
      row.last_sync_peer,
      row.last_sync_height,
      row.last_sync_peer_height,
      row.last_error,
      row.last_error_at,
      row.consecutive_failures,
      row.next_attempt_at,
      row.peer_count,
      JSON.stringify(row.peers.slice(0, PEER_SYNC_MAX_CANDIDATES)),
    );
  }

  private peerSyncConfigured(nowSec: number): {
    configured: boolean;
    bootstrapCount: number;
    registryConfigured: boolean;
    storedCards: number;
  } {
    const envUrls = parsePeerSyncUrls(this.env.BOOTSTRAP_PEERS, this.env.PEER_SYNC_URLS);
    const envListsPresent = [this.env.BOOTSTRAP_PEERS, this.env.PEER_SYNC_URLS].some(
      (v) => typeof v === 'string' && v.trim() !== '',
    );
    const registryRaw = (this.env.PEERS_REGISTRY_URL ?? '').trim();
    const registry = isRegistryUrlUsable(this.env.PEERS_REGISTRY_URL);
    const storedCards = Number(
      queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM peer_cards WHERE valid_until >= ?1`, nowSec)?.c ?? 0,
    );
    return {
      configured: envUrls.urls.length > 0 || envListsPresent || registryRaw !== '' || storedCards > 0,
      bootstrapCount: envUrls.urls.length,
      registryConfigured: registry.ok || registryRaw !== '',
      storedCards,
    };
  }

  /** Read-only view of the node-to-node peer sync state (no network, no writes). */
  getPeerSyncView(nowSec?: number): PeerSyncStateView {
    const now = nowSec ?? this.nowSec();
    const row = this.readPeerSyncRow();
    const cfg = this.peerSyncConfigured(now);
    const meta = this.readMeta();
    const syncState: PeerSyncStateName = cfg.configured ? (row.state === 'disabled' ? 'behind' : row.state) : 'disabled';
    return {
      sync_state: syncState,
      ...(syncState === 'disabled' ? { sync_disabled_reason: 'no_peers_configured' as const } : {}),
      last_attempt_at: row.last_attempt_at,
      last_attempt_peer: row.last_attempt_peer,
      last_sync_at: row.last_sync_at,
      last_sync_peer: row.last_sync_peer,
      last_sync_height: row.last_sync_height,
      last_sync_peer_height: row.last_sync_peer_height,
      last_error: row.last_error,
      last_error_at: row.last_error_at,
      consecutive_failures: row.consecutive_failures,
      next_attempt_at: row.next_attempt_at > 0 ? row.next_attempt_at : null,
      peer_count: row.peer_count,
      peers: row.peers,
      height: meta.tip_height,
      finalized_height: meta.finalized_height,
      interval_s: parsePeerSyncIntervalEnv(this.env.PEER_SYNC_INTERVAL_SECONDS),
      blocks_per_tick: parsePeerSyncBlocksPerTickEnv(this.env.PEER_SYNC_BLOCKS_PER_TICK),
      sources: {
        bootstrap_peers: cfg.bootstrapCount,
        registry: cfg.registryConfigured,
        stored_cards: cfg.storedCards,
        configured: cfg.configured,
      },
    };
  }

  private peerSyncFetchImpl(): FetchImpl {
    return this.env.FETCH ?? ((input: string, init?: RequestInit) => fetch(input, init));
  }

  private localSyncIdentity(meta: ChainMeta) {
    return {
      chain_id: meta.chain_id,
      network_id: meta.network_id,
      genesis_hash: meta.genesis_hash,
      pvk_sha256: meta.pvk_sha256,
    };
  }

  /** Locally recomputed BLAKE3 PoW hash of an exported block header (never trusts `block.hash`). */
  private exportedBlockHash(b: PeerSyncExportedBlock, meta: ChainMeta): string {
    const headerBytes = fromHex(b.header_hex);
    const h = decodeLightPowHeader(headerBytes);
    return toHex(powHash(headerBytes, h.nonce, { genesisHash: meta.genesis_hash, chainId: meta.chain_id }));
  }

  private async fetchPeerBlocks(
    peerUrl: string,
    from: number,
    to: number,
    meta: ChainMeta,
  ): Promise<PeerSyncExportedBlock[]> {
    if (to - from + 1 > PEER_SYNC_MAX_FULL_BRANCH_BLOCKS) {
      throw new LecError(
        'E-1102',
        `PEER_SYNC: requested range ${from}..${to} exceeds ${PEER_SYNC_MAX_FULL_BRANCH_BLOCKS} blocks`,
      );
    }
    const out: PeerSyncExportedBlock[] = [];
    let cursor = from;
    while (cursor <= to) {
      const pageEnd = Math.min(to, cursor + PEER_SYNC_EXPORT_MAX_BLOCKS - 1);
      const res = await fetchJsonBounded(this.peerSyncFetchImpl(), `${peerUrl}/v1/sync/blocks?from=${cursor}&to=${pageEnd}`, {
        timeoutMs: PEER_SYNC_EXPORT_TIMEOUT_MS,
        maxBytes: PEER_SYNC_EXPORT_MAX_BYTES,
      });
      if (!res.ok) {
        throw new LecError('E-1102', `PEER_SYNC: block export ${peerUrl} [${cursor}..${pageEnd}] failed: ${res.error}`);
      }
      const body = res.body;
      if (body === null || typeof body !== 'object' || Array.isArray(body)) {
        throw new LecError('E-1102', `PEER_SYNC: block export ${peerUrl} body is not an object`);
      }
      const b = body as Record<string, unknown>;
      if (b.ok !== true) throw new LecError('E-1102', `PEER_SYNC: block export ${peerUrl} ok != true`);
      if (
        b.chain_id !== meta.chain_id ||
        Number(b.network_id) !== meta.network_id ||
        typeof b.genesis_hash !== 'string' ||
        b.genesis_hash.toLowerCase() !== meta.genesis_hash.toLowerCase()
      ) {
        throw new LecError('E-1102', `PEER_SYNC: block export ${peerUrl} chain identity mismatch`);
      }
      const blocks = b.blocks;
      const expected = pageEnd - cursor + 1;
      if (!Array.isArray(blocks) || blocks.length !== expected) {
        throw new LecError(
          'E-1102',
          `PEER_SYNC: block export ${peerUrl} returned ${Array.isArray(blocks) ? blocks.length : 'invalid'} blocks for ${cursor}..${pageEnd} (expected ${expected})`,
        );
      }
      for (let i = 0; i < blocks.length; i++) {
        out.push(normalizePeerExportedBlock(blocks[i], cursor + i));
      }
      cursor = pageEnd + 1;
    }
    return out;
  }

  private syncGateModule(slot: 'v1' | 'v2' | 'v3'): WebAssembly.Module | null {
    const envMod =
      slot === 'v1'
        ? this.env.GATE_WASM_MODULE
        : slot === 'v2'
          ? this.env.GATE_V2_WASM_MODULE
          : this.env.GATE_V3_WASM_MODULE;
    return envMod ?? getGateModule(slot) ?? null;
  }

  private async syncShieldedV1Verifier(): Promise<ShieldedVerifier | null> {
    const mod = this.syncGateModule('v1');
    if (!mod) return null;
    let p = doShieldedV1Cache.get(mod);
    if (!p) {
      p = ShieldedVerifier.create(mod).catch(() => null);
      doShieldedV1Cache.set(mod, p);
    }
    return p;
  }

  private async syncShieldedV2Verifier(): Promise<ShieldedV2Verifier | null> {
    const mod = this.syncGateModule('v2');
    if (!mod) return null;
    let p = doShieldedV2Cache.get(mod);
    if (!p) {
      p = ShieldedV2Verifier.create(mod).catch(() => null);
      doShieldedV2Cache.set(mod, p);
    }
    return p;
  }

  private async syncShieldedV3Verifier(): Promise<ShieldedV3Verifier | null> {
    const mod = this.syncGateModule('v3');
    if (!mod) return null;
    let p = doShieldedV3Cache.get(mod);
    if (!p) {
      p = ShieldedV3Verifier.create(mod).catch(() => null);
      doShieldedV3Cache.set(mod, p);
    }
    return p;
  }

  private syncLegacyPinnedKeys(): PinnedCircuitKey[] | null {
    if (this.env.PINNED_VERIFIER_KEYS && this.env.PINNED_VERIFIER_KEYS.length > 0) {
      return this.env.PINNED_VERIFIER_KEYS;
    }
    const keys: PinnedCircuitKey[] = [];
    if (this.env.PINNED_VK_2_B64) {
      keys.push({
        kind: 2,
        nPublicInputs: 23,
        artifactKind: 'vk',
        artifact: fromBase64Bytes(this.env.PINNED_VK_2_B64),
        pinSha256: this.env.PINNED_VK_2_SHA256 ?? '',
      });
    }
    if (this.env.PINNED_VK_8_B64) {
      keys.push({
        kind: 8,
        nPublicInputs: 71,
        artifactKind: 'vk',
        artifact: fromBase64Bytes(this.env.PINNED_VK_8_B64),
        pinSha256: this.env.PINNED_VK_8_SHA256 ?? '',
      });
    }
    return keys.length > 0 ? keys : null;
  }

  private async syncLegacyVerifier(): Promise<CloudProofVerifier | null> {
    const mod = this.syncGateModule('v1');
    const keys = this.syncLegacyPinnedKeys();
    if (!mod || !keys) return null;
    const circuitVersion = Number(this.env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION));
    const networkId = Number(this.env.NETWORK_ID ?? '1');
    const key = `${circuitVersion}|${networkId}|${keys.map((k) => `${k.kind}:${k.nPublicInputs}:${k.pinSha256}:${k.artifact.length}`).join(',')}`;
    const cached = doLegacyVerifierCache.get(key);
    if (cached) return cached;
    const p = CloudProofVerifier.create(mod, { circuitVersion, networkId, keys }).catch(() => null);
    if (doLegacyVerifierCache.size > 8) doLegacyVerifierCache.clear();
    doLegacyVerifierCache.set(key, p);
    return p;
  }

  /** Cheap per-block shielded/public verify weight (mirrors the `/v1/sync` CPU budget). */
  private computePeerBlockVerifyWeight(b: PeerSyncExportedBlock): number {
    let weight = 0;
    for (const s of b.shielded_bundles) {
      const raw = fromHex(s.bytes_hex);
      if (hasShieldedV2Magic(raw)) {
        const sb = parseShieldedBundleV2(raw);
        const policy = checkShieldedV2Policy(sb);
        if (!policy.ok) throw new LecError('E-1103', policy.message);
        weight += sb.actionWeight;
      } else {
        const sb = parseShieldedBundle(raw);
        const policy = checkShieldedPolicy(sb);
        if (!policy.ok) throw new LecError('E-1103', policy.message);
        weight += sb.actionWeight;
      }
    }
    for (const p of b.public_txs) {
      const raw = fromHex(p.bytes_hex);
      if (raw.length > LECT1_MAX_TX_BYTES) {
        throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: peer block ${b.height} public tx exceeds ${LECT1_MAX_TX_BYTES} B`);
      }
      const anyTx = parsePublicTxAny(raw);
      if (anyTx.family === 'lect1' && anyTx.lect1?.kind === LECT1_KIND_SHIELD) {
        weight += 1 + Math.ceil(anyTx.inputs.length / 4);
      }
    }
    return weight;
  }

  /**
   * Fail-closed verification of peer-supplied block sections before they may be
   * attested for `syncBranch`/`admitBlock`: Ed25519 public tx signatures, Ed25519
   * shielded-mint operator signatures and real Groth16 `LECS1`/`LECS2` proofs (pinned
   * gate wasm, embedded VKs). Nothing is trusted from the peer.
   */
  private async verifyPeerBlockSections(
    blocks: PeerSyncExportedBlock[],
    meta: ChainMeta,
    faucetOperatorPubkey: string | null,
    opts: { verifyLegacyBundles: boolean },
  ): Promise<void> {
    let v1: ShieldedVerifier | null | undefined;
    let v2: ShieldedV2Verifier | null | undefined;
    let legacy: CloudProofVerifier | null | undefined;
    for (const b of blocks) {
      if (b.bundles.length > 0) {
        const parsedBundles = b.bundles.map((x) => parseBundle(fromHex(x.bytes_hex)));
        assertBlockShape(parsedBundles);
        if (opts.verifyLegacyBundles) {
          if (legacy === undefined) legacy = await this.syncLegacyVerifier();
          if (!legacy) {
            throw new LecError(
              'E-1114',
              `VERIFIER_UNAVAILABLE: no pinned legacy LECB1 verifier available in the DO for peer block ${b.height}`,
            );
          }
          for (const pb of parsedBundles) {
            const ok = await legacy.verifyBundle(pb);
            if (!ok) throw new LecError('E-1103', `PROOF_INVALID: peer block ${b.height} legacy bundle rejected by Groth16 gate`);
          }
        }
      }
      for (const p of b.public_txs) {
        const anyTx = parsePublicTxAny(fromHex(p.bytes_hex));
        if (toHex(anyTx.genesisHash) !== meta.genesis_hash.toLowerCase()) {
          throw new LecError('E-1103', `GENESIS_MISMATCH: peer block ${b.height} public tx genesis_hash`);
        }
        const sig = await verifyPublicTxAny(anyTx);
        if (!sig.ok) {
          throw new LecError(
            'E-1103',
            `PROOF_INVALID: peer block ${b.height} public tx ${sig.reason ?? 'Ed25519 signature invalid'}`,
          );
        }
      }
      for (const m of b.shielded_mints) {
        const rawMint = fromHex(m.bytes_hex);
        const rec = parseShieldedMintRecord(rawMint);
        if (!faucetOperatorPubkey) {
          throw new LecError(
            'E-1103',
            `FAUCET_OPERATOR_KEY_UNCONFIGURED: peer block ${b.height} shielded mint cannot be validated without the pinned faucet operator pubkey`,
          );
        }
        if (rec.faucetPkHex !== faucetOperatorPubkey.toLowerCase()) {
          throw new LecError('E-1103', `MINT_OPERATOR_MISMATCH: peer block ${b.height} shielded mint faucet_pk mismatch`);
        }
        const v = await verifyShieldedMintRecord(rec, {
          chainId: meta.chain_id,
          networkId: meta.network_id,
          genesisHashHex: meta.genesis_hash,
          faucetOperatorPubkeyHex: faucetOperatorPubkey,
        });
        if (!v.ok) {
          throw new LecError('E-1103', `MINT_SIG_INVALID: peer block ${b.height} shielded mint ${v.reason}`);
        }
      }
      for (const s of b.shielded_bundles) {
        const raw = fromHex(s.bytes_hex);
        if (hasShieldedV2Magic(raw)) {
          const sb = parseShieldedBundleV2(raw);
          const policy = checkShieldedV2Policy(sb);
          if (!policy.ok) throw new LecError('E-1103', policy.message);
          if (v2 === undefined) v2 = await this.syncShieldedV2Verifier();
          if (!v2) {
            throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no shielded v2 gate wasm available in the DO for peer sync');
          }
          const g = v2.verifyBundle(sb);
          if (!g.ok) throw shieldedV2GateError(g);
        } else {
          const sb = parseShieldedBundle(raw);
          const policy = checkShieldedPolicy(sb);
          if (!policy.ok) throw new LecError('E-1103', policy.message);
          if (v1 === undefined) v1 = await this.syncShieldedV1Verifier();
          if (!v1) {
            throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no shielded gate wasm available in the DO for peer sync');
          }
          const g = v1.verifyBundle(sb);
          if (!g.ok) throw shieldedGateError(g);
        }
      }
    }
  }

  /**
   * Real gate-v3 + Ed25519 authority verification of peer `LECBLK5` MASP v3 items.
   * Phase 24C: returns the verified LECMA1 signer pubkey per item (aligned with input
   * blocks) so `admitBlock` can enforce the live-authority equality in `applyMaspItems`.
   */
  private async verifyPeerMaspItems(
    blocks: PeerSyncExportedBlock[],
    meta: ChainMeta,
    faucetOperatorPubkey: string | null,
  ): Promise<Array<Array<string | null>>> {
    let v3: ShieldedV3Verifier | null | undefined;
    const genesisBytes = fromHex(meta.genesis_hash);
    const signers: Array<Array<string | null>> = [];
    for (const b of blocks) {
      const blockSigners: Array<string | null> = new Array<string | null>(b.masp_items.length).fill(null);
      let proofWeight = 0;
      for (let i = 0; i < b.masp_items.length; i++) {
        const raw = fromHex(b.masp_items[i]!.bytes_hex);
        if (raw.length > MAX_MASP_ITEM_BYTES) {
          throw new LecError(
            'E-1106',
            `PAYLOAD_TOO_LARGE: peer block ${b.height} MASP item ${i} exceeds ${MAX_MASP_ITEM_BYTES} B`,
          );
        }
        if (v3 === undefined) v3 = await this.syncShieldedV3Verifier();
        if (!v3) {
          throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no MASP v3 gate wasm available in the DO for peer sync');
        }
        if (hasLecma1Magic(raw)) {
          const lm = parseLecma1(raw);
          if (lm.op === LECMA1_OP_CREATE_ASSET) {
            const body = lm.body as ParsedLecma1Create;
            proofWeight += body.hasMint ? 2 : 1;
            if (proofWeight > MAX_MASP_PROOFS_PER_BLOCK) {
              throw new LecError('E-1115', `BLOCK_CPU_BUDGET: peer block ${b.height} MASP proofs > ${MAX_MASP_PROOFS_PER_BLOCK}`);
            }
            const sig = await verifyLecma1Signature(lm, body.creatorOtPk);
            if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: peer block ${b.height} LECMA1 ${sig.reason ?? 'signature invalid'}`);
            blockSigners[i] = toHex(body.creatorOtPk);
            const g = v3.verifyLecs3(parseLecs3(body.feeBundle));
            if (!g.ok) throw shieldedV3GateError(g);
            if (body.hasMint) {
              if (!body.mintBundle) throw new LecError('E-1103', `MASP_V3_WIRE: peer block ${b.height} has_mint=1 requires a mint bundle`);
              const g3 = v3.verifyMintNote(parseMintNoteBundle(body.mintBundle));
              if (!g3.ok) throw shieldedV3GateError(g3);
            }
          } else if (lm.op === LECMA1_OP_MINT) {
            const body = lm.body as ParsedLecma1Mint;
            proofWeight += 1;
            if (proofWeight > MAX_MASP_PROOFS_PER_BLOCK) {
              throw new LecError('E-1115', `BLOCK_CPU_BUDGET: peer block ${b.height} MASP proofs > ${MAX_MASP_PROOFS_PER_BLOCK}`);
            }
            const asset = this.maspAssetRow(toHex(body.assetId));
            if (!asset) throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: peer block ${b.height} MASP MINT asset is not registered`);
            if (asset.mint_authority_pk === null) {
              throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority has been renounced', { httpStatus: 403 });
            }
            const sig = await verifyLecma1Signature(lm, fromHex(asset.mint_authority_pk));
            if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: peer block ${b.height} LECMA1 ${sig.reason ?? 'signature invalid'}`);
            blockSigners[i] = asset.mint_authority_pk.toLowerCase();
            const g3 = v3.verifyMintNote(parseMintNoteBundle(body.mintBundle));
            if (!g3.ok) throw shieldedV3GateError(g3);
          } else if (lm.op === LECMA1_OP_RENOUNCE_MINT || lm.op === LECMA1_OP_TRANSFER_OWNER) {
            const body = lm.body as { assetId: Uint8Array };
            const asset = this.maspAssetRow(toHex(body.assetId));
            if (!asset) throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: peer block ${b.height} LECMA1 asset is not registered`);
            if (asset.mint_authority_pk === null) {
              throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority has been renounced', { httpStatus: 403 });
            }
            const sig = await verifyLecma1Signature(lm, fromHex(asset.mint_authority_pk));
            if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: peer block ${b.height} LECMA1 ${sig.reason ?? 'signature invalid'}`);
            blockSigners[i] = asset.mint_authority_pk.toLowerCase();
          } else {
            throw new LecError('E-1103', `MASP_V3_WIRE: peer block ${b.height} LECMA1 has unknown op ${lm.op}`);
          }
        } else if (hasLecs3Magic(raw)) {
          proofWeight += 1;
          if (proofWeight > MAX_MASP_PROOFS_PER_BLOCK) {
            throw new LecError('E-1115', `BLOCK_CPU_BUDGET: peer block ${b.height} MASP proofs > ${MAX_MASP_PROOFS_PER_BLOCK}`);
          }
          const g = v3.verifyLecs3(parseLecs3(raw));
          if (!g.ok) throw shieldedV3GateError(g);
        } else if (hasLecm3Magic(raw)) {
          proofWeight += 1;
          if (proofWeight > MAX_MASP_PROOFS_PER_BLOCK) {
            throw new LecError('E-1115', `BLOCK_CPU_BUDGET: peer block ${b.height} MASP proofs > ${MAX_MASP_PROOFS_PER_BLOCK}`);
          }
          if (!faucetOperatorPubkey) {
            throw new LecError(
              'E-1103',
              `FAUCET_OPERATOR_KEY_UNCONFIGURED: peer block ${b.height} LECM3 voucher cannot be verified without the pinned faucet operator pubkey`,
            );
          }
          const parsed = parseLecm3(raw);
          const vs = await verifyLecm3VoucherSignature(parsed, {
            genesisHash: genesisBytes,
            operatorPubkeyHex: faucetOperatorPubkey,
          });
          if (!vs.ok) throw new LecError('E-1103', `PROOF_INVALID: peer block ${b.height} LECM3 ${vs.reason ?? 'voucher signature invalid'}`);
          const g = v3.verifyLecm3(parsed, genesisBytes);
          if (!g.ok) throw shieldedV3GateError(g);
        } else {
          throw new LecError('E-1103', `BLOCK_WIRE: peer block ${b.height} MASP item ${i} has an unknown magic`);
        }
      }
      signers.push(blockSigners);
    }
    return signers;
  }

  private localSyncBlockToInput(b: SyncBlockView): SyncBlockInput {
    return {
      header_hex: b.header_hex,
      bundles: b.bundles ?? [],
      ...(b.public_txs && b.public_txs.length > 0 ? { public_txs: b.public_txs } : {}),
      ...(b.shielded_bundles && b.shielded_bundles.length > 0 ? { shielded_bundles: b.shielded_bundles } : {}),
      ...(b.shielded_mints && b.shielded_mints.length > 0
        ? { shielded_mints: b.shielded_mints.map((m) => ({ bytes_hex: m.bytes_hex, sig_verified: true })) }
        : {}),
      body_root: b.body_root,
    };
  }

  private exportedBlockToVerifiedInput(b: PeerSyncExportedBlock): SyncBlockInput {
    return {
      header_hex: b.header_hex,
      bundles: b.bundles,
      ...(b.public_txs.length > 0 ? { public_txs: b.public_txs } : {}),
      ...(b.shielded_bundles.length > 0
        ? { shielded_bundles: b.shielded_bundles.map((s) => ({ bytes_hex: s.bytes_hex, proof_verified: true })) }
        : {}),
      ...(b.shielded_mints.length > 0
        ? { shielded_mints: b.shielded_mints.map((m) => ({ bytes_hex: m.bytes_hex, sig_verified: true })) }
        : {}),
      ...(b.masp_items.length > 0 ? { masp_items: b.masp_items } : {}),
      body_root: b.body_root,
    };
  }

  /**
   * Pull up to `blocksPerTick` new blocks from the selected peer and apply them through
   * the real admission path (`syncBranch` for legacy branches, `admitBlock` per block for
   * `LECBLK5` MASP v3 blocks). Returns the number of newly applied blocks.
   */
  private async pullPeerBranch(
    best: { url: string; height: number; finalized_height: number },
    nowSec: number,
    blocksPerTick: number,
  ): Promise<{ applied: number }> {
    const meta = this.readMeta();
    const tipHeight = meta.tip_height;
    const target = Math.min(best.height, tipHeight + blocksPerTick);
    if (target <= tipHeight) return { applied: 0 };

    const localHashes = new Map<number, string>();
    for (const r of queryAll<{ height: number; hash: unknown }>(
      this.sql,
      `SELECT height, hash FROM blocks WHERE height <= ?1`,
      tipHeight,
    )) {
      localHashes.set(Number(r.height), toHex(toBytes(r.hash)));
    }

    type Entry = { height: number; trustedLocal: boolean; view?: SyncBlockView; exported?: PeerSyncExportedBlock; actualHash: string };
    let entries: Entry[];
    let forkMode = false;
    if (tipHeight === 0) {
      const fetched = await this.fetchPeerBlocks(best.url, 1, target, meta);
      entries = fetched.map((b) => ({ height: b.height, trustedLocal: false, exported: b, actualHash: this.exportedBlockHash(b, meta) }));
    } else {
      const probeRange = await this.fetchPeerBlocks(best.url, tipHeight, target, meta);
      const atTip = probeRange[0]!;
      const actualTipHash = this.exportedBlockHash(atTip, meta);
      if (actualTipHash === meta.tip_hash.toLowerCase()) {
        const localPrefix = this.getSyncBlocks(1, tipHeight);
        entries = localPrefix.map((v) => ({
          height: v.height,
          trustedLocal: true,
          view: v,
          actualHash: localHashes.get(v.height) ?? v.hash.toLowerCase(),
        }));
        for (const b of probeRange.slice(1)) {
          entries.push({ height: b.height, trustedLocal: false, exported: b, actualHash: this.exportedBlockHash(b, meta) });
        }
      } else {
        if (target > PEER_SYNC_MAX_FULL_BRANCH_BLOCKS) {
          throw new LecError(
            'E-1102',
            `PEER_SYNC_FORK_TOO_DEEP: peer ${best.url} diverges at height ${tipHeight}; full-branch resync depth ${target} > ${PEER_SYNC_MAX_FULL_BRANCH_BLOCKS}`,
          );
        }
        forkMode = true;
        const fetched = await this.fetchPeerBlocks(best.url, 1, target, meta);
        const localPrefixViews = new Map<number, SyncBlockView>();
        for (const v of this.getSyncBlocks(1, tipHeight)) localPrefixViews.set(v.height, v);
        entries = fetched.map((b) => {
          const actual = this.exportedBlockHash(b, meta);
          const trusted = b.height <= tipHeight && localHashes.get(b.height) === actual;
          return trusted
            ? ({ height: b.height, trustedLocal: true, view: localPrefixViews.get(b.height), actualHash: actual } as Entry)
            : ({ height: b.height, trustedLocal: false, exported: b, actualHash: actual } as Entry);
        });
      }
    }

    const faucetOperatorPubkey = await resolveFaucetOperatorPubkey(this.env);

    // ---- apply a per-tick verify-weight budget (CPU ceiling) by truncating the tail ----
    let weight = 0;
    let cut = entries.length;
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i]!;
      if (e.trustedLocal) continue;
      const w = this.computePeerBlockVerifyWeight(e.exported!);
      if (weight + w > SYNC_MAX_VERIFY_WEIGHT) {
        if (e.height <= tipHeight || i === 0) {
          throw new LecError(
            'E-1112',
            `PEER_SYNC_WEIGHT_BUDGET: peer block ${e.height} verify weight ${weight + w} > ${SYNC_MAX_VERIFY_WEIGHT} per tick`,
          );
        }
        cut = i;
        break;
      }
      weight += w;
    }
    const appliedEntries = entries.slice(0, cut);
    const untrusted = appliedEntries.filter((e) => !e.trustedLocal && e.exported).map((e) => e.exported!);
    if (untrusted.length === 0) return { applied: 0 };

    const localHasMasp =
      queryOne<{ one: number }>(this.sql, `SELECT 1 AS one FROM masp_txs WHERE height <= ?1 LIMIT 1`, tipHeight) !== null;
    const anyMaspNew = untrusted.some((b) => b.masp_items.length > 0);
    if (forkMode) {
      if (localHasMasp || anyMaspNew) {
        throw new LecError(
          'E-1102',
          'PEER_SYNC_MASP_REORG_UNSUPPORTED: peer branch forks below local tip across MASP v3 (LECBLK5) blocks — refusing fail-closed',
        );
      }
      // legacy fork: syncBranch handles the reorg (with the finalized override rule)
    } else if (localHasMasp || anyMaspNew) {
      // MASP v3 era: no branch dry-run exists for LECBLK5; admit block-by-block via admitBlock
      return { applied: await this.admitPeerMaspExtension(untrusted, meta, nowSec, faucetOperatorPubkey) };
    }

    await this.verifyPeerBlockSections(untrusted, meta, faucetOperatorPubkey, { verifyLegacyBundles: false });

    const branchInputs: SyncBlockInput[] = appliedEntries.map((e) => {
      if (e.trustedLocal) return this.localSyncBlockToInput(e.view!);
      if (e.exported!.masp_items.length > 0) {
        throw new LecError('E-1102', 'PEER_SYNC_INTERNAL: MASP block reached the legacy syncBranch path');
      }
      return this.exportedBlockToVerifiedInput(e.exported!);
    });
    const res = this.syncBranch(branchInputs, nowSec, {
      publicSigsVerified: true,
      faucetOperatorPubkey,
      ...(forkMode ? { allowFinalizedOverride: { peerFinalizedHeight: best.finalized_height } } : {}),
    });
    return { applied: res.appliedBlocks };
  }

  /** MASP v3 (`LECBLK5`) extension: verify + admit each next block through `admitBlock`. */
  private async admitPeerMaspExtension(
    newBlocks: PeerSyncExportedBlock[],
    meta: ChainMeta,
    nowSec: number,
    faucetOperatorPubkey: string | null,
  ): Promise<number> {
    // Bound the v3 Groth16 work per tick: keep a prefix with total MASP proof weight ≤ 4.
    const MASP_PROOF_WEIGHT_PER_TICK = 4;
    const kept: PeerSyncExportedBlock[] = [];
    let proofWeight = 0;
    for (const b of newBlocks) {
      let w = 0;
      for (const it of b.masp_items) {
        const raw = fromHex(it.bytes_hex);
        if (hasLecma1Magic(raw)) {
          const lm = parseLecma1(raw);
          if (lm.op === LECMA1_OP_CREATE_ASSET) w += (lm.body as ParsedLecma1Create).hasMint ? 2 : 1;
          else if (lm.op === LECMA1_OP_MINT) w += 1;
        } else if (hasLecs3Magic(raw) || hasLecm3Magic(raw)) {
          w += 1;
        }
      }
      if (kept.length > 0 && proofWeight + w > MASP_PROOF_WEIGHT_PER_TICK) break;
      if (w > MASP_PROOF_WEIGHT_PER_TICK) {
        throw new LecError('E-1115', `BLOCK_CPU_BUDGET: peer block ${b.height} MASP proof weight ${w} > ${MASP_PROOF_WEIGHT_PER_TICK}`);
      }
      proofWeight += w;
      kept.push(b);
    }
    if (kept.length === 0) return 0;
    // Sequential parent check happens inside admitBlock; refuse a non-contiguous chunk up front.
    if (kept[0]!.height !== meta.tip_height + 1) {
      throw new LecError('E-1105', `BAD_PARENT: peer MASP extension starts at ${kept[0]!.height} != tip+1 (${meta.tip_height + 1})`);
    }
    await this.verifyPeerBlockSections(kept, meta, faucetOperatorPubkey, { verifyLegacyBundles: true });
    const maspSigners = await this.verifyPeerMaspItems(kept, meta, faucetOperatorPubkey);
    let applied = 0;
    const domain = { genesisHash: meta.genesis_hash, chainId: meta.chain_id };
    for (let keptIdx = 0; keptIdx < kept.length; keptIdx++) {
      const b = kept[keptIdx]!;
      const signersForBlock = maspSigners[keptIdx] ?? [];
      const headerBytes = fromHex(b.header_hex);
      const h = decodeLightPowHeader(headerBytes);
      const pow = verifyLightPow(h, headerBytes, domain);
      const bundles = b.bundles.map((x) => fromHex(x.bytes_hex));
      const input: BlockCandidateInput = {
        height: b.height,
        hash: pow.powHashHex,
        prevHash: toHex(h.prevHash),
        timestamp: Number(h.timestamp),
        target: (h.target << 192n).toString(),
        nonce: h.nonce.toString(),
        header: headerBytes,
        bundles: bundles.map((bytes) => ({ bytes, proofVerified: true })),
        publicTxs: b.public_txs.map((x) => ({ bytes: fromHex(x.bytes_hex), sigVerified: true })),
        shieldedBundles: b.shielded_bundles.map((x) => ({ bytes: fromHex(x.bytes_hex), proofVerified: true })),
        shieldedMints: b.shielded_mints.map((x) => ({ bytes: fromHex(x.bytes_hex), sigVerified: true })),
        maspItems: b.masp_items.map((x, itemIdx) => ({
          bytes: fromHex(x.bytes_hex),
          proofVerified: true,
          sigVerified: true,
          signerPkHex: signersForBlock[itemIdx] ?? null,
        })),
        bodyRoot: b.body_root,
        faucetOperatorPubkey,
        qc: null,
        transition: null,
      };
      this.admitBlock(input, nowSec);
      applied += 1;
    }
    return applied;
  }

  /** Finalize our freshly synced tip with this node's own validator keys (same QC as the cron). */
  private async finalizeSyncedTip(nowSec: number): Promise<number | null> {
    const meta = this.readMeta();
    if (meta.tip_height === 0 || meta.tip_height <= meta.finalized_height) return meta.finalized_height;
    let seeds: Uint8Array[] | null;
    try {
      seeds = deriveValidatorSeeds(this.env);
    } catch {
      return null;
    }
    if (!seeds) return null;
    try {
      const qc = await buildFinalityQc({
        chainId: meta.chain_id,
        networkId: meta.network_id,
        genesisHash: meta.genesis_hash,
        validatorSetRoot: meta.validator_set_root,
        height: meta.tip_height,
        hash: meta.tip_hash,
        seeds,
      });
      const pubkeys = await resolveValidatorPubkeys(this.env);
      const verified = await verifyFinalityQc(qc as unknown as QuorumCertificate & FinalityQcLike, {
        chainId: meta.chain_id,
        networkId: meta.network_id,
        genesisHash: meta.genesis_hash,
        validatorSetRoot: meta.validator_set_root,
        validatorPubkeys: pubkeys,
      });
      if (!verified.ok) return null;
      const res = this.finalizeEpoch(
        qc.epoch,
        qc as unknown as QuorumCertificate,
        { height: meta.tip_height, hash: meta.tip_hash },
        nowSec,
      );
      return res.finalized_height;
    } catch {
      return null;
    }
  }

  /**
   * Phase 22A — one smart alarm tick of automatic node-to-node sync. Runs only when a
   * peer source is configured and the smart schedule (`next_attempt_at`, 300 s interval
   * with exponential backoff up to 900 s on error) is due. Applies at most
   * `PEER_SYNC_BLOCKS_PER_TICK` (≤ 5) new blocks per tick. Never throws.
   */
  async runPeerSync(nowSec: number): Promise<void> {
    try {
      await this.runPeerSyncInner(nowSec);
    } catch (err) {
      // The outer guard keeps the 60 s alarm loop alive no matter what.
      console.log(
        JSON.stringify({ event: 'peer_sync_unexpected', reason: err instanceof Error ? err.message : String(err) }),
      );
    }
  }

  private async runPeerSyncInner(nowSec: number): Promise<void> {
    const meta = this.readMeta();
    const local = this.localSyncIdentity(meta);
    const fetchImpl = this.peerSyncFetchImpl();
    const envUrls = parsePeerSyncUrls(this.env.BOOTSTRAP_PEERS, this.env.PEER_SYNC_URLS);
    const registry = isRegistryUrlUsable(this.env.PEERS_REGISTRY_URL);
    const storedRows = queryAll<{ card: string; valid_until: number }>(
      this.sql,
      `SELECT card, valid_until FROM peer_cards WHERE valid_until >= ?1 ORDER BY updated_at DESC LIMIT ?2`,
      nowSec,
      PEER_SYNC_MAX_CANDIDATES,
    );
    const selfOrigin = normalizeOrigin(this.env.NODE_PUBLIC_URL);
    const candidates: string[] = [];
    const rejected: Array<{ url: string; reason: string }> = [...envUrls.rejected];
    const addCandidate = (url: string): void => {
      if (selfOrigin && url === selfOrigin) return;
      if (!candidates.includes(url) && candidates.length < PEER_SYNC_MAX_CANDIDATES) candidates.push(url);
    };
    for (const u of envUrls.urls) addCandidate(u);

    let registryError: string | null = null;
    if (registry.ok && registry.url) {
      const r = await fetchJsonBounded(fetchImpl, registry.url, {
        timeoutMs: PEER_SYNC_REGISTRY_TIMEOUT_MS,
        maxBytes: PEER_SYNC_REGISTRY_MAX_BYTES,
      });
      if (!r.ok) {
        registryError = `registry ${registry.url}: ${r.error ?? 'fetch failed'}`;
      } else {
        const rawCards = extractRegistryCards(r.body).slice(0, PEER_SYNC_MAX_CANDIDATES * 2);
        for (const rawCard of rawCards) {
          const res = await resolveSyncPeerCard(rawCard, { nowSec, local });
          if (res.ok) addCandidate(res.card.url);
          else rejected.push({ url: 'registry-card', reason: res.reason });
        }
      }
    } else if (registry.reason) {
      registryError = `registry url rejected: ${registry.reason}`;
    }
    for (const row of storedRows) {
      let raw: unknown;
      try {
        raw = JSON.parse(row.card);
      } catch {
        rejected.push({ url: 'stored-card', reason: 'invalid JSON' });
        continue;
      }
      const res = await resolveSyncPeerCard(raw, { nowSec, local });
      if (res.ok) addCandidate(res.card.url);
      else rejected.push({ url: 'stored-card', reason: res.reason });
    }

    const configured =
      candidates.length > 0 ||
      envUrls.rejected.length > 0 ||
      (this.env.PEERS_REGISTRY_URL ?? '').trim() !== '' ||
      storedRows.length > 0;
    if (!configured) return; // no peer source configured: zero fetches, zero writes

    const interval = parsePeerSyncIntervalEnv(this.env.PEER_SYNC_INTERVAL_SECONDS);
    const blocksPerTick = parsePeerSyncBlocksPerTickEnv(this.env.PEER_SYNC_BLOCKS_PER_TICK);
    const row = this.readPeerSyncRow();
    if (nowSec < row.next_attempt_at) return; // smart schedule: not due yet

    const attemptBase: PeerSyncRow = {
      ...row,
      state: 'syncing',
      last_attempt_at: nowSec,
      next_attempt_at: nowSec + interval,
    };
    this.writePeerSyncRow(attemptBase);

    const backoffFor = (failures: number): number =>
      Math.min(PEER_SYNC_MAX_BACKOFF_S, interval * Math.pow(2, Math.min(6, Math.max(0, failures - 1))));

    if (candidates.length === 0) {
      const failures = row.consecutive_failures + 1;
      const msg = (registryError ?? 'no usable peer candidates (all rejected by the https/SSRF guard)').slice(0, 400);
      this.writePeerSyncRow({
        ...attemptBase,
        state: 'error',
        last_error: msg,
        last_error_at: nowSec,
        consecutive_failures: failures,
        next_attempt_at: nowSec + backoffFor(failures),
        peer_count: 0,
        peers: [],
      });
      return;
    }

    const probes = await Promise.all(
      candidates.map(async (url) => {
        const r = await fetchJsonBounded(fetchImpl, `${url}/v1/status`, {
          timeoutMs: PEER_SYNC_PROBE_TIMEOUT_MS,
          maxBytes: PEER_SYNC_STATUS_MAX_BYTES,
        });
        if (!r.ok) {
          const view: PeerSyncPeerView = { url, ok: false, height: null, finalized_height: null, error: r.error ?? `HTTP ${r.status}` };
          return { ok: false as const, view };
        }
        const parsed = parsePeerSyncStatus(r.body, local);
        if (!parsed.ok) {
          const view: PeerSyncPeerView = { url, ok: false, height: null, finalized_height: null, error: parsed.reason };
          return { ok: false as const, view };
        }
        const view: PeerSyncPeerView = {
          url,
          ok: true,
          height: parsed.info.height,
          finalized_height: parsed.info.finalized_height,
          error: null,
        };
        return { ok: true as const, view, height: parsed.info.height, finalized_height: parsed.info.finalized_height };
      }),
    );
    const peerViews: PeerSyncPeerView[] = probes.map((p) => p.view);
    const healthy: Array<{ url: string; height: number; finalized_height: number }> = [];
    for (const p of probes) {
      if (p.ok) healthy.push({ url: p.view.url, height: p.height, finalized_height: p.finalized_height });
    }

    if (healthy.length === 0) {
      const failures = row.consecutive_failures + 1;
      const detail = probes
        .map((p) => `${p.view.url} ${p.ok ? '' : (p.view.error ?? 'unhealthy')}`)
        .join('; ')
        .slice(0, 340);
      this.writePeerSyncRow({
        ...attemptBase,
        state: 'error',
        last_error: `no healthy peer among ${probes.length}: ${detail}`,
        last_error_at: nowSec,
        consecutive_failures: failures,
        next_attempt_at: nowSec + backoffFor(failures),
        peer_count: 0,
        peers: peerViews,
      });
      return;
    }
    const best = chooseBestSyncPeer(healthy)!;
    const baseState = { peer_count: healthy.length, peers: peerViews, last_attempt_peer: best.url };

    if (best.height <= meta.tip_height) {
      this.writePeerSyncRow({
        ...attemptBase,
        ...baseState,
        state: 'synced',
        last_error: null,
        consecutive_failures: 0,
        next_attempt_at: nowSec + interval,
      });
      return;
    }

    let applied = 0;
    try {
      const res = await this.pullPeerBranch(best, nowSec, blocksPerTick);
      applied = res.applied;
    } catch (err) {
      const failures = row.consecutive_failures + 1;
      const msg = err instanceof Error ? err.message : String(err);
      this.writePeerSyncRow({
        ...attemptBase,
        ...baseState,
        state: 'error',
        last_error: msg.slice(0, 400),
        last_error_at: nowSec,
        consecutive_failures: failures,
        next_attempt_at: nowSec + backoffFor(failures),
      });
      return;
    }

    // Finalize the freshly synced tip with our own validator keys (never the peer's QC).
    await this.finalizeSyncedTip(nowSec);
    const after = this.readMeta();
    const behind = after.tip_height < best.height;
    this.writePeerSyncRow({
      ...attemptBase,
      ...baseState,
      state: behind ? 'behind' : 'synced',
      last_sync_at: nowSec,
      last_sync_peer: best.url,
      last_sync_height: after.tip_height,
      last_sync_peer_height: best.height,
      last_error: null,
      last_error_at: null,
      consecutive_failures: 0,
      next_attempt_at: nowSec + interval,
    });
    void applied;
  }

  // ─────────── Safe alarm handler ───────────

  /**
   * Phase 25 — self-healing alarm loop. A Durable Object whose 60 s alarm was never
   * armed (e.g. a DO created/upgraded before the alarm loop + Peer Sync existed, or an
   * eviction that lost the platform alarm) would never run `alarm()` → `runPeerSync()`
   * again (`last_attempt_at` stays null forever). On the first live request per isolate
   * — then at most once every `ENSURE_ALARM_THROTTLE_SECONDS` — check `getAlarm()` and
   * arm the next tick `(nowSec + 60) * 1000` when it is unset.
   *
   * Side-effect-safe: never throws into a read endpoint, makes no storage call when the
   * daily quota is `paused` (a paused alarm re-arms for 00:00 UTC via `handleAlarm`, and
   * this probe resumes on the first request after the ledger's new UTC day), never arms
   * when an alarm already exists, and tolerates storage shims without
   * `getAlarm`/`setAlarm`.
   */
  private async ensureAlarm(nowSec: number): Promise<boolean> {
    if (
      typeof this.ctx.storage.getAlarm !== 'function' ||
      typeof this.ctx.storage.setAlarm !== 'function'
    ) {
      return false;
    }
    if (
      this.alarmCheckedAtSec !== null &&
      Math.abs(nowSec - this.alarmCheckedAtSec) < ENSURE_ALARM_THROTTLE_SECONDS
    ) {
      return false;
    }
    // Mark the attempt before touching storage so a failing storage backend is not
    // hammered by every subsequent read request either.
    this.alarmCheckedAtSec = nowSec;
    try {
      const ledger = this.leases.ledger(nowSec);
      if (ledger.state === 'paused') return false;
      const existing = await this.ctx.storage.getAlarm();
      if (existing != null) return false;
      await this.ctx.storage.setAlarm((nowSec + 60) * 1000);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * P1-1 — re-arm the alarm for 00:00 UTC (+5 s grace) after a paused-ledger or
   * ring-fence-exhausted tick, so the DO wakes up on its own when the daily quota resets
   * (there is no cron path that re-arms it). Best-effort: never throws.
   */
  private async armAlarmAtMidnight(nowSec: number): Promise<void> {
    try {
      if (typeof this.ctx.storage.setAlarm !== 'function') return;
      await this.ctx.storage.setAlarm((nextUtcMidnight(nowSec) + 5) * 1000);
    } catch {
      /* best-effort: ensureAlarm() re-arms on the next inbound RPC */
    }
  }

  /**
   * P1-1 observability — current alarm arm state for `GET /v1/sync/status`.
   * `alarm_armed: false` with `sources.configured: true` means the 60 s alarm loop is dead.
   * Returns nulls (unknown) when the storage shim has no `getAlarm()` or it throws.
   */
  async getAlarmStatus(): Promise<{ alarm_armed: boolean | null; next_alarm_at: number | null }> {
    try {
      if (typeof this.ctx.storage.getAlarm !== 'function') return { alarm_armed: null, next_alarm_at: null };
      const ms = await this.ctx.storage.getAlarm();
      if (ms === null || ms === undefined) return { alarm_armed: false, next_alarm_at: null };
      const n = Number(ms);
      if (!Number.isFinite(n)) return { alarm_armed: null, next_alarm_at: null };
      return { alarm_armed: true, next_alarm_at: Math.floor(n / 1000) };
    } catch {
      return { alarm_armed: null, next_alarm_at: null };
    }
  }

  async alarm(): Promise<void> {
    const now = this.nowSec();
    try {
      await this.handleAlarm(now);
    } catch (err) {
      // Phase 24F (F-24E-08) — a thrown tick must never kill the 60 s alarm loop.
      // `handleAlarm` arms the next tick before any heavy work; this only repairs the
      // loop when it threw before that point (a paused ledger re-arms for 00:00 UTC + 5 s
      // like `handleAlarm` does — P1-1). The safety net itself never throws.
      console.log(
        JSON.stringify({ event: 'alarm_unexpected', reason: err instanceof Error ? err.message : String(err) }),
      );
      try {
        const ledger = this.leases.ledger(now);
        const existing = await this.ctx.storage.getAlarm();
        if (existing === null) {
          if (ledger.state === 'paused') await this.armAlarmAtMidnight(now);
          else await this.ctx.storage.setAlarm((now + 60) * 1000);
        }
      } catch {
        /* the alarm safety net never throws */
      }
    }
  }

  /**
   * One alarm tick per 60 s. Ring-fenced write budget = 8 per block
   * (`11,520/day`). Behavior:
   *  - `paused` quota ⇒ stop the 60 s loop but re-arm the alarm at `nextUtcMidnight + 5s`
   *    (the daily ledger resets at 00:00 UTC, so the DO wakes up on its own then);
   *  - halted sync (`ARCHIVE_CONFLICT`) ⇒ never call the archive adapter,
   *    never prune, but keep the block alarm scheduled;
   *  - otherwise record 8 ring-fenced writes, opportunistically sync one
   *    unsynced outbox row through the adapter (fail-closed on conflict) and
   *    re-arm the single alarm for `now + 60`.
   */
  async handleAlarm(nowSec: number): Promise<{ ran: boolean; archived: number; reason: string }> {
    const ledger = this.leases.ledger(nowSec);
    if (ledger.state === 'paused') {
      await this.armAlarmAtMidnight(nowSec);
      return { ran: false, archived: 0, reason: 'QUOTA_PAUSED' };
    }
    const rec = this.leases.recordAlarmWrite(ALARM_WRITES_PER_BLOCK, nowSec);
    if (!rec.ok) {
      // P1-1: ring-fence budget for today is spent ⇒ the ledger resets at 00:00 UTC; arm one
      // wake-up then instead of letting the loop die for good (there is no cron re-arm).
      await this.armAlarmAtMidnight(nowSec);
      return { ran: false, archived: 0, reason: 'RING_FENCE_EXHAUSTED' };
    }
    // Phase 24F (F-24E-08) — re-arm the next 60 s tick BEFORE any heavy work
    // (`runPeerSync` can pull up to 5 blocks / a reorg). Previously `setAlarm` sat at
    // the very end, so a throw or an invocation kill (CPU/timeout) mid-tick left the DO
    // with no alarm at all and the loop silently dead. The paused / ring-fence-exhausted
    // exits above arm the alarm for `nextUtcMidnight + 5s` themselves (P1-1).
    await this.ctx.storage.setAlarm((nowSec + 60) * 1000);
    let archived = 0;
    const sync = this.syncState();
    if (sync.halted === 0 && this.adapter) {
      const row = queryOne<{ seq: number; kind: string; ref_id: string; payload: unknown; sha256: unknown; byte_len: number }>(
        this.sql,
        `SELECT seq, kind, ref_id, payload, sha256, byte_len FROM archive_outbox WHERE synced = 0 ORDER BY seq ASC LIMIT 1`,
      );
      if (row) {
        // Acquire single-writer sync lease.
        this.sql.exec(
          `UPDATE sync_state SET syncing = 1, lease_until = ?1 WHERE id = 1 AND syncing = 0 AND halted = 0`,
          nowSec + SYNC_LEASE_SECONDS,
        );
        try {
          const payload = toBytes(row.payload);
          if (row.kind === 'note_bundle') {
            const epoch = Math.floor(Number(row.ref_id) / EPOCH_BLOCKS);
            const lo = Number(row.ref_id);
            const meta = this.readMeta();
            const res = await this.adapter.putEpochBundle({
              epoch,
              height_from: lo,
              height_to: lo + EPOCH_BLOCKS - 1,
              payload,
              block_hash: meta.tip_hash,
              pvk_sha256: meta.pvk_sha256,
            });
            const rb = queryOne<{ sha256: unknown; byte_len: number }>(
              this.sql,
              `SELECT sha256, length(data) AS byte_len FROM note_bundles WHERE lo_height = ?1`,
              lo,
            );
            this.applyArchiveReadBack(
              row.kind,
              row.ref_id,
              {
                sha256: rb ? toHex(toBytes(rb.sha256)) : res.sha256,
                byte_len: rb ? Number(rb.byte_len) : res.byte_len,
              },
              res.inserted,
            );
            archived = 1;
          } else if (row.kind === 'epoch') {
            const epoch = Number(row.ref_id);
            const res = await this.adapter.putEpochBundle({
              epoch,
              height_from: epoch * EPOCH_BLOCKS,
              height_to: epoch * EPOCH_BLOCKS + EPOCH_BLOCKS - 1,
              payload,
              block_hash: this.readMeta().tip_hash,
              pvk_sha256: this.readMeta().pvk_sha256,
            });
            this.applyArchiveReadBack(row.kind, row.ref_id, { sha256: res.sha256, byte_len: res.byte_len }, res.inserted);
            archived = 1;
          }
        } catch (err) {
          if (err instanceof ArchiveConflictError) {
            // The adapter read-back itself halts (applyArchiveReadBack); but when
            // adapter.putEpochBundle throws the conflict directly (no read-back applied yet),
            // halt here so the halt persists and nothing is pruned (Phase 4 fix, E2E-MN-04 / ZK-06).
            if (this.syncState().halted === 0) {
              this.haltSync(`ARCHIVE_CONFLICT ${row.kind}:${row.ref_id}: ${err.message}`);
              this.dataWrites += 1;
            }
            archived = 0;
          } else {
            // Transient storage failure: release the sync lease, try next tick.
            this.sql.exec(`UPDATE sync_state SET syncing = 0, lease_until = NULL WHERE id = 1`);
          }
        }
      }
    }
    // Phase 22A — automatic node-to-node peer sync (smart 300 s schedule + backoff,
    // ≤ 5 new blocks per tick). Disabled (zero fetches, zero writes) unless a peer source
    // (`BOOTSTRAP_PEERS` / `PEER_SYNC_URLS` / `PEERS_REGISTRY_URL` / stored peer cards)
    // is configured. Never throws into the alarm loop.
    await this.runPeerSync(nowSec);
    return { ran: true, archived, reason: sync.halted === 1 ? 'SYNC_HALTED' : 'OK' };
  }

  // ─────────── Internal RPC (Worker ↔ DO) ───────────

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      // Phase 25 — self-healing alarm loop: cheap, throttled, never throws.
      await this.ensureAlarm(this.nowSec());
      if (request.method === 'POST' && path === '/internal/quota/grant') {
        const body = (await request.json()) as { resource: QuotaResource; quantum: number; nowSec?: number };
        const now = body.nowSec ?? this.nowSec();
        const res = this.leases.grant(body.resource, body.quantum, now);
        return jsonResponse({
          granted: res.granted,
          reason: res.reason ?? null,
          quantum: res.granted ? res.quantum : 0,
          ledger: res.ledger,
          expires_at: res.granted ? now + 300 : null,
        });
      }
      if (request.method === 'GET' && path === '/internal/ledger') {
        const now = Number(url.searchParams.get('now') ?? this.nowSec());
        return jsonResponse({ ledger: this.getLedger(now) });
      }
      if (request.method === 'GET' && path === '/internal/tip') {
        return jsonResponse({ tip: this.getTip() });
      }
      if (request.method === 'GET' && path === '/internal/status') {
        const now = url.searchParams.get('now');
        return jsonResponse(this.getStatus(now ? Number(now) : undefined));
      }
      if (request.method === 'GET' && path === '/internal/peer-sync/status') {
        const now = url.searchParams.get('now');
        const meta = this.readMeta();
        return jsonResponse({
          ok: true,
          chain_id: meta.chain_id,
          network_id: meta.network_id,
          genesis_hash: meta.genesis_hash,
          ...this.getPeerSyncView(now ? Number(now) : undefined),
          // P1-1 — make a dead alarm loop visible (alarm_armed=false, next_alarm_at=null).
          ...(await this.getAlarmStatus()),
        });
      }
      if (request.method === 'GET' && path === '/internal/shielded/params') {
        return jsonResponse({
          ...shieldedParamsStatic(),
          // Phase 9B Wave 2B — v2 metadata (`circuit_version_v2: 2`, `vk2_v2_sha256`,
          // `vk8_v2_sha256`, `unshield_v2_enabled: true`); every v1 field stays untouched.
          ...shieldedV2ParamsStatic(),
          ...this.getShieldedStateView(),
          shielded_faucet_enabled: isFaucetEnabled({
            TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
            CHAIN_ID: this.env.CHAIN_ID,
            NETWORK_ID: this.env.NETWORK_ID,
          }),
          shielded_mint_domain: SHIELDED_MINT_DOMAIN,
          shielded_mint_record_bytes: SHIELDED_MINT_RECORD_BYTES,
          shielded_max_mints_per_block: SHIELDED_MAX_MINTS_PER_BLOCK,
          shielded_faucet_drip_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
          shielded_mint_label: SHIELDED_MINT_LABEL,
        });
      }
      // Phase 14C — `GET /v1/shielded/v3/params`: pinned MASP v3 params + cutover state.
      if (request.method === 'GET' && path === '/internal/shielded/v3/params') {
        const m = this.readMeta();
        const h = m.shielded_only_height ?? 0;
        return jsonResponse({
          ...shieldedV3ParamsStatic(),
          ok: true,
          tip_height: m.tip_height,
          finalized_height: m.finalized_height,
          shielded_only_height: h,
          shielded_only_active: h > 0 && m.tip_height >= h,
          masp_v3_active: this.isMaspV3ActiveAt(m.tip_height + 1),
          masp_asset_count: this.maspAssetCount(),
          masp_asset_cap: MAX_MASP_ASSETS,
        });
      }
      // Phase 14C — cheap cutover snapshot for the edge `410 E-1116` gate.
      if (request.method === 'GET' && path === '/internal/cutover') {
        return jsonResponse(this.getCutoverView());
      }
      if (request.method === 'GET' && path === '/internal/shielded/leaves') {
        const fromRaw = Number(url.searchParams.get('from') ?? '0');
        const limitRaw = Number(url.searchParams.get('limit') ?? String(SHIELDED_LEAVES_DEFAULT_LIMIT));
        return jsonResponse(this.getNctLeavesPage(fromRaw, limitRaw));
      }
      // Phase 16C (C-1) — atomic faucet voucher issuance (HMAC IP bucket + global UTC
      // daily cap + genesis/tip snapshot in ONE Durable Object RPC).
      if (request.method === 'POST' && path === '/internal/faucet-voucher-issue') {
        const body = (await request.json()) as {
          voucher_id?: unknown;
          ip?: unknown;
          nowSec?: unknown;
          ip_per_day?: unknown;
          global_per_day?: unknown;
        };
        return jsonResponse(
          this.issueFaucetVoucher({
            voucherId: String(body.voucher_id ?? ''),
            ip: String(body.ip ?? ''),
            nowSec: typeof body.nowSec === 'number' && Number.isFinite(body.nowSec) ? body.nowSec : undefined,
            ipPerDay: Number(body.ip_per_day),
            globalPerDay: Number(body.global_per_day),
          }),
          200,
        );
      }
      if (request.method === 'POST' && path === '/internal/faucet/shielded') {
        if (
          !isFaucetEnabled({
            TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
            CHAIN_ID: this.env.CHAIN_ID,
            NETWORK_ID: this.env.NETWORK_ID,
          })
        ) {
          throw new LecError('E-0404', 'FAUCET_DISABLED: the testnet faucet is not enabled on this node');
        }
        const body = (await request.json()) as { cm_hex?: unknown; faucet_pk_hex?: unknown; nowSec?: number };
        return jsonResponse(
          this.reserveShieldedMint({
            cmHex: String(body.cm_hex ?? ''),
            faucetPkHex: String(body.faucet_pk_hex ?? ''),
            nowSec: body.nowSec,
          }),
          200,
        );
      }
      if (request.method === 'POST' && path === '/internal/faucet/shielded/commit') {
        if (
          !isFaucetEnabled({
            TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
            CHAIN_ID: this.env.CHAIN_ID,
            NETWORK_ID: this.env.NETWORK_ID,
          })
        ) {
          throw new LecError('E-0404', 'FAUCET_DISABLED: the testnet faucet is not enabled on this node');
        }
        const body = (await request.json()) as { nonce?: unknown; record_hex?: unknown };
        return jsonResponse(
          this.commitShieldedMint({
            nonce: String(body.nonce ?? ''),
            recordHex: String(body.record_hex ?? ''),
          }),
          200,
        );
      }
      if (request.method === 'GET' && path === '/internal/shielded/status') {
        return jsonResponse(this.getShieldedStatusView());
      }
      if (request.method === 'POST' && path === '/internal/shielded/anchor-check') {
        const body = (await request.json()) as { anchors?: unknown };
        const anchors = Array.isArray(body.anchors) ? body.anchors.map((a) => String(a)) : [];
        return jsonResponse(this.checkShieldedAnchors(anchors));
      }
      if (request.method === 'POST' && path === '/internal/submit-shielded') {
        const body = (await request.json()) as {
          bytes_hex?: string;
          verified?: boolean;
          nowSec?: number;
        };
        if (typeof body.bytes_hex !== 'string') {
          throw new LecError('E-1103', 'bytes_hex required');
        }
        const res = this.submitShieldedBundle(fromHex(body.bytes_hex), {
          verified: body.verified === true,
          nowSec: body.nowSec,
        });
        return jsonResponse(res, 202);
      }
      // Phase 9B Wave 2B — cheap `LECS2` pre-check RPC (anchors, nullifiers, deadline,
      // exit solvency, pending cm) BEFORE any Groth16 verification; returns `tip_height`
      // so the edge can re-check the deadline before calling the v2 gate.
      if (request.method === 'POST' && path === '/internal/shield-v2-precheck') {
        const body = (await request.json()) as { bytes_hex?: string };
        if (typeof body.bytes_hex !== 'string') {
          throw new LecError('E-1103', 'bytes_hex required');
        }
        const res = this.precheckShieldedV2Bundle(fromHex(body.bytes_hex));
        return jsonResponse(res, 200);
      }
      // Phase 14C — cheap MASP v3 pre-check (anchors, nullifiers, commitments, deadline,
      // asset registry, cap, voucher nonce) BEFORE any gate-v3 work.
      if (request.method === 'POST' && path === '/internal/masp/precheck') {
        const body = (await request.json()) as { bytes_hex?: string };
        if (typeof body.bytes_hex !== 'string') {
          throw new LecError('E-1103', 'bytes_hex required');
        }
        const res = this.precheckMaspItem(fromHex(body.bytes_hex));
        return jsonResponse(res, 200);
      }
      if (request.method === 'POST' && path === '/internal/submit-masp') {
        const body = (await request.json()) as {
          bytes_hex?: string;
          verified?: boolean;
          sig_verified?: boolean;
          nowSec?: number;
        };
        if (typeof body.bytes_hex !== 'string') {
          throw new LecError('E-1103', 'bytes_hex required');
        }
        const res = this.submitMaspItem(fromHex(body.bytes_hex), {
          verified: body.verified === true,
          sigVerified: body.sig_verified === true,
          nowSec: body.nowSec,
        });
        return jsonResponse(res, 202);
      }
      if (request.method === 'POST' && path === '/internal/submit') {
        const body = (await request.json()) as {
          bundle_hex?: string;
          idempotency_key?: string;
          verified?: boolean;
          nowSec?: number;
        };
        if (typeof body.bundle_hex !== 'string') {
          throw new LecError('E-1103', 'bundle_hex required');
        }
        const res = this.submitBundle(fromHex(body.bundle_hex), {
          idempotencyKey: body.idempotency_key,
          verified: body.verified === true,
          nowSec: body.nowSec,
        });
        return jsonResponse(res, 202);
      }
      const bundleM = /^\/internal\/bundles\/(\d+)$/.exec(path);
      if (request.method === 'GET' && bundleM) {
        const height = Number(bundleM[1]);
        const data = this.getBundleForHeight(height);
        if (data) return jsonResponse(data);
        // Phase 17B — no LECB1 archive bundle for this epoch yet: if the block itself
        // exists on the canonical chain (`height <= tip_height`), answer the honest
        // SQLite-backed summary instead of a bare 404.
        const summary = this.getBundleUnavailableSummary(height);
        if (summary) return jsonResponse(summary);
        throw new LecError('E-0404', `bundle for height ${height} not found (no block at this height; tip is ${this.readMeta().tip_height})`);
      }
      const receiptM = /^\/internal\/archive\/receipt\/(\d+)$/.exec(path);
      if (request.method === 'GET' && receiptM) {
        const epoch = Number(receiptM[1]);
        const rc = this.getArchiveReceipt(epoch);
        if (!rc) throw new LecError('E-0404', `archive receipt for epoch ${epoch} not found`);
        return jsonResponse(rc);
      }
      if (request.method === 'GET' && path === '/internal/peers') {
        const now = Number(url.searchParams.get('now') ?? this.nowSec());
        return jsonResponse({ cards: this.listPeerCards(now) });
      }
      if (request.method === 'GET' && path === '/internal/peers/state') {
        return jsonResponse(this.getPeerSigningState());
      }
      if (request.method === 'GET' && path === '/internal/peers/sign') {
        // Live state + active stored cards for the edge self-signer in one DO RPC.
        const now = Number(url.searchParams.get('now') ?? this.nowSec());
        return jsonResponse({ state: this.getPeerSigningState(), cards: this.listPeerCards(now) });
      }
      if (request.method === 'POST' && path === '/internal/peers') {
        const body = (await request.json()) as { card: unknown; nowSec?: number };
        const card = await this.storePeerCard(body.card, body.nowSec);
        return jsonResponse({ ok: true, card }, 201);
      }
      if (request.method === 'GET' && path === '/internal/pow-window') {
        const count = Number(url.searchParams.get('count') ?? LWMA1_N + 1);
        return jsonResponse(this.getPowWindow(Number.isFinite(count) ? count : LWMA1_N + 1));
      }
      if (request.method === 'GET' && path === '/internal/work') {
        const count = Number(url.searchParams.get('count') ?? LWMA1_N + 1);
        return jsonResponse(this.getWorkView(Number.isFinite(count) ? count : LWMA1_N + 1));
      }
      if (request.method === 'GET' && path === '/internal/masp/assets') {
        return jsonResponse(this.listMaspAssets());
      }
      if (request.method === 'GET' && path === '/internal/watchdog') {
        return jsonResponse({ ok: true, watchdog: this.getWatchdog() });
      }
      if (request.method === 'POST' && path === '/internal/watchdog') {
        const body = (await request.json()) as {
          day_utc?: string;
          req_used?: number;
          do_req_used?: number;
          rows_read_used?: number;
          rows_written_used?: number;
          duration_used?: number;
          storage_used?: number;
          external_ratio?: number;
          state?: string;
          nowSec?: number;
        };
        if (typeof body.day_utc !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(body.day_utc)) {
          throw new LecError('E-1103', 'watchdog day_utc must be YYYY-MM-DD');
        }
        const view = this.setWatchdog(
          {
            day_utc: body.day_utc,
            req_used: Number(body.req_used ?? 0),
            do_req_used: Number(body.do_req_used ?? 0),
            rows_read_used: Number(body.rows_read_used ?? 0),
            rows_written_used: Number(body.rows_written_used ?? 0),
            duration_used: Number(body.duration_used ?? 0),
            storage_used: Number(body.storage_used ?? 0),
            external_ratio: Number(body.external_ratio ?? 0),
            state: typeof body.state === 'string' ? body.state : 'unknown',
          },
          body.nowSec,
        );
        return jsonResponse({ ok: true, watchdog: view, ledger: this.getLedger(body.nowSec) }, 200);
      }
      if (request.method === 'POST' && path === '/internal/block') {
        const body = (await request.json()) as {
          candidate: {
            height: number;
            hash: string;
            prevHash: string;
            timestamp: number;
            target: string;
            nonce: string | number;
            header_hex?: string;
            bundles: Array<{ bytes_hex: string; proofVerified: boolean }>;
            public_txs?: Array<{ bytes_hex: string }>;
            shielded_bundles?: Array<{ bytes_hex: string }>;
            /** Phase 8B Wave 7C-3: `LECSM1` shielded-mint records (`LECBLK4`). */
            shielded_mints?: Array<{ bytes_hex: string }>;
            /** Phase 14C — MASP v3 items (`LECS3` / `LECM3` / `LECMA1`) of a `LECBLK5` block. */
            masp_items?: Array<{ bytes_hex: string; proof_verified?: boolean; sig_verified?: boolean }>;
            /** Phase 8B Wave 4: canonical body_root over the complete body (required). */
            body_root?: string;
            qc?: QuorumCertificate | null;
            transition?: ValidatorSetTransition | null;
          };
          nowSec?: number;
        };
        const c = body.candidate;
        // Phase 8B Wave 4 — the canonical body commitment is REQUIRED on every
        // `/internal/block` admission; the Worker computes it from the wire body and
        // `admitBlock` re-computes + compares (fail-closed `BODY_ROOT_MISMATCH`).
        if (typeof c.body_root !== 'string' || !/^[0-9a-f]{64}$/i.test(c.body_root)) {
          throw new LecError('E-1103', 'BODY_ROOT_REQUIRED: candidate.body_root must be 32-byte hex');
        }
        // Defense in depth: re-verify every LECT1 Ed25519 signature asynchronously here.
        const rawPublic = c.public_txs ?? [];
        if (!Array.isArray(rawPublic) || rawPublic.length > PUBLIC_BLOCK_MAX_TXS) {
          throw new LecError('E-1112', `block carries ${Array.isArray(rawPublic) ? rawPublic.length : 'invalid'} public txs > ${PUBLIC_BLOCK_MAX_TXS}`);
        }
        const publicTxs: BlockPublicTxInput[] = [];
        for (let i = 0; i < rawPublic.length; i++) {
          const pi = rawPublic[i]!;
          if (typeof pi.bytes_hex !== 'string') throw new LecError('E-1103', `LECT1_INVALID: public_txs[${i}].bytes_hex required`);
          let rawTx: Uint8Array;
          try {
            rawTx = fromHex(pi.bytes_hex);
          } catch {
            throw new LecError('E-1103', `LECT1_INVALID: public_txs[${i}].bytes_hex is not valid hex`);
          }
          const anyTx = parsePublicTxAny(rawTx);
          const sig = await verifyPublicTxAny(anyTx);
          if (!sig.ok) {
            throw new LecError('E-1103', `PROOF_INVALID: public tx ${i} ${sig.reason ?? 'Ed25519 signature invalid'}`);
          }
          publicTxs.push({ bytes: rawTx, sigVerified: true });
        }
        let faucetOperatorPubkey: string | null = null;
        try {
          faucetOperatorPubkey = await resolveFaucetOperatorPubkey(this.env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError('E-1103', `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        // Phase 8B Wave 3 — shielded bundles of a LECBLK3 block. The Worker re-verifies
        // every Groth16 proof at the edge through `lec-groth16-gate.wasm`; defense in
        // depth here: a bundle may only enter a block when it ALREADY passed the edge
        // gate at `POST /v1/submit` (`shielded_pending.verified = 1`) or was already
        // mined, so the DO never takes an unverified bundle on a miner's word.
        const rawShieldedIn = c.shielded_bundles ?? [];
        if (!Array.isArray(rawShieldedIn) || rawShieldedIn.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
          throw new LecError(
            'E-1112',
            `block carries ${Array.isArray(rawShieldedIn) ? rawShieldedIn.length : 'invalid'} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`,
          );
        }
        const shieldedBundles: BlockShieldedBundleInput[] = rawShieldedIn.map((s, i) => {
          if (typeof s?.bytes_hex !== 'string') {
            throw new LecError('E-1103', `SHIELDED_INVALID: shielded_bundles[${i}].bytes_hex required`);
          }
          let rawSb: Uint8Array;
          try {
            rawSb = fromHex(s.bytes_hex);
          } catch {
            throw new LecError('E-1103', `SHIELDED_INVALID: shielded_bundles[${i}].bytes_hex is not valid hex`);
          }
          if (hasShieldedV2Magic(rawSb)) {
            parseShieldedBundleV2(rawSb);
          } else {
            parseShieldedBundle(rawSb);
          }
          const sbTxidBlob = toBlob(
            hasShieldedV2Magic(rawSb) ? computeShieldedV2Txid(rawSb) : computeShieldedTxid(rawSb),
          );
          const verifiedAtEdge = queryOne<{ txid: unknown }>(
            this.sql,
            `SELECT txid FROM shielded_pending WHERE txid = ?1 AND verified = 1`,
            sbTxidBlob,
          );
          const alreadyMined = verifiedAtEdge
            ? null
            : queryOne<{ txid: unknown }>(this.sql, `SELECT txid FROM shielded_txs WHERE txid = ?1`, sbTxidBlob);
          if (!verifiedAtEdge && !alreadyMined) {
            throw new LecError(
              'E-1103',
              `SHIELDED_NOT_VERIFIED: shielded bundle ${i} never passed the edge Groth16 gate (not in shielded_pending)`,
            );
          }
          return { bytes: rawSb, proofVerified: true };
        });
        // Phase 8B Wave 7C-3 — `LECBLK4` shielded-mint records (`LECSM1`): defense in
        // depth, re-verify every Ed25519 operator signature asynchronously here.
        const rawMintsIn = c.shielded_mints ?? [];
        if (!Array.isArray(rawMintsIn) || rawMintsIn.length > SHIELDED_MAX_MINTS_WIRE) {
          throw new LecError(
            'E-1112',
            `block carries ${Array.isArray(rawMintsIn) ? rawMintsIn.length : 'invalid'} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`,
          );
        }
        const shieldedMints: BlockShieldedMintInput[] = [];
        if (rawMintsIn.length > 0) {
          const faucetEnabledHere = isFaucetEnabled({
            TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
            CHAIN_ID: this.env.CHAIN_ID,
            NETWORK_ID: this.env.NETWORK_ID,
          });
          if (!faucetEnabledHere) {
            throw new LecError('E-1103', 'FAUCET_DISABLED: shielded mint in block but the testnet faucet is disabled');
          }
          let opPk: string | null = null;
          try {
            opPk = await resolveFaucetOperatorPubkey(this.env);
          } catch (err) {
            if (err instanceof LecError) throw err;
            throw new LecError('E-1103', `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
          }
          if (!opPk) {
            throw new LecError(
              'E-1103',
              'FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot validate a shielded mint without the pinned faucet operator pubkey',
            );
          }
          const chainNow = this.readMeta();
          for (let i = 0; i < rawMintsIn.length; i++) {
            const mi = rawMintsIn[i]!;
            if (typeof mi?.bytes_hex !== 'string') {
              throw new LecError('E-1103', `SHIELDED_MINT_INVALID: shielded_mints[${i}].bytes_hex required`);
            }
            let rawMint: Uint8Array;
            try {
              rawMint = fromHex(mi.bytes_hex);
            } catch {
              throw new LecError('E-1103', `SHIELDED_MINT_INVALID: shielded_mints[${i}].bytes_hex is not valid hex`);
            }
            const rec = parseShieldedMintRecord(rawMint);
            const v = await verifyShieldedMintRecord(rec, {
              chainId: chainNow.chain_id,
              networkId: chainNow.network_id,
              genesisHashHex: chainNow.genesis_hash,
              faucetOperatorPubkeyHex: opPk,
            });
            if (!v.ok) {
              throw new LecError('E-1103', `MINT_SIG_INVALID: shielded mint ${i} ${v.reason}`);
            }
            shieldedMints.push({ bytes: rawMint, sigVerified: true });
          }
        }
        // Defense in depth: a non-transition QC attached to a block must carry real
        // Ed25519 signatures (verified asynchronously here before admitBlock).
        if (c.qc && !c.transition) {
          const metaNow = this.readMeta();
          let pks: string[] | null;
          try {
            pks = await resolveValidatorPubkeys(this.env);
          } catch (err) {
            if (err instanceof LecError) throw err;
            throw new LecError('E-1103', `QC_INVALID: ${err instanceof Error ? err.message : String(err)}`);
          }
          const verifiedQc = await verifyFinalityQc(c.qc as QuorumCertificate & FinalityQcLike, {
            chainId: metaNow.chain_id,
            networkId: metaNow.network_id,
            genesisHash: metaNow.genesis_hash,
            validatorSetRoot: metaNow.validator_set_root,
            validatorPubkeys: pks,
          });
          if (!verifiedQc.ok) {
            throw new LecError('E-1103', `QC_INVALID: ${verifiedQc.reason ?? 'quorum not met'} (${verifiedQc.count}/${verifiedQc.required})`);
          }
        }
        // Phase 14F — defense in depth: re-verify the LECMA1 Ed25519 authority signature
        // of every MASP v3 item at admission time against the CURRENT on-chain state
        // (`mint_authority_pk` for MINT/RENOUNCE/TRANSFER, `creator_ot_pk` for CREATE).
        // Catches a stale pending MINT whose authority was renounced/transferred before
        // the block was mined, and any miner-supplied LECMA1 that never passed the edge.
        // Phase 24C — record the verified signer per item and pass it into admitBlock so
        // `applyMaspItems` enforces it against the LIVE authority (same-block ordering).
        const maspSignerHexes: Array<string | null> = new Array<string | null>((c.masp_items ?? []).length).fill(null);
        for (let i = 0; i < (c.masp_items ?? []).length; i++) {
          const mi = c.masp_items![i]!;
          if (typeof mi?.bytes_hex !== 'string') continue; // admitBlock rejects malformed below
          let rawItem: Uint8Array;
          try {
            rawItem = fromHex(mi.bytes_hex);
          } catch {
            continue;
          }
          if (!hasLecma1Magic(rawItem)) continue;
          const lm = parseLecma1(rawItem);
          let signerPk: Uint8Array;
          if (lm.op === LECMA1_OP_CREATE_ASSET) {
            signerPk = (lm.body as ParsedLecma1Create).creatorOtPk;
          } else {
            const assetIdHex = toHex((lm.body as { assetId: Uint8Array }).assetId);
            const asset = this.maspAssetRow(assetIdHex);
            if (!asset) {
              throw new LecError('E-1103', `UNKNOWN_MASP_ASSET: masp_items[${i}] asset_id ${assetIdHex.slice(0, 16)}… is not registered`);
            }
            if (asset.mint_authority_pk === null) {
              throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority has been renounced', { httpStatus: 403 });
            }
            signerPk = fromHex(asset.mint_authority_pk);
          }
          const sig = await verifyLecma1Signature(lm, signerPk);
          if (!sig.ok) {
            throw new LecError('E-1103', `PROOF_INVALID: LECMA1 masp_items[${i}] ${sig.reason ?? 'authority signature invalid'}`);
          }
          maspSignerHexes[i] = toHex(signerPk);
        }
        const result = this.admitBlock(
          {
            height: c.height,
            hash: c.hash,
            prevHash: c.prevHash,
            timestamp: c.timestamp,
            target: c.target,
            nonce: c.nonce,
            ...(c.header_hex ? { header: fromHex(c.header_hex) } : {}),
            bundles: c.bundles.map((b) => ({ bytes: fromHex(b.bytes_hex), proofVerified: b.proofVerified })),
            publicTxs,
            shieldedBundles,
            shieldedMints,
            maspItems: (() => {
              const raw = c.masp_items ?? [];
              if (!Array.isArray(raw) || raw.length > MAX_MASP_PROOFS_PER_BLOCK) {
                throw new LecError(
                  'E-1115',
                  `BLOCK_CPU_BUDGET: block carries ${Array.isArray(raw) ? raw.length : 'invalid'} MASP v3 items > budget ${MAX_MASP_PROOFS_PER_BLOCK}`,
                );
              }
              return raw.map((mi, idx): BlockMaspItemInput => {
                if (typeof mi?.bytes_hex !== 'string') {
                  throw new LecError('E-1103', `MASP_V3_INVALID: masp_items[${idx}].bytes_hex required`);
                }
                const rawItem = fromHex(mi.bytes_hex);
                const expectedTxid = hasLecs3Magic(rawItem)
                  ? toHex(computeLecs3Txid(rawItem))
                  : hasLecm3Magic(rawItem)
                    ? toHex(computeLecm3Txid(rawItem))
                    : hasLecma1Magic(rawItem)
                      ? toHex(parseLecma1(rawItem).txid)
                      : null;
                const localVerified =
                  expectedTxid !== null &&
                  (queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1 AND verified = 1`, expectedTxid) !== null ||
                    queryOne<{ txid_hex: string }>(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, expectedTxid) !== null);
                const proofVerified = mi.proof_verified === true || localVerified;
                if (!proofVerified) {
                  throw new LecError(
                    'E-1103',
                    `MASP_V3_NOT_VERIFIED: block masp item ${idx} never passed the edge gate-v3 wasm (not in masp_pending)`,
                  );
                }
                return {
                  bytes: rawItem,
                  proofVerified: true,
                  sigVerified: mi.sig_verified === true || localVerified,
                  signerPkHex: maspSignerHexes[idx] ?? null,
                };
              });
            })(),
            bodyRoot: c.body_root,
            faucetOperatorPubkey,
            qc: c.qc ?? null,
            transition: c.transition ?? null,
          },
          body.nowSec,
        );
        return jsonResponse(result, 202);
      }
      if (request.method === 'POST' && path === '/internal/finalize') {
        const body = (await request.json()) as {
          epoch?: number;
          qc: QuorumCertificate & FinalityQcLike;
          checkpoint?: { height: number; hash: string };
          side_blocks?: unknown;
          nowSec?: number;
        };
        if (
          body.side_blocks !== undefined &&
          body.side_blocks !== null &&
          (!Array.isArray(body.side_blocks) || body.side_blocks.length > 0)
        ) {
          throw new LecError('E-1103', 'SIDE_BLOCKS_NOT_ALLOWED: side_blocks are not part of a finality QC');
        }
        if (!body.qc || typeof body.qc !== 'object') throw new LecError('E-1103', 'QC_INVALID: qc required');
        const qc = body.qc;
        const checkpoint = body.checkpoint ?? { height: qc.height, hash: qc.checkpoint_hash };
        const meta = this.readMeta();
        let pubkeys: string[] | null;
        try {
          pubkeys = await resolveValidatorPubkeys(this.env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError('E-1103', `QC_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        const verified = await verifyFinalityQc(qc, {
          chainId: meta.chain_id,
          networkId: meta.network_id,
          genesisHash: meta.genesis_hash,
          validatorSetRoot: meta.validator_set_root,
          validatorPubkeys: pubkeys,
        });
        if (!verified.ok) {
          throw new LecError('E-1103', `QC_INVALID: ${verified.reason ?? 'quorum not met'} (${verified.count}/${verified.required})`);
        }
        const epoch = body.epoch ?? qc.epoch;
        return jsonResponse(this.finalizeEpoch(epoch, qc, checkpoint, body.nowSec));
      }
      if (request.method === 'POST' && path === '/internal/note-bundle') {
        const body = (await request.json()) as { epoch: number; data_hex: string };
        return jsonResponse(this.putNoteBundle(body.epoch, fromHex(body.data_hex)), 201);
      }
      if (request.method === 'POST' && path === '/internal/sync') {
        const body = (await request.json()) as { branch?: SyncBlockInput[]; nowSec?: number };
        if (!Array.isArray(body.branch)) throw new LecError('E-1103', 'branch required');
        // Phase 8B Wave 4 — defense in depth: re-verify every LECT1 Ed25519 signature
        // of the branch's public txs asynchronously here (the Worker layer already did),
        // so `syncBranch`'s dry-run and apply only ever see verified public txs.
        for (let bi = 0; bi < body.branch.length; bi++) {
          const item = body.branch[bi];
          const pts = item?.public_txs ?? [];
          if (!Array.isArray(pts) || pts.length > PUBLIC_BLOCK_MAX_TXS) {
            throw new LecError(
              'E-1112',
              `SYNC_BRANCH: branch block ${bi + 1} carries ${Array.isArray(pts) ? pts.length : 'invalid'} public txs > ${PUBLIC_BLOCK_MAX_TXS}`,
            );
          }
          for (let i = 0; i < pts.length; i++) {
            const pi = pts[i]!;
            if (typeof pi?.bytes_hex !== 'string') {
              throw new LecError('E-1103', `LECT1_INVALID: branch block ${bi + 1} public_txs[${i}].bytes_hex required`);
            }
            let rawTx: Uint8Array;
            try {
              rawTx = fromHex(pi.bytes_hex);
            } catch {
              throw new LecError('E-1103', `LECT1_INVALID: branch block ${bi + 1} public_txs[${i}].bytes_hex is not valid hex`);
            }
            const anyTx = parsePublicTxAny(rawTx);
            const sig = await verifyPublicTxAny(anyTx);
            if (!sig.ok) {
              throw new LecError(
                'E-1103',
                `PROOF_INVALID: branch block ${bi + 1} public tx ${i} ${sig.reason ?? 'Ed25519 signature invalid'}`,
              );
            }
          }
        }
        let faucetOperatorPubkey: string | null = null;
        try {
          faucetOperatorPubkey = await resolveFaucetOperatorPubkey(this.env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError('E-1103', `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        // Phase 8B Wave 7C-3 — defense in depth: re-verify every `LECSM1` shielded-mint
        // Ed25519 signature of the branch asynchronously here and re-attest it.
        const metaSync = this.readMeta();
        const branchSanitized: SyncBlockInput[] = [];
        for (let bi = 0; bi < body.branch.length; bi++) {
          const item = body.branch[bi]!;
          const rawMints = item.shielded_mints ?? [];
          if (!Array.isArray(rawMints) || rawMints.length > SHIELDED_MAX_MINTS_WIRE) {
            throw new LecError(
              'E-1112',
              `SYNC_BRANCH: branch block ${bi + 1} carries ${Array.isArray(rawMints) ? rawMints.length : 'invalid'} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`,
            );
          }
          if (rawMints.length === 0) {
            branchSanitized.push(item);
            continue;
          }
          if (!faucetOperatorPubkey) {
            throw new LecError(
              'E-1103',
              `FAUCET_OPERATOR_KEY_UNCONFIGURED: branch block ${bi + 1} shielded mint cannot be validated without the pinned faucet operator pubkey`,
            );
          }
          const sanitizedMints: Array<{ bytes_hex: string; sig_verified: true }> = [];
          for (let mi = 0; mi < rawMints.length; mi++) {
            const mm = rawMints[mi]!;
            if (typeof mm?.bytes_hex !== 'string') {
              throw new LecError('E-1103', `SHIELDED_MINT_INVALID: branch block ${bi + 1} shielded_mints[${mi}].bytes_hex required`);
            }
            let rawMint: Uint8Array;
            try {
              rawMint = fromHex(mm.bytes_hex);
            } catch {
              throw new LecError('E-1103', `SHIELDED_MINT_INVALID: branch block ${bi + 1} shielded_mints[${mi}].bytes_hex is not valid hex`);
            }
            const rec = parseShieldedMintRecord(rawMint);
            const v = await verifyShieldedMintRecord(rec, {
              chainId: metaSync.chain_id,
              networkId: metaSync.network_id,
              genesisHashHex: metaSync.genesis_hash,
              faucetOperatorPubkeyHex: faucetOperatorPubkey,
            });
            if (!v.ok) {
              throw new LecError('E-1103', `MINT_SIG_INVALID: branch block ${bi + 1} shielded mint ${mi} ${v.reason}`);
            }
            sanitizedMints.push({ bytes_hex: toHex(rawMint), sig_verified: true });
          }
          branchSanitized.push({ ...item, shielded_mints: sanitizedMints });
        }
        return jsonResponse(
          this.syncBranch(branchSanitized, body.nowSec, {
            publicSigsVerified: true,
            faucetOperatorPubkey,
            mintSigsVerified: true,
          }),
          202,
        );
      }
      if (request.method === 'GET' && path === '/internal/sync/blocks') {
        const meta = this.readMeta();
        const fromRaw = url.searchParams.get('from');
        const toRaw = url.searchParams.get('to');
        const from = fromRaw === null ? 1 : Number(fromRaw);
        const to = toRaw === null ? meta.tip_height : Number(toRaw);
        if (!Number.isSafeInteger(from) || from < 1) throw new LecError('E-1103', 'sync/blocks: from must be a positive integer');
        if (!Number.isSafeInteger(to) || to < from) throw new LecError('E-1103', 'sync/blocks: to must be an integer >= from');
        if (to - from + 1 > PEER_SYNC_EXPORT_MAX_BLOCKS) {
          throw new LecError(
            'E-1106',
            `PAYLOAD_TOO_LARGE: sync/blocks range ${from}..${to} exceeds ${PEER_SYNC_EXPORT_MAX_BLOCKS} blocks per page`,
          );
        }
        const blocks = this.getSyncBlocks(from, Math.min(to, meta.tip_height));
        return jsonResponse({
          ok: true,
          chain_id: meta.chain_id,
          network_id: meta.network_id,
          genesis_hash: meta.genesis_hash,
          tip_height: meta.tip_height,
          finalized_height: meta.finalized_height,
          from,
          to,
          count: blocks.length,
          blocks,
        });
      }
      if (request.method === 'GET' && path === '/internal/compact') {
        const start = Number(url.searchParams.get('start') ?? '0');
        const count = Number(url.searchParams.get('count') ?? '20');
        return jsonResponse(this.getCompactPage(start, count));
      }
      if (request.method === 'GET' && path === '/internal/subtrees') {
        const pool = Number(url.searchParams.get('pool') ?? '1');
        const start = Number(url.searchParams.get('start') ?? '0');
        const count = Number(url.searchParams.get('count') ?? '4');
        return jsonResponse(this.getSubtreesPage(pool, start, count));
      }
      const headerM = /^\/internal\/headers\/(\d+)$/.exec(path);
      if (request.method === 'GET' && headerM) {
        const view = this.getHeaderView(Number(headerM[1]));
        if (!view) throw new LecError('E-0404', `header for height ${headerM[1]} not found`);
        return jsonResponse(view);
      }
      if (request.method === 'GET' && path === '/internal/value-pools') {
        return jsonResponse(this.getValuePoolsView());
      }
      // Testnet-only faucet (defense-in-depth gate: the DO env must also opt in).
      if (request.method === 'POST' && path === '/internal/faucet/claim') {
        if (!isFaucetEnabled({ TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED, CHAIN_ID: this.env.CHAIN_ID, NETWORK_ID: this.env.NETWORK_ID })) {
          throw new LecError('E-0404', 'FAUCET_DISABLED: the testnet faucet is not enabled on this node');
        }
        const body = (await request.json()) as { address?: unknown; nowSec?: number };
        return jsonResponse(this.claimFaucet(String(body.address ?? ''), body.nowSec));
      }
      if (request.method === 'GET' && path === '/internal/faucet/balance') {
        if (!isFaucetEnabled({ TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED, CHAIN_ID: this.env.CHAIN_ID, NETWORK_ID: this.env.NETWORK_ID })) {
          throw new LecError('E-0404', 'FAUCET_DISABLED: the testnet faucet is not enabled on this node');
        }
        const address = url.searchParams.get('address') ?? '';
        const nowParam = url.searchParams.get('now');
        return jsonResponse(this.getFaucetBalance(address, nowParam !== null ? Number(nowParam) : undefined));
      }
      if (request.method === 'POST' && path === '/internal/submit-public') {
        const body = (await request.json()) as {
          bytes_hex?: string;
          verified?: boolean;
          source?: string;
          nowSec?: number;
        };
        if (typeof body.bytes_hex !== 'string') throw new LecError('E-1103', 'bytes_hex required');
        let raw: Uint8Array;
        try {
          raw = fromHex(body.bytes_hex);
        } catch {
          throw new LecError('E-1103', 'LECT1_INVALID: bytes_hex is not valid hex');
        }
        if (raw.length > 8192) throw new LecError('E-1106', 'PAYLOAD_TOO_LARGE: public tx exceeds 8192 B');
        const anySub = parsePublicTxAny(raw);
        if (anySub.family !== 'lect1') {
          const sigAny = await verifyPublicTxAny(anySub);
          if (!sigAny.ok) throw new LecError('E-1103', `PROOF_INVALID: ${sigAny.reason ?? 'Ed25519 signature invalid'}`);
          if (body.source === 'asset' && anySub.family !== 'lectk1') {
            throw new LecError('E-1103', 'MEDIA_MAGIC_MISMATCH: application/lectk1 requires magic LECTK1');
          }
          if (body.source === 'amm' && anySub.family !== 'lecamm1') {
            throw new LecError('E-1103', 'MEDIA_MAGIC_MISMATCH: application/lecamm1 requires magic LECAMM1');
          }
          let opPk: string | null = null;
          try {
            opPk = await resolveFaucetOperatorPubkey(this.env);
          } catch (err) {
            if (err instanceof LecError) throw err;
            throw new LecError('E-1103', `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
          }
          const resTok = this.submitTokenTx(raw, {
            family: anySub.family,
            nowSec: body.nowSec,
            verified: body.verified === true,
            faucetOperatorPubkey: opPk,
          });
          return jsonResponse(resTok, 202);
        }
        const tx = anySub.lect1!;
        const source = body.source === 'faucet' ? 'faucet' : 'public';
        if (tx.kind === LECT1_KIND_MINT && source !== 'faucet') {
          throw new LecError('E-1103', 'MINT_NOT_ALLOWED: mints are only created by the faucet flow (POST /v1/faucet)', {
            httpStatus: 403,
          });
        }
        const sig = await verifyLect1Signatures(tx);
        if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: ${sig.reason ?? 'LECT1 Ed25519 signature invalid'}`);
        let faucetOperatorPubkey: string | null = null;
        try {
          faucetOperatorPubkey = await resolveFaucetOperatorPubkey(this.env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError('E-1103', `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        const res = this.submitPublicTx(raw, {
          nowSec: body.nowSec,
          verified: body.verified === true,
          allowMint: source === 'faucet',
          faucetOperatorPubkey,
        });
        return jsonResponse(res, 202);
      }
      if (request.method === 'GET' && path === '/internal/public-account') {
        const acctParam = url.searchParams.get('account_id');
        const addrParam = url.searchParams.get('address');
        const nowParam = url.searchParams.get('now');
        let accountId: string | null = null;
        let address: string | null = null;
        if (acctParam !== null && acctParam !== '') {
          accountId = acctParam.toLowerCase();
        } else if (addrParam !== null && addrParam !== '') {
          const dec = decodeTransparentAccountId(addrParam);
          if (!dec.ok) throw new LecError('E-1103', `INVALID_ADDRESS: ${dec.reason}`);
          accountId = toHex(dec.accountId);
          address = dec.address;
        }
        if (accountId === null) throw new LecError('E-1103', 'address or account_id query parameter required');
        const view = this.getPublicAccount(accountId, nowParam !== null ? Number(nowParam) : undefined);
        return jsonResponse({ ...view, ...(address ? { address } : {}) });
      }
      if (request.method === 'GET' && path === '/internal/finality-state') {
        return jsonResponse(this.getFinalityState());
      }
      if (request.method === 'GET' && path === '/internal/fee-schedule') {
        return jsonResponse(this.getFeeScheduleView());
      }
      // Phase 10 Wave 2A — token / pool / balance / icon read routes + icon upload.
      if (request.method === 'GET' && path === '/internal/tokens') {
        const limit = Number(url.searchParams.get('limit') ?? '50');
        const offset = Number(url.searchParams.get('offset') ?? '0');
        const creator = url.searchParams.get('creator');
        const owner = url.searchParams.get('owner');
        if (creator && !/^[0-9a-f]{40}$/i.test(creator)) throw new LecError('E-1103', 'creator must be 40-hex account id');
        if (owner && !/^[0-9a-f]{40}$/i.test(owner)) throw new LecError('E-1103', 'owner must be 40-hex account id');
        if (!Number.isFinite(limit) || !Number.isFinite(offset) || limit < 0 || offset < 0) {
          throw new LecError('E-1103', 'limit/offset must be non-negative numbers');
        }
        return jsonResponse(
          this.getTokensView({
            limit,
            offset,
            creator: creator ? creator.toLowerCase() : null,
            owner: owner ? owner.toLowerCase() : null,
          }),
        );
      }
      const tokenDetailM = /^\/internal\/tokens\/([0-9a-fA-F]{64})$/.exec(path);
      if (request.method === 'GET' && tokenDetailM) {
        return jsonResponse(this.getTokenDetailView(tokenDetailM[1]!.toLowerCase()));
      }
      const tokenIconM = /^\/internal\/tokens\/([0-9a-fA-F]{64})\/icon$/.exec(path);
      if (request.method === 'GET' && tokenIconM) {
        const ic = this.getTokenIconByAsset(tokenIconM[1]!.toLowerCase());
        if (!ic) throw new LecError('E-0404', 'ICON_NOT_FOUND: asset has no icon');
        return jsonResponse({ ok: true, ...ic });
      }
      const iconByShaM = /^\/internal\/icon\/([0-9a-fA-F]{64})$/.exec(path);
      if (request.method === 'GET' && iconByShaM) {
        const ic = this.getIconBySha(iconByShaM[1]!.toLowerCase());
        if (!ic) throw new LecError('E-0404', 'ICON_NOT_FOUND: unknown icon hash');
        return jsonResponse({ ok: true, ...ic });
      }
      if (request.method === 'POST' && path === '/internal/tokens/icon') {
        const body = (await request.json()) as { bytes_hex?: unknown; declared_mime?: unknown; nowSec?: number };
        if (typeof body.bytes_hex !== 'string') throw new LecError('E-1103', 'bytes_hex required');
        let iconBytes: Uint8Array;
        try {
          iconBytes = fromHex(body.bytes_hex);
        } catch {
          throw new LecError('E-1103', 'ICON_INVALID_MAGIC: bytes_hex is not valid hex');
        }
        const resIcon = this.uploadAssetIcon(iconBytes, typeof body.declared_mime === 'string' ? body.declared_mime : null, body.nowSec);
        return jsonResponse(resIcon, 200);
      }
      const balM = /^\/internal\/balances\/([0-9a-fA-F]{40})$/.exec(path);
      if (request.method === 'GET' && balM) {
        return jsonResponse(this.getBalancesView(balM[1]!.toLowerCase()));
      }
      if (request.method === 'GET' && path === '/internal/pools') {
        const limit = Number(url.searchParams.get('limit') ?? '50');
        const offset = Number(url.searchParams.get('offset') ?? '0');
        if (!Number.isFinite(limit) || !Number.isFinite(offset) || limit < 0 || offset < 0) {
          throw new LecError('E-1103', 'limit/offset must be non-negative numbers');
        }
        return jsonResponse(this.getPoolsView({ limit, offset }));
      }
      if (request.method === 'GET' && path === '/internal/pools/quote') {
        const pairId = (url.searchParams.get('pair_id') ?? '').toLowerCase();
        const direction = Number(url.searchParams.get('direction') ?? '0');
        const amountIn = url.searchParams.get('amount_in') ?? '';
        if (!/^[0-9a-f]{64}$/.test(pairId)) throw new LecError('E-1103', 'pair_id must be 64-hex');
        return jsonResponse(this.quoteView(pairId, direction, amountIn));
      }
      const poolM = /^\/internal\/pools\/([0-9a-fA-F]{64})$/.exec(path);
      if (request.method === 'GET' && poolM) {
        return jsonResponse(this.getPoolDetailView(poolM[1]!.toLowerCase(), null));
      }
      return jsonResponse({ ok: false, error: { lec_code: 'E-0404', message: `unknown DO route ${request.method} ${path}` } }, 404);
    } catch (err) {
      if (err instanceof LecError) {
        const body = err.toBody() as unknown as Record<string, unknown>;
        if (err.retryAfterSeconds !== undefined) {
          const retrySec = Math.max(1, Math.ceil(err.retryAfterSeconds));
          body.retry_after_s = retrySec;
          body.retry_after_sec = retrySec;
        }
        return jsonResponse(body, err.httpStatus);
      }
      const msg = err instanceof Error ? err.message : String(err);
      return jsonResponse({ ok: false, error: { lec_code: 'E-1103', message: msg } }, 500);
    }
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

// ───────────────────────────── Helpers ─────────────────────────────

export function resolveStorageAdapter(env: ChainDoEnv): StorageAdapter | null {
  if (env.STORAGE_ADAPTER !== undefined) return env.STORAGE_ADAPTER;
  const kind = (env.LEC_STORAGE ?? 'do').toLowerCase();
  if (kind === 'neon' && env.DATABASE_URL) {
    try {
      return new NeonAdapter({ connectionString: env.DATABASE_URL, endpoint: env.NEON_ENDPOINT });
    } catch {
      return null;
    }
  }
  if (kind === 'supabase' && env.SUPABASE_URL && env.SUPABASE_SERVICE_ROLE_KEY) {
    try {
      return new SupabaseAdapter({ projectUrl: env.SUPABASE_URL, serviceRoleKey: env.SUPABASE_SERVICE_ROLE_KEY });
    } catch {
      return null;
    }
  }
  return null;
}

export function defaultGenesisMeta(env: ChainDoEnv, nowSec: number): ChainMeta {
  const chainId = env.CHAIN_ID ?? 'lec-cloud-1';
  const networkId = Number(env.NETWORK_ID ?? '1');
  const genesisHash =
    normalizeHash(env.GENESIS_HASH) ?? toHex(sha256(utf8Encode(`LEC_CLOUD_GENESIS:${chainId}:${networkId}`)));
  const pvk =
    normalizeHash(env.PVK_SHA256) ?? toHex(sha256(utf8Encode('LEC_CLOUD_PVK_PIN_PENDING_CEREMONY_V1')));
  const zero = '00'.repeat(32);
  return {
    schema_version: 1,
    chain_id: chainId,
    network_id: networkId,
    genesis_hash: genesisHash,
    tip_height: 0,
    tip_hash: genesisHash,
    tip_prev_hash: zero,
    tip_timestamp: 0,
    finalized_height: 0,
    finalized_hash: genesisHash,
    finalized_epoch: 0,
    epoch: 0,
    note_tree_size: 0,
    note_root: EMPTY_NOTE_TREE_ROOT_HEX,
    nullifier_tree_size: 0,
    nullifier_root: zero,
    value_pools_root: zero,
    turnstile_root: zero,
    validator_set_root: toHex(sha256(utf8Encode('LEC_BOOTSTRAP_7_V1'))),
    fee_step: 1,
    marginal_fee_lem: 1,
    blocks_in_interval: EPOCH_BLOCKS,
    circuit_version: Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION)),
    pvk_sha256: pvk,
    cumulative_work: '0',
    qc_phase: 'bootstrap_5_7',
    bootstrap_epoch_end: BOOTSTRAP_EPOCHS,
    bootstrap_vote_authorized: true,
    bonded_validators: 0,
    validator_transition: null,
    quota_day: utcDay(nowSec),
    public_utxo_supply_lem: '0',
    faucet_minted_lem: '0',
    shielded_only_height: 0,
  };
}

// Keep unused constant lint-free in strict builds.
export const CHAIN_DO_BLOCKS_PER_DAY = BLOCKS_PER_DAY;
export const CHAIN_DO_BUNDLE_KINDS = [BUNDLE_KIND_2, BUNDLE_KIND_8] as const;
export const CHAIN_DO_MAX_EPOCH_BLOCKS = MAX_EPOCH_BLOCKS;
export const CHAIN_DO_ALLOWED_BUNDLES = MAX_BUNDLES_PER_BLOCK;
