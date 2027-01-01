/**
 * Indexer / Cloud-LEC REST types + `IndexerClient`.
 *
 * Wallet syncs ONLY via `/v1/compact` and `/v1/subtrees`; it NEVER calls `/v1/tx/{txid}`.
 *
 * Phase 3 (Agent #565) upgrades:
 *   - every response records `X-LEC-Load / X-LEC-Quota / X-LEC-Failover / Retry-After /
 *     ETag / X-LEC-Genesis` into `lastLoad` + `lastTelemetry`;
 *   - conditional GET with `If-None-Match` and real `304 Not Modified` handling
 *     (in-memory ETag cache keyed by path — never persisted, never a cookie);
 *   - `IndexerError` carries `retryAfterSec`, `loadState`, `failoverUrl` (a 503 is no
 *     longer flattened into an anonymous `E-0404`);
 *   - typed Cloud-LEC endpoints: `/health`, `/v1/status`, `/v1/pow`, `/v1/bundles/:height`,
 *     `/v1/peers`;
 *   - strict numeric validation (`Number.isSafeInteger(n) && n >= 0`) for
 *     `start / count / pool / height`.
 */
import type { TransportController, EdgeTelemetry } from './trust';
import {
  LECS2_MEDIA_TYPE,
  LECUNSHIELD2_MEDIA_TYPE,
  SHIELDED_V2_MAX_BUNDLE_BYTES,
  parseShieldedBundleV2,
} from './shielded-v2';
import {
  LECTK1_MAGIC,
  LECTK1_MEDIA_TYPE,
  LECTK1_SUBMIT_MAX_BYTES,
  LECAMM1_MAGIC,
  LECAMM1_MEDIA_TYPE,
  LECAMM1_SUBMIT_MAX_BYTES,
  MAX_ICON_BYTES,
} from './asset-tokens';
import {
  parseLoadHeaders,
  parseRetryAfter,
  isHttpsOrigin,
  type LoadHeaderInfo,
  type LoadLevel,
  type LoadQuota,
} from './load-header';

export const WALLET_SYNC_PATHS = ['/v1/compact', '/v1/subtrees'] as const;

/** Enforce the wallet privacy allowlist on a request path (no query secrets). */
export function assertWalletSyncPath(path: string): void {
  const clean = path.split('?')[0] ?? '';
  if (!(WALLET_SYNC_PATHS as readonly string[]).includes(clean)) {
    throw new Error(`wallet sync is only allowed via /v1/compact and /v1/subtrees (got ${clean})`);
  }
}

function assertNonNegativeInt(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative safe integer (got ${String(value)})`);
  }
}

export interface SnapshotInfo {
  height: number;
  hash: string;
  tree_size?: number;
  checkpoint_epoch?: number;
  /** The wire format uses lowercase (`state`); the UI normalizes it to TitleCase. */
  provenance?: string;
}

export interface ValuePools {
  snapshot?: SnapshotInfo;
  transparent_supply: string;
  shielded_pool_supply: string;
  lockbox_supply: string;
  total_supply: string;
  cumulative_issuance: string;
  cumulative_fees: string;
  epoch_enc_key_commitment?: string;
  turnstile_root: string;
  value_pools_root?: string;
  /** Phase 8 Wave 2A — real on-chain public LEC sums (NOT the schedule projection above). */
  public_utxo_supply_lem?: number | string;
  testnet_faucet_minted_lem?: number | string;
  public_tx_count?: number;
  public_utxo_count?: number;
  /** Phase 9 Wave 2A — honest Turnstile fields (real tables only, never the projection). */
  projection_note?: string;
  shielded_pool_supply_lem?: string;
  /** Phase 16C/16D — MASP-inclusive total shielded LEC pool (`shielded_pool_supply_lem + masp_lec_pool_lem`). */
  total_shielded_lec_lem?: string;
  shielded_mint_count?: number;
  shield_tx_count?: number;
  public_to_shielded_count?: number;
  shielded_faucet_minted_lem?: string;
  total_shielded_in_lem?: string;
  total_unshielded_out_lem?: string;
  shielded_pool_balance_lem?: string;
  tracked_issuance_lem?: string;
  public_plus_shielded_lem?: string;
  turnstile_ok?: boolean;
  turnstile_violation?: boolean;
  turnstile_root_v1?: string;
  value_pools_v2_active?: boolean;
  value_pools_root_v2?: string;
  height: number;
  epoch: number;
}

export interface FeeScheduleResponse {
  snapshot?: SnapshotInfo;
  step: number;
  marginal_fee_lem: number;
  blocks_in_interval: number;
}

export interface TipResponse {
  snapshot?: SnapshotInfo;
  height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
  epoch: number;
  finality_state: 'FINALIZED_QC' | 'POW_UNFINALIZED' | string;
  finalized_epoch: number;
  finalized_height: number;
  finalized_hash?: string | null;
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

export interface HeaderResponse {
  snapshot?: SnapshotInfo;
  height: number;
  hash: string;
  prev_hash?: string;
  timestamp: number;
  epoch: number;
  note_root?: string;
  nullifier_root?: string;
  value_pools_root?: string;
  note_tree_size?: number;
  nullifier_tree_size?: number;
  finality_state?: 'FINALIZED_QC' | 'POW_UNFINALIZED' | string;
  validator_bitmap?: string;
  /** Phase 8B Wave 3/4 — per-height shielded bundle/leaf counts + body commitment. */
  shielded_bundle_count?: number;
  shielded_leaf_count?: number;
  /** Phase 9 Wave 2A — number of `LECT1 kind=3` SHIELD txs admitted at this height. */
  shield_tx_count?: number;
  body_root?: string;
  block_id?: string;
}

export interface CompactBlockMetadataJson {
  note_tree_size?: number;
  nullifier_tree_size?: number;
  note_root?: string;
  nullifier_root?: string;
  value_pools_root?: string;
  turnstile_root?: string;
  validator_set_root?: string;
}

export interface CompactBlockJson {
  height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
  note_tree_size?: number;
  note_root?: string;
  nullifier_tree_size?: number;
  nullifier_root?: string;
  value_pools_root?: string;
  turnstile_root?: string;
  validator_set_root?: string;
  finality: string;
  /** Raw wire field (the live indexer emits `finality_state`). */
  finality_state?: string;
  /** Phase 8B Wave 3/4 — `LECS1` shielded bundles admitted at this height. */
  shielded_bundle_count?: number;
  /** Phase 8B Wave 3 — `cm_out` leaves inserted into the BN254 NCT at this height. */
  shielded_leaf_count?: number;
  /** Phase 9 Wave 2A — `LECT1 kind=3` SHIELD txs admitted at this height. */
  shield_tx_count?: number;
  /** Phase 8B Wave 4 — committed block body root + body-committed block id. */
  body_root?: string;
  block_id?: string;
  /** Raw wire nested metadata (the live indexer emits this shape). */
  metadata?: CompactBlockMetadataJson;
  txs: Array<{
    txid: string;
    wtxid?: string;
    fee_lem: number;
    action_slots?: number;
    actions?: Array<{
      cmx: string;
      nullifier?: string;
      ephemeral_key?: string;
      view_tag?: number;
      enc_ciphertext?: string;
      enc_ciphertext_prefix?: string;
      out_ciphertext?: string;
      rk?: string;
      cv?: string;
    }>;
    /** Phase 8 Wave 2A — public (transparent) LECT1 transactions are PUBLIC, never shielded. */
    kind?: 'public' | string;
    transparent?: { vin_count?: number; vout_count?: number };
    public?: {
      type?: 'public' | 'mint' | 'shield' | string;
      in_count?: number;
      out_count?: number;
      inputs?: Array<{ txid: string; vout: number }>;
      outputs?: Array<{ value_lem: number | string; account_id: string }>;
      /** Phase 9 Wave 2A — kind=3 SHIELD rows carry the net amount + note commitment only. */
      shield_value_lem?: number | string;
      cm_out?: string;
    };
  }>;
}

export interface CompactPageResponse {
  snapshot?: SnapshotInfo;
  start: number;
  count: number;
  blocks: CompactBlockJson[];
}

/** Normalize the live indexer's lowercase provenance label without changing its value. */
export function normalizeSnapshotInfo(snapshot: SnapshotInfo | undefined): SnapshotInfo | undefined {
  if (!snapshot) return undefined;
  const p = snapshot.provenance;
  if (typeof p !== 'string') return { ...snapshot };
  const normalized = p === 'state' ? 'State' : p === 'fetch' ? 'Fetch' : p === 'hybrid' ? 'Hybrid' : p;
  return { ...snapshot, provenance: normalized };
}

/**
 * Flatten the live indexer's `{ finality_state, metadata: { note_root, ... } }` compact
 * block shape into the explorer's canonical shape. Missing fields stay undefined (never 0).
 */
export function normalizeCompactBlockJson(raw: CompactBlockJson): CompactBlockJson {
  const meta = raw.metadata ?? {};
  const finality = raw.finality ?? raw.finality_state ?? 'UNKNOWN';
  const noteRoot = raw.note_root ?? meta.note_root;
  const nullifierRoot = raw.nullifier_root ?? meta.nullifier_root;
  const noteTreeSize = raw.note_tree_size ?? meta.note_tree_size;
  const nullifierTreeSize = raw.nullifier_tree_size ?? meta.nullifier_tree_size;
  const valuePoolsRoot = raw.value_pools_root ?? meta.value_pools_root;
  const turnstileRoot = raw.turnstile_root ?? meta.turnstile_root;
  const validatorSetRoot = raw.validator_set_root ?? meta.validator_set_root;
  const out: CompactBlockJson = {
    height: raw.height,
    hash: raw.hash,
    prev_hash: raw.prev_hash,
    timestamp: raw.timestamp,
    finality,
    txs: Array.isArray(raw.txs) ? raw.txs : [],
  };
  if (noteRoot !== undefined) out.note_root = noteRoot;
  if (nullifierRoot !== undefined) out.nullifier_root = nullifierRoot;
  if (typeof raw.shielded_bundle_count === 'number' && Number.isFinite(raw.shielded_bundle_count)) out.shielded_bundle_count = raw.shielded_bundle_count;
  if (typeof raw.shielded_leaf_count === 'number' && Number.isFinite(raw.shielded_leaf_count)) out.shielded_leaf_count = raw.shielded_leaf_count;
  if (typeof raw.shield_tx_count === 'number' && Number.isFinite(raw.shield_tx_count)) out.shield_tx_count = raw.shield_tx_count;
  if (typeof raw.body_root === 'string' && raw.body_root) out.body_root = raw.body_root;
  if (typeof raw.block_id === 'string' && raw.block_id) out.block_id = raw.block_id;
  if (noteTreeSize !== undefined) out.note_tree_size = noteTreeSize;
  if (nullifierTreeSize !== undefined) out.nullifier_tree_size = nullifierTreeSize;
  if (valuePoolsRoot !== undefined) out.value_pools_root = valuePoolsRoot;
  if (turnstileRoot !== undefined) out.turnstile_root = turnstileRoot;
  if (validatorSetRoot !== undefined) out.validator_set_root = validatorSetRoot;
  return out;
}

export function normalizeCompactPageResponse(raw: CompactPageResponse): CompactPageResponse {
  return {
    snapshot: normalizeSnapshotInfo(raw.snapshot),
    start: raw.start,
    count: raw.count,
    blocks: Array.isArray(raw.blocks) ? raw.blocks.map(normalizeCompactBlockJson) : [],
  };
}

/**
 * Phase 12B F-1 — True when a `/v1/compact` page can only belong to the live Cloud-LEC
 * (BN254 Groth16) chain: at least one block reports `note_tree_size > 0`, while NO tx on
 * the page carries legacy Halo2 `actions` (`cmx`). On Cloud-LEC the shielded note tree is
 * filled by BN254 Groth16 mints / transfers (`LECSM1` / `LECS2`) and synced through
 * `/v1/shielded/leaves`; the legacy Halo2 compact-frontier scan (`scan_compact_page`)
 * never sees those leaves and would always fail with `E-0403` (`IncompleteData`:
 * frontier size 0 vs `note_tree_size > 0`).
 *
 * Safety: a page carrying ANY legacy action stays on the legacy scan path — even a
 * malformed / truncated legacy page (prefix-only ciphertext, wrong `note_tree_size`)
 * still surfaces a real `E-0403`.
 */
export function isBn254LeafTreeCompactPage(blocks: readonly CompactBlockJson[]): boolean {
  let sawNoteTreeGrowth = false;
  for (const b of blocks) {
    const size = b.note_tree_size ?? b.metadata?.note_tree_size;
    if (typeof size === 'number' && Number.isFinite(size) && size > 0) sawNoteTreeGrowth = true;
    for (const tx of b.txs ?? []) {
      if (Array.isArray(tx.actions) && tx.actions.length > 0) return false;
    }
  }
  return sawNoteTreeGrowth;
}

export interface SubtreeEntryJson {
  pool_id: number;
  subtree_index: number;
  root: string;
  completing_height: number;
  completing_hash: string;
  leaf_count: number;
}

export interface SubtreesResponse {
  snapshot?: SnapshotInfo;
  pool_id: number;
  start: number;
  count: number;
  entries: SubtreeEntryJson[];
}

// ---------------------------------------------------------------------------------------------
// Cloud-LEC (apps/cloud) endpoint shapes
// ---------------------------------------------------------------------------------------------

export interface CloudHealthResponse {
  ok: boolean;
  height?: number;
  finalized_height?: number;
  chain_id?: string;
  network_id?: number;
  genesis_hash?: string;
  circuit_version?: number;
  pvk_sha256?: string;
  qc_phase?: string;
  pq_capability?: { supported?: boolean; detail?: string };
  ts?: number;
}

export interface CloudStatusResponse {
  ok: boolean;
  /** Breaker-open diagnostics mode: `/v1/status` answered 200 from isolate cache with DO-only fields null. */
  degraded?: boolean;
  chain_id?: string;
  network_id?: number;
  genesis_hash?: string;
  height?: number;
  finalized_height?: number;
  finalized_epoch?: number;
  epoch?: number;
  qc_phase?: string | null;
  load?: LoadLevel | { level?: string; [k: string]: unknown } | string;
  quota?: Partial<LoadQuota> & { load?: string; [k: string]: unknown };
  sync?: { syncing?: boolean; halted?: boolean; halt_reason?: string | null };
  peers?: number;
  storage_backend?: string;
  has_archive_adapter?: boolean;
  /** Some deployments expose archive halt directly; also derived from `sync.halted`. */
  archive_halted?: boolean;
  archive_halt_reason?: string | null;
  circuit_version?: number;
  pvk_sha256?: string;
  /** Phase 8 Wave 2A — honest testnet finality label + real public LEC pool sums. */
  finality_model?: string;
  finality_quorum?: string;
  validator_count?: number;
  validators?: Array<{ index: number; pubkey: string }>;
  public_utxo_supply_lem?: string | number;
  faucet_minted_lem?: string | number;
  public_tx_count?: number;
  /** Phase 8B — live BN254 Groth16 shielded pool (GET /v1/shielded/status mirrors these). */
  shielded_circuit_version?: number;
  shielded_domain_id?: number;
  shielded_setup_label?: string;
  shielded_note_tree_size?: number;
  shielded_note_root?: string;
  shielded_nullifier_count?: number;
  shielded_valid_anchor_count?: number;
  /** Phase 14C — MASP v3 / Shielded-Only cutover view mirrored on `/v1/status`. */
  masp_v3_enabled?: boolean;
  shielded_only_active?: boolean;
  shielded_only_height?: number;
  shielded_pool_supply_lem?: string;
  /** Phase 16C/16D — MASP-inclusive total shielded LEC pool (prefer when present). */
  total_shielded_lec_lem?: string;
  shielded_leaf_count?: number;
  burned_public_supply_lem?: string;
  active_public_supply_lem?: string;
  masp_lec_pool_lem?: string;
  masp_asset_count?: number;
  ts?: number;
}

/** `GET /v1/shielded/status` — live shielded (BN254 Groth16 `LECS1`) chain + mempool status. */
export interface ShieldedStatusResponse {
  ok: boolean;
  height?: number;
  shielded_circuit_version?: number;
  shielded_domain_id?: number;
  /** Canonical BN254 Poseidon1 NCT state (depth 32). */
  shielded_note_tree_size?: number;
  shielded_note_root?: string;
  note_tree_size?: number;
  note_root?: string;
  shielded_nullifier_count?: number;
  shielded_valid_anchor_count?: number;
  shielded_subtree_count?: number;
  shielded_tx_count?: number;
  shielded_block_count?: number;
  shielded_last_height?: number | null;
  shielded_pending_count?: number;
  shielded_pending_includable?: number;
  shielded_pending_nullifier_reservations?: number;
  /** Phase 8B Wave 7C-3 — real shielded-faucet supply / mint / leaf counters. */
  shielded_pool_supply_lem?: string;
  /** Phase 16C/16D — MASP-inclusive total shielded LEC pool (prefer when present). */
  total_shielded_lec_lem?: string;
  shielded_mint_count?: number;
  shielded_pending_mint_count?: number;
  shielded_pending_mint_includable?: number;
  shielded_leaf_count?: number;
  shielded_leaf_count_by_source?: Record<string, number>;
  /** Phase 9 Wave 2A — `Shield` (t→z) counters + honest Turnstile (real tables only). */
  shield_tx_count?: number;
  public_to_shielded_count?: number;
  shield_pending_count?: number;
  shield_last_height?: number | null;
  total_shielded_in_lem?: string;
  shielded_faucet_minted_lem?: string;
  total_unshielded_out_lem?: string;
  shielded_pool_balance_lem?: string;
  tracked_issuance_lem?: string;
  public_plus_shielded_lem?: string;
  turnstile_ok?: boolean;
  turnstile_violation?: boolean;
  turnstile_root_v1?: string;
  value_pools_v2_active?: boolean;
  shielded_mint_domain?: string;
  shielded_faucet_drip_lem?: string;
  /** Phase 9B — Circuit v2 dual-track counters (unshield z→t + LECS2 transfers). */
  shielded_circuit_version_v2?: number;
  shielded_v2_enabled?: boolean;
  shield_v2_tx_count?: number;
  unshield_tx_count?: number;
  unshield_last_height?: number | null;
  unshield_pending_count?: number;
  unshield_fees_burned_lem?: string;
  total_burned_lem?: string;
  /** Phase 14C — MASP v3 / Shielded-Only cutover (honest accounting). */
  masp_v3_enabled?: boolean;
  vk2_v3_sha256?: string;
  vk_mint_v3_sha256?: string;
  shielded_only_height?: number;
  shielded_only_active?: boolean;
  /** Pre-cutover public supply permanently burned at `H` (historical, never swept). */
  burned_public_supply_lem?: string;
  /** Always `"0"` once the Shielded-Only cutover is active. */
  active_public_supply_lem?: string;
  masp_lec_pool_lem?: string;
  masp_asset_count?: number;
  masp_pending_count?: number;
  masp_tx_count?: number;
  masp_leaf_count?: number;
  ts?: number;
}

/**
 * Phase 14C — public MASP v3 asset registry view (`GET /v1/masp/assets`).
 * Turnstile metadata ONLY: `asset_id`, `symbol`, `name`, `decimals`, `total_supply`,
 * `max_supply`, `mint_enabled`, `created_height`, `txid`. Never carries owner keys,
 * note data or amounts.
 */
export interface MaspAssetView {
  asset_id: string;
  symbol: string;
  name: string;
  decimals: number;
  total_supply: string;
  max_supply: string;
  mint_enabled: boolean;
  created_height: number;
  txid: string;
}

export interface MaspAssetsResponse {
  ok: boolean;
  assets: MaspAssetView[];
  count?: number;
  /** Aggregate number of verified MASP v3 items waiting in the mempool (count only). */
  pending_count?: number;
  ts?: number;
}

/** `GET /v1/shielded/v3/params` — Phase 14C pinned MASP v3 params + cutover view. */
export interface ShieldedV3ParamsResponse {
  ok: boolean;
  vk2_v3_sha256?: string;
  vk_mint_v3_sha256?: string;
  shielded_v3_domain_id?: number;
  shielded_v3_mint_domain_id?: number;
  shielded_v3_setup_label?: string;
  v3_caps?: Record<string, number | string | boolean | null>;
  shielded_only_height?: number;
  masp_v3_active?: boolean;
  masp_asset_count?: number;
  lecma1_mint_bundle_verifier?: boolean;
  ext_data_hash_transfer_null?: string;
  [k: string]: unknown;
}

/**
 * Phase 14C — every `nct_leaves.source` value the Shielded-Only chain can emit.
 * The wallet accepts ALL of them during leaf sync (no `E-0403`, no source filter).
 */
export const SHIELDED_LEAF_SOURCES_V3 = [
  'mint',
  'shield',
  'shielded_tx',
  'masp_tx',
  'mint_v3',
  'swap_lp',
  'coinbase_shielded',
  'masp_mint',
  'swap',
  'lp',
] as const;

export type ShieldedLeafSourceV3 = (typeof SHIELDED_LEAF_SOURCES_V3)[number];

/** True for every known chain leaf source (unknown future sources still sync — this is informational). */
export function isKnownShieldedLeafSource(source: string | null | undefined): boolean {
  if (!source) return false;
  return (SHIELDED_LEAF_SOURCES_V3 as readonly string[]).includes(source);
}

/** One canonical BN254 NCT leaf from `GET /v1/shielded/leaves`. */
export interface ShieldedLeafRow {
  leaf_index: number;
  cm_hex: string;
  height: number;
  source?: string;
}

/** `GET /v1/shielded/leaves?from=&limit=` — paginated NCT leaves (≤ 512/page). */
export interface ShieldedLeavesResponse {
  ok: boolean;
  leaf_index_start: number;
  leaf_index_end: number;
  count: number;
  total: number;
  nct_leaf_rows?: number;
  note_tree_size: number;
  note_root: string;
  empty_roots_bn254?: string[];
  leaves: ShieldedLeafRow[];
}

/** `POST /v1/faucet/voucher` — Phase 14C bearer faucet voucher (MASP v3, 10 LEC). */
export interface FaucetVoucherResponse {
  ok: boolean;
  nonce: string;
  value_lem: string;
  expiry_height: string;
  faucet_pk: string;
  voucher_sig: string;
  voucher_digest: string;
  voucher_sign_message: string;
}

/** `POST /v1/faucet/shielded` — Client-Blind Mint accepted (202; only `cm_hex` crossed the wire). */
export interface ShieldedFaucetMintResponse {
  ok: boolean;
  state?: string;
  mint_id?: number;
  nonce?: string;
  cm_hex?: string;
  value_lem?: string;
  record_hex?: string;
  domain?: string;
  label?: string;
  testnet_only?: boolean;
}

/** `GET /v1/shielded/params` — pinned shielded circuit / Poseidon / NCT params (no chain state). */
export interface ShieldedParamsResponse {
  ok: boolean;
  shielded_circuit_version?: number;
  shielded_chain_id?: number;
  shielded_domain_id?: number;
  shielded_setup_label?: string;
  shielded_wire_magic?: string;
  shielded_wire_version?: number;
  shielded_bundle_kinds?: number[];
  shielded_public_inputs?: Record<string, number>;
  vk2_shielded_sha256?: string;
  vk8_shielded_sha256?: string;
  empty_root_bn254?: string;
  empty_roots_vector_sha256?: string;
  poseidon_params_sha256?: string;
  value_model?: string;
  shielded_faucet_enabled?: boolean;
  shielded_faucet_drip_lem?: string;
  shielded_mint_domain?: string;
  /** Phase 9B — v2 pins / media / domain (all optional: older edges don't send them). */
  circuit_version_v2?: number;
  vk2_v2_sha256?: string;
  vk8_v2_sha256?: string;
  unshield_v2_enabled?: boolean;
  shielded_v2_circuit_version?: number;
  shielded_v2_chain_id?: number;
  shielded_v2_domain_id?: number;
  shielded_v2_setup_label?: string;
  shielded_v2_wire_magic?: string;
  shielded_v2_wire_version?: number;
  shielded_v2_bundle_kinds?: number[];
  shielded_v2_public_inputs?: Record<string, number>;
  shielded_v2_media?: { unshield?: string; transfer?: string };
  shielded_v2_bundle_bytes?: Record<string, number>;
  ext_data_hash_domain?: string;
  ext_data_hash_bits?: number;
  poseidon_tag_div?: number;
}

  /** `application/lecs2` or `application/lecunshield2` → accepted into the shielded mempool. */
export interface ShieldedSubmitResponse {
  ok: boolean;
  txid?: string;
  state?: 'accepted' | string;
  bundleKind?: number;
  actionWeight?: number;
  verified?: boolean;
  duplicate?: boolean;
  unshield?: {
    recipient_pkh_hex?: string;
    unshield_amount_lem?: string;
    payout_lem?: string;
    deadline_height?: string;
    ext_data_hash?: string;
  };
}

export interface CloudPowWindowEntry {
  height: number;
  timestamp: number;
  target: string;
}

export interface CloudPowResponse {
  ok: boolean;
  chain_id?: string;
  network_id?: number;
  genesis_hash?: string;
  circuit_version?: number;
  height?: number;
  hash?: string;
  timestamp?: number;
  next_height?: number;
  tip_target?: string;
  expected_target?: string;
  window?: CloudPowWindowEntry[];
  ts?: number;
}

export interface CloudBundleResponse {
  ok: boolean;
  height: number;
  epoch: number;
  lo_height: number;
  hi_height: number;
  sha256: string;
  byte_len: number;
  data_hex: string;
}

/**
 * Phase 17B — `GET /v1/bundles/:height` honest summary when the block exists on the
 * canonical chain (`height <= tip_height`) but no `LECB1` note-bundle archive has been
 * published for its epoch yet. Every field is read from real chain SQLite tables.
 */
export interface CloudBundleUnavailableResponse {
  ok: boolean;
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
  message?: string;
}

export type CloudBundleAnyResponse = CloudBundleResponse | CloudBundleUnavailableResponse;

export interface CloudPeerCard {
  node_id: string;
  url: string;
  genesis_hash: string;
  chain_id: string;
  network_id?: number;
  operator_id: string;
  operator_tag?: string;
  storage_backend: string;
  capabilities: string[];
  height: number;
  finalized_height: number;
  head_root: string;
  checkpoint_hash: string;
  ts: number;
  valid_until: number;
  sig: string;
  /** Optional — present on some deployments; compared against the node pin when present. */
  pvk_sha256?: string;
  role?: string;
}

export interface CloudPeersResponse {
  cards: CloudPeerCard[];
  ok?: boolean;
  ts?: number;
}

/** True when a `/v1/status` payload reports an archive conflict / halted prune. */
export function isArchiveHalted(status: CloudStatusResponse | null | undefined): boolean {
  if (!status) return false;
  if (status.archive_halted === true) return true;
  const sync = status.sync;
  if (sync?.halted === true) {
    const reason = String(sync.halt_reason ?? status.archive_halt_reason ?? '');
    return /archive|conflict|prun/i.test(reason) || reason === '';
  }
  return false;
}

export function archiveHaltReason(status: CloudStatusResponse | null | undefined): string | null {
  if (!status) return null;
  return status.sync?.halt_reason ?? status.archive_halt_reason ?? null;
}

// ---------------------------------------------------------------------------------------------
// Bundle wire inspection (LECB1 canonical layout, apps/cloud/src/bundle.ts)
// ---------------------------------------------------------------------------------------------

export const BUNDLE_HEADER_BYTES = 10;
export const BUNDLE_ANCHOR_BYTES = 32;
export const BUNDLE_EXT_DATA_HASH_BYTES = 32;
export const BUNDLE_PROOF_BYTES = 128;
export const BUNDLE_TRAILER_BYTES = 4;
export const BUNDLE_OVERHEAD_BYTES = 10 + 32 + 32 + 128 + 4; // 206
export const ACTION_V1_WIRE_BYTES = 1529;

export interface BundleInspection {
  byteLength: number;
  magic: string | null;
  magicOk: boolean;
  version: number | null;
  circuitVersion: number | null;
  kind: number | null;
  /** `[2]`, `[8]` or `[2,2]`-style label from `bundle_weight` (kind). */
  bundleWeight: string | null;
  actionCount: number | null;
  reserved: number | null;
  anchor: string | null;
  extDataHash: string | null;
  proofPrefix: string | null;
  proofBytes: number | null;
  memoBytes: number | null;
  bundleLenTrailer: number | null;
  bundleLenOk: boolean;
  truncated: boolean;
}

function bytesToHexLocal(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function decodeHexLocal(hex: string): Uint8Array | null {
  const clean = hex.trim();
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Parse the public `LECB1` bundle header for the explorer inspector. Never invents
 * fields: missing/short data → null + `truncated: true`. The encrypted payload
 * (ciphertext, memo) is reported as REDACTED (shielded by design) — never decrypted.
 */
export function inspectBundleHex(hex: string): BundleInspection {
  const bytes = decodeHexLocal(hex);
  const empty: BundleInspection = {
    byteLength: 0,
    magic: null,
    magicOk: false,
    version: null,
    circuitVersion: null,
    kind: null,
    bundleWeight: null,
    actionCount: null,
    reserved: null,
    anchor: null,
    extDataHash: null,
    proofPrefix: null,
    proofBytes: null,
    memoBytes: null,
    bundleLenTrailer: null,
    bundleLenOk: false,
    truncated: true,
  };
  if (!bytes) return empty;
  const len = bytes.length;
  const out: BundleInspection = { ...empty, byteLength: len, truncated: false };
  if (len < BUNDLE_HEADER_BYTES) {
    out.truncated = true;
    return out;
  }
  out.magic = String.fromCharCode(bytes[0]!, bytes[1]!, bytes[2]!, bytes[3]!, bytes[4]!);
  out.magicOk = out.magic === 'LECB1';
  out.version = bytes[5]!;
  out.circuitVersion = bytes[6]! | (bytes[7]! << 8); // u16 LE
  out.kind = bytes[8]!;
  out.reserved = bytes[9]!;
  out.bundleWeight = out.kind === 2 || out.kind === 8 ? `[${out.kind}]` : null;
  out.actionCount = out.kind === 2 || out.kind === 8 ? out.kind : null;
  const cursor0 = BUNDLE_HEADER_BYTES;
  if (len >= cursor0 + BUNDLE_ANCHOR_BYTES + BUNDLE_EXT_DATA_HASH_BYTES) {
    out.anchor = bytesToHexLocal(bytes.slice(cursor0, cursor0 + BUNDLE_ANCHOR_BYTES));
    out.extDataHash = bytesToHexLocal(
      bytes.slice(cursor0 + BUNDLE_ANCHOR_BYTES, cursor0 + BUNDLE_ANCHOR_BYTES + BUNDLE_EXT_DATA_HASH_BYTES),
    );
  } else {
    out.truncated = true;
  }
  const proofStart = cursor0 + BUNDLE_ANCHOR_BYTES + BUNDLE_EXT_DATA_HASH_BYTES;
  if (len >= proofStart + BUNDLE_PROOF_BYTES) {
    out.proofPrefix = bytesToHexLocal(bytes.slice(proofStart, proofStart + 16));
    out.proofBytes = BUNDLE_PROOF_BYTES;
  } else {
    out.truncated = true;
  }
  if (out.kind === 2 || out.kind === 8) {
    const actionsBytes = out.kind * ACTION_V1_WIRE_BYTES;
    // BUNDLE_OVERHEAD_BYTES (206) already includes the 4-byte trailer; the rest is memo.
    const memoBytes = len - BUNDLE_OVERHEAD_BYTES - actionsBytes;
    if (memoBytes >= 0) {
      out.memoBytes = memoBytes;
    } else {
      out.truncated = true;
    }
  }
  if (len >= BUNDLE_TRAILER_BYTES) {
    const t = len - BUNDLE_TRAILER_BYTES;
    out.bundleLenTrailer = (bytes[t]! | (bytes[t + 1]! << 8) | (bytes[t + 2]! << 16) | (bytes[t + 3]! << 24)) >>> 0;
    out.bundleLenOk = out.bundleLenTrailer === len;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

export interface IndexerErrorBody {
  error?: { lec_code?: string; message?: string; retry_after_sec?: number; retry_after_s?: number };
  ok?: boolean;
  lec_code?: string;
  message?: string;
  retry_after_sec?: number;
  retry_after_s?: number;
}

export interface IndexerErrorMeta {
  /** Seconds from `Retry-After` (if the server sent one). */
  retryAfterSec?: number;
  /** `X-LEC-Load` level seen on the failing response. */
  loadState?: LoadLevel;
  /** https-validated `X-LEC-Failover` target (only on limit/shed). */
  failoverUrl?: string | null;
}

/** Phase 16D — accept `retry_after_sec` / `retry_after_s` in a JSON error body when no header was sent. */
function retryAfterFromErrorBody(e: IndexerErrorBody): number | undefined {
  const raw = e.error?.retry_after_sec ?? e.error?.retry_after_s ?? e.retry_after_sec ?? e.retry_after_s;
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= 0) return undefined;
  return Math.ceil(raw);
}

/**
 * Phase 16D — honest shielded LEC pool total. Prefers the MASP-inclusive
 * `total_shielded_lec_lem` when the node reports it and falls back to the legacy
 * v1/v2-only `shielded_pool_supply_lem` (never invents a number).
 */
export function shieldedLecPoolTotal(
  s:
    | { total_shielded_lec_lem?: string; shielded_pool_supply_lem?: string }
    | null
    | undefined,
): string | undefined {
  if (!s) return undefined;
  const total = s.total_shielded_lec_lem;
  if (typeof total === 'string' && /^\d+$/.test(total)) return total;
  const legacy = s.shielded_pool_supply_lem;
  return typeof legacy === 'string' ? legacy : undefined;
}

/** Error thrown by `IndexerClient` carrying the indexer's `E-xxxx` code. */
export class IndexerError extends Error {
  readonly retryAfterSec?: number;
  readonly loadState?: LoadLevel;
  readonly failoverUrl?: string | null;

  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
    meta: IndexerErrorMeta = {},
  ) {
    super(message);
    this.name = 'IndexerError';
    if (meta.retryAfterSec !== undefined) this.retryAfterSec = meta.retryAfterSec;
    if (meta.loadState !== undefined) this.loadState = meta.loadState;
    if (meta.failoverUrl !== undefined) this.failoverUrl = meta.failoverUrl;
  }
}

// ---------------------------------------------------------------------------------------------
// IndexerClient
// ---------------------------------------------------------------------------------------------

export interface IndexerRequestOptions {
  signal?: AbortSignal;
}

export interface FaucetClaimResponse {
  ok: true;
  address: string;
  amount_lem: number;
  balance_lem: number;
  claim_id: number;
  cooldown_s: number;
  next_claim_at: number;
  claimed_at: number;
  day_utc: string;
  claims_today: number;
  max_claims_per_day: number;
  testnet_only: true;
  /** Phase 8 Wave 2A — real on-chain LECT1 mint created for a transparent `tut…` address. */
  mint_txid?: string | null;
  mint_state?: string;
  mint_error?: string;
}

/** `GET /v1/public/account` — confirmed + pending public LECT1 balance for one account. */
export interface PublicUtxoView {
  txid: string;
  vout: number;
  value_lem: number | string;
  height: number;
  finalized: boolean;
  spendable: boolean;
  reserved_by: string | null;
}

export interface PublicPendingIncoming {
  txid: string;
  value_lem: number | string;
  vout: number;
}

export interface PublicAccountResponse {
  ok: true;
  account_id: string;
  address?: string;
  confirmed_lem: number | string;
  pending_in_lem: number | string;
  pending_out_lem: number | string;
  finalized_height: number;
  height: number;
  utxo_count: number;
  utxos: PublicUtxoView[];
  incoming_pending: PublicPendingIncoming[];
}

/** `POST /v1/submit` (LECT1 binary) — accepted into the public mempool. */
export interface PublicSubmitResponse {
  ok: true;
  txid: string;
  state: 'accepted' | string;
  kind: 'public' | 'mint' | string;
  duplicate?: boolean;
}

export interface FaucetBalanceResponse {
  ok: true;
  address: string;
  balance_lem: number;
  claim_count: number;
  last_claim_at: number | null;
  next_claim_at: number | null;
  cooldown_remaining_s: number;
  cooldown_s: number;
  day_utc: string;
  claims_today: number;
  max_claims_per_day: number;
  testnet_only: true;
}

/** Validate the PUBLIC receiving address argument before it is put in a body or query. */
function assertPublicAddressArg(address: string): void {
  if (typeof address !== 'string' || address.length < 10 || address.length > 4096 || !/^[a-z0-9]+$/.test(address)) {
    throw new IndexerError('E-0101', 'faucet requires a public Lemonz address (bech32m zu…/tu…)', 0);
  }
}

/** Strict typed indexer client over the protected transport. */
/** Phase 10 Wave 2B — token / AMM API response shapes (mirror apps/cloud views). */
export interface TokenIconMeta {
  sha256: string;
  mime: 'image/png' | 'image/webp';
  width: number;
  height: number;
  byte_len: number;
  url: string;
}

export interface TokenView {
  asset_id: string;
  asset_id_short: string;
  symbol: string;
  name: string;
  decimals: number;
  total_supply: string;
  max_supply: string;
  initial_supply: string;
  minted_total: string;
  burned_total: string;
  mint_authority_pkh: string | null;
  freeze_authority_pkh: string | null;
  metadata_mutable: boolean;
  metadata_locked: boolean;
  official_testnet: boolean;
  testnet_demo?: boolean;
  unverified: boolean;
  verified?: 'testnet_demo' | 'unverified';
  has_icon: boolean;
  icon_sha256: string | null;
  icon_mime: string | null;
  icon: TokenIconMeta | null;
  description: string;
  metadata_hash: string;
  creator_pkh: string;
  creator_pk: string;
  creation_txid: string;
  created_height: number;
  holders: number;
  labels?: string[];
}

export interface TokenListResponse {
  ok: boolean;
  total: number;
  limit: number;
  offset: number;
  tokens: TokenView[];
}

export interface PoolAssetDescriptor {
  asset_id: string;
  symbol: string;
  name: string;
  decimals: number;
  native: boolean;
  official_testnet: boolean;
  unverified: boolean;
  icon_url: string | null;
}

export interface PoolView {
  pair_id: string;
  asset_a: PoolAssetDescriptor;
  asset_b: PoolAssetDescriptor;
  reserve_a: string;
  reserve_b: string;
  spot: { asset_b_per_asset_a: string; asset_a_per_asset_b: string };
  lp_supply: string;
  lp_locked: string;
  lp_locked_pkh: string;
  fee_bps: number;
  swap_count: number;
  created_height: number;
  last_swap_height: number | null;
  volume_a: string;
  volume_b: string;
  k_last: string | null;
  seed: string | null;
  labels: string[];
}

export interface TokenDetailResponse {
  ok: boolean;
  asset: TokenView;
  pool: PoolView | null;
}

export interface TokenBalancesResponse {
  ok: boolean;
  account_id: string;
  balances: Array<{
    asset_id: string;
    asset_id_short: string;
    symbol: string;
    name: string;
    decimals: number;
    balance: string;
    frozen: boolean;
    updated_height: number;
    official_testnet: boolean;
    unverified: boolean;
    icon: Omit<TokenIconMeta, 'url'> & { url: string } | null;
  }>;
}

export interface PoolsListResponse {
  ok: boolean;
  total: number;
  limit: number;
  offset: number;
  pools: PoolView[];
}

export interface PoolDetailResponse {
  ok: boolean;
  pool: PoolView;
}

export interface PoolQuoteResponse {
  ok: boolean;
  pair_id: string;
  direction: number;
  asset_in: string;
  asset_out: string;
  amount_in: string;
  amount_out: string;
  fee_bps: number;
  reserve_in: string;
  reserve_out: string;
  spot_price: string;
  price_impact_bps: number;
  note?: string;
}

export interface TokenIconUploadResponse {
  ok: boolean;
  sha256?: string;
  mime?: string;
  width?: number;
  height?: number;
  byte_len?: number;
  icon?: { sha256: string; mime: string; width: number; height: number; byte_len: number };
}

export interface TokenTxSubmitResponse {
  ok: boolean;
  txid?: string;
  state?: string;
  kind?: string;
  duplicate?: boolean;
}

export class IndexerClient {
  private readonly etagCache = new Map<string, { etag: string; body: unknown }>();

  /** Node/genesis-namespaced ETag cache key (Agent #630). */
  private etagKey(path: string): string {
    const node = this.lastLoad?.nodeId ?? '';
    const genesis = this.lastLoad?.genesis ?? '';
    return `${node}|${genesis}|${path}`;
  }

  /** Visible for tests: number of cached ETag entries. */
  get etagCacheSize(): number {
    return this.etagCache.size;
  }
  /** Parsed `X-LEC-*` info for the most recent response (drives LoadBadge). */
  lastLoad: LoadHeaderInfo | null = null;
  /** Unified telemetry snapshot of the most recent response. */
  lastTelemetry: EdgeTelemetry | null = null;

  constructor(private readonly transport: TransportController) {}

  private async getJson<T>(path: string, opts: IndexerRequestOptions = {}): Promise<T> {
    // Agent #630: key the ETag cache by the last seen node/genesis so a failover to a
    // different node can never replay another node's 304 body.
    const cacheKey = this.etagKey(path);
    const cached = this.etagCache.get(cacheKey);
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (cached?.etag) headers['If-None-Match'] = cached.etag;
    const res = await this.transport.fetch(path, { headers, signal: opts.signal });

    const loadInfo = parseLoadHeaders(res.headers);
    this.lastLoad = loadInfo;
    this.lastTelemetry = {
      load: loadInfo.level,
      rawLoad: loadInfo.raw,
      quota: loadInfo.quota,
      failoverUrl: loadInfo.failoverUrl,
      failoverRejected: loadInfo.failoverRejected,
      nodeId: loadInfo.nodeId,
      genesis: loadInfo.genesis,
      cache: loadInfo.cache,
      retryAfterSec: parseRetryAfter(res.headers.get('retry-after')),
      etag: res.headers.get('etag'),
      status: res.status,
      path,
      at: Date.now(),
    };

    if (res.status === 304) {
      if (cached) return cached.body as T;
      throw new IndexerError('E-0404', 'indexer returned 304 without a cached entity', 304);
    }

    let body: unknown = null;
    // Agent #630: never call res.json() on a non-JSON body (e.g. an HTML SPA fallback).
    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    const jsonLike = contentType === '' || contentType.includes('json') || contentType.includes('text/plain');
    if (jsonLike) {
      try {
        body = await res.json();
      } catch {
        body = null;
      }
    } else {
      body = null;
    }
    if (!res.ok) {
      const e = (body ?? {}) as IndexerErrorBody;
      const loadState = loadInfo.level;
      const fallbackCode =
        res.status === 503
          ? loadState === 'shed'
            ? 'E-1107'
            : 'E-1102'
          : res.status === 429
            ? 'E-1101'
            : 'E-0404';
      const meta: IndexerErrorMeta = { loadState };
      if (this.lastTelemetry.retryAfterSec !== null) meta.retryAfterSec = this.lastTelemetry.retryAfterSec;
      if (meta.retryAfterSec === undefined) {
        const bodyRetry = retryAfterFromErrorBody(e);
        if (bodyRetry !== undefined) meta.retryAfterSec = bodyRetry;
      }
      if (loadInfo.failoverUrl) meta.failoverUrl = loadInfo.failoverUrl;
      throw new IndexerError(
        e.error?.lec_code ?? e.lec_code ?? fallbackCode,
        e.error?.message ?? e.message ?? `indexer returned HTTP ${res.status}`,
        res.status,
        meta,
      );
    }
    if (body === null || typeof body !== 'object') {
      // A 200 HTML fallback (e.g. an unconfigured SPA route) is not live indexer data.
      throw new IndexerError('E-0404', 'indexer returned a non-JSON response', res.status);
    }
    const etag = res.headers.get('etag');
    if (etag) {
      // Only a bounded in-memory cache (per client instance, cleared on reload).
      // Agent #630: FIFO-evict the oldest entry instead of clearing the whole cache.
      if (this.etagCache.size >= 32) {
        const oldest = this.etagCache.keys().next().value;
        if (oldest !== undefined) this.etagCache.delete(oldest);
      }
      this.etagCache.set(this.etagKey(path), { etag, body });
    }
    const obj = body as { snapshot?: SnapshotInfo };
    if (obj.snapshot) obj.snapshot = normalizeSnapshotInfo(obj.snapshot);
    return body as T;
  }

  // ---- Legacy live-testnet indexer endpoints --------------------------------------------

  tip(opts?: IndexerRequestOptions): Promise<TipResponse> {
    return this.getJson('/v1/tip', opts);
  }
  valuePools(): Promise<ValuePools> {
    return this.getJson('/v1/value-pools');
  }
  feeSchedule(): Promise<FeeScheduleResponse> {
    return this.getJson('/v1/fee-schedule');
  }
  header(height: number): Promise<HeaderResponse> {
    assertNonNegativeInt('height', height);
    return this.getJson(`/v1/headers/${encodeURIComponent(String(height))}`);
  }
  /** Wallet sync page (`count` ≤ indexer page max). */
  async compact(start: number, count: number, opts?: IndexerRequestOptions): Promise<CompactPageResponse> {
    assertNonNegativeInt('start', start);
    assertNonNegativeInt('count', count);
    const path = `/v1/compact?start=${start}&count=${count}`;
    assertWalletSyncPath(path);
    const raw = await this.getJson<CompactPageResponse>(path, opts);
    return normalizeCompactPageResponse(raw);
  }
  /** Subtrees page for grafting. */
  subtrees(pool: number, start: number, count: number): Promise<SubtreesResponse> {
    assertNonNegativeInt('pool', pool);
    assertNonNegativeInt('start', start);
    assertNonNegativeInt('count', count);
    const path = `/v1/subtrees?pool=${pool}&start=${start}&count=${count}`;
    assertWalletSyncPath(path);
    return this.getJson(path);
  }

  /**
   * POST a strict JSON body (used only for the testnet faucet claim) with the same
   * fail-closed error mapping as `getJson`. Never caches (no ETag).
   */
  private async postJson<T>(path: string, payload: unknown, opts: IndexerRequestOptions = {}): Promise<T> {
    const res = await this.transport.fetch(path, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: opts.signal,
    });
    const loadInfo = parseLoadHeaders(res.headers);
    this.lastLoad = loadInfo;
    this.lastTelemetry = {
      load: loadInfo.level,
      rawLoad: loadInfo.raw,
      quota: loadInfo.quota,
      failoverUrl: loadInfo.failoverUrl,
      failoverRejected: loadInfo.failoverRejected,
      nodeId: loadInfo.nodeId,
      genesis: loadInfo.genesis,
      cache: loadInfo.cache,
      retryAfterSec: parseRetryAfter(res.headers.get('retry-after')),
      etag: res.headers.get('etag'),
      status: res.status,
      path,
      at: Date.now(),
    };
    let body: unknown = null;
    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    const jsonLike = contentType === '' || contentType.includes('json') || contentType.includes('text/plain');
    if (jsonLike) {
      try {
        body = await res.json();
      } catch {
        body = null;
      }
    }
    if (!res.ok) {
      const e = (body ?? {}) as IndexerErrorBody;
      const loadState = loadInfo.level;
      const fallbackCode =
        res.status === 503
          ? loadState === 'shed'
            ? 'E-1107'
            : 'E-1102'
          : res.status === 429
            ? 'E-1101'
            : 'E-0404';
      const meta: IndexerErrorMeta = { loadState };
      if (this.lastTelemetry.retryAfterSec !== null) meta.retryAfterSec = this.lastTelemetry.retryAfterSec;
      if (meta.retryAfterSec === undefined) {
        const bodyRetry = retryAfterFromErrorBody(e);
        if (bodyRetry !== undefined) meta.retryAfterSec = bodyRetry;
      }
      if (loadInfo.failoverUrl) meta.failoverUrl = loadInfo.failoverUrl;
      throw new IndexerError(
        e.error?.lec_code ?? e.lec_code ?? fallbackCode,
        e.error?.message ?? e.message ?? `indexer returned HTTP ${res.status}`,
        res.status,
        meta,
      );
    }
    if (body === null || typeof body !== 'object') {
      throw new IndexerError('E-0404', 'indexer returned a non-JSON response', res.status);
    }
    return body as T;
  }

  // ---- Testnet-only faucet endpoints -------------------------------------------------

  /**
   * `POST /v1/faucet` — request the fixed testnet drip for the wallet's PUBLIC receiving
   * address. Never sends a seed phrase, viewing key or any private material.
   */
  async faucetClaim(address: string, opts: IndexerRequestOptions = {}): Promise<FaucetClaimResponse> {
    assertPublicAddressArg(address);
    return this.postJson('/v1/faucet', { address }, opts);
  }

  /** `GET /v1/faucet/balance?address=…` — server-persisted testnet faucet balance. */
  async faucetBalance(address: string, opts: IndexerRequestOptions = {}): Promise<FaucetBalanceResponse> {
    assertPublicAddressArg(address);
    return this.getJson(`/v1/faucet/balance?address=${encodeURIComponent(address)}`, opts);
  }

  // ---- Phase 8 Wave 2B — Public LEC (`LECT1`) endpoints -------------------------------

  /**
   * `GET /v1/public/account?address=tut…` (or `?account_id=<40hex>`) — confirmed UTXOs,
   * confirmed balance and pending incoming/outgoing. Transparent = PUBLIC, never private.
   */
  async publicAccount(addressOrAccountId: string, opts: IndexerRequestOptions = {}): Promise<PublicAccountResponse> {
    let path: string;
    if (typeof addressOrAccountId !== 'string') {
      throw new IndexerError('E-0101', 'public account requires a tut… address or 40-hex account_id', 0);
    }
    const v = addressOrAccountId.trim();
    if (/^[0-9a-fA-F]{40}$/.test(v)) {
      path = `/v1/public/account?account_id=${v.toLowerCase()}`;
    } else if (/^tut1[a-z0-9]{42}$/.test(v)) {
      path = `/v1/public/account?address=${encodeURIComponent(v)}`;
    } else {
      throw new IndexerError('E-0101', 'public account requires a testnet transparent tut… address or 40-hex account_id', 0);
    }
    return this.getJson<PublicAccountResponse>(path, opts);
  }

  /**
   * `POST /v1/submit` — submit a signed `LECT1` public transfer (binary wire,
   * `Content-Type: application/lect1`). The edge verifies the Ed25519 signature and
   * enqueues it in the public mempool (never `/v1/tx/{txid}` lookups).
   */
  async submitPublicTx(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<PublicSubmitResponse> {
    if (!(bytes instanceof Uint8Array) || bytes.length < 213 || bytes.length > 8192) {
      throw new IndexerError('E-0106', 'LECT1 tx bytes must be 213..8192 B', 0);
    }
    for (let i = 0; i < 5; i++) {
      if (bytes[i] !== 'LECT1'.charCodeAt(i)) {
        throw new IndexerError('E-0106', 'LECT1 tx magic mismatch', 0);
      }
    }
    return this.postBinary<PublicSubmitResponse>('/v1/submit', bytes, 'application/lect1', opts);
  }

  /**
   * `POST /v1/submit` — submit a signed `LECT1` v1 `kind=3` SHIELD tx (binary wire,
   * `Content-Type: application/lecshield1`, 225..4096 B). Only `cm_out` +
   * `shield_value_lem` cross the wire — never `rho`/`rcm`/`owner_pk`/`nk`. Single
   * upstream POST (no auto-retry); the caller keeps the `pending_shield` note encrypted.
   */
  async submitShieldTx(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<PublicSubmitResponse> {
    if (!(bytes instanceof Uint8Array) || bytes.length < 225 || bytes.length > 4096) {
      throw new IndexerError('E-1106', 'LECT1 shield tx bytes must be 225..4096 B', 0);
    }
    for (let i = 0; i < 5; i++) {
      if (bytes[i] !== 'LECT1'.charCodeAt(i)) {
        throw new IndexerError('E-1103', 'LECT1 shield tx magic mismatch', 0);
      }
    }
    if (bytes[5] !== 1 || bytes[6] !== 3 || bytes[7] !== 0) {
      throw new IndexerError('E-1103', 'LECT1 shield tx must be v1 kind=3 reserved=0', 0);
    }
    return this.postBinary<PublicSubmitResponse>('/v1/submit', bytes, 'application/lecshield1', opts);
  }

  // ---- Phase 8B — Shielded pool (`LECS1`, BN254 Groth16) endpoints --------------------

  /** `GET /v1/shielded/status` — live shielded NCT size/root, nullifiers, tx/block counts, mempool. */
  shieldedStatus(opts: IndexerRequestOptions = {}): Promise<ShieldedStatusResponse> {
    return this.getJson<ShieldedStatusResponse>('/v1/shielded/status', opts);
  }

  /** `GET /v1/shielded/params` — pinned vk2/vk8 hashes, domain id, setup label, empty root. */
  shieldedParams(opts: IndexerRequestOptions = {}): Promise<ShieldedParamsResponse> {
    return this.getJson<ShieldedParamsResponse>('/v1/shielded/params', opts);
  }

  /**
   * `GET /v1/shielded/leaves?from=&limit=` — canonical NCT leaf pages (limit 1..512)
   * used by the browser wallet to rebuild the depth-32 BN254 Merkle path locally.
   */
  shieldedLeaves(from: number = 0, limit: number = 512, opts: IndexerRequestOptions = {}): Promise<ShieldedLeavesResponse> {
    assertNonNegativeInt('from', from);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 512) {
      throw new IndexerError('E-0106', 'shielded leaves limit must be an integer in 1..512', 0);
    }
    return this.getJson<ShieldedLeavesResponse>(`/v1/shielded/leaves?from=${from}&limit=${limit}`, opts);
  }

  /**
   * `POST /v1/faucet/voucher` — Client-Blind Mint: only the locally computed note
   * commitment `cm_hex` crosses the wire; `rho`/`rcm`/`nk` stay on the device.
   */
  shieldedFaucetMint(cmHex: string, opts: IndexerRequestOptions = {}): Promise<ShieldedFaucetMintResponse> {
    const v = typeof cmHex === 'string' ? cmHex.trim().toLowerCase() : '';
    if (!/^[0-9a-f]{64}$/.test(v)) {
      throw new IndexerError('E-0106', 'cm_hex must be 64 lowercase hex chars (32-byte LE BN254 Fr)', 0);
    }
    return this.postJson<ShieldedFaucetMintResponse>('/v1/faucet/shielded', { cm_hex: v }, opts);
  }

  // ---- Phase 14D — MASP v3 (Shielded-Only) endpoints ----------------------------------

  /** `GET /v1/shielded/v3/params` — pinned MASP v3 hashes, domains, caps and cutover view. */
  shieldedV3Params(opts: IndexerRequestOptions = {}): Promise<ShieldedV3ParamsResponse> {
    return this.getJson<ShieldedV3ParamsResponse>('/v1/shielded/v3/params', opts);
  }

  /**
   * `GET /v1/masp/assets` — public registry of registered MASP v3 private assets
   * (turnstile metadata only: asset_id, symbol, name, decimals, total/max supply,
   * mint_enabled, created_height, txid + aggregate pending_count).
   */
  maspAssets(opts: IndexerRequestOptions = {}): Promise<MaspAssetsResponse> {
    return this.getJson<MaspAssetsResponse>('/v1/masp/assets', opts);
  }

  /**
   * `POST /v1/faucet/voucher` — Phase 14C voucher faucet (D-12). Returns a bearer
   * Ed25519-signed voucher `{nonce, value_lem, expiry_height, faucet_pk, voucher_sig,
   * voucher_digest, voucher_sign_message}` that the wallet proves locally into a
   * 388 B `LECM3` bundle (the recipient owner key never leaves the device).
   */
  faucetVoucher(opts: IndexerRequestOptions = {}): Promise<FaucetVoucherResponse> {
    return this.postJson<FaucetVoucherResponse>('/v1/faucet/voucher', {}, opts);
  }

  /**
   * `POST /v1/submit` with `Content-Type: application/lecs3` — a 420 B MASP v3
   * `LECS3` bundle (private transfer / burn / fee-burn shape). Single attempt.
   */
  submitLecs3(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<ShieldedSubmitResponse> {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 420) {
      throw new IndexerError('E-0106', 'LECS3 bundle must be exactly 420 B', 0);
    }
    for (let i = 0; i < 5; i++) {
      if (bytes[i] !== 'LECS3'.charCodeAt(i)) throw new IndexerError('E-0106', 'LECS3 magic mismatch', 0);
    }
    return this.postBinary<ShieldedSubmitResponse>('/v1/submit', bytes, 'application/lecs3', opts);
  }

  /**
   * `POST /v1/submit` with `Content-Type: application/lecm3` — a 388 B MASP v3
   * `LECM3` faucet-voucher mint bundle. Single attempt.
   */
  submitLecm3(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<ShieldedSubmitResponse> {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 388) {
      throw new IndexerError('E-0106', 'LECM3 bundle must be exactly 388 B', 0);
    }
    for (let i = 0; i < 5; i++) {
      if (bytes[i] !== 'LECM3'.charCodeAt(i)) throw new IndexerError('E-0106', 'LECM3 magic mismatch', 0);
    }
    return this.postBinary<ShieldedSubmitResponse>('/v1/submit', bytes, 'application/lecm3', opts);
  }

  /**
   * `POST /v1/submit` with `Content-Type: application/lecma1` — a `LECMA1` private
   * token-factory envelope (CREATE_ASSET / RENOUNCE_MINT / TRANSFER_OWNER). Single attempt.
   */
  submitLecma1(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<ShieldedSubmitResponse> {
    if (!(bytes instanceof Uint8Array) || bytes.length < 126 || bytes.length > 4096) {
      throw new IndexerError('E-0106', 'LECMA1 envelope must be 126..4096 B', 0);
    }
    for (let i = 0; i < 6; i++) {
      if (bytes[i] !== 'LECMA1'.charCodeAt(i)) throw new IndexerError('E-0106', 'LECMA1 magic mismatch', 0);
    }
    return this.postBinary<ShieldedSubmitResponse>('/v1/submit', bytes, 'application/lecma1', opts);
  }

  /**
   * `POST /v1/submit` — submit a raw `LECS1` shielded bundle (binary wire,
   * `Content-Type: application/lecs1`). The edge re-verifies the BN254 Groth16 proof
   * through the pinned gate before enqueueing it in the shielded mempool. This client
   * only checks the wire header/length locally; it never invents a proof.
   */
  async submitShieldedBundle(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<ShieldedSubmitResponse> {
    if (!(bytes instanceof Uint8Array) || bytes.length < 404 || bytes.length > 1172) {
      throw new IndexerError('E-0106', 'LECS1 bundle bytes must be 404..1172 B', 0);
    }
    for (let i = 0; i < 5; i++) {
      if (bytes[i] !== 'LECS1'.charCodeAt(i)) {
        throw new IndexerError('E-0106', 'LECS1 bundle magic mismatch', 0);
      }
    }
    const kind = bytes[6];
    if (bytes[5] !== 1 || (kind !== 2 && kind !== 8) || bytes[7] !== 0) {
      throw new IndexerError('E-0106', 'LECS1 wire header invalid (version 1, kind 2|8, flags 0)', 0);
    }
    const expected = 148 + 128 * kind;
    if (bytes.length !== expected) {
      throw new IndexerError('E-0106', `LECS1 bundle length ${bytes.length} B != ${expected} B for kind ${kind}`, 0);
    }
    return this.postBinary<ShieldedSubmitResponse>('/v1/submit', bytes, 'application/lecs1', opts);
  }

  /**
   * Phase 9B — `POST /v1/submit` for a Circuit v2 `LECS2` bundle:
   *  - `mode: 'unshield'` ⇒ `Content-Type: application/lecunshield2` (exit only:
   *    `unshield_amount_lem > 0`), the ONLY Unshield carrier (circuit v2);
   *  - `mode: 'transfer'` ⇒ `Content-Type: application/lecs2` (z→z only:
   *    `unshield_amount_lem === 0`);
   *  - `mode: 'auto'` (default) derives the media from the 484/1,252-byte wire.
   * Only the wire header + exit fields are checked here (the edge re-parses the
   * bundle, runs `checkShieldedV2Policy`, the deadline pre-check and the pinned
   * `lec-groth16-gate-v2` pairing check). Single upstream POST, no auto-retry.
   */
  async submitShieldedV2(
    bytes: Uint8Array,
    opts: IndexerRequestOptions & { mode?: 'auto' | 'unshield' | 'transfer' } = {},
  ): Promise<ShieldedSubmitResponse> {
    const mode = opts.mode ?? 'auto';
    if (!(bytes instanceof Uint8Array)) {
      throw new IndexerError('E-1103', 'LECS2 bundle must be raw bytes', 0);
    }
    if (bytes.length > SHIELDED_V2_MAX_BUNDLE_BYTES) {
      throw new IndexerError('E-1106', `LECS2 bundle is ${bytes.length} B > ${SHIELDED_V2_MAX_BUNDLE_BYTES} B cap`, 0);
    }
    const parsed = parseShieldedBundleV2(bytes);
    if (!parsed.ok) {
      throw new IndexerError(parsed.code, parsed.message, 0);
    }
    const isExit = parsed.meta.unshieldAmountLem > 0n;
    if (mode === 'unshield' && !isExit) {
      throw new IndexerError('E-1103', 'application/lecunshield2 carries only exit bundles (unshield_amount_lem > 0)', 0);
    }
    if (mode === 'transfer' && isExit) {
      throw new IndexerError('E-1103', 'application/lecs2 carries only z→z bundles (unshield_amount_lem == 0); use lecunshield2', 0);
    }
    const contentType = isExit ? LECUNSHIELD2_MEDIA_TYPE : LECS2_MEDIA_TYPE;
    return this.postBinary<ShieldedSubmitResponse>('/v1/submit', bytes, contentType, opts);
  }

  /** Convenience alias: submit an Unshield (z→t) `LECS2` exit bundle (`application/lecunshield2`). */
  submitUnshieldV2(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<ShieldedSubmitResponse> {
    return this.submitShieldedV2(bytes, { ...opts, mode: 'unshield' });
  }

  /** Shared binary POST handler for `/v1/submit` (`LECT1` + `LECS1`): telemetry + fail-closed errors. */
  private async postBinary<T>(
    path: string,
    bytes: Uint8Array,
    contentType: string,
    opts: IndexerRequestOptions = {},
  ): Promise<T> {
    const res = await this.transport.fetch(path, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': contentType },
      body: bytes as unknown as BodyInit,
      signal: opts.signal,
    });
    const loadInfo = parseLoadHeaders(res.headers);
    this.lastLoad = loadInfo;
    this.lastTelemetry = {
      load: loadInfo.level,
      rawLoad: loadInfo.raw,
      quota: loadInfo.quota,
      failoverUrl: loadInfo.failoverUrl,
      failoverRejected: loadInfo.failoverRejected,
      nodeId: loadInfo.nodeId,
      genesis: loadInfo.genesis,
      cache: loadInfo.cache,
      retryAfterSec: parseRetryAfter(res.headers.get('retry-after')),
      etag: res.headers.get('etag'),
      status: res.status,
      path,
      at: Date.now(),
    };
    let body: unknown = null;
    const resContentType = (res.headers.get('content-type') ?? '').toLowerCase();
    if (resContentType === '' || resContentType.includes('json') || resContentType.includes('text/plain')) {
      try {
        body = await res.json();
      } catch {
        body = null;
      }
    }
    if (!res.ok) {
      const e = (body ?? {}) as IndexerErrorBody;
      const loadState = loadInfo.level;
      const fallbackCode =
        res.status === 503 ? (loadState === 'shed' ? 'E-1107' : 'E-1102') : res.status === 429 ? 'E-1101' : 'E-0404';
      const meta: IndexerErrorMeta = { loadState };
      if (this.lastTelemetry.retryAfterSec !== null) meta.retryAfterSec = this.lastTelemetry.retryAfterSec;
      if (meta.retryAfterSec === undefined) {
        const bodyRetry = retryAfterFromErrorBody(e);
        if (bodyRetry !== undefined) meta.retryAfterSec = bodyRetry;
      }
      if (loadInfo.failoverUrl) meta.failoverUrl = loadInfo.failoverUrl;
      throw new IndexerError(
        e.error?.lec_code ?? e.lec_code ?? fallbackCode,
        e.error?.message ?? e.message ?? `indexer returned HTTP ${res.status}`,
        res.status,
        meta,
      );
    }
    if (body === null || typeof body !== 'object') {
      throw new IndexerError('E-0404', 'indexer returned a non-JSON response', res.status);
    }
    return body as T;
  }

  // ---- Cloud-LEC (apps/cloud) endpoints -------------------------------------------------

  /** `GET /health` — node identity / pins (genesis_hash, pvk_sha256, circuit_version). */
  health(): Promise<CloudHealthResponse> {
    return this.getJson('/health');
  }
  /** `GET /v1/status` — chain + quota + sync/archive status. */
  status(): Promise<CloudStatusResponse> {
    return this.getJson('/v1/status');
  }
  /** `GET /v1/pow` — LWMA window + expected next target for BYOC miners. */
  pow(): Promise<CloudPowResponse> {
    return this.getJson('/v1/pow');
  }
  /**
   * `GET /v1/bundles/:height` — archive receipt + bundle bytes (hex), or the honest
   * `archive_published: false` SQLite block summary when the epoch bundle is not yet
   * published (Phase 17B).
   */
  bundle(height: number): Promise<CloudBundleAnyResponse> {
    assertNonNegativeInt('height', height);
    return this.getJson(`/v1/bundles/${encodeURIComponent(String(height))}`);
  }
  /** `GET /v1/peers` — signed PeerCards (validated, never auto-trusted). */
  async peers(): Promise<CloudPeersResponse> {
    const raw = await this.getJson<CloudPeersResponse>('/v1/peers');
    return { ...raw, cards: Array.isArray(raw.cards) ? raw.cards : [] };
  }

  /**
   * Explorer decode is local-only: deliberately refuses to fetch `/v1/tx/{txid}` or
   * any path containing secrets (Agent #314). Always throws.
   */
  // ---- Phase 10 Wave 2B — token factory / balances / AMM pools ---------------------------

  /** `GET /v1/tokens` — public token list (optional creator/owner 40-hex filters). */
  async listTokens(
    params: { limit?: number; offset?: number; creator?: string; owner?: string } = {},
    opts: IndexerRequestOptions = {},
  ): Promise<TokenListResponse> {
    const q = new URLSearchParams();
    if (params.limit !== undefined) {
      if (!Number.isSafeInteger(params.limit) || params.limit < 0 || params.limit > 100) {
        throw new IndexerError('E-1103', 'limit must be an integer 0..100', 0);
      }
      q.set('limit', String(params.limit));
    }
    if (params.offset !== undefined) {
      if (!Number.isSafeInteger(params.offset) || params.offset < 0) {
        throw new IndexerError('E-1103', 'offset must be a non-negative integer', 0);
      }
      q.set('offset', String(params.offset));
    }
    if (params.creator) {
      if (!/^[0-9a-fA-F]{40}$/.test(params.creator)) throw new IndexerError('E-1103', 'creator must be 40-hex account id', 0);
      q.set('creator', params.creator.toLowerCase());
    }
    if (params.owner) {
      if (!/^[0-9a-fA-F]{40}$/.test(params.owner)) throw new IndexerError('E-1103', 'owner must be 40-hex account id', 0);
      q.set('owner', params.owner.toLowerCase());
    }
    const qs = q.toString();
    return this.getJson<TokenListResponse>(`/v1/tokens${qs ? `?${qs}` : ''}`, opts);
  }

  /** `GET /v1/tokens/:asset_id` — token detail + its canonical pool. */
  async getToken(assetId: string, opts: IndexerRequestOptions = {}): Promise<TokenDetailResponse> {
    const id = String(assetId ?? '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(id)) throw new IndexerError('E-1103', 'asset_id must be 64 hex chars', 0);
    return this.getJson<TokenDetailResponse>(`/v1/tokens/${id}`, opts);
  }

  /** `POST /v1/tokens/icon` — raw PNG/WebP binary upload (≤ 32,768 B). */
  async uploadTokenIcon(
    bytes: Uint8Array,
    mime: 'image/png' | 'image/webp',
    opts: IndexerRequestOptions = {},
  ): Promise<TokenIconUploadResponse> {
    if (mime !== 'image/png' && mime !== 'image/webp') {
      throw new IndexerError('E-1103', 'icon Content-Type must be image/png or image/webp', 0);
    }
    if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > MAX_ICON_BYTES) {
      throw new IndexerError('E-1106', `icon bytes must be 1..${MAX_ICON_BYTES} B`, 0);
    }
    return this.postBinary<TokenIconUploadResponse>('/v1/tokens/icon', bytes, mime, opts);
  }

  /** `GET /v1/balances/:account_id` — token balances held by a 20-byte account id. */
  async getAccountTokenBalances(accountId: string, opts: IndexerRequestOptions = {}): Promise<TokenBalancesResponse> {
    const id = String(accountId ?? '').trim().toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(id)) throw new IndexerError('E-1103', 'account_id must be 40 hex chars', 0);
    return this.getJson<TokenBalancesResponse>(`/v1/balances/${id}`, opts);
  }

  /** `GET /v1/pools` — live AMM pools. */
  async listPools(params: { limit?: number; offset?: number } = {}, opts: IndexerRequestOptions = {}): Promise<PoolsListResponse> {
    const q = new URLSearchParams();
    if (params.limit !== undefined) {
      if (!Number.isSafeInteger(params.limit) || params.limit < 0 || params.limit > 100) {
        throw new IndexerError('E-1103', 'limit must be an integer 0..100', 0);
      }
      q.set('limit', String(params.limit));
    }
    if (params.offset !== undefined) {
      if (!Number.isSafeInteger(params.offset) || params.offset < 0) {
        throw new IndexerError('E-1103', 'offset must be a non-negative integer', 0);
      }
      q.set('offset', String(params.offset));
    }
    const qs = q.toString();
    return this.getJson<PoolsListResponse>(`/v1/pools${qs ? `?${qs}` : ''}`, opts);
  }

  /** `GET /v1/pools/:pair_id` — one pool detail. */
  async getPool(pairId: string, opts: IndexerRequestOptions = {}): Promise<PoolDetailResponse> {
    const id = String(pairId ?? '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(id)) throw new IndexerError('E-1103', 'pair_id must be 64 hex chars', 0);
    return this.getJson<PoolDetailResponse>(`/v1/pools/${id}`, opts);
  }

  /** `GET /v1/pools/quote?pair_id=&direction=&amount_in=` — live reserve-based quote. */
  async quoteSwap(
    pairId: string,
    direction: 0 | 1,
    amountIn: bigint | string,
    opts: IndexerRequestOptions = {},
  ): Promise<PoolQuoteResponse> {
    const id = String(pairId ?? '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(id)) throw new IndexerError('E-1103', 'pair_id must be 64 hex chars', 0);
    if (direction !== 0 && direction !== 1) throw new IndexerError('E-1103', 'direction must be 0 or 1', 0);
    const amt = typeof amountIn === 'bigint' ? amountIn.toString() : String(amountIn).trim();
    if (!/^\d{1,17}$/.test(amt) || BigInt(amt) <= 0n) throw new IndexerError('E-1103', 'amount_in must be a positive decimal integer', 0);
    return this.getJson<PoolQuoteResponse>(
      `/v1/pools/quote?pair_id=${id}&direction=${direction}&amount_in=${amt}`,
      opts,
    );
  }

  /** `POST /v1/submit` — signed `LECTK1` token tx (`Content-Type: application/lectk1`, ≤ 40 KiB). */
  async submitLectK1(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<TokenTxSubmitResponse> {
    if (!(bytes instanceof Uint8Array) || bytes.length < 6 || bytes.length > LECTK1_SUBMIT_MAX_BYTES) {
      throw new IndexerError('E-1106', `LECTK1 tx bytes must be 6..${LECTK1_SUBMIT_MAX_BYTES} B`, 0);
    }
    for (let i = 0; i < LECTK1_MAGIC.length; i++) {
      if (bytes[i] !== LECTK1_MAGIC.charCodeAt(i)) throw new IndexerError('E-1103', 'LECTK1 tx magic mismatch', 0);
    }
    return this.postBinary<TokenTxSubmitResponse>('/v1/submit', bytes, LECTK1_MEDIA_TYPE, opts);
  }

  /** `POST /v1/submit` — signed `LECAMM1` AMM tx (`Content-Type: application/lecamm1`, ≤ 4 KiB). */
  async submitLecAmm1(bytes: Uint8Array, opts: IndexerRequestOptions = {}): Promise<TokenTxSubmitResponse> {
    if (!(bytes instanceof Uint8Array) || bytes.length < 7 || bytes.length > LECAMM1_SUBMIT_MAX_BYTES) {
      throw new IndexerError('E-1106', `LECAMM1 tx bytes must be 7..${LECAMM1_SUBMIT_MAX_BYTES} B`, 0);
    }
    for (let i = 0; i < LECAMM1_MAGIC.length; i++) {
      if (bytes[i] !== LECAMM1_MAGIC.charCodeAt(i)) throw new IndexerError('E-1103', 'LECAMM1 tx magic mismatch', 0);
    }
    return this.postBinary<TokenTxSubmitResponse>('/v1/submit', bytes, LECAMM1_MEDIA_TYPE, opts);
  }

  fetchTxById(txid: string): never {
    throw new IndexerError(
      'E-0404',
      `tx lookup by id is disabled for privacy (txid=${txid.slice(0, 8)}…); decode locally from compact data`,
      0,
    );
  }
}

/**
 * Validate & normalize a peer card URL for display/selection. A card is locked
 * (unselectable) when its `genesis_hash` (or optional `pvk_sha256`) does not match
 * the node pins from `/v1/status` or `/health`.
 */
export interface PeerCardVerdict {
  selectable: boolean;
  mismatch: boolean;
  reasons: string[];
  urlOk: boolean;
}

export function evaluatePeerCard(
  card: CloudPeerCard,
  pins: { genesisHash?: string | null; pvkSha256?: string | null; nowSec?: number },
): PeerCardVerdict {
  const reasons: string[] = [];
  let mismatch = false;
  if (pins.genesisHash && card.genesis_hash && card.genesis_hash.toLowerCase() !== pins.genesisHash.toLowerCase()) {
    mismatch = true;
    reasons.push('genesis_hash mismatch');
  }
  if (pins.pvkSha256 && card.pvk_sha256 && card.pvk_sha256.toLowerCase() !== pins.pvkSha256.toLowerCase()) {
    mismatch = true;
    reasons.push('pvk_sha256 mismatch');
  }
  const urlOk = isHttpsOrigin(card.url) || (() => {
    try {
      const u = new URL(card.url);
      return u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]');
    } catch {
      return false;
    }
  })();
  if (!urlOk) reasons.push('node url is not https/loopback');
  const expired = typeof pins.nowSec === 'number' && Number.isFinite(card.valid_until) && card.valid_until < pins.nowSec;
  if (expired) reasons.push('peer card expired');
  return { selectable: !mismatch && urlOk && !expired, mismatch, reasons, urlOk };
}
