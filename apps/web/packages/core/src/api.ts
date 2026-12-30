/**
 * Indexer REST types + `IndexerClient` (wallet syncs ONLY via `/v1/compact` and
 * `/v1/subtrees`; it NEVER calls `/v1/tx/{txid}`).
 */
import type { TransportController } from './trust';

export const WALLET_SYNC_PATHS = ['/v1/compact', '/v1/subtrees'] as const;

/** Enforce the wallet privacy allowlist on a request path (no query secrets). */
export function assertWalletSyncPath(path: string): void {
  const clean = path.split('?')[0] ?? '';
  if (!(WALLET_SYNC_PATHS as readonly string[]).includes(clean)) {
    throw new Error(`wallet sync is only allowed via /v1/compact and /v1/subtrees (got ${clean})`);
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
  note_tree_size?: number;
  nullifier_tree_size?: number;
  finality_state?: 'FINALIZED_QC' | 'POW_UNFINALIZED' | string;
  validator_bitmap?: string;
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

export interface IndexerErrorBody {
  error?: { lec_code?: string; message?: string };
  ok?: boolean;
  lec_code?: string;
  message?: string;
}

/** Error thrown by `IndexerClient` carrying the indexer's `E-xxxx` code. */
export class IndexerError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = 'IndexerError';
  }
}

/** Strict typed indexer client over the protected transport. */
export class IndexerClient {
  constructor(private readonly transport: TransportController) {}

  private async getJson<T>(path: string): Promise<T> {
    const res = await this.transport.fetch(path, { headers: { Accept: 'application/json' } });
    let body: unknown = null;
    try {
      body = await res.json();
    } catch {
      body = null;
    }
    if (!res.ok) {
      const e = (body ?? {}) as IndexerErrorBody;
      throw new IndexerError(
        e.error?.lec_code ?? e.lec_code ?? (res.status === 404 ? 'E-0404' : 'E-0404'),
        e.error?.message ?? e.message ?? `indexer returned HTTP ${res.status}`,
        res.status,
      );
    }
    if (body === null || typeof body !== 'object') {
      // A 200 HTML fallback (e.g. an unconfigured SPA route) is not live indexer data.
      throw new IndexerError('E-0404', 'indexer returned a non-JSON response', res.status);
    }
    const obj = body as { snapshot?: SnapshotInfo };
    if (obj.snapshot) obj.snapshot = normalizeSnapshotInfo(obj.snapshot);
    return body as T;
  }

  tip(): Promise<TipResponse> {
    return this.getJson('/v1/tip');
  }
  valuePools(): Promise<ValuePools> {
    return this.getJson('/v1/value-pools');
  }
  feeSchedule(): Promise<FeeScheduleResponse> {
    return this.getJson('/v1/fee-schedule');
  }
  header(height: number): Promise<HeaderResponse> {
    return this.getJson(`/v1/headers/${encodeURIComponent(String(height))}`);
  }
  /** Wallet sync page (`count` ≤ indexer page max). */
  async compact(start: number, count: number): Promise<CompactPageResponse> {
    const path = `/v1/compact?start=${start}&count=${count}`;
    assertWalletSyncPath(path);
    const raw = await this.getJson<CompactPageResponse>(path);
    return normalizeCompactPageResponse(raw);
  }
  /** Subtrees page for grafting. */
  subtrees(pool: number, start: number, count: number): Promise<SubtreesResponse> {
    const path = `/v1/subtrees?pool=${pool}&start=${start}&count=${count}`;
    assertWalletSyncPath(path);
    return this.getJson(path);
  }
  /**
   * Explorer decode is local-only: deliberately refuses to fetch `/v1/tx/{txid}` or
   * any path containing secrets (Agent #314). Always throws.
   */
  fetchTxById(txid: string): never {
    throw new IndexerError(
      'E-0404',
      `tx lookup by id is disabled for privacy (txid=${txid.slice(0, 8)}…); decode locally from compact data`,
      0,
    );
  }
}
