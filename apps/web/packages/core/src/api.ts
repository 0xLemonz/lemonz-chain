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

export interface CompactBlockJson {
  height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
  note_tree_size: number;
  note_root: string;
  nullifier_tree_size: number;
  nullifier_root: string;
  finality: string;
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
  compact(start: number, count: number): Promise<CompactPageResponse> {
    const path = `/v1/compact?start=${start}&count=${count}`;
    assertWalletSyncPath(path);
    return this.getJson(path);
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
