/**
 * `lec-edge` — public Cloudflare Worker router (Cloud-LEC Phase 2 Wave 1).
 *
 * Routes (plan §5.4 + Wave 1 contract):
 *   GET  /health
 *   GET  /v1/tip
 *   GET  /v1/status
 *   POST /v1/submit                 (P0-04 pre-verify weight gate → 413 E-1112; strict 415 media-type gate)
 *   POST /v1/block                  (LEC-Light-PoW + LWMA + timestamp + shape gate + Groth16 gate;
 *                                    LECBLK3 shielded bundles are re-verified through the shielded gate;
 *                                    sends the canonical `body_root` to the DO)
 *   POST /v1/sync                   (peer branch sync: Worker-layer LECS1 Groth16 re-verification → DO /internal/sync)
 *   GET  /v1/pow                    (LWMA window + expected next target for miners)
 *   GET  /v1/compact?start&count     (compact block feed for the explorer, count ≤ 64)
 *   GET  /v1/subtrees?pool&start&count (wallet subtree grafting page, count ≤ 64)
 *   GET  /v1/headers/:height        (canonical header + state commitment at a height)
 *   GET  /v1/value-pools            (derived supply buckets + turnstile/value-pools roots)
 *   GET  /v1/fee-schedule           (fee step / marginal fee / interval)
 *   GET  /v1/bundles/:height        (edge Cache API: immutable hit / short negative 404 TTL)
 *   GET  /v1/archive/receipt/:epoch
 *   GET  /v1/peers
 *
 * Always (every response, including errors):
 *   X-LEC-Load: ok|warn|limit|shed · X-LEC-Quota: read=…;write=…;req=…;reset=…
 *   X-LEC-Failover (only in limit/shed, https-validated) · X-LEC-Node · X-LEC-Genesis
 *   Access-Control-Expose-Headers (Agent #551) · X-Robots-Tag: noindex, nofollow
 *   X-Content-Type-Options: nosniff · Referrer-Policy: no-referrer
 *   Cross-Origin-Resource-Policy: same-origin · Access-Control-Allow-Origin: * ONLY on the
 *   credential-free public read-only GET allowlist (`PUBLIC_CORS_GET_PATHS`: /health,
 *   /v1/tip, /v1/status, /v1/peers, /v1/shielded/status, /v1/shielded/v3/params,
 *   /v1/masp/assets); every write / faucet / tx / work route and every retired legacy route
 *   (/v1/tokens, /v1/pools, /v1/public/*) stays same-origin with zero ACAO (Wave 6 / P1-4).
 *
 * Sensitive query params (`viewkey`, `seed`, …) are rejected fail-closed with
 * 400 and never logged. Logs only contain method, pathname, status, duration.
 */

import {
  ACTION_V1_WIRE_LEN,
  ACTIVE_CIRCUIT_VERSION,
  BLOCK_CLIENT_BURST,
  BLOCK_CLIENT_REFILL_S,
  BOOTSTRAP_VALIDATORS,
  EPOCH_BLOCKS,
  ERROR_HTTP_STATUS,
  FINALITY_MODEL,
  LECT1_KIND_MINT,
  LECT1_KIND_SHIELD,
  LECSHIELD1_MEDIA_TYPE,
  LECUNSHIELD1_MEDIA_TYPE,
  LECS2_MEDIA_TYPE,
  LECUNSHIELD2_MEDIA_TYPE,
  LECS2_SUBMIT_MAX_BYTES,
  LECT1_SHIELD_MAX_TX_BYTES,
  LECT1_MAX_TX_BYTES,
  LECT1_NETWORK_ID,
  LECT1_VERSION,
  MAX_ACTION_WEIGHT,
  MAX_BLOCK_BYTES,
  MAX_BUNDLES_PER_BLOCK,
  MAX_TX_BODY_BYTES,
  PUBLIC_BLOCK_MAX_TXS,
  SENSITIVE_QUERY_PARAMS,
  SOLO_REQ_CAP,
  SYNC_MAX_VERIFY_WEIGHT,
  WORK_CACHE_TTL_SECONDS,
  WORK_CLIENT_BURST,
  WORK_CLIENT_REFILL_S,
  WORK_ROWS_READ_COST,
  X_LEC_EXPOSE_HEADERS,
  LecError,
  type LoadState,
  type QuotaLedgerView,
  type TipResponse,
} from './types';
import { sha256, toHex, fromHex, utf8Encode } from './crypto';
import { assertBlockShape, parseBundle, type ParsedBundle } from './bundle';
import {
  encodeLect1Tx,
  hasLect1Magic,
  lect1SigHash,
  lect1TxidHex,
  parseLect1Tx,
  verifyLect1Signatures,
} from './lect1';
import {
  LECAMM1_MEDIA_TYPE,
  LECAMM1_SUBMIT_MAX_BYTES,
  LECTK1_MEDIA_TYPE,
  LECTK1_SUBMIT_MAX_BYTES,
  MAX_ICON_BYTES,
  chainIdHashOf,
  hasLectK1Magic,
  parseLectK1Tx,
  verifyLectK1Signature,
} from './tokens';
import {
  hasLecAmm1Magic,
  parseLecAmm1Tx,
  verifyLecAmm1Signature,
} from './amm';
import { parsePublicTxAny, verifyPublicTxAny } from './public-tx';
import { PEER_SYNC_EXPORT_MAX_BLOCKS } from './peer-sync';
import {
  buildFinalityQc,
  deriveValidatorSeeds,
  resolveFaucetOperatorPubkey,
  resolveFaucetSeed,
  tryResolveFaucetOperatorPubkey,
  tryResolveValidatorPubkeys,
} from './finality';
import {
  CLOUD_HEADER_BYTES,
  LWMA1_N,
  assertEmptyBlockAllowed,
  computeBodyRootHex,
  encodeLightPowHeader,
  lwma1NextTarget,
  parseBlockWire,
  validateHeaderAgainstTip,
  windowTimestamps,
  type LightPowHeader,
} from './light-pow';
import {
  CloudProofVerifier,
  decodeBase64,
  type Groth16VerifierConfig,
  type PinnedCircuitKey,
} from './verifier';
import {
  SHIELDED_CIRCUIT_VERSION,
  SHIELDED_DOMAIN_ID,
  SHIELDED_MAX_ACTION_WEIGHT,
  SHIELDED_MAX_BUNDLE_BYTES,
  SHIELDED_MAX_BUNDLES_PER_BLOCK,
  SHIELDED_SETUP_LABEL,
  SHIELDED_VK2_PIN,
  SHIELDED_VK8_PIN,
  ShieldedVerifier,
  checkShieldedPolicy,
  hasShieldedMagic,
  parseShieldedBundle,
  shieldedGateError,
  type ParsedShieldedBundle,
} from './shielded-v1';
import {
  SHIELDED_V2_CIRCUIT_VERSION,
  SHIELDED_V2_DOMAIN_ID,
  SHIELDED_V2_MAX_BUNDLE_BYTES,
  SHIELDED_V2_SETUP_LABEL,
  SHIELDED_VK2_V2_PIN,
  SHIELDED_VK8_V2_PIN,
  ShieldedV2Verifier,
  checkShieldedV2Policy,
  hasShieldedV2Magic,
  isShieldedV2DeadlineExpired,
  parseShieldedBundleV2,
  shieldedV2GateError,
  type ParsedShieldedBundleV2,
} from './shielded-v2';
import { EMPTY_ROOT_BN254_HEX } from './poseidon-bn254';
import {
  LECMA1_MEDIA_TYPE,
  LECMA1_MAX_BYTES,
  LECMA1_OP_CREATE_ASSET,
  LECMA1_OP_MINT,
  LECM3_MAGIC,
  LECM3_MEDIA_TYPE,
  LECM3_MEDIA_TYPE_ALIAS,
  LECM3_MAX_BUNDLE_BYTES,
  LECS3_MEDIA_TYPE,
  LECS3_MAX_BUNDLE_BYTES,
  MAX_MASP_PROOFS_PER_BLOCK,
  SHIELDED_FAUCET_DRIP_LEM as MASP_V3_FAUCET_DRIP_LEM,
  ShieldedV3Verifier,
  computeVoucherDigestV3,
  hasLecma1Magic,
  hasLecm3Magic,
  hasLecs3Magic,
  parseLecma1,
  parseLecm3,
  parseLecs3,
  parseMintNoteBundle,
  shieldedV3GateError,
  signVoucherMessageV3,
  verifyLecm3VoucherSignature,
  verifyLecma1Signature,
  voucherSignMessageV3,
  type ParsedLecma1,
  type ParsedLecm3,
  type ParsedLecs3,
  type ParsedMintNote,
} from './shielded-v3';
import {
  MAX_SHIELDED_FAUCET_BODY_BYTES,
  SHIELDED_FAUCET_DRIP_LEM,
  SHIELDED_LEAVES_DEFAULT_LIMIT,
  SHIELDED_LEAVES_MAX_LIMIT,
  SHIELDED_MAX_MINTS_PER_BLOCK,
  SHIELDED_MAX_MINTS_WIRE,
  SHIELDED_MINT_DOMAIN,
  SHIELDED_MINT_LABEL,
  SHIELDED_MINT_RECORD_BYTES,
  encodeShieldedMintRecord,
  parseShieldedMintBody,
  parseShieldedMintRecord,
  shieldedMintDigest,
  verifyShieldedMintRecord,
} from './shielded-mint';
import {
  EdgeQuotaClient,
  loadHeaderValue,
  nextUtcMidnight,
  parseLeaseCeilingRatio,
  quotaFailureCode,
  quotaHeaderValue,
  secondsToUtcMidnight,
} from './quota-lease';
import { validatePeerUrl, validateCapabilities, type PeerCard } from './peer-card';
import { buildSelfCard, deriveEd25519PublicKey, getCachedSigningKey, parseNodeSigningKey, resetSigningKeyCache } from './peer-card-signer';
import type { QuotaResource } from './types';
import {
  PEER_CARD_MAX_TTL_SECONDS,
  PEERS_MAX,
  SOLO_MAX_CLIENTS,
  SOLO_MIN_INTERVAL_S,
} from './types';
import { fetchAccountUsage, persistWatchdog, type UsageSnapshot } from './usage-watchdog';
import {
  FAUCET_BALANCE_READ_COST,
  FAUCET_CLAIMS_WRITE_COST,
  FAUCET_DISABLED_MESSAGE,
  FAUCET_DRIP_LEM,
  MAX_FAUCET_BODY_BYTES,
  decodeTransparentAccountId,
  faucetStatusSummary,
  isFaucetEnabled,
  parseFaucetClaimBody,
  validateFaucetAddress,
} from './faucet';
import { httpsEnforcementResponse } from './https-only';

// ───────────────────────────── Environment / bindings ─────────────────────────────

/**
 * Phase 8B Wave 4 — strict media types accepted on `POST /v1/submit` (anything else,
 * including `application/json` and a missing Content-Type, is `415 Unsupported Media
 * Type` before the body is read). `application/lec-action-bundle` is the legacy LECB1
 * bundle media type documented in `bundle.ts` and kept for existing clients.
 */
export const SUBMIT_ALLOWED_CONTENT_TYPES = [
  'application/lecs1',
  'application/lect1',
  // Phase 9 Wave 2A (D-16) — dedicated media type for `LECT1` v1 kind=3 (Shield).
  'application/lecshield1',
  // Phase 9B Wave 2B (D-10) — circuit-v2 `LECS2` media types: unshield exit + z→z.
  'application/lecs2',
  'application/lecunshield2',
  // Phase 10 Wave 2A — token factory (`LECTK1`) and AMM (`LECAMM1`) public txs.
  'application/lectk1',
  'application/lecamm1',
  'application/lecb1',
  'application/lec-action-bundle',
  'application/octet-stream',
  // Phase 14C — MASP v3 media types (strict media ↔ magic, 413 before body/magic).
  'application/lecs3',
  'application/lecm3',
  'application/lecmint3',
  'application/lecma1',
] as const;

/** Phase 14C — legacy media types that answer `410 E-1116` at/after `SHIELDED_ONLY_HEIGHT`. */
export const LEGACY_SUBMIT_MEDIA_TYPES = [
  'application/lecs1',
  'application/lect1',
  'application/lecshield1',
  'application/lecs2',
  'application/lecunshield2',
  'application/lecunshield1',
  'application/lectk1',
  'application/lecamm1',
  'application/lecb1',
  'application/lec-action-bundle',
  'application/octet-stream',
] as const;

/** Request-body cap for `POST /v1/sync` (hex JSON of a ≤ 16 MiB branch + overhead). */
export const MAX_SYNC_REQUEST_BYTES = 40 * 1024 * 1024;
/** Mirrors `MAX_SYNC_BRANCH_BLOCKS` in chain-do (the DO re-enforces the cap). */
const MAX_SYNC_BRANCH_BLOCKS = 10_000;

export interface ChainDoStubLike {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

export interface DoNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): ChainDoStubLike;
}

export interface EdgeCacheLike {
  match(request: Request): Promise<Response | undefined | null>;
  put(request: Request, response: Response): Promise<void>;
}

export interface LoggerLike {
  log(line: string): void;
}

export type ProofVerifierFn = (bundle: ParsedBundle) => Promise<boolean>;

export interface WorkerEnv {
  CHAIN_DO: DoNamespaceLike;
  CHAIN_DO_NAME?: string;
  GENESIS_HASH?: string;
  CHAIN_ID?: string;
  NETWORK_ID?: string;
  CIRCUIT_VERSION?: string;
  PVK_SHA256?: string;
  NODE_ID?: string;
  LEC_STORAGE?: string;
  FAILOVER_URL?: string;
  EDGE_CACHE?: EdgeCacheLike | null;
  LOGGER?: LoggerLike;
  PROOF_VERIFIER?: ProofVerifierFn | null;
  PQ_CAPABILITY_REQUIRED?: string;
  /** Phase 7 Wave 2: optional L1 account usage watchdog (GraphQL, read-only token). */
  CF_ANALYTICS_TOKEN?: string;
  CF_ACCOUNT_ID?: string;
  /** Phase 7 Wave 2: lease ceiling ratio override (`0.59` for both+boost; default 0.65). */
  LEASE_CEILING_RATIO?: string;
  /**
   * Wave 5: Ed25519 signing key for the self-signed `GET /v1/peers` PeerCard.
   * MUST come from a Worker secret (`wrangler secret put NODE_SIGNING_KEY`), never
   * from `[vars]`, and is never logged. Absent ⇒ `/v1/peers` returns only stored
   * cards (`cards: []` when none) and never fabricates an unsigned card.
   */
  NODE_SIGNING_KEY?: string;
  /** Wave 5: public https origin advertised in the self PeerCard (default: request origin). */
  NODE_PUBLIC_URL?: string;
  /** Wave 5: optional operator id override (`ed25519:<64hex>`, `domain:<fqdn>` or FQDN). */
  NODE_OPERATOR_ID?: string;
  /** Wave 5: comma-separated capabilities for the self card (default `edge,data`). */
  NODE_CAPABILITIES?: string;
  /** Wave 5: solo-miner admission opt-in for the self card (default `1`; set `0` to omit). */
  NODE_SOLO_ENABLED?: string;
  NODE_SOLO_REQ_PER_DAY?: string;
  NODE_SOLO_MAX_CLIENTS?: string;
  NODE_SOLO_MIN_INTERVAL_S?: string;
  /** Wave 5: self/card cache TTL seconds (default 300, clamped 30..600). */
  PEERS_CACHE_TTL_SECONDS?: string;
  FETCH?: (input: string, init?: RequestInit) => Promise<Response>;
  /** Bob #552: fail-closed PVK pin check at startup; any mismatch ⇒ 503 E-1109. */
  EXPECTED_PVK_SHA256?: string;
  /** Testnet-only faucet opt-in (`"1"`; default OFF — absent ⇒ 404 FAUCET_DISABLED). */
  TESTNET_FAUCET_ENABLED?: string;
  /** Phase 8 Wave 2A: faucet mint key secret / pubkey pin (never hardcoded). */
  FAUCET_SIGNING_KEY?: string;
  FAUCET_OPERATOR_PUBKEY?: string;
  /** Phase 16C — `POST /v1/faucet/voucher` per-IP daily cap (default 5; `0` = denied). */
  FAUCET_VOUCHER_IP_PER_DAY?: string;
  /** Phase 16C — legacy alias for `FAUCET_VOUCHER_IP_PER_DAY` (5/IP cap). */
  FAUCET_VOUCHER_IP_PER_HOUR?: string;
  /** Phase 16C — `POST /v1/faucet/voucher` global UTC daily cap (default 50; `0` = denied). */
  FAUCET_VOUCHER_GLOBAL_PER_DAY?: string;
  /** Phase 16C — separate secret for the faucet voucher IP HMAC (NEVER `FAUCET_SIGNING_KEY`). */
  FAUCET_RATE_SECRET?: string;
  /** Phase 8 Wave 2A: finality QC validator keys (pubkeys var or seed secrets). */
  BOOTSTRAP_VALIDATORS?: string;
  VALIDATOR_SEED_KEYS?: string;
  BOOTSTRAP_VALIDATOR_MASTER_SEED?: string;
  /**
   * Wave 2: pinned Groth16 verifier wiring. `GATE_WASM_MODULE` is the compiled
   * `lec-groth16-gate` wasm module; pinned keys come from `PINNED_VERIFIER_KEYS`
   * (tests) or the base64 `PINNED_VK_<kind>_B64` / `PINNED_VK_<kind>_SHA256` vars.
   * When a wasm module is present but keys/config are broken the verifier is
   * **fail-closed** (`503 E-1114 VERIFIER_UNAVAILABLE`), never a silent mock.
   */
  GATE_WASM_MODULE?: WebAssembly.Module | null;
  /** Phase 9B Wave 2B — compiled `lec_groth16_gate_v2.wasm` (zero imports, v2 VK pins). */
  GATE_V2_WASM_MODULE?: WebAssembly.Module | null;
  /** Phase 14C — compiled `lec_groth16_gate_v3.wasm` (zero imports, MASP v3 VK pins). */
  GATE_V3_WASM_MODULE?: WebAssembly.Module | null;
  PINNED_VERIFIER_KEYS?: PinnedCircuitKey[] | null;
  PINNED_VK_2_B64?: string;
  PINNED_VK_2_SHA256?: string;
  PINNED_VK_8_B64?: string;
  PINNED_VK_8_SHA256?: string;
  NOW?: () => number;
}

export interface WorkerContextLike {
  waitUntil?(promise: Promise<unknown>): void;
}

// ───────────────────────────── PQ capability probe (#552) ─────────────────────────────

export interface PqCapability {
  supported: boolean;
  algorithm: 'ML-KEM-768';
  detail: string;
}

let pqProbePromise: Promise<PqCapability> | null = null;

/**
 * Fail-closed post-quantum capability probe. The server only relays opaque
 * note ciphertexts (PQ note encryption lives on the client, L-12), so this is
 * exposed on `/health` and enforced when `PQ_CAPABILITY_REQUIRED=1`.
 */
export function probePqCapability(): Promise<PqCapability> {
  if (!pqProbePromise) {
    pqProbePromise = (async (): Promise<PqCapability> => {
      const subtle = (globalThis as unknown as { crypto?: { subtle?: { generateKey?: (alg: unknown, extractable: boolean, usages: string[]) => Promise<unknown> } } }).crypto?.subtle;
      if (!subtle || typeof subtle.generateKey !== 'function') {
        return { supported: false, algorithm: 'ML-KEM-768', detail: 'crypto.subtle unavailable' };
      }
      try {
        const key = await subtle.generateKey({ name: 'ML-KEM-768' }, false, ['encapsulateBits', 'decapsulateBits']);
        if (key) return { supported: true, algorithm: 'ML-KEM-768', detail: 'webcrypto ML-KEM-768 available' };
        return { supported: false, algorithm: 'ML-KEM-768', detail: 'ML-KEM-768 generateKey returned null' };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { supported: false, algorithm: 'ML-KEM-768', detail: `webcrypto ML-KEM-768 unsupported: ${msg}` };
      }
    })();
  }
  return pqProbePromise;
}

export function resetPqProbeForTest(): void {
  pqProbePromise = null;
}

// ───────────────────────────── Per-isolate quota clients ─────────────────────────────

/**
 * Suçuk #631 (P0): workerd hands every invocation a FRESH `env` proxy object, so a
 * `WeakMap<object, …>` keyed by `env` misses on every single request — the per-isolate
 * lease cache never hit in production and every request re-granted full leases.
 * Cache per isolate on a STABLE string key instead (module memory = isolate memory).
 */
function isolateKeyOf(env: WorkerEnv): string {
  return `${env.CHAIN_ID ?? 'lec-cloud-1'}|${env.NETWORK_ID ?? '1'}|${env.CHAIN_DO_NAME ?? 'lec-cloud-2'}`;
}

const quotaClients = new Map<string, EdgeQuotaClient>();
/**
 * Latest invocation's env PER isolate key (Jack #660) — closure captures the key,
 * never a shared global, so concurrent env instances in tests can't cross-talk.
 */
const currentQuotaEnvs = new Map<string, WorkerEnv>();

function nowOf(env: WorkerEnv): number {
  return env.NOW ? Math.floor(env.NOW()) : Math.floor(Date.now() / 1000);
}

// ───────────────────────────── Wave 5 — self-signed PeerCard registry ─────────────────────────────

/** Default in-isolate self-card cache TTL and HTTP edge cache max-age (Bob #659 ≤ 600 s). */
export const SELF_CARD_CACHE_TTL_SECONDS = 600;
export const PEERS_HTTP_CACHE_SECONDS = 600;

interface SelfRegistryCacheEntry {
  cacheKey: string;
  body: string;
  etag: string;
  signedAtSec: number;
  expiresAtSec: number;
  nodeId: string;
}

/** Module-level (per isolate — NEVER WeakMap(env)) cache of the signed registry JSON. */
let selfRegistryCache: SelfRegistryCacheEntry | null = null;

/** Test helper: drop the cached signed registry payload. */
export function resetSelfCardCache(): void {
  selfRegistryCache = null;
}

interface PeerSigningState {
  height: number;
  finalized_height: number;
  finalized_hash: string;
  head_hash: string;
  pvk_sha256: string;
  genesis_hash: string;
  chain_id: string;
  network_id: number;
  storage_backend: PeerCard['storage_backend'];
}

const HEX64_RE = /^[0-9a-f]{64}$/;
const PEER_BACKENDS = new Set(['neon', 'supabase', 'do', 'purecf']);

function parsePeerSigningState(raw: unknown): PeerSigningState | null {
  if (raw === null || typeof raw !== 'object') return null;
  const s = raw as Record<string, unknown>;
  const hex = (v: unknown): v is string => typeof v === 'string' && HEX64_RE.test(v.toLowerCase());
  if (!hex(s.genesis_hash) || !hex(s.finalized_hash) || !hex(s.head_hash) || !hex(s.pvk_sha256)) return null;
  if (typeof s.chain_id !== 'string' || s.chain_id.length === 0) return null;
  if (typeof s.height !== 'number' || !Number.isSafeInteger(s.height) || s.height < 0) return null;
  if (typeof s.finalized_height !== 'number' || !Number.isSafeInteger(s.finalized_height) || s.finalized_height < 0) return null;
  if (typeof s.network_id !== 'number' || !Number.isSafeInteger(s.network_id)) return null;
  const backend = typeof s.storage_backend === 'string' && PEER_BACKENDS.has(s.storage_backend) ? s.storage_backend : 'do';
  return {
    height: s.height,
    finalized_height: s.finalized_height,
    finalized_hash: s.finalized_hash.toLowerCase(),
    head_hash: s.head_hash.toLowerCase(),
    pvk_sha256: s.pvk_sha256.toLowerCase(),
    genesis_hash: s.genesis_hash.toLowerCase(),
    chain_id: s.chain_id,
    network_id: s.network_id,
    storage_backend: backend as PeerCard['storage_backend'],
  };
}

function intEnv(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const n = Number(raw);
  return Number.isSafeInteger(n) ? n : fallback;
}

function selfCardCapabilities(env: WorkerEnv): string[] {
  const fallback = ['edge', 'data'];
  if (env.NODE_CAPABILITIES === undefined) return fallback;
  try {
    const parsed = validateCapabilities(
      env.NODE_CAPABILITIES.split(',')
        .map((c) => c.trim())
        .filter((c) => c.length > 0),
    );
    return parsed.length > 0 ? parsed : fallback;
  } catch {
    return fallback;
  }
}

function logPeersSignError(env: WorkerEnv, err: unknown): void {
  // Never log key material — only the error class/reason message.
  const msg = err instanceof Error ? `${err.name}: ${err.message}` : 'unknown';
  const line = JSON.stringify({ event: 'peers_self_sign_failed', reason: msg });
  if (env.LOGGER) env.LOGGER.log(line);
  else console.log(line);
}

function safeFailoverUrl(env: WorkerEnv): string | null {
  const raw = env.FAILOVER_URL;
  if (!raw) return null;
  try {
    validatePeerUrl(raw);
    return new URL(raw).origin;
  } catch {
    return null;
  }
}

function doStub(env: WorkerEnv): ChainDoStubLike {
  const id = env.CHAIN_DO.idFromName(env.CHAIN_DO_NAME ?? 'lec-cloud-2');
  return env.CHAIN_DO.get(id);
}

async function doRpc(
  env: WorkerEnv,
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<{ status: number; body: unknown }> {
  const stub = doStub(env);
  const req = new Request(`https://chain-do.internal${path}`, {
    method: init.method ?? 'GET',
    ...(init.body !== undefined
      ? { headers: { 'content-type': 'application/json' }, body: JSON.stringify(init.body) }
      : {}),
  });
  const res = await stub.fetch(req);
  const text = await res.text();
  let body: unknown = null;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { status: res.status, body };
}

/**
 * Phase 14C — `410 E-1116 SHIELDED_ONLY_CHAIN` gate for the legacy public endpoints.
 * The ChainDO is authoritative: `/internal/cutover` reports `next_block_cutover`
 * (`tip_height + 1 >= SHIELDED_ONLY_HEIGHT`) and the edge maps it to `410 GONE`.
 * Short-TTL per-isolate cache (5 s) so a flood of legacy POSTs never hits the DO.
 */
const cutoverCache = new Map<string, { atMs: number; next: boolean; height: number }>();
const CUTOVER_CACHE_TTL_MS = 5000;

export function resetCutoverCacheForTest(): void {
  cutoverCache.clear();
}

async function assertLegacyEndpointOpen(env: WorkerEnv, what: string): Promise<void> {
  const key = isolateKeyOf(env);
  const nowMs = Date.now();
  let c = cutoverCache.get(key);
  if (!c || nowMs - c.atMs > CUTOVER_CACHE_TTL_MS) {
    const r = await doRpc(env, '/internal/cutover');
    if (r.status !== 200) throw mapDoError(r);
    const body = (r.body ?? {}) as { shielded_only_height?: number; next_block_cutover?: boolean };
    c = {
      atMs: nowMs,
      next: body.next_block_cutover === true,
      height: body.shielded_only_height ?? 0,
    };
    cutoverCache.set(key, c);
  }
  if (c.next) {
    throw new LecError(
      'E-1116',
      `SHIELDED_ONLY_CHAIN: ${what} is permanently closed at/after SHIELDED_ONLY_HEIGHT ${c.height} — use the private MASP v3 endpoints`,
    );
  }
}

function quotaClientFor(env: WorkerEnv): EdgeQuotaClient {
  const key = isolateKeyOf(env);
  currentQuotaEnvs.set(key, env);
  let client = quotaClients.get(key);
  if (!client) {
    client = new EdgeQuotaClient({
      grant: async (resource: QuotaResource, quantum: number, nowSec: number) => {
        const activeEnv = currentQuotaEnvs.get(key) ?? env;
        const r = await doRpc(activeEnv, '/internal/quota/grant', {
          method: 'POST',
          body: { resource, quantum, nowSec },
        });
        const b = (r.body ?? {}) as {
          granted?: boolean;
          reason?: string;
          quantum?: number;
          ledger?: QuotaLedgerView | null;
        };
        if (r.status !== 200 || typeof b.granted !== 'boolean') {
          return { granted: false, reason: 'LEDGER_UNAVAILABLE' as const, ledger: b.ledger ?? null };
        }
        return {
          granted: b.granted,
          ...(b.reason ? { reason: b.reason as never } : {}),
          quantum: b.quantum,
          ledger: b.ledger ?? null,
        };
      },
      now: () => nowOf(currentQuotaEnvs.get(key) ?? env),
      failoverUrl: safeFailoverUrl(env),
    });
    quotaClients.set(key, client);
  }
  return client;
}

/** Test helper: clear the cached quota client for an env's isolate key. */
export function resetQuotaClient(env: WorkerEnv): void {
  quotaClients.delete(isolateKeyOf(env));
}

/** Test helper: clear every cached per-isolate quota client, token bucket and verifier. */
export function resetAllIsolateState(): void {
  quotaClients.clear();
  currentQuotaEnvs.clear();
  bucketSets.clear();
  verifierCache.clear();
  shieldedVerifierCache.clear();
  shieldedV2VerifierCache.clear();
  shieldedV3VerifierCache.clear();
  cutoverCache.clear();
  selfRegistryCache = null;
  resetSigningKeyCache();
}

// ───────────────────────────── Per-client token buckets (Phase 7 Wave 2) ─────────────────────────────

interface BucketEntry {
  tokens: number;
  last: number;
}

/** Best-effort per-isolate token bucket (per-POP; global guarantee comes from the DO ledger). */
export class TokenBucketSet {
  private readonly map = new Map<string, BucketEntry>();
  constructor(
    private readonly burst: number,
    private readonly refillSeconds: number,
    private readonly maxEntries = 2048,
  ) {}

  take(key: string, nowSec: number): { ok: boolean; retryAfterSeconds: number } {
    const e = this.map.get(key);
    if (!e) {
      if (this.map.size >= this.maxEntries) {
        const oldest = this.map.keys().next().value;
        if (oldest !== undefined) this.map.delete(oldest);
      }
      this.map.set(key, { tokens: this.burst - 1, last: nowSec });
      return { ok: true, retryAfterSeconds: 0 };
    }
    // True LRU: a hit refreshes recency (delete + re-set moves the key to the tail).
    this.map.delete(key);
    const elapsed = Math.max(0, nowSec - e.last);
    e.tokens = Math.min(this.burst, e.tokens + elapsed / this.refillSeconds);
    e.last = nowSec;
    this.map.set(key, e);
    if (e.tokens >= 1) {
      e.tokens -= 1;
      return { ok: true, retryAfterSeconds: 0 };
    }
    return { ok: false, retryAfterSeconds: Math.max(1, Math.ceil((1 - e.tokens) * this.refillSeconds)) };
  }

  size(): number {
    return this.map.size;
  }
}

interface EdgeBuckets {
  work: TokenBucketSet;
  block: TokenBucketSet;
}

// ───────────────────────────── Phase 16C — faucet voucher caps ─────────────────────────────
// NOTE: the voucher cap is NEVER an in-memory isolate Map — it is enforced atomically in
// SQLite inside ChainDO (`/internal/faucet-voucher-issue`) with HMAC-SHA256(FAUCET_RATE_SECRET).

export const FAUCET_VOUCHER_IP_PER_DAY_DEFAULT = 5;
export const FAUCET_VOUCHER_GLOBAL_PER_DAY_DEFAULT = 50;

/** Parse a non-negative integer cap env var; unset/invalid ⇒ default (0 = fail closed). */
function parseVoucherCap(raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const s = raw.trim();
  if (!/^\d{1,9}$/.test(s)) return fallback;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : fallback;
}

export function faucetVoucherIpPerDay(env: WorkerEnv): number {
  // `FAUCET_VOUCHER_IP_PER_DAY` is canonical; `FAUCET_VOUCHER_IP_PER_HOUR` kept as a
  // legacy alias for deployments/tests that used the Phase 16C brief's env name.
  return parseVoucherCap(
    env.FAUCET_VOUCHER_IP_PER_DAY ?? env.FAUCET_VOUCHER_IP_PER_HOUR,
    FAUCET_VOUCHER_IP_PER_DAY_DEFAULT,
  );
}

export function faucetVoucherGlobalPerDay(env: WorkerEnv): number {
  return parseVoucherCap(env.FAUCET_VOUCHER_GLOBAL_PER_DAY, FAUCET_VOUCHER_GLOBAL_PER_DAY_DEFAULT);
}

const bucketSets = new Map<string, EdgeBuckets>();

function bucketsFor(env: WorkerEnv): EdgeBuckets {
  const key = isolateKeyOf(env);
  let b = bucketSets.get(key);
  if (!b) {
    b = {
      work: new TokenBucketSet(WORK_CLIENT_BURST, WORK_CLIENT_REFILL_S),
      block: new TokenBucketSet(BLOCK_CLIENT_BURST, BLOCK_CLIENT_REFILL_S),
    };
    bucketSets.set(key, b);
  }
  return b;
}

/** Test helper: reset per-client token buckets for an env's isolate key. */
export function resetBuckets(env: WorkerEnv): void {
  bucketSets.delete(isolateKeyOf(env));
}

const MINER_ID_RE = /^[0-9a-f]{16,32}$/;

// ───────────────────────────── Groth16 verifier resolution (Wave 2) ─────────────────────────────

export type ResolvedVerifier =
  | { kind: 'custom'; fn: ProofVerifierFn }
  | { kind: 'wasm'; verifier: CloudProofVerifier }
  | { kind: 'none' }
  | { kind: 'failed'; message: string };

let isolateGateWasm: WebAssembly.Module | null = null;
/** Phase 9B Wave 2B — isolate-level `lec_groth16_gate_v2.wasm` module (v2 gate). */
let isolateGateV2Wasm: WebAssembly.Module | null = null;
/** Phase 14C — isolate-level `lec_groth16_gate_v3.wasm` module (MASP v3 gate). */
let isolateGateV3Wasm: WebAssembly.Module | null = null;
/**
 * Suçuk #636 / Jack #637 (P0): workerd hands every invocation a fresh `env` proxy, so
 * the old `WeakMap<object, …>` keyed by `env` missed on every request and rebuilt the
 * Groth16 verifier + WASM instance each time. Keyed on a stable chain/verifier
 * identity string instead (module memory = isolate memory), and cleared by
 * `resetAllIsolateState()` so tests remain isolated.
 */
const verifierCache = new Map<string, Promise<ResolvedVerifier>>();
const VERIFIER_CACHE_MAX_ENTRIES = 16;
/** Module identity tokens for cache-key disambiguation (weak: modules are GC-safe). */
const wasmModuleIds = new WeakMap<WebAssembly.Module, number>();
let nextWasmModuleId = 1;
function wasmModuleId(mod: WebAssembly.Module): number {
  let id = wasmModuleIds.get(mod);
  if (id === undefined) {
    id = nextWasmModuleId++;
    wasmModuleIds.set(mod, id);
  }
  return id;
}
function pinnedKeyFingerprint(keys: PinnedCircuitKey[]): string {
  return keys
    .map((k) => {
      const digest = k.pinSha256 || toHex(sha256(k.artifact));
      return `${k.kind}:${k.artifactKind ?? 'vk'}:${k.nPublicInputs}:${digest}:${k.artifact.length}`;
    })
    .join(',');
}
/** Stable per-isolate cache key; `null` for non-wasm slots that are resolved cheaply. */
function verifierCacheKey(env: WorkerEnv): string | null {
  if (env.PROOF_VERIFIER !== undefined) return null;
  const mod = env.GATE_WASM_MODULE ?? isolateGateWasm ?? null;
  if (!mod) return null;
  let keys = env.PINNED_VERIFIER_KEYS ?? null;
  if (!keys || keys.length === 0) keys = keysFromEnvVars(env);
  if (!keys || keys.length === 0) {
    // A misconfigured wasm slot must still be cached by identity (cached `failed`).
    return `${isolateKeyOf(env)}|cv=${Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION))}|node=${env.NODE_ID ?? ''}|genesis=${env.GENESIS_HASH ?? ''}|mod=${wasmModuleId(mod)}|keys=missing`;
  }
  return `${isolateKeyOf(env)}|cv=${Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION))}|node=${env.NODE_ID ?? ''}|genesis=${env.GENESIS_HASH ?? ''}|mod=${wasmModuleId(mod)}|keys=${pinnedKeyFingerprint(keys)}`;
}

/**
 * Production entry (`src/entry.ts`) registers the statically imported `lec-groth16-gate`
 * wasm module here once per isolate. Tests inject `GATE_WASM_MODULE` per env instead.
 */
export function injectGateWasm<T extends object>(env: T, mod: WebAssembly.Module): T {
  isolateGateWasm = mod;
  return env;
}

/** Phase 9B Wave 2B — production entry registers the v2 gate wasm module once per isolate. */
export function injectGateV2Wasm<T extends object>(env: T, mod: WebAssembly.Module): T {
  isolateGateV2Wasm = mod;
  return env;
}

/** Phase 14C — production entry registers the MASP v3 gate wasm module once per isolate. */
export function injectGateV3Wasm<T extends object>(env: T, mod: WebAssembly.Module): T {
  isolateGateV3Wasm = mod;
  return env;
}

/** Test helper: clear the isolate-level injected wasm module. */
export function clearInjectedGateWasmForTest(): void {
  isolateGateWasm = null;
  isolateGateV2Wasm = null;
  isolateGateV3Wasm = null;
}

function keysFromEnvVars(env: WorkerEnv): PinnedCircuitKey[] | null {
  if (!env.PINNED_VK_2_B64 && !env.PINNED_VK_8_B64) return null;
  const keys: PinnedCircuitKey[] = [];
  if (env.PINNED_VK_2_B64) {
    keys.push({
      kind: 2,
      nPublicInputs: 23,
      artifactKind: 'vk',
      artifact: decodeBase64(env.PINNED_VK_2_B64),
      pinSha256: env.PINNED_VK_2_SHA256 ?? '',
    });
  }
  if (env.PINNED_VK_8_B64) {
    keys.push({
      kind: 8,
      nPublicInputs: 71,
      artifactKind: 'vk',
      artifact: decodeBase64(env.PINNED_VK_8_B64),
      pinSha256: env.PINNED_VK_8_SHA256 ?? '',
    });
  }
  return keys;
}

/**
 * Resolve the `PROOF_VERIFIER` slot for this env (cached per stable chain/verifier
 * identity — NOT per `env` object, which is a fresh proxy on every request):
 *  - `env.PROOF_VERIFIER` (custom fn or explicit `null`) wins;
 *  - otherwise a wasm gate module (env field or injected by the entry) must build a
 *    complete pinned verifier, or the slot is `failed` → fail-closed 503 E-1114;
 *  - with no module and no custom verifier the slot is `none` (Wave 1 behaviour:
 *    `/v1/submit` queues with `pending_verification`).
 */
export function resolveVerifier(env: WorkerEnv): Promise<ResolvedVerifier> {
  if (env.PROOF_VERIFIER !== undefined) {
    if (env.PROOF_VERIFIER === null) return Promise.resolve({ kind: 'none' });
    return Promise.resolve({ kind: 'custom', fn: env.PROOF_VERIFIER });
  }
  const wasmModule = env.GATE_WASM_MODULE ?? isolateGateWasm ?? null;
  if (!wasmModule) return Promise.resolve({ kind: 'none' });

  const key = verifierCacheKey(env)!;
  let cached = verifierCache.get(key);
  if (!cached) {
    cached = (async (): Promise<ResolvedVerifier> => {
      try {
        let keys = env.PINNED_VERIFIER_KEYS ?? null;
        if (!keys || keys.length === 0) keys = keysFromEnvVars(env);
        if (!keys || keys.length === 0) {
          throw new Error('no pinned verifying keys configured (PINNED_VERIFIER_KEYS / PINNED_VK_*_B64)');
        }
        const cfg: Groth16VerifierConfig = {
          circuitVersion: Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION)),
          networkId: Number(env.NETWORK_ID ?? '1'),
          keys,
          ...(env.LOGGER ? { logger: (line: string) => env.LOGGER!.log(line) } : {}),
        };
        const verifier = await CloudProofVerifier.create(wasmModule, cfg);
        return { kind: 'wasm', verifier };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: 'verifier_unavailable', message }));
        return { kind: 'failed', message };
      }
    })();
    if (verifierCache.size >= VERIFIER_CACHE_MAX_ENTRIES) {
      const oldest = verifierCache.keys().next().value;
      if (oldest !== undefined) verifierCache.delete(oldest);
    }
    verifierCache.set(key, cached);
  }
  return cached;
}

/** Test helper: clear the cached verifier slot for an env's stable identity. */
export function resetVerifierForTest(env: WorkerEnv): void {
  const key = verifierCacheKey(env);
  if (key === null) verifierCache.clear();
  else verifierCache.delete(key);
}

// ───────────────────────────── Shielded (`LECS1`) verifier resolution (Phase 8B Wave 2) ─────────────────────────────

export type ResolvedShieldedVerifier =
  | { kind: 'wasm'; verifier: ShieldedVerifier }
  | { kind: 'failed'; message: string }
  | { kind: 'none' };

const shieldedVerifierCache = new Map<string, Promise<ResolvedShieldedVerifier>>();

function shieldedVerifierCacheKey(env: WorkerEnv): string | null {
  const mod = env.GATE_WASM_MODULE ?? isolateGateWasm ?? null;
  if (!mod) return null;
  return `${isolateKeyOf(env)}|mod=${wasmModuleId(mod)}|shielded-v1`;
}

/**
 * Resolve the dedicated shielded `lec-groth16-gate` verifier (embedded pinned
 * `vk2_shielded.bin` / `vk8_shielded.bin`, circuit version 1, 9 / 33 inputs).
 * Fail-closed: a missing wasm module ⇒ `none` (503 E-1114 on `LECS1` submit).
 */
export function resolveShieldedVerifier(env: WorkerEnv): Promise<ResolvedShieldedVerifier> {
  const mod = env.GATE_WASM_MODULE ?? isolateGateWasm ?? null;
  if (!mod) return Promise.resolve({ kind: 'none' });
  const key = shieldedVerifierCacheKey(env)!;
  let cached = shieldedVerifierCache.get(key);
  if (!cached) {
    cached = (async (): Promise<ResolvedShieldedVerifier> => {
      try {
        const verifier = await ShieldedVerifier.create(mod);
        return { kind: 'wasm', verifier };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: 'shielded_verifier_unavailable', message }));
        return { kind: 'failed', message };
      }
    })();
    if (shieldedVerifierCache.size >= VERIFIER_CACHE_MAX_ENTRIES) {
      const oldest = shieldedVerifierCache.keys().next().value;
      if (oldest !== undefined) shieldedVerifierCache.delete(oldest);
    }
    shieldedVerifierCache.set(key, cached);
  }
  return cached;
}

// ───────────────────────────── Shielded v2 (`LECS2`) verifier resolution (Phase 9B Wave 2B) ─────────────────────────────

export type ResolvedShieldedV2Verifier =
  | { kind: 'wasm'; verifier: ShieldedV2Verifier }
  | { kind: 'failed'; message: string }
  | { kind: 'none' };

const shieldedV2VerifierCache = new Map<string, Promise<ResolvedShieldedV2Verifier>>();

function shieldedV2VerifierCacheKey(env: WorkerEnv): string | null {
  const mod = env.GATE_V2_WASM_MODULE ?? isolateGateV2Wasm ?? null;
  if (!mod) return null;
  return `${isolateKeyOf(env)}|mod=${wasmModuleId(mod)}|shielded-v2`;
}

/**
 * Resolve the dedicated `lec_groth16_gate_v2.wasm` verifier (embedded pinned
 * `vk2_v2_shielded.bin` / `vk8_v2_shielded.bin`, circuit version 2, domain 5,505,026).
 * Fail-closed: a missing module ⇒ `none` (503 E-1114 on `LECS2` submit).
 */
export function resolveShieldedV2Verifier(env: WorkerEnv): Promise<ResolvedShieldedV2Verifier> {
  const mod = env.GATE_V2_WASM_MODULE ?? isolateGateV2Wasm ?? null;
  if (!mod) return Promise.resolve({ kind: 'none' });
  const key = shieldedV2VerifierCacheKey(env)!;
  let cached = shieldedV2VerifierCache.get(key);
  if (!cached) {
    cached = (async (): Promise<ResolvedShieldedV2Verifier> => {
      try {
        const verifier = await ShieldedV2Verifier.create(mod);
        return { kind: 'wasm', verifier };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: 'shielded_v2_verifier_unavailable', message }));
        return { kind: 'failed', message };
      }
    })();
    if (shieldedV2VerifierCache.size >= VERIFIER_CACHE_MAX_ENTRIES) {
      const oldest = shieldedV2VerifierCache.keys().next().value;
      if (oldest !== undefined) shieldedV2VerifierCache.delete(oldest);
    }
    shieldedV2VerifierCache.set(key, cached);
  }
  return cached;
}

// ───────────────────────────── Shielded v3 (`LECS3`/`LECM3`) verifier resolution (Phase 14C) ─────────────────────────────

export type ResolvedShieldedV3Verifier =
  | { kind: 'wasm'; verifier: ShieldedV3Verifier }
  | { kind: 'failed'; message: string }
  | { kind: 'none' };

/**
 * Module-level (per isolate — **NEVER `WeakMap(env)`**: workerd hands every invocation a
 * fresh `env` proxy) cache of the MASP v3 gate-v3 verifier, keyed by a stable string.
 */
const shieldedV3VerifierCache = new Map<string, Promise<ResolvedShieldedV3Verifier>>();

function shieldedV3VerifierCacheKey(env: WorkerEnv): string | null {
  const mod = env.GATE_V3_WASM_MODULE ?? isolateGateV3Wasm ?? null;
  if (!mod) return null;
  return `${isolateKeyOf(env)}|mod=${wasmModuleId(mod)}|shielded-v3`;
}

/** Resolve the dedicated `lec_groth16_gate_v3.wasm` verifier (embedded pinned vk2_v3 / vk_mint_v3). */
export function resolveShieldedV3Verifier(env: WorkerEnv): Promise<ResolvedShieldedV3Verifier> {
  const mod = env.GATE_V3_WASM_MODULE ?? isolateGateV3Wasm ?? null;
  if (!mod) return Promise.resolve({ kind: 'none' });
  const key = shieldedV3VerifierCacheKey(env)!;
  let cached = shieldedV3VerifierCache.get(key);
  if (!cached) {
    cached = (async (): Promise<ResolvedShieldedV3Verifier> => {
      try {
        const verifier = await ShieldedV3Verifier.create(mod);
        return { kind: 'wasm', verifier };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: 'shielded_v3_verifier_unavailable', message }));
        return { kind: 'failed', message };
      }
    })();
    if (shieldedV3VerifierCache.size >= VERIFIER_CACHE_MAX_ENTRIES) {
      const oldest = shieldedV3VerifierCache.keys().next().value;
      if (oldest !== undefined) shieldedV3VerifierCache.delete(oldest);
    }
    shieldedV3VerifierCache.set(key, cached);
  }
  return cached;
}

// ───────────────────────────── Headers ─────────────────────────────

interface HeaderContext {
  load: LoadState;
  quotaHeader: string;
  failoverUrl: string | null;
  nodeId: string;
  genesisHash: string;
}

function buildHeaderContext(env: WorkerEnv, quota: EdgeQuotaClient, genesisHash: string): HeaderContext {
  const now = nowOf(env);
  const ledger = quota.ledgerView();
  const load = quota.currentLoad();
  const quotaHeader = ledger
    ? quotaHeaderValue(ledger, now)
    : `read=0;write=0;req=0;solo=0;reset=${nextUtcMidnight(now)}`;
  const loadHeader = loadHeaderValue(load);
  return {
    load,
    quotaHeader,
    failoverUrl: loadHeader === 'limit' || loadHeader === 'shed' ? quota.failoverUrl : null,
    nodeId: (env.NODE_ID ?? 'local-node').slice(0, 8),
    genesisHash,
  };
}

function applyCommonHeaders(headers: Headers, ctx: HeaderContext): void {
  headers.set('X-LEC-Load', loadHeaderValue(ctx.load));
  headers.set('X-LEC-Quota', ctx.quotaHeader);
  if (ctx.failoverUrl && (ctx.load === 'limit' || ctx.load === 'shed' || ctx.load === 'paused')) {
    headers.set('X-LEC-Failover', ctx.failoverUrl);
  }
  headers.set('X-LEC-Node', ctx.nodeId);
  headers.set('X-LEC-Genesis', ctx.genesisHash);
  headers.set('Access-Control-Expose-Headers', X_LEC_EXPOSE_HEADERS);
  headers.set('X-Robots-Tag', 'noindex, nofollow');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Cross-Origin-Resource-Policy', 'same-origin');
}

function makeResponse(
  status: number,
  body: string | null,
  headers: Record<string, string>,
  ctx: HeaderContext,
  extraHeaders: Record<string, string> = {},
): Response {
  const h = new Headers(headers);
  for (const [k, v] of Object.entries(extraHeaders)) h.set(k, v);
  applyCommonHeaders(h, ctx);
  if (!h.has('Content-Type')) h.set('Content-Type', 'application/json; charset=utf-8');
  if (!h.has('Cache-Control')) h.set('Cache-Control', 'no-store');
  return new Response(body, { status, headers: h });
}

function jsonResponse(
  status: number,
  payload: unknown,
  ctx: HeaderContext,
  headers: Record<string, string> = {},
  extra: Record<string, string> = {},
): Response {
  return makeResponse(status, JSON.stringify(payload), { 'Content-Type': 'application/json; charset=utf-8', ...headers }, ctx, extra);
}

/** Binary response (icon bytes) with the exact security header set; never JSON-coerced. */
function makeBinaryResponse(
  status: number,
  bytes: Uint8Array,
  headers: Record<string, string>,
  ctx: HeaderContext,
): Response {
  const h = new Headers(headers);
  applyCommonHeaders(h, ctx);
  if (!h.has('Content-Type')) h.set('Content-Type', 'application/octet-stream');
  if (!h.has('Cache-Control')) h.set('Cache-Control', 'no-store');
  return new Response(bytes, { status, headers: h });
}

function breakerResponse(acquire: { load: LoadState; retryAfterSeconds: number }, ctx: HeaderContext): Response {
  const code = quotaFailureCode(acquire.load);
  const err = new LecError(
    code,
    acquire.load === 'paused'
      ? 'NODE_PAUSED: daily free-tier budget is paused until 00:00 UTC'
      : 'QUOTA_SHED: daily free-tier budget exhausted; fail over to the next BYOC node',
    { retryAfterSeconds: acquire.retryAfterSeconds },
  );
  const retry = Math.max(1, Math.ceil(acquire.retryAfterSeconds));
  return jsonResponse(err.httpStatus, err.toBody(), ctx, {
    'Cache-Control': 'no-store',
    'Retry-After': String(retry),
  });
}

/**
 * Breaker-open diagnostics: `/health` and `/v1/status` stay reachable (200) from the
 * isolate-local cached ledger ONLY — zero DO data RPCs and zero quota granted — so
 * monitors and the explorer never go blind on a QUOTA_SHED day (Bob #627).
 * Anything that cannot be known without the DO is reported as `null`, never invented.
 */
function degradedDiagnosticsResponse(
  kind: 'health' | 'status',
  env: WorkerEnv,
  quota: EdgeQuotaClient,
  ctx: HeaderContext,
  pq?: PqCapability,
): Response {
  const now = nowOf(env);
  const ledger = quota.ledgerView();
  const load = loadHeaderValue(ctx.load);
  const common = {
    ok: true,
    degraded: true,
    load,
    quota_state: load,
    quota: ledger,
    lease_ceiling_ratio: parseLeaseCeilingRatio(env.LEASE_CEILING_RATIO),
    ts: now,
  };
  const payload =
    kind === 'health'
      ? {
          ...common,
          chain_id: env.CHAIN_ID ?? 'lec-cloud-1',
          network_id: Number(env.NETWORK_ID ?? '1'),
          genesis_hash: env.GENESIS_HASH ?? ctx.genesisHash,
          circuit_version: Number(env.CIRCUIT_VERSION ?? ACTIVE_CIRCUIT_VERSION),
          pvk_sha256: env.PVK_SHA256 ?? null,
          height: null,
          finalized_height: null,
          qc_phase: null,
          ...(pq ? { pq_capability: pq } : {}),
        }
      : {
          ...common,
          chain_id: env.CHAIN_ID ?? 'lec-cloud-1',
          network_id: Number(env.NETWORK_ID ?? '1'),
          genesis_hash: env.GENESIS_HASH ?? ctx.genesisHash,
          height: null,
          finalized_height: null,
          epoch: null,
          qc_phase: null,
          solo: ledger
            ? {
                cap: SOLO_REQ_CAP,
                reserved: ledger.solo_req_reserved ?? 0,
                pct: Math.max(0, Math.min(100, Math.floor(((ledger.solo_req_reserved ?? 0) / SOLO_REQ_CAP) * 100))),
              }
            : null,
          sync: null,
          peers: null,
          storage_backend: env.LEC_STORAGE ?? 'do',
          circuit_version: Number(env.CIRCUIT_VERSION ?? ACTIVE_CIRCUIT_VERSION),
          pvk_sha256: env.PVK_SHA256 ?? null,
        };
  return jsonResponse(200, payload, ctx, { 'Cache-Control': 'no-store' });
}

function errorResponse(err: LecError, ctx: HeaderContext): Response {
  const headers: Record<string, string> = { 'Cache-Control': 'no-store' };
  const body: Record<string, unknown> = err.toBody() as unknown as Record<string, unknown>;
  if (err.retryAfterSeconds !== undefined) {
    const retry = Math.max(1, Math.ceil(err.retryAfterSeconds));
    headers['Retry-After'] = String(retry);
    // Phase 16C — rate-limit responses carry the retry window in JSON too.
    body.retry_after_sec = retry;
  }
  return jsonResponse(err.httpStatus, body, ctx, headers);
}

// ───────────────────────────── Edge cache helpers ─────────────────────────────

function getEdgeCache(env: WorkerEnv): EdgeCacheLike | null {
  if (env.EDGE_CACHE !== undefined) return env.EDGE_CACHE;
  const c = (globalThis as unknown as { caches?: { default?: EdgeCacheLike } }).caches;
  return c?.default ?? null;
}

function cacheKey(path: string): Request {
  return new Request(`https://lec-edge-cache.internal${path}`, { method: 'GET' });
}

async function cacheMatch(env: WorkerEnv, path: string): Promise<Response | null> {
  const cache = getEdgeCache(env);
  if (!cache) return null;
  try {
    const hit = await cache.match(cacheKey(path));
    return hit ?? null;
  } catch {
    return null;
  }
}

async function cachePut(env: WorkerEnv, ctx: WorkerContextLike, path: string, res: Response): Promise<void> {
  const cache = getEdgeCache(env);
  if (!cache) return;
  try {
    const p = cache.put(cacheKey(path), res.clone());
    if (ctx.waitUntil) ctx.waitUntil(p);
    else await p;
  } catch {
    /* cache failures never break responses */
  }
}

/** Re-wrap a cached response with live breaker headers (never stale cached headers). */
function fromCache(hit: Response, ctx: HeaderContext, request: Request): Response {
  const h = new Headers();
  for (const name of ['Content-Type', 'Cache-Control', 'ETag']) {
    const v = hit.headers.get(name);
    if (v) h.set(name, v);
  }
  applyCommonHeaders(h, ctx);
  h.set('X-LEC-Cache', 'HIT');
  const etag = hit.headers.get('etag');
  const inm = request.headers.get('if-none-match');
  if (etag && inm && inm === etag) {
    return new Response(null, { status: 304, headers: h });
  }
  return new Response(hit.body, { status: hit.status, headers: h });
}

// ───────────────────────────── Sensitive query params / CORS ─────────────────────────────

/**
 * Public read-only GET endpoints that browser dapps (Explorer / Portal / Wallet BYOC
 * verify) may read cross-origin. They carry no credentials, cookies or secrets and are
 * safe to expose with `Access-Control-Allow-Origin: *`. Write routes, faucet, tx/
 * bundle reads and miner work stay same-origin only.
 *
 * Phase 14H audit — explicit rule: ONLY credential-free read-only GETs on this exact
 * list get `ACAO: *`. The three Shielded-Only public read surfaces
 * (`/v1/shielded/status`, `/v1/shielded/v3/params`, `/v1/masp/assets`) are on it so
 * any dapp domain can read them; retired legacy reads (`/v1/tokens`, `/v1/pools`,
 * `/v1/public/*`, `/v1/faucet/*`) are NOT on it (they answer `410 E-1116` after
 * `SHIELDED_ONLY_HEIGHT` and stay same-origin). No test pins `ACAO: null` on these
 * three shielded GET routes; `worker.test.ts` pins the allowlist behavior.
 */
export const PUBLIC_CORS_GET_PATHS: readonly string[] = [
  '/health',
  '/v1/tip',
  '/v1/status',
  '/v1/peers',
  '/v1/shielded/status',
  '/v1/shielded/v3/params',
  '/v1/masp/assets',
];

export function isPublicCorsGet(method: string, path: string): boolean {
  return method.toUpperCase() === 'GET' && PUBLIC_CORS_GET_PATHS.includes(path);
}

function findSensitiveQueryParam(url: URL): string | null {
  const sensitive = new Set<string>(SENSITIVE_QUERY_PARAMS);
  for (const key of url.searchParams.keys()) {
    const norm = key.toLowerCase().replace(/[-_\s]/g, '');
    for (const s of sensitive) {
      if (norm === s.replace(/[-_]/g, '')) return key;
    }
  }
  return null;
}

// ───────────────────────────── ETag helpers ─────────────────────────────

function etagFor(body: string): string {
  return `"${toHex(sha256(utf8Encode(body)))}"`;
}

function maybe304(request: Request, body: string, isGet: boolean): Response | null {
  if (!isGet) return null;
  const etag = etagFor(body);
  const inm = request.headers.get('if-none-match');
  if (inm && inm === etag) {
    return new Response(null, { status: 304, headers: { ETag: etag } });
  }
  return null;
}

// ───────────────────────────── Logging (no query / no secrets) ─────────────────────────────

interface LogRecord {
  method: string;
  path: string;
  status: number;
  ms: number;
}

function logRequest(env: WorkerEnv, rec: LogRecord): void {
  // Only method + pathname (never search params, headers, or body).
  const line = JSON.stringify({ ...rec, path: rec.path.split('?')[0] });
  if (env.LOGGER) env.LOGGER.log(line);
  else console.log(line);
}

// ───────────────────────────── Pow window (DO read model) ─────────────────────────────

interface PowWindowBody {
  tip: {
    height: number;
    hash: string;
    prev_hash: string;
    timestamp: number;
    note_root: string;
    nullifier_root: string;
    value_pools_root: string;
    turnstile_root: string;
    validator_set_root: string;
    note_tree_size: number;
    nullifier_tree_size: number;
    fee_step: number;
    epoch: number;
    tip_target: string;
    cumulative_work: string;
  };
  chain: { chain_id: string; network_id: number; genesis_hash: string; circuit_version: number };
  window: Array<{ height: number; timestamp: number; target: string }>;
  mempool: { verified_pending: number; oldest_received_at: number | null };
  consecutive_empty_blocks: number;
  pending?: {
    public_hex: string[];
    public_count: number;
    shielded_hex?: string[];
    shielded_count?: number;
    shielded_mints_hex?: string[];
    /** Phase 14C — verified MASP v3 items (`LECS3` / `LECM3` / `LECMA1`) for `LECBLK5`. */
    masp_hex?: string[];
    masp_count?: number;
  };
}

/**
 * Read the request body with a hard byte cap. A chunked request without a
 * `Content-Length` header is streamed and cancelled as soon as the cap is exceeded,
 * so an attacker cannot force the isolate to buffer an unbounded payload.
 */
async function readBodyCapped(request: Request, maxBytes: number): Promise<Uint8Array> {
  const body = (request as unknown as { body?: ReadableStream<Uint8Array> | null }).body;
  if (!body || typeof body.getReader !== 'function') {
    const buf = new Uint8Array(await request.arrayBuffer());
    if (buf.length > maxBytes) {
      throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: body ${buf.length} B exceeds ${maxBytes} B`);
    }
    return buf;
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxBytes) {
          try {
            await reader.cancel();
          } catch {
            /* best effort cancel */
          }
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: body exceeds ${maxBytes} B`);
        }
        chunks.push(value);
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      /* already released/cancelled */
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

// ───────────────────────────── Phase 8 Wave 2A: finality + faucet mint helpers ─────────────────────────────

export interface FinalizeTipResult {
  ok: boolean;
  reason: string;
  height?: number;
  finalized_height?: number;
}

/**
 * Real 5/7 Ed25519 QC finalizer (honest single-operator testnet bootstrap set).
 * Reads the tip from the DO, signs a QC over the validator seed secret(s) and
 * submits it to `/internal/finalize`, where every signature is verified again.
 * No keys configured ⇒ no-op (`no_validator_keys`) — never a fake QC.
 */
export async function finalizeTip(env: WorkerEnv, nowSec?: number): Promise<FinalizeTipResult> {
  let seeds: Uint8Array[] | null;
  try {
    seeds = deriveValidatorSeeds(env);
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
  if (!seeds) return { ok: false, reason: 'no_validator_keys' };
  const fs = await doRpc(env, '/internal/finality-state');
  if (fs.status !== 200) return { ok: false, reason: 'finality_state_unavailable' };
  const st = (fs.body ?? {}) as {
    chain_id: string;
    network_id: number;
    genesis_hash: string;
    validator_set_root: string;
    height: number;
    hash: string;
    finalized_height: number;
  };
  if (st.height <= st.finalized_height || st.height === 0) {
    return { ok: true, reason: 'already_finalized', height: st.height, finalized_height: st.finalized_height };
  }
  let qc: Awaited<ReturnType<typeof buildFinalityQc>>;
  try {
    qc = await buildFinalityQc({
      chainId: st.chain_id,
      networkId: st.network_id,
      genesisHash: st.genesis_hash,
      validatorSetRoot: st.validator_set_root,
      height: st.height,
      hash: st.hash,
      seeds,
    });
  } catch (err) {
    return { ok: false, reason: `qc_build_failed: ${err instanceof Error ? err.message : String(err)}` };
  }
  const r = await doRpc(env, '/internal/finalize', {
    method: 'POST',
    body: {
      epoch: qc.epoch,
      qc,
      checkpoint: { height: st.height, hash: st.hash },
      nowSec: nowSec ?? nowOf(env),
    },
  });
  if (r.status !== 200) {
    const b = (r.body ?? {}) as { error?: { message?: string } };
    return { ok: false, reason: b.error?.message ?? `finalize_http_${r.status}` };
  }
  const out = (r.body ?? {}) as { finalized_height?: number };
  return { ok: true, reason: 'finalized', height: st.height, finalized_height: out.finalized_height ?? st.height };
}

// ───────────────────────────── Main handler ─────────────────────────────

async function handleRequestInner(request: Request, env: WorkerEnv, ctx: WorkerContextLike = {}): Promise<Response> {
  const t0 = Date.now();
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const path = url.pathname;
  let response: Response;
  let quota = quotaClientFor(env);
  let headerCtx: HeaderContext = {
    load: 'ok',
    quotaHeader: `read=0;write=0;req=0;solo=0;reset=${nextUtcMidnight(nowOf(env))}`,
    failoverUrl: null,
    nodeId: (env.NODE_ID ?? 'local-node').slice(0, 8),
    genesisHash: env.GENESIS_HASH ?? '00'.repeat(32),
  };

  let corsReadable = false;
  const finalize = (res: Response, ctx: HeaderContext): Response => {
    // P1-4: public read-only GET endpoints carry ACAO: * (never credentials/cookies);
    // every other route stays same-origin with zero Access-Control-Allow-Origin.
    if (corsReadable) {
      try {
        res.headers.set('Access-Control-Allow-Origin', '*');
        res.headers.set('Cross-Origin-Resource-Policy', 'cross-origin');
      } catch {
        /* immutable headers on a synthetic response — ignore */
      }
    }
    response = res;
    return res;
  };

  try {
    // CORS capability for this request: only credential-free GETs on the public
    // read-only allowlist (`PUBLIC_CORS_GET_PATHS`: /health, /v1/tip, /v1/status,
    // /v1/peers, /v1/shielded/status, /v1/shielded/v3/params, /v1/masp/assets).
    const hasCredentials = Boolean(request.headers.get('authorization') || request.headers.get('cookie'));
    corsReadable = isPublicCorsGet(method, path) && !hasCredentials;

    // 1) Sensitive query params: reject fail-closed before any work.
    const sensitive = findSensitiveQueryParam(url);
    if (sensitive !== null) {
      const err = new LecError(
        'E-1103',
        `sensitive query parameter "${sensitive}" is rejected; secrets never travel in URLs`,
      );
      return finalize(errorResponse(err, headerCtx), headerCtx);
    }

    // 2) CORS: same-origin by default. Cross-origin reads are allowed ONLY for the
    //    credential-free public read-only GET allowlist (answered with ACAO: *);
    //    every write / faucet / tx / work route still rejects foreign Origins 403.
    if (method === 'OPTIONS') {
      const err = new LecError('E-0404', 'CORS preflight not supported (same-origin only)');
      const res = jsonResponse(405, err.toBody(), headerCtx, { Allow: 'GET, POST' });
      return finalize(res, headerCtx);
    }
    const origin = request.headers.get('origin');
    if (origin && origin !== url.origin && !corsReadable) {
      const err = new LecError('E-1103', 'cross-origin request rejected (same-origin only)');
      return finalize(jsonResponse(403, err.toBody(), headerCtx), headerCtx);
    }

    // 3) Route gate (Suçuk #631): unknown routes and /health NEVER acquire a quota
    //    lease. /health is polled by monitors far more often than data traffic and
    //    must stay reachable (200) even when the daily quota breaker is open.
    const isHealth = method === 'GET' && path === '/health';
    const isKnownRoute =
      (method === 'GET' &&
        (path === '/v1/tip' ||
          path === '/v1/status' ||
          path === '/v1/work' ||
          path === '/v1/miner/template' ||
          path === '/v1/pow' ||
          path === '/v1/peers' ||
          path === '/v1/sync/status' ||
          path === '/v1/sync/blocks' ||
          path === '/v1/compact' ||
          path === '/v1/subtrees' ||
          path === '/v1/value-pools' ||
          path === '/v1/turnstile' ||
          path === '/v1/fee-schedule' ||
          path === '/v1/shielded/params' ||
          path === '/v1/shielded/v3/params' ||
          path === '/v1/shielded/status' ||
          path === '/v1/shielded/leaves' ||
          path === '/v1/masp/assets' ||
          path === '/v1/public/account' ||
          path === '/v1/tokens' ||
          path === '/v1/pools' ||
          path === '/v1/pools/quote' ||
          /^\/v1\/tokens\/[0-9a-f]{64}$/.test(path) ||
          /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/.test(path) ||
          /^\/v1\/tokens\/icon\/[0-9a-f]{64}$/.test(path) ||
          /^\/v1\/balances\/[0-9a-f]{40}$/.test(path) ||
          /^\/v1\/pools\/[0-9a-f]{64}$/.test(path) ||
          /^\/v1\/bundles\/\d+$/.test(path) ||
          /^\/v1\/archive\/receipt\/\d+$/.test(path) ||
          /^\/v1\/headers\/\d+$/.test(path) ||
          path === '/v1/faucet/balance')) ||
      (method === 'POST' && (path === '/v1/submit' || path === '/v1/block' || path === '/v1/faucet' || path === '/v1/faucet/voucher' || path === '/v1/faucet/shielded' || path === '/v1/tokens/icon' || path === '/v1/checkpoint' || path === '/v1/sync'));

    // Refresh genesis from status lazily; use env for headers until we have it.
    const baseCtx = (): HeaderContext => {
      const fromEnv = env.GENESIS_HASH ?? headerCtx.genesisHash;
      return buildHeaderContext(env, quota, fromEnv);
    };

    // Phase 16F (@sucuk #827) — post-cutover `410 E-1116` for the whole `/v1/tokens/*`
    // and `/v1/balances/*` legacy prefixes (including malformed IDs that used to 404),
    // while `GET /v1/tokens/icon/:sha256` (content-addressed MASP token icons) and the
    // icon upload `POST /v1/tokens/icon` stay open.
    const isLegacyTokensOrBalancesPrefix =
      method === 'GET' &&
      (path === '/v1/tokens' ||
        (path.startsWith('/v1/tokens/') && path !== '/v1/tokens/icon' && !path.startsWith('/v1/tokens/icon/')) ||
        path === '/v1/balances' ||
        path.startsWith('/v1/balances/'));

    if (!isHealth && !isKnownRoute) {
      // Post-cutover, legacy `/v1/tokens/*` + `/v1/balances/*` shapes answer `410 E-1116`
      // even when the ID is malformed (pre-cutover they keep the honest 404 E-0404).
      if (isLegacyTokensOrBalancesPrefix) {
        await assertLegacyEndpointOpen(env, `${method} ${path}`);
      }
      const err = new LecError('E-0404', `unknown route ${method} ${path}`);
      return finalize(errorResponse(err, baseCtx()), baseCtx());
    }

    // Testnet-only faucet gate: fail-closed (404, zero quota leases) unless the node
    // explicitly opted in with TESTNET_FAUCET_ENABLED=1 on a testnet CHAIN_ID.
    if ((path === '/v1/faucet' || path === '/v1/faucet/balance' || path === '/v1/faucet/shielded' || path === '/v1/faucet/voucher') && !isFaucetEnabled(env)) {
      const err = new LecError('E-0404', FAUCET_DISABLED_MESSAGE);
      return finalize(errorResponse(err, baseCtx()), baseCtx());
    }

    // ---- /health (zero quota leases: diagnostics only) ----
    if (isHealth) {
      const pq = await probePqCapability();
      if (env.PQ_CAPABILITY_REQUIRED === '1' && !pq.supported) {
        const err = new LecError('E-1111', `PQ_CAPABILITY_MISSING: ${pq.detail}`);
        return finalize(errorResponse(err, baseCtx()), baseCtx());
      }
      const st = await doRpc(env, '/internal/status');
      if (st.status !== 200) {
        const b = (st.body ?? {}) as { error?: { lec_code?: string; message?: string } };
        throw new LecError(
          (b.error?.lec_code as LecError['lecCode']) ?? 'E-1102',
          b.error?.message ?? 'status unavailable',
        );
      }
      const s = st.body as Record<string, unknown>;
      const expectedPvk = env.EXPECTED_PVK_SHA256 ? env.EXPECTED_PVK_SHA256.toLowerCase() : null;
      if (expectedPvk && String(s.pvk_sha256 ?? '').toLowerCase() !== expectedPvk) {
        const err = new LecError(
          'E-1109',
          `PVK_PIN_MISMATCH: node pvk_sha256 ${String(s.pvk_sha256 ?? '').slice(0, 16)}… does not match pinned ${expectedPvk.slice(0, 16)}…`,
        );
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: 'pvk_pin_mismatch', code: 'E-1109' }));
        return finalize(errorResponse(err, baseCtx()), baseCtx());
      }
      const payload = {
        ok: true,
        height: s.height,
        finalized_height: s.finalized_height,
        chain_id: s.chain_id,
        network_id: s.network_id,
        genesis_hash: s.genesis_hash,
        circuit_version: s.circuit_version,
        pvk_sha256: s.pvk_sha256,
        qc_phase: s.qc_phase,
        finality_model: FINALITY_MODEL,
        quota_state: String(s.load ?? 'unknown'),
        pq_capability: pq,
        ts: nowOf(env),
      };
      const body = JSON.stringify(payload);
      headerCtx = buildHeaderContext(env, quota, String(s.genesis_hash ?? headerCtx.genesisHash));
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=30', ETag: etagFor(body) };
      const n304 = maybe304(request, body, true);
      if (n304) return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // 4) Request lease (in-isolate cache; only a cache miss triggers the lightweight DO grant).
    const reqLease = await quota.acquire('requests');
    if (!reqLease.ok) {
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      // Breaker open: /v1/status answers 200 degraded from cached isolate state so the
      // explorer can show quota_state=limit; every data route still fails closed (503).
      if (method === 'GET' && path === '/v1/status') {
        return finalize(degradedDiagnosticsResponse('status', env, quota, headerCtx), headerCtx);
      }
      return finalize(breakerResponse(reqLease, headerCtx), headerCtx);
    }
    quota.consume('requests', 1);

    headerCtx = baseCtx();

    // Phase 14C + Phase 16C (C-2) — Shielded-Only `410 E-1116` gate for ALL legacy public
    // read/write user endpoints. The DO is authoritative (`/internal/cutover`): at/after
    // `SHIELDED_ONLY_HEIGHT` every legacy route answers `410 GONE` with `E-1116`.
    // `GET /v1/tokens/icon/:sha256` stays OPEN: MASP private token icons are content-addressed.
    const legacyGatedGet =
      method === 'GET' &&
      (path === '/v1/public/account' ||
        path === '/v1/faucet/balance' ||
        isLegacyTokensOrBalancesPrefix ||
        path === '/v1/tokens' ||
        path === '/v1/pools' ||
        path === '/v1/pools/quote' ||
        /^\/v1\/tokens\/[0-9a-f]{64}$/.test(path) ||
        /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/.test(path) ||
        /^\/v1\/pools\/[0-9a-f]{64}$/.test(path) ||
        /^\/v1\/balances\/[0-9a-f]{40}$/.test(path));
    const legacyGatedPost =
      (path === '/v1/faucet' || path === '/v1/faucet/shielded') && method === 'POST';
    if (legacyGatedGet || legacyGatedPost) {
      await assertLegacyEndpointOpen(env, `${method} ${path}`);
    }

    // 5) Routes.
    // ---- /v1/tip ----
    if (method === 'GET' && path === '/v1/tip') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, '/internal/tip');
      if (r.status !== 200) throw mapDoError(r);
      const tip = (r.body as { tip: TipResponse }).tip;
      const body = JSON.stringify(tip);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=5', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx,
        );
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- /v1/status ----
    if (method === 'GET' && path === '/v1/status') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/status?now=${nowOf(env)}`);
      if (r.status !== 200) throw mapDoError(r);
      const s = r.body as Record<string, unknown>;
      const expectedPvk = env.EXPECTED_PVK_SHA256 ? env.EXPECTED_PVK_SHA256.toLowerCase() : null;
      if (expectedPvk && String(s.pvk_sha256 ?? '').toLowerCase() !== expectedPvk) {
        const err = new LecError(
          'E-1109',
          `PVK_PIN_MISMATCH: node pvk_sha256 ${String(s.pvk_sha256 ?? '').slice(0, 16)}… does not match pinned ${expectedPvk.slice(0, 16)}…`,
        );
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: 'pvk_pin_mismatch', code: 'E-1109' }));
        return finalize(errorResponse(err, baseCtx()), baseCtx());
      }
      headerCtx = buildHeaderContext(env, quota, String(s.genesis_hash ?? headerCtx.genesisHash));
      const validatorPubkeys = (await tryResolveValidatorPubkeys(env)) ?? [];
      // Phase 23A — expose ONLY the faucet operator PUBLIC key (hex) so peer nodes
      // (e.g. lec-3606) can pin FAUCET_OPERATOR_PUBKEY and fail-closed validate
      // historical LECBLK5 / LECM3 blocks synced from this node. Never the seed.
      const faucetOperatorPubkey = await tryResolveFaucetOperatorPubkey(env);
      const payload = {
        ok: true,
        chain_id: s.chain_id,
        network_id: s.network_id,
        genesis_hash: s.genesis_hash,
        height: s.height,
        finalized_height: s.finalized_height,
        epoch: s.epoch,
        qc_phase: s.qc_phase,
        // Honest testnet finality label (never "decentralized").
        finality_model: FINALITY_MODEL,
        finality_quorum: '5/7',
        validator_count: BOOTSTRAP_VALIDATORS,
        validators: validatorPubkeys.map((pubkey, index) => ({ index, pubkey })),
        faucet_operator_pubkey: faucetOperatorPubkey,
        public_utxo_supply_lem: s.public_utxo_supply_lem ?? '0',
        faucet_minted_lem: s.faucet_minted_lem ?? '0',
        public_tx_count: s.public_tx_count ?? 0,
        load: s.load,
        quota: s.quota,
        solo: s.solo,
        watchdog: s.watchdog,
        lease_ceiling_ratio: s.lease_ceiling_ratio,
        sync: s.sync,
        peers: s.peers,
        // Phase 22A — real node-to-node peer sync facts (healthy peer count, state machine,
        // last sync peer/height/error) straight from the ChainDO `peer_sync_state` row.
        peer_count: s.peer_count ?? s.peers ?? 0,
        peer_cards: s.peer_cards ?? 0,
        peer_sync: s.peer_sync ?? null,
        sync_state: s.sync_state ?? 'disabled',
        last_sync_at: s.last_sync_at ?? null,
        last_sync_peer: s.last_sync_peer ?? null,
        last_sync_height: s.last_sync_height ?? null,
        last_sync_error: s.last_sync_error ?? null,
        storage_backend: s.storage_backend,
        circuit_version: s.circuit_version,
        pvk_sha256: s.pvk_sha256,
        shielded_circuit_version: SHIELDED_CIRCUIT_VERSION,
        shielded_domain_id: SHIELDED_DOMAIN_ID,
        shielded_setup_label: SHIELDED_SETUP_LABEL,
        vk2_shielded_sha256: SHIELDED_VK2_PIN,
        vk8_shielded_sha256: SHIELDED_VK8_PIN,
        // Phase 9B Wave 2B — circuit v2 (`LECS2`) static metadata (additive).
        circuit_version_v2: SHIELDED_V2_CIRCUIT_VERSION,
        vk2_v2_sha256: SHIELDED_VK2_V2_PIN,
        vk8_v2_sha256: SHIELDED_VK8_V2_PIN,
        unshield_v2_enabled: true,
        shielded_v2_circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
        shielded_v2_domain_id: SHIELDED_V2_DOMAIN_ID,
        shielded_v2_setup_label: SHIELDED_V2_SETUP_LABEL,
        empty_root_bn254: EMPTY_ROOT_BN254_HEX,
        shielded_note_tree_size: s.shielded_note_tree_size ?? 0,
        shielded_note_root: s.shielded_note_root ?? EMPTY_ROOT_BN254_HEX,
        shielded_nullifier_count: s.shielded_nullifier_count ?? 0,
        shielded_valid_anchor_count: s.shielded_valid_anchor_count ?? 0,
        // Phase 8B Wave 7C-3 — real shielded-faucet supply / mint / leaf counters.
        shielded_pool_supply_lem: s.shielded_pool_supply_lem ?? '0',
        shielded_mint_count: s.shielded_mint_count ?? 0,
        shielded_pending_mint_count: s.shielded_pending_mint_count ?? 0,
        shielded_leaf_count: typeof s.shielded_leaf_count === 'number' ? s.shielded_leaf_count : 0,
        shielded_mint_domain: SHIELDED_MINT_DOMAIN,
        shielded_faucet_drip_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
        shielded_faucet_enabled: isFaucetEnabled(env),
        faucet_drip_total_lem: s.faucet_drip_total_lem ?? 0,
        faucet: faucetStatusSummary(
          env,
          typeof s.faucet_claims_today === 'number' ? s.faucet_claims_today : null,
          typeof s.faucet_drip_total_lem === 'number' ? s.faucet_drip_total_lem : null,
        ),
        ts: nowOf(env),
      };
      const body = JSON.stringify(payload);
      const headers: Record<string, string> = { 'Cache-Control': 'no-store' };
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- GET /v1/shielded/params — pinned shielded circuit / poseidon / NCT params ----
    if (method === 'GET' && path === '/v1/shielded/params') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, '/internal/shielded/params');
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }
    // ---- GET /v1/shielded/v3/params — Phase 14C pinned MASP v3 params + cutover state ----
    if (method === 'GET' && path === '/v1/shielded/v3/params') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, '/internal/shielded/v3/params');
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }
    // ---- GET /v1/shielded/status — live shielded chain + mempool status (Phase 8B Wave 3) ----
    if (method === 'GET' && path === '/v1/shielded/status') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 4);
      const r = await doRpc(env, '/internal/shielded/status');
      if (r.status !== 200) throw mapDoError(r);
      // Phase 23A — same read-only faucet operator PUBLIC key (never the seed) so
      // shielded status consumers / peer operators can discover it for pinning.
      const body = JSON.stringify({
        ...(r.body as Record<string, unknown>),
        ok: true,
        faucet_operator_pubkey: await tryResolveFaucetOperatorPubkey(env),
      });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'no-store' };
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    // ---- GET /v1/shielded/leaves?from=&limit= — canonical NCT leaf pages for wallets ----
    if (method === 'GET' && path === '/v1/shielded/leaves') {
      const fromRaw = url.searchParams.get('from');
      const limitRaw = url.searchParams.get('limit');
      if (fromRaw !== null && !/^\d{1,10}$/.test(fromRaw)) {
        throw new LecError('E-1103', 'INVALID_QUERY: from must be a non-negative decimal integer');
      }
      if (limitRaw !== null && !/^\d{1,10}$/.test(limitRaw)) {
        throw new LecError('E-1103', 'INVALID_QUERY: limit must be a positive decimal integer');
      }
      const from = fromRaw === null ? 0 : Number(fromRaw);
      const limit = limitRaw === null ? SHIELDED_LEAVES_DEFAULT_LIMIT : Number(limitRaw);
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > SHIELDED_LEAVES_MAX_LIMIT) {
        throw new LecError(
          'E-1103',
          `LEAVES_LIMIT: limit must be an integer in [1, ${SHIELDED_LEAVES_MAX_LIMIT}]`,
        );
      }
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 4);
      const r = await doRpc(env, `/internal/shielded/leaves?from=${from}&limit=${limit}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }
    // ---- GET /v1/masp/assets — Phase 14C public MASP v3 asset registry (turnstile only) ----
    // Read-only public metadata for registered private assets (`LECMA1 CREATE_ASSET`):
    // asset_id, symbol, name, decimals, total_supply, max_supply, mint_enabled,
    // created_height, txid + aggregate pending_count. Zero owner key / note / amount
    // detail (the DO view selects public columns only).
    if (method === 'GET' && path === '/v1/masp/assets') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 4);
      const r = await doRpc(env, '/internal/masp/assets');
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'public, max-age=2' }), headerCtx);
    }
    // ---- POST /v1/faucet/voucher — Phase 14C MASP v3 faucet voucher (D-12) ----
    // Client-blind: returns `{nonce, value_lem, expiry_height, faucet_pk, voucher_sig}`
    // which the wallet proves into a `LECM3` bundle. Zero request logging beyond the
    // standard method/path/status line.
    if (method === 'POST' && path === '/v1/faucet/voucher') {
      const declared = request.headers.get('content-length');
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > 256) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: voucher body ${declared} exceeds 256 B`);
        }
      }
      // Phase 16C (@sucuk #823) — never discard the streamed body result: a chunked body
      // that cannot be read within 256 B must fail closed with 413 E-1106.
      const voucherBody = (await readBodyCapped(request, 256)) as Uint8Array | null;
      if (voucherBody === null || voucherBody === undefined) {
        throw new LecError('E-1106', 'PAYLOAD_TOO_LARGE: voucher body could not be read within 256 B');
      }
      // Phase 16C (C-1) — load fast-fail: never mint vouchers while the quota breaker is
      // shedding (mirrors POST /v1/faucet/shielded).
      const sLoad = quota.currentLoad();
      if (sLoad !== 'ok') {
        headerCtx = baseCtx();
        const retry = Math.max(1, secondsToUtcMidnight(nowOf(env)));
        const err = new LecError(
          'E-1102',
          `QUOTA_SHED: faucet voucher paused while node load is "${sLoad}" (fast-fail so tip/block traffic is never starved)`,
          { retryAfterSeconds: retry },
        );
        return finalize(
          jsonResponse(503, err.toBody(), headerCtx, { 'Cache-Control': 'no-store', 'Retry-After': String(retry) }),
          headerCtx,
        );
      }
      let seed: Uint8Array | null = null;
      try {
        seed = resolveFaucetSeed(env);
      } catch (err) {
        throw new LecError('E-1103', `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (!seed) {
        throw new LecError('E-1103', 'FAUCET_OPERATOR_KEY_UNCONFIGURED: faucet signing key is not configured');
      }
      const nowSec = nowOf(env);
      const ipRaw =
        (
          request.headers.get('cf-connecting-ip') ??
          request.headers.get('x-forwarded-for') ??
          'unknown'
        )
          .split(',')[0]!
          .trim()
          .toLowerCase()
          .slice(0, 128) || 'unknown';
      const rand = new Uint8Array(8);
      crypto.getRandomValues(rand);
      let nonce = 0n;
      for (let i = 7; i >= 0; i--) nonce = (nonce << 8n) | BigInt(rand[i]!);
      nonce &= (1n << 63n) - 1n;
      if (nonce === 0n) nonce = 1n;
      // Phase 16C (C-1, team consensus) — ONE atomic ChainDO RPC: HMAC-SHA256 IP bucket
      // (rolling daily anonymity, zero raw IP stored) + per-IP daily cap + global UTC
      // daily cap + genesis/tip snapshot. Fail-closed 429 E-1109 with Retry-After header
      // and `retry_after_sec` in JSON.
      const issueRes = await doRpc(env, '/internal/faucet-voucher-issue', {
        method: 'POST',
        body: {
          voucher_id: nonce.toString(),
          ip: ipRaw,
          nowSec,
          ip_per_day: faucetVoucherIpPerDay(env),
          global_per_day: faucetVoucherGlobalPerDay(env),
        },
      });
      if (issueRes.status !== 200) throw mapDoError(issueRes);
      const issued = (issueRes.body ?? {}) as { genesis_hash?: string; tip_height?: number };
      if (!issued.genesis_hash || !/^[0-9a-f]{64}$/i.test(issued.genesis_hash)) {
        throw new LecError('E-1102', 'GENESIS_UNAVAILABLE: chain genesis hash unavailable for the faucet voucher');
      }
      const tipHeight = typeof issued.tip_height === 'number' ? issued.tip_height : 0;
      const valueLem = MASP_V3_FAUCET_DRIP_LEM;
      const expiryHeight = BigInt(tipHeight + 720);
      const genesis = fromHex(issued.genesis_hash.toLowerCase());
      const voucherDigest = computeVoucherDigestV3(genesis, nonce, valueLem, expiryHeight);
      const signMsg = voucherSignMessageV3(voucherDigest);
      const voucherSig = await signVoucherMessageV3(seed, signMsg);
      const { publicKeyHex } = await getCachedSigningKey(seed);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        jsonResponse(
          200,
          {
            ok: true,
            nonce: nonce.toString(),
            value_lem: valueLem.toString(),
            expiry_height: expiryHeight.toString(),
            faucet_pk: publicKeyHex,
            voucher_sig: toHex(voucherSig),
            voucher_digest: toHex(voucherDigest),
            voucher_sign_message: toHex(signMsg),
          },
          headerCtx,
          { 'Cache-Control': 'no-store' },
        ),
        headerCtx,
      );
    }
    // ---- POST /v1/faucet/shielded — Client-Blind Mint (Phase 8B Wave 7C-3) ----
    // Only `{"cm_hex":"<64 hex>"}` crosses the wire: the client computes the note
    // commitment locally and keeps r/rho/rcm/nsk/nk on its device. The Worker signs the
    // Ed25519 `LEC_SHIELDED_MINT_V1` authorization (~0.1 ms, zero Groth16 on Worker).
    if (method === 'POST' && path === '/v1/faucet/shielded') {
      const sLoad = quota.currentLoad();
      if (sLoad !== 'ok') {
        headerCtx = baseCtx();
        const retry = Math.max(1, secondsToUtcMidnight(nowOf(env)));
        const err = new LecError(
          'E-1102',
          `QUOTA_SHED: shielded faucet paused while node load is "${sLoad}" (fast-fail so tip/block traffic is never starved)`,
          { retryAfterSeconds: retry },
        );
        return finalize(
          jsonResponse(503, err.toBody(), headerCtx, { 'Cache-Control': 'no-store', 'Retry-After': String(retry) }),
          headerCtx,
        );
      }
      const declared = request.headers.get('content-length');
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_SHIELDED_FAUCET_BODY_BYTES) {
          throw new LecError(
            'E-1106',
            `PAYLOAD_TOO_LARGE: shielded faucet body ${declared} exceeds ${MAX_SHIELDED_FAUCET_BODY_BYTES} B`,
          );
        }
      }
      const ct = (request.headers.get('content-type') ?? '').toLowerCase();
      if (!ct.startsWith('application/json')) {
        throw new LecError('E-1103', 'INVALID_BODY: content-type must be application/json');
      }
      const buf = await readBodyCapped(request, MAX_SHIELDED_FAUCET_BODY_BYTES);
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder().decode(buf));
      } catch {
        throw new LecError('E-1103', 'INVALID_BODY: body must be valid JSON');
      }
      const mintBody = parseShieldedMintBody(parsed);
      const writeLease = await quota.acquire('rows_written');
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
      }
      quota.consume('rows_written', FAUCET_CLAIMS_WRITE_COST);
      let faucetSeed: Uint8Array | null = null;
      try {
        faucetSeed = resolveFaucetSeed(env);
      } catch (err) {
        faucetSeed = null;
        throw new LecError('E-1103', `FAUCET_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (!faucetSeed) {
        throw new LecError('E-1107', 'FAUCET_KEY_UNCONFIGURED: shielded faucet signing key is not configured on this node');
      }
      const { key, publicKeyHex } = await getCachedSigningKey(faucetSeed);
      // Step 1: reserve (uniqueness pending/minted/leaf + daily cap + nonce).
      const res = await doRpc(env, '/internal/faucet/shielded', {
        method: 'POST',
        body: { cm_hex: mintBody.cmHex, faucet_pk_hex: publicKeyHex, nowSec: nowOf(env) },
      });
      if (res.status !== 200) throw mapDoError(res);
      const reserved = res.body as {
        ok: true;
        mint_id: number;
        nonce: string;
        cm_hex: string;
        value_lem: string;
        chain_id: string;
        network_id: number;
        genesis_hash: string;
      };
      // Step 2: sign the canonical `LEC_SHIELDED_MINT_V1` digest + commit the record.
      const valueLem = BigInt(reserved.value_lem);
      const nonce = BigInt(reserved.nonce);
      if (valueLem !== SHIELDED_FAUCET_DRIP_LEM) {
        throw new LecError('E-1103', 'SHIELDED_MINT_VALUE_INVALID: reserved value differs from the fixed drip');
      }
      const digest = shieldedMintDigest({
        chainId: reserved.chain_id,
        networkId: reserved.network_id,
        genesisHashHex: reserved.genesis_hash,
        cm: mintBody.cm,
        valueLem,
        nonce,
      });
      const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, digest));
      const record = encodeShieldedMintRecord({
        cm: mintBody.cm,
        valueLem,
        nonce,
        faucetPk: fromHex(publicKeyHex),
        sig,
      });
      const com = await doRpc(env, '/internal/faucet/shielded/commit', {
        method: 'POST',
        body: { nonce: reserved.nonce, record_hex: toHex(record) },
      });
      if (com.status !== 200) throw mapDoError(com);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        jsonResponse(
          202,
          {
            ok: true,
            state: 'pending',
            mint_id: reserved.mint_id,
            nonce: reserved.nonce,
            cm_hex: reserved.cm_hex,
            value_lem: reserved.value_lem,
            record_hex: toHex(record),
            domain: SHIELDED_MINT_DOMAIN,
            label: SHIELDED_MINT_LABEL,
            testnet_only: true,
          },
          headerCtx,
          { 'Cache-Control': 'no-store' },
        ),
        headerCtx,
      );
    }
    if (method === 'POST' && path === '/v1/faucet') {
      // Quota-state fast-fail (steering #649–#651): when the node is not in `ok` load
      // state, faucet claims answer 503 E-1102 IMMEDIATELY — before the body is read or
      // the faucet table is touched — so faucet traffic can never starve tip/block traffic.
      const faucetLoad = quota.currentLoad();
      if (faucetLoad !== 'ok') {
        headerCtx = baseCtx();
        const retry = Math.max(1, secondsToUtcMidnight(nowOf(env)));
        const err = new LecError(
          'E-1102',
          `QUOTA_SHED: faucet paused while node load is "${faucetLoad}" (fast-fail so tip/block traffic is never starved)`,
          { retryAfterSeconds: retry },
        );
        return finalize(
          jsonResponse(503, err.toBody(), headerCtx, { 'Cache-Control': 'no-store', 'Retry-After': String(retry) }),
          headerCtx,
        );
      }
      const declared = request.headers.get('content-length');
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_FAUCET_BODY_BYTES) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: faucet body ${declared} exceeds ${MAX_FAUCET_BODY_BYTES} B`);
        }
      }
      const ct = (request.headers.get('content-type') ?? '').toLowerCase();
      if (!ct.startsWith('application/json')) {
        throw new LecError('E-1103', 'INVALID_BODY: content-type must be application/json');
      }
      const buf = await readBodyCapped(request, MAX_FAUCET_BODY_BYTES);
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder().decode(buf));
      } catch {
        throw new LecError('E-1103', 'INVALID_BODY: body must be valid JSON');
      }
      const body = parseFaucetClaimBody(parsed);
      const writeLease = await quota.acquire('rows_written');
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
      }
      quota.consume('rows_written', FAUCET_CLAIMS_WRITE_COST);
      const r = await doRpc(env, '/internal/faucet/claim', {
        method: 'POST',
        body: { address: body.address, nowSec: nowOf(env) },
      });
      if (r.status !== 200) throw mapDoError(r);
      let claimPayload = r.body as Record<string, unknown>;
      // Phase 8 Wave 2A — real on-chain LECT1 mint for a transparent tut… address when
      // the faucet operator key secret is configured. The claim ledger itself is
      // untouched; failure to enqueue the mint is reported honestly (never faked).
      let mintTxid: string | null = null;
      let mintState = 'unsupported_address';
      let mintError: string | undefined;
      const claim = claimPayload as { claim_id?: number; address?: string };
      const acct = decodeTransparentAccountId(claim.address ?? body.address);
      if (acct.ok) {
        let faucetSeed: Uint8Array | null = null;
        try {
          faucetSeed = resolveFaucetSeed(env);
        } catch (err) {
          faucetSeed = null;
          mintError = err instanceof Error ? err.message : String(err);
        }
        if (!faucetSeed) {
          mintState = 'unconfigured';
        } else {
          mintState = 'rejected';
          try {
            const stateRes = await doRpc(env, '/internal/finality-state');
            if (stateRes.status !== 200) throw new Error('finality state unavailable');
            const chainState = stateRes.body as { genesis_hash: string };
            const { key, publicKeyHex } = await getCachedSigningKey(faucetSeed);
            const tx = {
              version: LECT1_VERSION,
              kind: LECT1_KIND_MINT as 2,
              genesisHash: fromHex(chainState.genesis_hash),
              networkId: LECT1_NETWORK_ID,
              expiryHeight: 0n,
              inputs: [],
              outputs: [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: acct.accountId }],
              mintNonce: BigInt(claim.claim_id ?? 0),
              faucetPk: fromHex(publicKeyHex),
              faucetSig: new Uint8Array(64),
            };
            const digest = lect1SigHash(tx);
            const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, digest));
            tx.faucetSig = sig;
            const wire = encodeLect1Tx(tx);
            const txid = lect1TxidHex(tx);
            const sub = await doRpc(env, '/internal/submit-public', {
              method: 'POST',
              body: { bytes_hex: toHex(wire), verified: true, source: 'faucet', nowSec: nowOf(env) },
            });
            if (sub.status === 202 || sub.status === 200) {
              mintTxid = txid;
              mintState = 'pending';
            } else {
              const errBody = (sub.body ?? {}) as { error?: { message?: string } };
              mintError = errBody.error?.message ?? `http_${sub.status}`;
            }
          } catch (err) {
            mintError = err instanceof Error ? err.message : String(err);
          }
        }
      }
      claimPayload = {
        ...claimPayload,
        mint_txid: mintTxid,
        mint_state: mintState,
        ...(mintError ? { mint_error: mintError } : {}),
      };
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, claimPayload, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }

    // ---- GET /v1/public/account?address=tut…|account_id=40hex — public LECT1 balance ----
    if (method === 'GET' && path === '/v1/public/account') {
      const address = url.searchParams.get('address');
      const accountId = url.searchParams.get('account_id');
      let query = '';
      if (accountId !== null && accountId !== '') {
        if (!/^[0-9a-fA-F]{40}$/.test(accountId)) {
          throw new LecError('E-1103', 'INVALID_ACCOUNT_ID: account_id must be 40 hex chars (20 bytes)');
        }
        query = `account_id=${accountId.toLowerCase()}`;
      } else if (address !== null && address !== '') {
        const dec = decodeTransparentAccountId(address);
        if (!dec.ok) throw new LecError('E-1103', `INVALID_ADDRESS: ${dec.reason}`);
        query = `address=${encodeURIComponent(dec.address)}`;
      } else {
        throw new LecError('E-1103', 'address or account_id query parameter required');
      }
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(readLease, headerCtx), headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/public-account?${query}&now=${nowOf(env)}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }
    if (method === 'GET' && path === '/v1/faucet/balance') {
      const checked = validateFaucetAddress(url.searchParams.get('address'));
      if (!checked.ok) throw new LecError('E-1103', `INVALID_ADDRESS: ${checked.reason}`);
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(readLease, headerCtx), headerCtx);
      }
      quota.consume('rows_read', FAUCET_BALANCE_READ_COST);
      const r = await doRpc(
        env,
        `/internal/faucet/balance?address=${encodeURIComponent(checked.address)}&now=${nowOf(env)}`,
      );
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }

    // ---- Phase 10 Wave 2A — tokens / balances / pools / icons ----
    if (method === 'GET' && path === '/v1/tokens') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 4);
      const q = new URLSearchParams();
      const limit = url.searchParams.get('limit');
      const offset = url.searchParams.get('offset');
      const creator = url.searchParams.get('creator');
      const owner = url.searchParams.get('owner');
      if (limit !== null) {
        if (!/^\d{1,4}$/.test(limit)) throw new LecError('E-1103', 'limit must be an integer 0..100');
        q.set('limit', String(Math.min(100, Number(limit))));
      }
      if (offset !== null) {
        if (!/^\d{1,9}$/.test(offset)) throw new LecError('E-1103', 'offset must be a non-negative integer');
        q.set('offset', offset);
      }
      if (creator !== null) {
        if (!/^[0-9a-fA-F]{40}$/.test(creator)) throw new LecError('E-1103', 'creator must be 40-hex account id');
        q.set('creator', creator.toLowerCase());
      }
      if (owner !== null) {
        if (!/^[0-9a-fA-F]{40}$/.test(owner)) throw new LecError('E-1103', 'owner must be 40-hex account id');
        q.set('owner', owner.toLowerCase());
      }
      const r = await doRpc(env, `/internal/tokens?${q.toString()}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'public, max-age=5' }), headerCtx);
    }
    const tokenIconM = /^\/v1\/tokens\/([0-9a-f]{64})\/icon$/.exec(path);
    if (method === 'GET' && tokenIconM) {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/tokens/${tokenIconM[1]}/icon`);
      if (r.status !== 200) throw mapDoError(r);
      const ic = (r.body ?? {}) as { mime?: string; bytes_hex?: string };
      if ((ic.mime !== 'image/png' && ic.mime !== 'image/webp') || typeof ic.bytes_hex !== 'string') {
        throw new LecError('E-0404', 'ICON_NOT_FOUND: asset has no icon');
      }
      const bytes = fromHex(ic.bytes_hex);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        makeBinaryResponse(
          200,
          bytes,
          {
            'Content-Type': ic.mime,
            'Content-Security-Policy': "sandbox; default-src 'none'",
            'Cache-Control': 'public, max-age=31536000, immutable',
            'Content-Length': String(bytes.length),
          },
          headerCtx,
        ),
        headerCtx,
      );
    }
    const iconShaM = /^\/v1\/tokens\/icon\/([0-9a-f]{64})$/.exec(path);
    if (method === 'GET' && iconShaM) {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/icon/${iconShaM[1]}`);
      if (r.status !== 200) throw mapDoError(r);
      const ic = (r.body ?? {}) as { mime?: string; bytes_hex?: string };
      if ((ic.mime !== 'image/png' && ic.mime !== 'image/webp') || typeof ic.bytes_hex !== 'string') {
        throw new LecError('E-0404', 'ICON_NOT_FOUND: unknown icon hash');
      }
      const bytes = fromHex(ic.bytes_hex);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        makeBinaryResponse(
          200,
          bytes,
          {
            'Content-Type': ic.mime,
            'Content-Security-Policy': "sandbox; default-src 'none'",
            'Cache-Control': 'public, max-age=31536000, immutable',
            'Content-Length': String(bytes.length),
          },
          headerCtx,
        ),
        headerCtx,
      );
    }
    if (method === 'POST' && path === '/v1/tokens/icon') {
      const ct = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
      if (ct !== 'image/png' && ct !== 'image/webp') {
        throw new LecError(
          'E-1103',
          `UNSUPPORTED_MEDIA_TYPE: icon upload requires Content-Type image/png or image/webp (got ${ct === '' ? 'none' : ct})`,
          { httpStatus: 415 },
        );
      }
      const declared = request.headers.get('content-length');
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_ICON_BYTES) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: icon content-length ${declared} exceeds ${MAX_ICON_BYTES} B`);
        }
      }
      const iconBytes = await readBodyCapped(request, MAX_ICON_BYTES);
      const writeLease = await quota.acquire('rows_written');
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(writeLease, headerCtx);
      }
      quota.consume('rows_written', 2);
      const r = await doRpc(env, '/internal/tokens/icon', {
        method: 'POST',
        body: { bytes_hex: toHex(iconBytes), declared_mime: ct, nowSec: nowOf(env) },
      });
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }
    const balM = /^\/v1\/balances\/([0-9a-f]{40})$/.exec(path);
    if (method === 'GET' && balM) {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 4);
      const r = await doRpc(env, `/internal/balances/${balM[1]}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'public, max-age=5' }), headerCtx);
    }
    if (method === 'GET' && path === '/v1/pools') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 4);
      const q = new URLSearchParams();
      const limit = url.searchParams.get('limit');
      const offset = url.searchParams.get('offset');
      if (limit !== null) {
        if (!/^\d{1,4}$/.test(limit)) throw new LecError('E-1103', 'limit must be an integer 0..100');
        q.set('limit', String(Math.min(100, Number(limit))));
      }
      if (offset !== null) {
        if (!/^\d{1,9}$/.test(offset)) throw new LecError('E-1103', 'offset must be a non-negative integer');
        q.set('offset', offset);
      }
      const r = await doRpc(env, `/internal/pools?${q.toString()}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'public, max-age=5' }), headerCtx);
    }
    if (method === 'GET' && path === '/v1/pools/quote') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const pairId = (url.searchParams.get('pair_id') ?? '').toLowerCase();
      const direction = url.searchParams.get('direction') ?? '0';
      const amountIn = url.searchParams.get('amount_in') ?? '';
      if (!/^[0-9a-f]{64}$/.test(pairId)) throw new LecError('E-1103', 'pair_id must be 64-hex');
      if (direction !== '0' && direction !== '1') throw new LecError('E-1103', 'direction must be 0 or 1');
      if (!/^\d{1,17}$/.test(amountIn)) throw new LecError('E-1103', 'amount_in must be a decimal integer');
      const r = await doRpc(env, `/internal/pools/quote?pair_id=${pairId}&direction=${direction}&amount_in=${amountIn}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'public, max-age=2' }), headerCtx);
    }
    const poolM = /^\/v1\/pools\/([0-9a-f]{64})$/.exec(path);
    if (method === 'GET' && poolM) {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/pools/${poolM[1]}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'public, max-age=5' }), headerCtx);
    }
    const tokenM = /^\/v1\/tokens\/([0-9a-f]{64})$/.exec(path);
    if (method === 'GET' && tokenM) {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/tokens/${tokenM[1]}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'public, max-age=5' }), headerCtx);
    }

    // ---- POST /v1/submit ----
    if (method === 'POST' && path === '/v1/submit') {
      // Phase 8B Wave 4 (Suçuk #707) — strict media-type gate: only the canonical
      // binary wire types are accepted; JSON / text / form / missing ⇒ 415 before any
      // body read or DO call (the Pages proxies already enforced this; the edge did not).
      const submitCt = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
      // Phase 14C — legacy media are permanently closed at/after `SHIELDED_ONLY_HEIGHT`
      // (`410 E-1116 SHIELDED_ONLY_CHAIN`); check BEFORE reading any body bytes.
      if ((LEGACY_SUBMIT_MEDIA_TYPES as readonly string[]).includes(submitCt)) {
        await assertLegacyEndpointOpen(env, `POST /v1/submit (${submitCt})`);
      }
      // Phase 9 Wave 2A (D-11/D-16) — Unshield (`z→t`) is fail-closed (501) until the
      // `ShieldedActionCircuit v2` recipient-binding circuit ships. Never a fake path.
      if (submitCt === LECUNSHIELD1_MEDIA_TYPE) {
        throw new LecError(
          'E-1103',
          'UNSHIELD_DISABLED: Unshield (z→t) requires ShieldedActionCircuit v2 (recipient binding in the proof) — not available in Stage 1',
          { httpStatus: 501 },
        );
      }
      if (!(SUBMIT_ALLOWED_CONTENT_TYPES as readonly string[]).includes(submitCt)) {
        throw new LecError(
          'E-1103',
          `UNSUPPORTED_MEDIA_TYPE: /v1/submit requires Content-Type one of ${SUBMIT_ALLOWED_CONTENT_TYPES.join(', ')} (got ${submitCt === '' ? 'none' : submitCt})`,
          { httpStatus: 415 },
        );
      }
      // Phase 9 Wave 2A (Suçuk #741) — streamed byte cap for Shield BEFORE `arrayBuffer()`
      // / DO hop: `application/lecshield1` ≤ 4 KiB (`413 E-1106`); other media keep
      // the existing 32 KiB cap.
      const bodyCap =
        submitCt === LECSHIELD1_MEDIA_TYPE
          ? LECT1_SHIELD_MAX_TX_BYTES
          : submitCt === LECS2_MEDIA_TYPE || submitCt === LECUNSHIELD2_MEDIA_TYPE
            ? LECS2_SUBMIT_MAX_BYTES
            : submitCt === LECTK1_MEDIA_TYPE
              ? LECTK1_SUBMIT_MAX_BYTES
              : submitCt === LECAMM1_MEDIA_TYPE
                ? LECAMM1_SUBMIT_MAX_BYTES
                : submitCt === LECS3_MEDIA_TYPE
                  ? LECS3_MAX_BUNDLE_BYTES
                  : submitCt === LECM3_MEDIA_TYPE || submitCt === LECM3_MEDIA_TYPE_ALIAS
                    ? LECM3_MAX_BUNDLE_BYTES
                    : submitCt === LECMA1_MEDIA_TYPE
                      ? LECMA1_MAX_BYTES
                      : MAX_TX_BODY_BYTES;
      const declared = request.headers.get('content-length');
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > bodyCap) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: content-length ${declared} exceeds ${bodyCap} B`);
        }
      }
      const buf = await readBodyCapped(request, bodyCap);
      // Phase 14C — MASP v3 (`LECS3` / `LECM3` / `LECMA1`): strict media ↔ magic gate,
      // cheap DO pre-check → signatures → **gate-v3 wasm** → DO pending reservation.
      const isV3Media =
        submitCt === LECS3_MEDIA_TYPE ||
        submitCt === LECM3_MEDIA_TYPE ||
        submitCt === LECM3_MEDIA_TYPE_ALIAS ||
        submitCt === LECMA1_MEDIA_TYPE;
      if (isV3Media || hasLecs3Magic(buf) || hasLecm3Magic(buf) || hasLecma1Magic(buf)) {
        if (submitCt === LECS3_MEDIA_TYPE) {
          if (!hasLecs3Magic(buf)) {
            throw new LecError('E-1103', `MEDIA_MAGIC_MISMATCH: ${LECS3_MEDIA_TYPE} requires magic LECS3`);
          }
        } else if (submitCt === LECM3_MEDIA_TYPE || submitCt === LECM3_MEDIA_TYPE_ALIAS) {
          if (!hasLecm3Magic(buf)) {
            throw new LecError('E-1103', `MEDIA_MAGIC_MISMATCH: ${submitCt} requires magic LECM3`);
          }
        } else if (submitCt === LECMA1_MEDIA_TYPE) {
          if (!hasLecma1Magic(buf)) {
            throw new LecError('E-1103', `MEDIA_MAGIC_MISMATCH: ${LECMA1_MEDIA_TYPE} requires magic LECMA1`);
          }
        } else {
          throw new LecError(
            'E-1103',
            `MEDIA_MAGIC_MISMATCH: MASP v3 item requires Content-Type ${LECS3_MEDIA_TYPE}, ${LECM3_MEDIA_TYPE} or ${LECMA1_MEDIA_TYPE}, got ${submitCt}`,
          );
        }
        let lecs3: ParsedLecs3 | null = null;
        let lecm3: ParsedLecm3 | null = null;
        let lecma1: ParsedLecma1 | null = null;
        if (hasLecs3Magic(buf)) lecs3 = parseLecs3(buf);
        else if (hasLecm3Magic(buf)) lecm3 = parseLecm3(buf);
        else lecma1 = parseLecma1(buf);
        // Phase 14F — embedded 264 B `MintNoteCircuit` bundle of `LECMA1 MINT` (op 2) or
        // `LECMA1 CREATE_ASSET` with `has_mint = 1`: strict canonical parse BEFORE any
        // DO/gate work (length, canonical Fr, ext < 2^253, 0 < pool_in <= MAX_SUPPLY).
        let mintNote: ParsedMintNote | null = null;
        if (lecma1) {
          const body = lecma1.body as { hasMint?: boolean; mintBundle?: Uint8Array | null };
          if (lecma1.op === LECMA1_OP_MINT || (lecma1.op === LECMA1_OP_CREATE_ASSET && body.hasMint === true)) {
            if (!body.mintBundle) {
              throw new LecError('E-1103', 'MASP_V3_WIRE: LECMA1 mint op requires a 264 B embedded mint bundle');
            }
            mintNote = parseMintNoteBundle(body.mintBundle);
          }
        }
        // 1) cheap DO pre-check BEFORE any gate work (anchors, nullifiers, cm, deadline,
        //    voucher nonce, asset registry/cap, V3_NOT_ACTIVE).
        const pre3 = await doRpc(env, '/internal/masp/precheck', {
          method: 'POST',
          body: { bytes_hex: toHex(buf) },
        });
        if (pre3.status !== 200) throw mapDoError(pre3);
        const pre3Body = (pre3.body ?? {}) as { signer_pk_hex?: string | null; txid?: string; duplicate?: boolean };
        // 2) signatures BEFORE the gate (Ed25519 only; cheap). Duplicate submissions
        //    short-circuit quietly (idempotent-quiet, no gate work).
        let sigVerified = false;
        if (pre3Body.duplicate !== true) {
        if (lecma1) {
          if (lecma1.op === LECMA1_OP_CREATE_ASSET) {
            const creatorPk = (lecma1.body as { creatorOtPk: Uint8Array }).creatorOtPk;
            const sig = await verifyLecma1Signature(lecma1, creatorPk);
            if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: LECMA1 ${sig.reason ?? 'signature invalid'}`);
            sigVerified = true;
          } else {
            if (!pre3Body.signer_pk_hex) {
              throw new LecError('E-1122', 'MINT_NOT_AUTHORIZED: mint authority is renounced or unknown', { httpStatus: 403 });
            }
            const sig = await verifyLecma1Signature(lecma1, fromHex(pre3Body.signer_pk_hex));
            if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: LECMA1 ${sig.reason ?? 'signature invalid'}`);
            sigVerified = true;
          }
        }
        const chainGenesisHex = (env.GENESIS_HASH ?? headerCtx.genesisHash).toLowerCase();
        if (lecm3) {
          let opPk: string | null = null;
          try {
            opPk = await resolveFaucetOperatorPubkey(env);
          } catch (err) {
            if (err instanceof LecError) throw err;
            throw new LecError('E-1103', `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
          }
          if (!opPk) {
            throw new LecError('E-1103', 'FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot verify a LECM3 voucher without the pinned faucet operator pubkey');
          }
          const vs = await verifyLecm3VoucherSignature(lecm3, {
            genesisHash: fromHex(chainGenesisHex),
            operatorPubkeyHex: opPk,
          });
          if (!vs.ok) throw new LecError('E-1103', `PROOF_INVALID: LECM3 ${vs.reason ?? 'voucher signature invalid'}`);
        }
        // 3) real gate-v3 wasm verification (pinned vk2_v3 / vk_mint_v3).
        let gate3: { ok: boolean; code: number; tag: string } = { ok: true, code: 0, tag: 'no_proof' };
        const feeBundle = lecma1 && lecma1.op === LECMA1_OP_CREATE_ASSET ? parseLecs3((lecma1.body as { feeBundle: Uint8Array }).feeBundle) : null;
        if (lecs3 || lecm3 || feeBundle || mintNote) {
          const srv3 = await resolveShieldedV3Verifier(env);
          if (srv3.kind === 'failed') throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv3.message}`);
          if (srv3.kind === 'none') {
            throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no MASP v3 proof verifier configured');
          }
          if (lecs3) gate3 = srv3.verifier.verifyLecs3(lecs3);
          else if (lecm3) gate3 = srv3.verifier.verifyLecm3(lecm3, fromHex(chainGenesisHex));
          if (!gate3.ok) throw shieldedV3GateError(gate3);
          // `LECMA1 CREATE_ASSET` carries the fee-burn `LECS3` proof; `has_mint = 1` adds
          // the embedded `MintNoteCircuit` proof (both must verify). `LECMA1 MINT` carries
          // only the embedded `MintNoteCircuit` proof.
          if (feeBundle) {
            const g = srv3.verifier.verifyLecs3(feeBundle);
            if (!g.ok) throw shieldedV3GateError(g);
          }
          if (mintNote) {
            const g = srv3.verifier.verifyMintNote(mintNote);
            if (!g.ok) throw shieldedV3GateError(g);
          }
        }
        }
        // 4) enqueue in ChainDO (pending reservations + idempotent txid).
        const writeLease3 = await quota.acquire('rows_written');
        if (!writeLease3.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease3, headerCtx), headerCtx);
        }
        quota.consume('rows_written', 2);
        const r3 = await doRpc(env, '/internal/submit-masp', {
          method: 'POST',
          body: { bytes_hex: toHex(buf), verified: true, sig_verified: sigVerified, nowSec: nowOf(env) },
        });
        if (r3.status !== 202 && r3.status !== 200) throw mapDoError(r3);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse(202, r3.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
      }
      // Phase 9B Wave 2B (D-10) — circuit-v2 `LECS2`: `application/lecunshield2` ⇔ exit
      // only (`unshield_amount_lem > 0`, action_kind 0x01); `application/lecs2` ⇔ z→z
      // only (`unshield_amount_lem == 0`, action_kind 0x00). `application/lecunshield1`
      // was already rejected 501 above and never reaches this branch.
      const isV2Media = submitCt === LECS2_MEDIA_TYPE || submitCt === LECUNSHIELD2_MEDIA_TYPE;
      if (isV2Media || hasShieldedV2Magic(buf)) {
        if (!isV2Media) {
          throw new LecError(
            'E-1103',
            `MEDIA_MAGIC_MISMATCH: LECS2 shielded bundle requires Content-Type ${LECUNSHIELD2_MEDIA_TYPE} (unshield) or ${LECS2_MEDIA_TYPE} (z→z), got ${submitCt}`,
          );
        }
        if (!hasShieldedV2Magic(buf)) {
          throw new LecError('E-1103', `MEDIA_MAGIC_MISMATCH: ${submitCt} requires magic LECS2`);
        }
        if (buf.length > SHIELDED_V2_MAX_BUNDLE_BYTES) {
          throw new LecError(
            'E-1106',
            `PAYLOAD_TOO_LARGE: LECS2 bundle ${buf.length} B exceeds ${SHIELDED_V2_MAX_BUNDLE_BYTES} B`,
          );
        }
        const sb2 = parseShieldedBundleV2(buf);
        const policy2 = checkShieldedV2Policy(sb2);
        if (!policy2.ok) throw new LecError('E-1103', policy2.message);
        if (submitCt === LECUNSHIELD2_MEDIA_TYPE && sb2.unshieldAmountLem === 0n) {
          throw new LecError(
            'E-1103',
            `MEDIA_MAGIC_MISMATCH: ${LECUNSHIELD2_MEDIA_TYPE} requires an Unshield exit bundle (unshield_amount_lem > 0, action_kind 0x01)`,
          );
        }
        if (submitCt === LECS2_MEDIA_TYPE && sb2.unshieldAmountLem > 0n) {
          throw new LecError(
            'E-1103',
            `MEDIA_MAGIC_MISMATCH: ${LECS2_MEDIA_TYPE} requires a z→z bundle (unshield_amount_lem == 0, action_kind 0x00); use ${LECUNSHIELD2_MEDIA_TYPE} for exits`,
          );
        }
        // 1) cheap DO pre-check (anchors, nullifiers, deadline, exit solvency, pending cm)
        //    BEFORE any Groth16 verification; returns `tip_height` for the deadline re-check.
        const preRes = await doRpc(env, '/internal/shield-v2-precheck', {
          method: 'POST',
          body: { bytes_hex: toHex(buf) },
        });
        if (preRes.status !== 200) throw mapDoError(preRes);
        const preBody = (preRes.body ?? {}) as { tip_height?: unknown };
        const tipHeight = typeof preBody.tip_height === 'number' ? preBody.tip_height : 0;
        // 2) `current_height > deadline_height` ⇒ 400 DEADLINE_EXPIRED BEFORE the gate
        //    (Suçuk #756 / Jack #755: never spend pairing CPU on expired bytes).
        if (isShieldedV2DeadlineExpired(sb2, tipHeight)) {
          throw new LecError(
            'E-1103',
            `DEADLINE_EXPIRED: LECS2 deadline_height ${sb2.deadlineHeight.toString()} < current_height ${tipHeight}`,
            { httpStatus: 400 },
          );
        }
        // 3) real Groth16 v2 proof through the dedicated gate-v2 wasm (embedded v2 VK pins).
        const srv2 = await resolveShieldedV2Verifier(env);
        if (srv2.kind === 'failed') {
          throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv2.message}`);
        }
        if (srv2.kind === 'none') {
          throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no shielded v2 proof verifier configured');
        }
        const gate2 = srv2.verifier.verifyBundle(sb2);
        if (!gate2.ok) throw shieldedV2GateError(gate2);
        // 4) enqueue in ChainDO (`bundle_version = 2`, nullifier / cm reservations).
        const writeLease2 = await quota.acquire('rows_written');
        if (!writeLease2.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease2, headerCtx), headerCtx);
        }
        quota.consume('rows_written', 2);
        const r2 = await doRpc(env, '/internal/submit-shielded', {
          method: 'POST',
          body: { bytes_hex: toHex(buf), verified: true, v2: true, nowSec: nowOf(env) },
        });
        if (r2.status !== 202 && r2.status !== 200) throw mapDoError(r2);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse(202, r2.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
      }
      // Phase 10 Wave 2A — `application/lectk1` ⇔ LECTK1 and `application/lecamm1`
      // ⇔ LECAMM1, strictly (media ↔ magic mismatch is 400, never a fallback).
      if (hasLectK1Magic(buf)) {
        if (submitCt !== LECTK1_MEDIA_TYPE) {
          throw new LecError(
            'E-1103',
            `MEDIA_MAGIC_MISMATCH: LECTK1 token tx requires Content-Type ${LECTK1_MEDIA_TYPE}, got ${submitCt}`,
          );
        }
        const tx = parseLectK1Tx(buf);
        if (env.GENESIS_HASH && toHex(tx.genesisHash) !== env.GENESIS_HASH.toLowerCase()) {
          throw new LecError('E-1103', 'GENESIS_MISMATCH: tx genesis_hash does not match this chain');
        }
        if (env.CHAIN_ID && toHex(tx.chainIdHash) !== toHex(chainIdHashOf(env.CHAIN_ID))) {
          throw new LecError('E-1103', 'CHAIN_ID_MISMATCH: chain_id_hash does not match this chain');
        }
        const sig = await verifyLectK1Signature(tx);
        if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: ${sig.reason ?? 'LECTK1 Ed25519 signature invalid'}`);
        const writeLease = await quota.acquire('rows_written');
        if (!writeLease.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
        }
        quota.consume('rows_written', 2);
        const r = await doRpc(env, '/internal/submit-public', {
          method: 'POST',
          body: { bytes_hex: toHex(buf), verified: true, source: 'asset', nowSec: nowOf(env) },
        });
        if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse(202, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
      }
      if (hasLecAmm1Magic(buf)) {
        if (submitCt !== LECAMM1_MEDIA_TYPE) {
          throw new LecError(
            'E-1103',
            `MEDIA_MAGIC_MISMATCH: LECAMM1 AMM tx requires Content-Type ${LECAMM1_MEDIA_TYPE}, got ${submitCt}`,
          );
        }
        const tx = parseLecAmm1Tx(buf);
        if (env.GENESIS_HASH && toHex(tx.genesisHash) !== env.GENESIS_HASH.toLowerCase()) {
          throw new LecError('E-1103', 'GENESIS_MISMATCH: tx genesis_hash does not match this chain');
        }
        if (env.CHAIN_ID && toHex(tx.chainIdHash) !== toHex(chainIdHashOf(env.CHAIN_ID))) {
          throw new LecError('E-1103', 'CHAIN_ID_MISMATCH: chain_id_hash does not match this chain');
        }
        const sig = await verifyLecAmm1Signature(tx);
        if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: ${sig.reason ?? 'LECAMM1 Ed25519 signature invalid'}`);
        const writeLease = await quota.acquire('rows_written');
        if (!writeLease.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
        }
        quota.consume('rows_written', 2);
        const r = await doRpc(env, '/internal/submit-public', {
          method: 'POST',
          body: { bytes_hex: toHex(buf), verified: true, source: 'amm', nowSec: nowOf(env) },
        });
        if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse(202, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
      }
      if (submitCt === LECTK1_MEDIA_TYPE || submitCt === LECAMM1_MEDIA_TYPE) {
        throw new LecError(
          'E-1103',
          `MEDIA_MAGIC_MISMATCH: ${submitCt} requires its matching magic (${submitCt === LECTK1_MEDIA_TYPE ? 'LECTK1' : 'LECAMM1'})`,
        );
      }
      // Phase 9 Wave 2A — strict media ↔ magic/kind match (D-16). `application/lecshield1`
      // carries ONLY `LECT1` v1 kind=3; `application/lect1` carries kind=1 (kind 3 → 400
      // E-1103); a Shield tx (kind 3) over ANY other media (incl. octet-stream/JSON) is
      // rejected 400 E-1103. JSON is already 415 before the body is read.
      if (hasLect1Magic(buf) && buf.length > 6 && buf[6] === LECT1_KIND_SHIELD && submitCt !== LECSHIELD1_MEDIA_TYPE) {
        throw new LecError(
          'E-1103',
          `MEDIA_MAGIC_MISMATCH: Shield (LECT1 kind=3) requires Content-Type ${LECSHIELD1_MEDIA_TYPE}, got ${submitCt}`,
        );
      }
      if ((submitCt === LECSHIELD1_MEDIA_TYPE || submitCt === 'application/lect1') && hasShieldedMagic(buf)) {
        throw new LecError(
          'E-1103',
          `MEDIA_MAGIC_MISMATCH: LECS1 shielded bundle requires Content-Type application/lecs1, got ${submitCt}`,
        );
      }
      // Phase 8B Wave 2 — magic dispatch: real shielded BN254 Groth16 bundles
      // (magic "LECS1") are verified through the dedicated `lec-groth16-gate.wasm`
      // shielded verifier (embedded `vk2_shielded.bin` / `vk8_shielded.bin`).
      if (hasShieldedMagic(buf)) {
        if (buf.length > SHIELDED_MAX_BUNDLE_BYTES) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: shielded bundle ${buf.length} B exceeds ${SHIELDED_MAX_BUNDLE_BYTES} B`);
        }
        const sb = parseShieldedBundle(buf);
        // 1) canonical anchor history pre-check (422 BAD_ANCHOR before any proof work).
        const anchorRes = await doRpc(env, '/internal/shielded/anchor-check', {
          method: 'POST',
          body: { anchors: sb.actions.map((a) => toHex(a.anchor)) },
        });
        if (anchorRes.status !== 200) throw mapDoError(anchorRes);
        // 2) real Groth16 proof through the wasm gate (policy + pairing check).
        const srv = await resolveShieldedVerifier(env);
        if (srv.kind === 'failed') {
          throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv.message}`);
        }
        if (srv.kind === 'none') {
          throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no shielded proof verifier configured');
        }
        const gateResult = srv.verifier.verifyBundle(sb);
        if (!gateResult.ok) throw shieldedGateError(gateResult);
        // 3) enqueue in ChainDO (nullifier double-spend / pending reservation checks).
        const writeLease = await quota.acquire('rows_written');
        if (!writeLease.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
        }
        quota.consume('rows_written', 2);
        const r = await doRpc(env, '/internal/submit-shielded', {
          method: 'POST',
          body: { bytes_hex: toHex(buf), verified: true, nowSec: nowOf(env) },
        });
        if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse(202, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
      }
      // Phase 8 Wave 2A — magic dispatch: LECT1 public txs (magic "LECT1") take the
      // Ed25519 path; everything else stays on the untouched LECB1 Groth16 path.
      if (hasLect1Magic(buf)) {
        if (submitCt === LECSHIELD1_MEDIA_TYPE && (buf.length < 8 || buf[6] !== LECT1_KIND_SHIELD)) {
          throw new LecError(
            'E-1103',
            `MEDIA_MAGIC_MISMATCH: ${LECSHIELD1_MEDIA_TYPE} requires LECT1 v1 kind=${LECT1_KIND_SHIELD} (got kind ${buf.length > 6 ? buf[6] : -1})`,
          );
        }
        if (submitCt === LECSHIELD1_MEDIA_TYPE && buf.length > LECT1_SHIELD_MAX_TX_BYTES) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: shield tx ${buf.length} B exceeds ${LECT1_SHIELD_MAX_TX_BYTES} B`);
        }
        if (buf.length > LECT1_MAX_TX_BYTES) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: LECT1 tx ${buf.length} B exceeds ${LECT1_MAX_TX_BYTES} B`);
        }
        const tx = parseLect1Tx(buf);
        if (tx.kind === LECT1_KIND_SHIELD && submitCt !== LECSHIELD1_MEDIA_TYPE) {
          throw new LecError(
            'E-1103',
            `MEDIA_MAGIC_MISMATCH: Shield (LECT1 kind=3) requires Content-Type ${LECSHIELD1_MEDIA_TYPE}, got ${submitCt}`,
          );
        }
        if (tx.kind === LECT1_KIND_MINT) {
          throw new LecError('E-1103', 'MINT_NOT_ALLOWED: mints are only created by the faucet flow (POST /v1/faucet)', {
            httpStatus: 403,
          });
        }
        if (env.GENESIS_HASH && toHex(tx.genesisHash) !== env.GENESIS_HASH.toLowerCase()) {
          throw new LecError('E-1103', 'GENESIS_MISMATCH: tx genesis_hash does not match this chain');
        }
        const sig = await verifyLect1Signatures(tx);
        if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: ${sig.reason ?? 'LECT1 Ed25519 signature invalid'}`);
        const writeLease = await quota.acquire('rows_written');
        if (!writeLease.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
        }
        quota.consume('rows_written', 2);
        const r = await doRpc(env, '/internal/submit-public', {
          method: 'POST',
          body: { bytes_hex: toHex(buf), verified: true, source: 'public', nowSec: nowOf(env) },
        });
        if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse(202, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
      }
      if (submitCt === LECSHIELD1_MEDIA_TYPE || submitCt === 'application/lect1') {
        throw new LecError(
          'E-1103',
          `MEDIA_MAGIC_MISMATCH: ${submitCt} requires magic LECT1 (LECT1 kind=${submitCt === LECSHIELD1_MEDIA_TYPE ? LECT1_KIND_SHIELD : 1})`,
        );
      }
      // P0-04: parseBundle rejects weight > 8 / invalid shapes BEFORE any proof verification.
      const bundle = parseBundle(buf);
      const activeVersion = Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION));
      if (bundle.circuitVersion !== activeVersion) {
        throw new LecError(
          'E-1109',
          `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${bundle.circuitVersion} != active ${activeVersion}`,
        );
      }
      let verified = false;
      const rv = await resolveVerifier(env);
      if (rv.kind === 'failed') {
        throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${rv.message}`);
      }
      if (rv.kind === 'custom') {
        const ok = await rv.fn(bundle);
        if (!ok) throw new LecError('E-1103', 'PROOF_INVALID: Groth16 gate rejected the bundle proof');
        verified = true;
      } else if (rv.kind === 'wasm') {
        // pre-WASM fast-fail (length/version/weight/pin) throws LecError before WASM.
        const ok = await rv.verifier.verifyBundle(bundle);
        if (!ok) throw new LecError('E-1103', 'PROOF_INVALID: Groth16 gate rejected the bundle proof');
        verified = true;
      }
      const writeLease = await quota.acquire('rows_written');
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(writeLease, headerCtx);
      }
      quota.consume('rows_written', 4);
      const idem = request.headers.get('idempotency-key') ?? undefined;
      const r = await doRpc(env, '/internal/submit', {
        method: 'POST',
        body: { bundle_hex: toHex(buf), idempotency_key: idem, verified, nowSec: nowOf(env) },
      });
      if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(202, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }

    // ---- GET /v1/work (alias /v1/miner/template) — Phase 7 Wave 2 solo work endpoint ----
    if (method === 'GET' && (path === '/v1/work' || path === '/v1/miner/template')) {
      const minerId = request.headers.get('x-lec-miner-id');
      if (!minerId || !MINER_ID_RE.test(minerId)) {
        throw new LecError('E-1103', 'X-LEC-Miner-Id header must match ^[0-9a-f]{16,32}$');
      }
      const now = nowOf(env);
      // 1) Per-client token bucket (2 burst, 1 token / 50 s; per-POP best-effort).
      const tok = bucketsFor(env).work.take(minerId, now);
      if (!tok.ok) {
        headerCtx = baseCtx();
        const err = new LecError(
          'E-1101',
          'RATE_LIMITED: /v1/work token bucket empty (burst 2, refill 1 token / 50 s)',
          { retryAfterSeconds: tok.retryAfterSeconds },
        );
        return finalize(errorResponse(err, headerCtx), headerCtx);
      }
      // 2) Solo ledger budget (6,500 req/day, quantum 500). Exhausting it returns
      //    503 + X-LEC-Load: limit for this route only — the main breaker stays closed.
      const solo = await quota.acquire('solo_requests');
      if (!solo.ok) {
        const ctx: HeaderContext = { ...baseCtx(), load: 'limit', failoverUrl: quota.failoverUrl };
        const err = new LecError(
          'E-1102',
          'QUOTA_SHED: solo work budget exhausted for today (6,500 req/day); fail over to the next peer',
          { retryAfterSeconds: solo.retryAfterSeconds },
        );
        return finalize(
          jsonResponse(err.httpStatus, err.toBody(), ctx, {
            'Cache-Control': 'no-store',
            'Retry-After': String(Math.max(1, Math.ceil(solo.retryAfterSeconds))),
          }),
          ctx,
        );
      }
      quota.consume('solo_requests', 1);
      // 3) Edge cache: 2 s TTL body cache; cached body is re-wrapped with LIVE breaker headers.
      const canonicalPath = '/v1/work';
      headerCtx = baseCtx();
      const hit = await cacheMatch(env, canonicalPath);
      if (hit) return finalize(fromCache(hit, headerCtx, request), headerCtx);
      // 4) Cache miss: one DO RPC (75-row LWMA window at most, consumed from the lease).
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) return finalize(breakerResponse(readLease, headerCtx), headerCtx);
      quota.consumeUpTo('rows_read', WORK_ROWS_READ_COST);
      const r = await doRpc(env, `/internal/work?count=${LWMA1_N + 1}`);
      if (r.status !== 200) throw mapDoError(r);
      const wt = r.body as PowWindowBody & { pvk_sha256: string };
      const expectedTarget = lwma1NextTarget(BigInt(wt.tip.tip_target), windowTimestamps(wt.window));
      const payload = {
        ok: true,
        chain_id: wt.chain.chain_id,
        network_id: wt.chain.network_id,
        genesis_hash: wt.chain.genesis_hash,
        pvk_sha256: wt.pvk_sha256,
        circuit_version: wt.chain.circuit_version,
        height: wt.tip.height,
        next_height: wt.tip.height + 1,
        hash: wt.tip.hash,
        prev_hash: wt.tip.prev_hash,
        timestamp: wt.tip.timestamp,
        note_root: wt.tip.note_root,
        nullifier_root: wt.tip.nullifier_root,
        value_pools_root: wt.tip.value_pools_root,
        turnstile_root: wt.tip.turnstile_root,
        validator_set_root: wt.tip.validator_set_root,
        note_tree_size: wt.tip.note_tree_size,
        nullifier_tree_size: wt.tip.nullifier_tree_size,
        fee_step: wt.tip.fee_step,
        tip_target: wt.tip.tip_target,
        expected_target: expectedTarget.toString(),
        // Phase 8 Wave 2A: verified pending LECT1 txs to pack into a LECBLK2 block.
        // Phase 8B Wave 3: verified pending LECS1 shielded bundles (≤ 2, weight ≤ 8)
        // to pack into a LECBLK3 block.
        // Phase 8B Wave 7C-3: signed pending LECSM1 shielded mints (≤ 4) → LECBLK4.
        pending: {
          public_hex: Array.isArray(wt.pending?.public_hex) ? wt.pending.public_hex : [],
          shielded_hex: Array.isArray(wt.pending?.shielded_hex) ? wt.pending.shielded_hex : [],
          shielded_mints_hex: Array.isArray(wt.pending?.shielded_mints_hex) ? wt.pending.shielded_mints_hex : [],
          masp_hex: Array.isArray(wt.pending?.masp_hex) ? wt.pending.masp_hex : [],
          masp_count: Array.isArray(wt.pending?.masp_hex) ? wt.pending.masp_hex.length : 0,
        },
        ts: now,
      };
      const body = JSON.stringify(payload);
      headerCtx = buildHeaderContext(env, quota, wt.chain.genesis_hash || headerCtx.genesisHash);
      const headers: Record<string, string> = {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': `public, max-age=${WORK_CACHE_TTL_SECONDS}`,
        ETag: etagFor(body),
      };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx,
        );
      }
      const res = makeResponse(200, body, headers, headerCtx);
      await cachePut(env, ctx, canonicalPath, res);
      return finalize(res, headerCtx);
    }

    // ---- GET /v1/pow ---- (LWMA window + expected next target for BYOC miners)
    if (method === 'GET' && path === '/v1/pow') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/pow-window?count=${LWMA1_N + 1}&now=${nowOf(env)}`);
      if (r.status !== 200) throw mapDoError(r);
      const win = r.body as PowWindowBody;
      const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), windowTimestamps(win.window));
      const payload = {
        ok: true,
        chain_id: win.chain.chain_id,
        network_id: win.chain.network_id,
        genesis_hash: win.chain.genesis_hash,
        circuit_version: win.chain.circuit_version,
        height: win.tip.height,
        hash: win.tip.hash,
        timestamp: win.tip.timestamp,
        next_height: win.tip.height + 1,
        tip_target: win.tip.tip_target,
        expected_target: expectedTarget.toString(),
        window: win.window,
        ts: nowOf(env),
      };
      const body = JSON.stringify(payload);
      headerCtx = buildHeaderContext(env, quota, win.chain.genesis_hash || headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=2', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx,
        );
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- POST /v1/block ---- (LEC-Light-PoW + LWMA + timestamp + P0-04 shape + Groth16)
    if (method === 'POST' && path === '/v1/block') {
      // Solo-miner per-client token bucket (1 token / 30 s, burst 2) — only when the
      // caller identifies itself as a solo miner; plain BYOC posters are unaffected.
      const blockMinerId = request.headers.get('x-lec-miner-id');
      if (blockMinerId && MINER_ID_RE.test(blockMinerId)) {
        const btok = bucketsFor(env).block.take(blockMinerId, nowOf(env));
        if (!btok.ok) {
          headerCtx = baseCtx();
          const err = new LecError(
            'E-1101',
            'RATE_LIMITED: /v1/block token bucket empty (burst 2, refill 1 token / 30 s)',
            { retryAfterSeconds: btok.retryAfterSeconds },
          );
          return finalize(errorResponse(err, headerCtx), headerCtx);
        }
      }
      const declared = request.headers.get('content-length');
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_BLOCK_BYTES) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: content-length ${declared} exceeds ${MAX_BLOCK_BYTES} B`);
        }
      }
      const raw = await readBodyCapped(request, MAX_BLOCK_BYTES);
      const block = parseBlockWire(raw);
      // P0-04 shape gate BEFORE any proof verification or DO write: [2,8]/[8,8] ⇒ 413 E-1112.
      const parsedBundles = block.bundles.map((b) => parseBundle(b));
      assertBlockShape(parsedBundles);
      // Phase 8 Wave 2A — LECBLK2 public txs: shape + real Ed25519 verification
      // + genesis/expiry/faucet gates BEFORE any DO write.
      const publicTxsRaw = block.publicTxs ?? [];
      if (publicTxsRaw.length > PUBLIC_BLOCK_MAX_TXS) {
        throw new LecError('E-1112', `block carries ${publicTxsRaw.length} public txs > ${PUBLIC_BLOCK_MAX_TXS}`);
      }
      for (let i = 0; i < publicTxsRaw.length; i++) {
        const anyTx = parsePublicTxAny(publicTxsRaw[i]!);
        if (anyTx.family !== 'lect1') {
          const tok = anyTx.family === 'lectk1' ? anyTx.lectk1! : anyTx.lecamm1!;
          if (env.CHAIN_ID && toHex(tok.chainIdHash) !== toHex(chainIdHashOf(env.CHAIN_ID))) {
            throw new LecError('E-1103', 'CHAIN_ID_MISMATCH: token tx chain_id_hash does not match this chain');
          }
          if (anyTx.family === 'lecamm1') {
            if (block.header.height > anyTx.expiryHeight) {
              throw new LecError('E-1103', `LECAMM_EXPIRED: public tx ${i} deadline expired at height ${anyTx.expiryHeight.toString()}`);
            }
          } else if (anyTx.expiryHeight !== 0n && block.header.height > anyTx.expiryHeight) {
            throw new LecError('E-1103', `LECTK1_EXPIRED: public tx ${i} expired at height ${anyTx.expiryHeight.toString()}`);
          }
          const sigTok = await verifyPublicTxAny(anyTx);
          if (!sigTok.ok) throw new LecError('E-1103', `PROOF_INVALID: public tx ${i} ${sigTok.reason ?? 'Ed25519 signature invalid'}`);
          continue;
        }
        const tx = anyTx.lect1!;
        if (tx.kind === LECT1_KIND_MINT && !isFaucetEnabled(env)) {
          throw new LecError('E-1103', 'FAUCET_DISABLED: mint tx in block but the testnet faucet is disabled');
        }
        if (tx.expiryHeight !== 0n && block.header.height > tx.expiryHeight) {
          throw new LecError('E-1103', `LECT1_EXPIRED: public tx ${i} expired at height ${tx.expiryHeight.toString()}`);
        }
        const sig = await verifyLect1Signatures(tx);
        if (!sig.ok) throw new LecError('E-1103', `PROOF_INVALID: public tx ${i} ${sig.reason ?? 'Ed25519 signature invalid'}`);
      }
      // Phase 8B Wave 3 — LECBLK3 shielded bundles: strict `LECS1` parse (already run by
      // `parseBlockWire`) + policy (`domain_id`, canonical `< q`, Σ value_balance == fee)
      // + block-wide weight cap, BEFORE any DO write or proof work.
      const shieldedRaw = block.shieldedBundles ?? [];
      if (shieldedRaw.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
        throw new LecError(
          'E-1112',
          `block carries ${shieldedRaw.length} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`,
        );
      }
      const parsedShielded: ParsedShieldedBundle[] = [];
      const parsedShieldedV2: ParsedShieldedBundleV2[] = [];
      // Phase 9B Wave 2B — dual-track shielded items in wire order (v1 LECS1 / v2 LECS2).
      const parsedShieldedAll: Array<{ v: 1; sb: ParsedShieldedBundle } | { v: 2; sb: ParsedShieldedBundleV2 }> = [];
      let shieldedWeight = 0;
      for (let i = 0; i < shieldedRaw.length; i++) {
        const rawSb = shieldedRaw[i]!;
        if (hasShieldedV2Magic(rawSb)) {
          const sb2 = parseShieldedBundleV2(rawSb);
          const policy2 = checkShieldedV2Policy(sb2);
          if (!policy2.ok) throw new LecError('E-1103', policy2.message);
          // Deadline vs this block's height, BEFORE any gate / DO work.
          if (isShieldedV2DeadlineExpired(sb2, block.header.height)) {
            throw new LecError(
              'E-1103',
              `DEADLINE_EXPIRED: LECS2 shielded bundle ${i} deadline_height ${sb2.deadlineHeight.toString()} < block height ${block.header.height.toString()}`,
              { httpStatus: 400 },
            );
          }
          parsedShieldedV2.push(sb2);
          parsedShieldedAll.push({ v: 2, sb: sb2 });
          shieldedWeight += sb2.actionWeight;
        } else {
          const sb = parseShieldedBundle(rawSb);
          const policy = checkShieldedPolicy(sb);
          if (!policy.ok) throw new LecError('E-1103', policy.message);
          parsedShielded.push(sb);
          parsedShieldedAll.push({ v: 1, sb });
          shieldedWeight += sb.actionWeight;
        }
      }
      if (shieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
        throw new LecError(
          'E-1112',
          `shielded action weight ${shieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`,
        );
      }
      const activeVersion = Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION));
      for (const b of parsedBundles) {
        if (b.circuitVersion !== activeVersion) {
          throw new LecError(
            'E-1109',
            `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${b.circuitVersion} != active ${activeVersion}`,
          );
        }
      }
      // Phase 8B Wave 7C-3 — `LECBLK4` shielded-mint records (`LECSM1`): canonical parse
      // (already run by `parseBlockWire`) + block-wide count cap before any DO work.
      const shieldedMintsRaw = block.shieldedMints ?? [];
      if (shieldedMintsRaw.length > SHIELDED_MAX_MINTS_WIRE) {
        throw new LecError('E-1112', `block carries ${shieldedMintsRaw.length} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`);
      }
      const parsedMints = shieldedMintsRaw.map((m) => parseShieldedMintRecord(m));
      if (parsedMints.length > 0 && !isFaucetEnabled(env)) {
        throw new LecError('E-1103', 'FAUCET_DISABLED: shielded mint in block but the testnet faucet is disabled');
      }
      // Phase 14C — `LECBLK5` MASP v3 items: proof budget ≤ 2 and strict parse before DO.
      const maspRaw = block.maspItems ?? [];
      if (maspRaw.length > MAX_MASP_PROOFS_PER_BLOCK) {
        throw new LecError(
          'E-1115',
          `BLOCK_CPU_BUDGET: block carries ${maspRaw.length} MASP v3 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`,
        );
      }
      if (block.header.height > BigInt(Number.MAX_SAFE_INTEGER) || block.header.timestamp > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new LecError('E-1110', 'POW_INVALID: header height/timestamp outside the safe integer range');
      }
      // One DO read for the LWMA window; the admission write only happens after every edge check.
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const w = await doRpc(env, `/internal/pow-window?count=${LWMA1_N + 1}&now=${nowOf(env)}`);
      if (w.status !== 200) throw mapDoError(w);
      const win = w.body as PowWindowBody;
      const recentTimestamps = windowTimestamps(win.window);
      const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), recentTimestamps);
      headerCtx = buildHeaderContext(env, quota, win.chain.genesis_hash || headerCtx.genesisHash);
      const checked = validateHeaderAgainstTip({
        header: block.header,
        tip: win.tip,
        domain: {
          genesisHash: win.chain.genesis_hash,
          chainId: win.chain.chain_id,
          networkId: win.chain.network_id,
          circuitVersion: win.chain.circuit_version,
        },
        recentTimestampsAsc: recentTimestamps,
        expectedTarget,
        nowSec: nowOf(env),
      });
      assertEmptyBlockAllowed({
        bundleCount: parsedBundles.length + publicTxsRaw.length + parsedShieldedAll.length + parsedMints.length + maspRaw.length,
        consecutiveEmptyBlocks: win.consecutive_empty_blocks,
        verifiedPendingTxs: win.mempool.verified_pending,
      });
      if (parsedBundles.length > 0) {
        const rv = await resolveVerifier(env);
        if (rv.kind === 'failed') throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${rv.message}`);
        if (rv.kind === 'none') {
          throw new LecError(
            'E-1114',
            'VERIFIER_UNAVAILABLE: no proof verifier configured; block bundles cannot be attested',
          );
        }
        for (let i = 0; i < parsedBundles.length; i++) {
          const b = parsedBundles[i]!;
          const ok = rv.kind === 'custom' ? await rv.fn(b) : await rv.verifier.verifyBundle(b);
          if (!ok) throw new LecError('E-1103', `PROOF_INVALID: Groth16 gate rejected bundle ${i} of the block`);
        }
      }
      // Phase 8B Wave 3 — every `LECS1` shielded bundle in a LECBLK3 block is
      // re-verified at the edge through the real `lec-groth16-gate.wasm` shielded
      // verifier (`ShieldedVerifier`, pinned `vk2_shielded` / `vk8_shielded`). A miner's
      // word that a proof is valid is NEVER trusted.
      if (parsedShieldedAll.length > 0) {
        // Anchor history first: fail-fast 422 BAD_ANCHOR before any pairing work.
        const anchorRes = await doRpc(env, '/internal/shielded/anchor-check', {
          method: 'POST',
          body: { anchors: parsedShieldedAll.flatMap((it) => it.sb.actions.map((a) => toHex(a.anchor))) },
        });
        if (anchorRes.status !== 200) throw mapDoError(anchorRes);
        if (parsedShielded.length > 0) {
          const srv = await resolveShieldedVerifier(env);
          if (srv.kind === 'failed') {
            throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv.message}`);
          }
          if (srv.kind === 'none') {
            throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no shielded proof verifier configured');
          }
          for (let i = 0; i < parsedShielded.length; i++) {
            const gateResult = srv.verifier.verifyBundle(parsedShielded[i]!);
            if (!gateResult.ok) throw shieldedGateError(gateResult);
          }
        }
        if (parsedShieldedV2.length > 0) {
          // Phase 9B Wave 2B — every `LECS2` bundle is re-verified on the dedicated
          // gate-v2 wasm (embedded vk2_v2 / vk8_v2 pins, circuit version 2).
          const srv2 = await resolveShieldedV2Verifier(env);
          if (srv2.kind === 'failed') {
            throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv2.message}`);
          }
          if (srv2.kind === 'none') {
            throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no shielded v2 proof verifier configured');
          }
          for (let i = 0; i < parsedShieldedV2.length; i++) {
            const gateResult2 = srv2.verifier.verifyBundle(parsedShieldedV2[i]!);
            if (!gateResult2.ok) throw shieldedV2GateError(gateResult2);
          }
        }
      }
      const writeLease = await quota.acquire('rows_written');
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(writeLease, headerCtx);
      }
      quota.consume('rows_written', 4);
      // Phase 14C/14F — every MASP v3 item in a `LECBLK5` block is re-verified at the edge
      // through the real `lec_groth16_gate_v3.wasm` (pinned vk2_v3 / vk_mint_v3); a miner's
      // word is never trusted. Groth16 proof budget: ≤ MAX_MASP_PROOFS_PER_BLOCK (2) proofs
      // per block, where `LECMA1 CREATE_ASSET has_mint=1` weights 2 (fee + embedded mint).
      if (maspRaw.length > 0) {
        let srv3: Awaited<ReturnType<typeof resolveShieldedV3Verifier>> | null = null;
        let proofWeight = 0;
        for (let i = 0; i < maspRaw.length; i++) {
          const item = maspRaw[i]!;
          if (hasLecma1Magic(item)) {
            const lm = parseLecma1(item);
            if (lm.op === LECMA1_OP_CREATE_ASSET) {
              const body = lm.body as { feeBundle: Uint8Array; hasMint: boolean; mintBundle: Uint8Array | null };
              proofWeight += body.hasMint ? 2 : 1;
            } else if (lm.op === LECMA1_OP_MINT) {
              proofWeight += 1;
            }
          } else if (hasLecs3Magic(item) || hasLecm3Magic(item)) {
            proofWeight += 1;
          } else {
            throw new LecError('E-1103', `BLOCK_WIRE: MASP v3 item ${i} has an unknown magic`);
          }
          if (proofWeight > MAX_MASP_PROOFS_PER_BLOCK) {
            throw new LecError(
              'E-1115',
              `BLOCK_CPU_BUDGET: block carries ${proofWeight} MASP v3 Groth16 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`,
            );
          }
          if (hasLecma1Magic(item)) {
            const lm = parseLecma1(item);
            if (lm.op !== LECMA1_OP_CREATE_ASSET && lm.op !== LECMA1_OP_MINT) continue; // RENOUNCE/TRANSFER carry no proof
            if (!srv3) srv3 = await resolveShieldedV3Verifier(env);
            if (srv3.kind === 'failed') throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv3.message}`);
            if (srv3.kind === 'none') throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no MASP v3 proof verifier configured');
            if (lm.op === LECMA1_OP_CREATE_ASSET) {
              const body = lm.body as { feeBundle: Uint8Array; hasMint: boolean; mintBundle: Uint8Array | null };
              const feeBundle = parseLecs3(body.feeBundle);
              const g = srv3.verifier.verifyLecs3(feeBundle);
              if (!g.ok) throw shieldedV3GateError(g);
              if (body.hasMint) {
                if (!body.mintBundle) throw new LecError('E-1103', 'MASP_V3_WIRE: has_mint = 1 requires a 264 B mint bundle');
                const g3 = srv3.verifier.verifyMintNote(parseMintNoteBundle(body.mintBundle));
                if (!g3.ok) throw shieldedV3GateError(g3);
              }
            } else {
              // LECMA1 MINT (op 2): embedded 264 B MintNoteCircuit bundle.
              const body = lm.body as { mintBundle: Uint8Array };
              const g3 = srv3.verifier.verifyMintNote(parseMintNoteBundle(body.mintBundle));
              if (!g3.ok) throw shieldedV3GateError(g3);
            }
            continue;
          }
          if (!srv3) srv3 = await resolveShieldedV3Verifier(env);
          if (srv3.kind === 'failed') throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv3.message}`);
          if (srv3.kind === 'none') throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no MASP v3 proof verifier configured');
          let g: { ok: boolean; code: number; tag: string };
          if (hasLecs3Magic(item)) g = srv3.verifier.verifyLecs3(parseLecs3(item));
          else if (hasLecm3Magic(item)) g = srv3.verifier.verifyLecm3(parseLecm3(item), fromHex(win.chain.genesis_hash));
          else throw new LecError('E-1103', `BLOCK_WIRE: MASP v3 item ${i} has an unknown magic`);
          if (!g.ok) throw shieldedV3GateError(g);
        }
      }
      // Phase 8B Wave 7C-3 — verify every `LECSM1` shielded-mint Ed25519 signature
      // against the pinned faucet operator key before the block reaches the DO (the
      // DO `/internal/block` handler re-verifies as defense in depth).
      if (parsedMints.length > 0) {
        let opPk: string | null = null;
        try {
          opPk = await resolveFaucetOperatorPubkey(env);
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
        for (let i = 0; i < parsedMints.length; i++) {
          const v = await verifyShieldedMintRecord(parsedMints[i]!, {
            chainId: win.chain.chain_id,
            networkId: win.chain.network_id,
            genesisHashHex: win.chain.genesis_hash,
            faucetOperatorPubkeyHex: opPk,
          });
          if (!v.ok) {
            throw new LecError('E-1103', `MINT_SIG_INVALID: shielded mint ${i} ${v.reason}`);
          }
        }
      }
      // Phase 8B Wave 4 — canonical body commitment over the complete wire body
      // (bundles + public txs + shielded bundles + shielded mints); the DO re-computes
      // it and rejects any mismatch fail-closed (`BODY_ROOT_MISMATCH`).
      const blockBodyRoot = computeBodyRootHex(block.bundles, publicTxsRaw, shieldedRaw, shieldedMintsRaw, maspRaw);
      const r = await doRpc(env, '/internal/block', {
        method: 'POST',
        body: {
          candidate: {
            height: Number(block.header.height),
            hash: checked.hash,
            prevHash: toHex(block.header.prevHash),
            timestamp: Number(block.header.timestamp),
            target: checked.target256,
            nonce: block.header.nonce.toString(),
            header_hex: toHex(block.headerBytes),
            bundles: block.bundles.map((b) => ({ bytes_hex: toHex(b), proofVerified: true })),
            public_txs: publicTxsRaw.map((p) => ({ bytes_hex: toHex(p) })),
            shielded_bundles: shieldedRaw.map((s) => ({ bytes_hex: toHex(s) })),
            shielded_mints: shieldedMintsRaw.map((m) => ({ bytes_hex: toHex(m) })),
            masp_items: maspRaw.map((m) => ({ bytes_hex: toHex(m), proof_verified: true, sig_verified: false })),
            body_root: blockBodyRoot,
            qc: null,
            transition: null,
          },
          nowSec: nowOf(env),
        },
      });
      if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
      const admitted = (r.body ?? {}) as Record<string, unknown>;
      // Primary finality trigger: sign + submit a real 5/7 Ed25519 QC right after block admit.
      // No validator key configured ⇒ finalizeTip is a silent no-op.
      const finP = finalizeTip(env, nowOf(env)).catch(() => undefined);
      if (ctx.waitUntil) ctx.waitUntil(finP);
      else await finP;
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        jsonResponse(
          202,
          { ...admitted, ok: true, hash: checked.hash, status: 'accepted' },
          headerCtx,
          { 'Cache-Control': 'no-store' },
        ),
        headerCtx,
      );
    }

    // ---- POST /v1/checkpoint — submit a real 5/7 Ed25519-signed finality QC ----
    if (method === 'POST' && path === '/v1/checkpoint') {
      const declared = request.headers.get('content-length');
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > 65536) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: checkpoint body ${declared} exceeds 65536 B`);
        }
      }
      const ct = (request.headers.get('content-type') ?? '').toLowerCase();
      if (!ct.startsWith('application/json')) {
        throw new LecError('E-1103', 'INVALID_BODY: content-type must be application/json');
      }
      const raw = await readBodyCapped(request, 65536);
      let parsedBody: Record<string, unknown>;
      try {
        parsedBody = JSON.parse(new TextDecoder().decode(raw)) as Record<string, unknown>;
      } catch {
        throw new LecError('E-1103', 'INVALID_BODY: checkpoint body must be valid JSON');
      }
      if (parsedBody === null || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
        throw new LecError('E-1103', 'INVALID_BODY: checkpoint body must be a JSON object');
      }
      const writeLease = await quota.acquire('rows_written');
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
      }
      quota.consume('rows_written', 2);
      // The DO `/internal/finalize` handler verifies all ≥5 Ed25519 signatures,
      // the (height, hash) canonical existence and the stateAt(height) roots.
      const r = await doRpc(env, '/internal/finalize', {
        method: 'POST',
        body: { ...parsedBody, nowSec: nowOf(env) },
      });
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }

    // ---- GET /v1/sync/status — public read-only node-to-node peer sync status (no secrets) ----
    if (method === 'GET' && path === '/v1/sync/status') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/peer-sync/status?now=${nowOf(env)}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(200, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }

    // ---- GET /v1/sync/blocks?from&to — public read-only canonical block export for node sync ----
    if (method === 'GET' && path === '/v1/sync/blocks') {
      const fromRaw = url.searchParams.get('from');
      const toRaw = url.searchParams.get('to');
      const from = fromRaw === null ? NaN : Number(fromRaw);
      const to = toRaw === null ? NaN : Number(toRaw);
      if (!Number.isSafeInteger(from) || from < 1 || !Number.isSafeInteger(to) || to < from) {
        throw new LecError(
          'E-1103',
          'MALFORMED_QUERY: sync/blocks: integer query params from (>= 1) and to (>= from) are required',
          { nameOverride: 'MALFORMED_QUERY' },
        );
      }
      if (to - from + 1 > PEER_SYNC_EXPORT_MAX_BLOCKS) {
        throw new LecError(
          'E-1106',
          `PAYLOAD_TOO_LARGE: sync/blocks range ${from}..${to} exceeds ${PEER_SYNC_EXPORT_MAX_BLOCKS} blocks per page`,
        );
      }
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/sync/blocks?from=${from}&to=${to}`);
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify(r.body);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=10', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx,
        );
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- POST /v1/sync — peer branch sync: Worker-layer LECS1 Groth16 gate → DO /internal/sync ----
    if (method === 'POST' && path === '/v1/sync') {
      const ct = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
      if (ct !== 'application/json') {
        throw new LecError('E-1103', 'INVALID_BODY: content-type must be application/json', { httpStatus: 415 });
      }
      const declared = request.headers.get('content-length');
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_SYNC_REQUEST_BYTES) {
          throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: sync body ${declared} exceeds ${MAX_SYNC_REQUEST_BYTES} B`);
        }
      }
      const raw = await readBodyCapped(request, MAX_SYNC_REQUEST_BYTES);
      let parsedBody: Record<string, unknown>;
      try {
        parsedBody = JSON.parse(new TextDecoder().decode(raw)) as Record<string, unknown>;
      } catch {
        throw new LecError('E-1103', 'INVALID_BODY: sync body must be valid JSON');
      }
      if (parsedBody === null || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
        throw new LecError('E-1103', 'INVALID_BODY: sync body must be a JSON object');
      }
      const branchIn = parsedBody.branch as unknown;
      if (!Array.isArray(branchIn)) throw new LecError('E-1103', 'INVALID_BODY: branch array required');
      if (branchIn.length > MAX_SYNC_BRANCH_BLOCKS) {
        throw new LecError(
          'E-1106',
          `SYNC_BRANCH: branch too large (${branchIn.length} blocks > ${MAX_SYNC_BRANCH_BLOCKS})`,
        );
      }
      // Phase 8B Wave 4 — fail-closed `LECS1` re-verification in the Worker layer:
      // every shielded bundle of the peer branch is parsed strictly (`LECS1` wire,
      // canonical < q) and verified through the real `lec-groth16-gate.wasm` shielded
      // verifier (pinned `vk2_shielded` / `vk8_shielded`) BEFORE the DO is called.
      // Any client-supplied `proof_verified` flag is stripped and re-attested ONLY
      // after the real Groth16 check succeeds.
      //
      // Phase 8B Wave 7C-1 (Suçuk #718 P0 — `/v1/sync` CPU ceiling DoS): shielded
      // Groth16 verification costs ~2.6 ms per K=8 bundle, and the Free Worker limit
      // is 10 ms CPU per request. The whole `/v1/sync` call may therefore carry at
      // most `SHIELDED_MAX_ACTION_WEIGHT` (8) total shielded action weight across the
      // entire branch (≤ 2 bundles of weight 8, or 4 × K=2) — summed from the actual
      // `actionWeight` of each parsed bundle, NOT merely `rawShielded.length`.
      // Both the per-block and the per-request ceilings are enforced here, BEFORE
      // `resolveShieldedVerifier()` / `verifyBundle()` runs, so an attacker cannot
      // burn CPU by stuffing many shielded bundles into a large branch.
      const parsedShieldedAll: Array<
        | { blockIndex: number; bundleIndex: number; parsed: ParsedShieldedBundle }
        | { blockIndex: number; bundleIndex: number; parsed: ParsedShieldedBundleV2 }
      > = [];
      const sanitizedBranch: Array<Record<string, unknown>> = [];
      let totalShieldedWeight = 0;
      let totalVerifyWeight = 0;
      for (let bi = 0; bi < branchIn.length; bi++) {
        const item = branchIn[bi] as unknown;
        if (item === null || typeof item !== 'object' || Array.isArray(item)) {
          throw new LecError('E-1103', `INVALID_BODY: branch[${bi}] must be an object`);
        }
        const itemObj = item as Record<string, unknown>;
        // Phase 14C/14F — peer-branch blocks carrying MASP v3 items (`LECBLK5`) stay
        // fail-closed at the edge (mirrors `syncBranch`): use `POST /v1/block`.
        const rawBranchMasp = itemObj.masp_items;
        if (rawBranchMasp !== undefined && (!Array.isArray(rawBranchMasp) || rawBranchMasp.length > 0)) {
          throw new LecError(
            'E-1103',
            `SYNC_BRANCH: branch block ${bi + 1} carries MASP v3 items (LECBLK5) — peer-branch sync for v3 items is disabled; use POST /v1/block`,
          );
        }
        const rawShielded = itemObj.shielded_bundles ?? [];
        if (!Array.isArray(rawShielded)) {
          throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} shielded_bundles must be an array`);
        }
        if (rawShielded.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
          throw new LecError(
            'E-1112',
            `SYNC_BRANCH: branch block ${bi + 1} carries ${rawShielded.length} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`,
          );
        }
        const sanitizedShielded: Array<{ bytes_hex: string; proof_verified: true }> = [];
        let blockShieldedWeight = 0;
        for (let si = 0; si < rawShielded.length; si++) {
          const s = rawShielded[si] as { bytes_hex?: unknown } | null;
          if (!s || typeof s.bytes_hex !== 'string') {
            throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} shielded bundle ${si} without bytes_hex`);
          }
          let bundleBytes: Uint8Array;
          try {
            bundleBytes = fromHex(s.bytes_hex);
          } catch {
            throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} shielded bundle ${si} bytes_hex is not valid hex`);
          }
          const parsed: ParsedShieldedBundle | ParsedShieldedBundleV2 = hasShieldedV2Magic(bundleBytes)
            ? parseShieldedBundleV2(bundleBytes)
            : parseShieldedBundle(bundleBytes);
          if (hasShieldedV2Magic(bundleBytes)) {
            const policy2 = checkShieldedV2Policy(parsed as ParsedShieldedBundleV2);
            if (!policy2.ok) throw new LecError('E-1103', policy2.message);
          }
          blockShieldedWeight += parsed.actionWeight;
          if (blockShieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
            throw new LecError(
              'E-1112',
              `SYNC_BRANCH: branch block ${bi + 1} shielded action weight ${blockShieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`,
            );
          }
          totalShieldedWeight += parsed.actionWeight;
          totalVerifyWeight += parsed.actionWeight;
          if (totalShieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
            throw new LecError(
              'E-1112',
              `SYNC_BRANCH: total shielded action weight ${totalShieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT} per /v1/sync call`,
            );
          }
          if (totalVerifyWeight > SYNC_MAX_VERIFY_WEIGHT) {
            throw new LecError(
              'E-1112',
              `SYNC_BRANCH: total verify weight ${totalVerifyWeight} > SYNC_MAX_VERIFY_WEIGHT=${SYNC_MAX_VERIFY_WEIGHT} per /v1/sync call`,
            );
          }
          parsedShieldedAll.push({ blockIndex: bi, bundleIndex: si, parsed });
          sanitizedShielded.push({ bytes_hex: toHex(bundleBytes), proof_verified: true });
        }
        // Phase 8B Wave 7C-3 — `LECSM1` shielded-mint records in a peer branch block:
        // strip any client flag, strict-parse each record, bound the count; the DO
        // `/internal/sync` handler re-verifies every Ed25519 signature asynchronously.
        const rawMints = itemObj.shielded_mints ?? [];
        if (!Array.isArray(rawMints)) {
          throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} shielded_mints must be an array`);
        }
        if (rawMints.length > SHIELDED_MAX_MINTS_WIRE) {
          throw new LecError(
            'E-1112',
            `SYNC_BRANCH: branch block ${bi + 1} carries ${rawMints.length} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`,
          );
        }
        const sanitizedMints: Array<{ bytes_hex: string }> = [];
        for (let mi = 0; mi < rawMints.length; mi++) {
          const mm = rawMints[mi] as { bytes_hex?: unknown } | null;
          if (!mm || typeof mm.bytes_hex !== 'string') {
            throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} shielded mint ${mi} without bytes_hex`);
          }
          let mintBytes: Uint8Array;
          try {
            mintBytes = fromHex(mm.bytes_hex);
          } catch {
            throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} shielded mint ${mi} bytes_hex is not valid hex`);
          }
          parseShieldedMintRecord(mintBytes);
          sanitizedMints.push({ bytes_hex: toHex(mintBytes) });
        }
        const rest: Record<string, unknown> = { ...itemObj };
        delete rest.shielded_bundles;
        delete rest.shielded_mints;
        delete rest.proof_verified;
        if (sanitizedShielded.length > 0) rest.shielded_bundles = sanitizedShielded;
        if (sanitizedMints.length > 0) rest.shielded_mints = sanitizedMints;
        // Phase 9 Wave 2A (D-19, Suçuk #741) — `/v1/sync` charges Shield/Unshield
        // verification inside the same `413 E-1112` budget as Groth16 action weight:
        // weight = 1 per shield tx + 1 per 4 inputs, enforced BEFORE any Ed25519/Groth16
        // work so a huge branch cannot burn Worker CPU on shield verification.
        const rawBranchPublic = itemObj.public_txs ?? [];
        if (!Array.isArray(rawBranchPublic)) {
          throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} public_txs must be an array`);
        }
        if (rawBranchPublic.length > PUBLIC_BLOCK_MAX_TXS) {
          throw new LecError(
            'E-1112',
            `SYNC_BRANCH: branch block ${bi + 1} carries ${rawBranchPublic.length} public txs > ${PUBLIC_BLOCK_MAX_TXS}`,
          );
        }
        for (let pi = 0; pi < rawBranchPublic.length; pi++) {
          const pp = rawBranchPublic[pi] as { bytes_hex?: unknown } | null;
          if (!pp || typeof pp.bytes_hex !== 'string') {
            throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} public tx ${pi} without bytes_hex`);
          }
          let pBytes: Uint8Array;
          try {
            pBytes = fromHex(pp.bytes_hex);
          } catch {
            throw new LecError('E-1103', `SYNC_BRANCH: branch block ${bi + 1} public tx ${pi} bytes_hex is not valid hex`);
          }
          if (pBytes.length > LECT1_MAX_TX_BYTES) {
            throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: branch block ${bi + 1} public tx ${pi} exceeds ${LECT1_MAX_TX_BYTES} B`);
          }
          const ptx = parseLect1Tx(pBytes);
          if (ptx.kind === LECT1_KIND_SHIELD) {
            totalVerifyWeight += 1 + Math.ceil(ptx.inputs.length / 4);
            if (totalVerifyWeight > SYNC_MAX_VERIFY_WEIGHT) {
              throw new LecError(
                'E-1112',
                `SYNC_BRANCH: total verify weight ${totalVerifyWeight} > SYNC_MAX_VERIFY_WEIGHT=${SYNC_MAX_VERIFY_WEIGHT} per /v1/sync call`,
              );
            }
          }
        }
        sanitizedBranch.push(rest);
      }
      if (parsedShieldedAll.length > 0) {
        let srv: ResolvedShieldedVerifier | null = null;
        let srv2: ResolvedShieldedV2Verifier | null = null;
        for (const entry of parsedShieldedAll) {
          const isV2 = hasShieldedV2Magic(entry.parsed.raw);
          if (isV2) {
            if (!srv2) {
              srv2 = await resolveShieldedV2Verifier(env);
              if (srv2.kind === 'failed') throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv2.message}`);
              if (srv2.kind === 'none') {
                throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no shielded v2 proof verifier configured');
              }
            }
            const gateResult2 = srv2.verifier.verifyBundle(entry.parsed as ParsedShieldedBundleV2);
            if (!gateResult2.ok) {
              const gateErr = shieldedV2GateError(gateResult2);
              throw new LecError(
                gateErr.lecCode,
                `branch block ${entry.blockIndex + 1} shielded bundle ${entry.bundleIndex}: ${gateErr.message}`,
                { httpStatus: gateErr.httpStatus },
              );
            }
          } else {
            if (!srv) {
              srv = await resolveShieldedVerifier(env);
              if (srv.kind === 'failed') throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: ${srv.message}`);
              if (srv.kind === 'none') {
                throw new LecError('E-1114', 'VERIFIER_UNAVAILABLE: no shielded proof verifier configured');
              }
            }
            const gateResult = srv.verifier.verifyBundle(entry.parsed as ParsedShieldedBundle);
            if (!gateResult.ok) {
              const gateErr = shieldedGateError(gateResult);
              throw new LecError(
                gateErr.lecCode,
                `branch block ${entry.blockIndex + 1} shielded bundle ${entry.bundleIndex}: ${gateErr.message}`,
                { httpStatus: gateErr.httpStatus },
              );
            }
          }
        }
      }
      const writeLease = await quota.acquire('rows_written');
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
      }
      quota.consume('rows_written', 8);
      const r = await doRpc(env, '/internal/sync', {
        method: 'POST',
        body: { branch: sanitizedBranch, nowSec: nowOf(env) },
      });
      if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse(202, r.body, headerCtx, { 'Cache-Control': 'no-store' }), headerCtx);
    }

    // ---- GET /v1/bundles/:height ----
    const bundleMatch = /^\/v1\/bundles\/(\d+)$/.exec(path);
    if (method === 'GET' && bundleMatch) {
      headerCtx = baseCtx();
      const height = Number(bundleMatch[1]);
      const canonicalPath = `/v1/bundles/${height}`;
      const hit = await cacheMatch(env, canonicalPath);
      if (hit) return finalize(fromCache(hit, headerCtx, request), headerCtx);

      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) return breakerResponse(readLease, headerCtx);
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/bundles/${height}`);
      if (r.status === 404) {
        const err = new LecError('E-0404', `bundle for height ${height} not found (no block at this height yet)`);
        const res = jsonResponse(404, err.toBody(), headerCtx, { 'Cache-Control': 'public, max-age=30' });
        await cachePut(env, ctx, canonicalPath, res);
        return finalize(res, headerCtx);
      }
      if (r.status !== 200) throw mapDoError(r);
      // Phase 17B — honest archive-unpublished summary: the block exists on the canonical
      // chain (`height <= tip_height`) but no LECB1 note bundle has been published for its
      // epoch yet. Short TTL (not immutable) so it upgrades to the real bundle later.
      if ((r.body as { archive_published?: boolean } | null)?.archive_published === false) {
        const summary = { ...(r.body as Record<string, unknown>), ok: true };
        const body = JSON.stringify(summary);
        const headers: Record<string, string> = {
          'Cache-Control': 'public, max-age=30',
          ETag: etagFor(body),
        };
        if (request.headers.get('if-none-match') === headers.ETag) {
          return finalize(
            new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
            headerCtx,
          );
        }
        const res = makeResponse(200, body, headers, headerCtx);
        await cachePut(env, ctx, canonicalPath, res);
        return finalize(res, headerCtx);
      }
      const data = r.body as {
        height: number;
        epoch: number;
        lo_height: number;
        hi_height: number;
        sha256: string;
        byte_len: number;
        data_hex: string;
      };
      const body = JSON.stringify({ ok: true, ...data });
      const headers: Record<string, string> = {
        'Cache-Control': 'public, max-age=31536000, immutable',
        ETag: `"${data.sha256}"`,
      };
      const res = makeResponse(200, body, headers, headerCtx);
      await cachePut(env, ctx, canonicalPath, res);
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx,
        );
      }
      return finalize(res, headerCtx);
    }

    // ---- GET /v1/archive/receipt/:epoch ----
    const receiptMatch = /^\/v1\/archive\/receipt\/(\d+)$/.exec(path);
    if (method === 'GET' && receiptMatch) {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const epoch = Number(receiptMatch[1]);
      const r = await doRpc(env, `/internal/archive/receipt/${epoch}`);
      if (r.status === 404) {
        const err = new LecError('E-0404', `archive receipt for epoch ${epoch} not found`);
        headerCtx = baseCtx();
        return finalize(errorResponse(err, headerCtx), headerCtx);
      }
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ok: true, ...(r.body as Record<string, unknown>) });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=30', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx,
        );
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- GET /v1/peers ----
    if (method === 'GET' && path === '/v1/peers') {
      const now = nowOf(env);
      const rawKey = env.NODE_SIGNING_KEY?.trim();
      let seed: Uint8Array | null = null;
      let nodeId: string | null = null;
      if (rawKey) {
        try {
          seed = parseNodeSigningKey(rawKey);
          nodeId = await deriveEd25519PublicKey(seed);
        } catch (err) {
          logPeersSignError(env, err);
          seed = null;
          nodeId = null;
        }
      }

      const serveStoredOnly = async (): Promise<Response> => {
        const readLease = await quota.acquire('rows_read');
        if (!readLease.ok) {
          headerCtx = baseCtx();
          return breakerResponse(readLease, headerCtx);
        }
        quota.consume('rows_read', 2);
        const r = await doRpc(env, `/internal/peers?now=${now}`);
        if (r.status !== 200) throw mapDoError(r);
        const cards = ((r.body as { cards?: unknown[] } | null)?.cards ?? []).slice(0, PEERS_MAX);
        // Fail closed: without a valid NODE_SIGNING_KEY only already-stored, DO-validated
        // cards are served — never a fabricated unsigned card.
        const body = JSON.stringify({ cards, self_signed: false, node_id: null });
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        const headers: Record<string, string> = {
          'Cache-Control': `public, max-age=${PEERS_HTTP_CACHE_SECONDS}`,
          ETag: etagFor(body),
        };
        if (request.headers.get('if-none-match') === headers.ETag) {
          return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
        }
        return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
      };

      if (!seed || !nodeId) return serveStoredOnly();

      const cacheTtl = Math.min(
        PEERS_HTTP_CACHE_SECONDS,
        Math.max(30, intEnv(env.PEERS_CACHE_TTL_SECONDS, SELF_CARD_CACHE_TTL_SECONDS)),
      );
      const publicUrl = (env.NODE_PUBLIC_URL?.trim() || url.origin).replace(/\/+$/, '');
      const capabilities = selfCardCapabilities(env);
      const soloEnabled = env.NODE_SOLO_ENABLED !== '0';
      const soloReqPerDay = Math.min(
        SOLO_REQ_CAP,
        Math.max(0, intEnv(env.NODE_SOLO_REQ_PER_DAY, SOLO_REQ_CAP)),
      );
      const soloMaxClients = Math.min(
        32,
        Math.max(1, intEnv(env.NODE_SOLO_MAX_CLIENTS, SOLO_MAX_CLIENTS)),
      );
      const soloMinIntervalS = Math.min(
        3600,
        Math.max(SOLO_MIN_INTERVAL_S, intEnv(env.NODE_SOLO_MIN_INTERVAL_S, SOLO_MIN_INTERVAL_S)),
      );
      const operatorId = env.NODE_OPERATOR_ID?.trim() || `ed25519:${nodeId}`;
      const cacheKey = [
        nodeId,
        publicUrl,
        env.CHAIN_ID ?? '',
        env.NETWORK_ID ?? '',
        env.GENESIS_HASH ?? '',
        capabilities.join(','),
        soloEnabled ? `solo:${soloReqPerDay}:${soloMaxClients}:${soloMinIntervalS}` : 'solo:off',
        operatorId,
      ].join('|');

      if (selfRegistryCache && selfRegistryCache.cacheKey === cacheKey && now < selfRegistryCache.expiresAtSec) {
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        const headers: Record<string, string> = {
          'Cache-Control': `public, max-age=${cacheTtl}`,
          ETag: selfRegistryCache.etag,
        };
        if (request.headers.get('if-none-match') === headers.ETag) {
          return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
        }
        return finalize(makeResponse(200, selfRegistryCache.body, headers, headerCtx), headerCtx);
      }

      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      // One DO RPC returns both live chain state + stored peer cards.
      const r = await doRpc(env, `/internal/peers/sign?now=${now}`);
      if (r.status !== 200) throw mapDoError(r);
      const payload = (r.body ?? {}) as { state?: unknown; cards?: unknown[] };
      const stored = Array.isArray(payload.cards) ? payload.cards : [];
      const state = parsePeerSigningState(payload.state);
      if (!state) {
        // DO returned no trustworthy live state — never sign a card with fake height 0.
        const err = new LecError('E-1102', 'peer signing state unavailable from DO');
        return finalize(errorResponse(err, buildHeaderContext(env, quota, headerCtx.genesisHash)), headerCtx);
      }
      let selfCard: (PeerCard & { sig: string }) | null = null;
      try {
        selfCard = await buildSelfCard(
          {
            url: publicUrl,
            genesis_hash: state.genesis_hash,
            chain_id: state.chain_id,
            network_id: state.network_id,
            operator_id: operatorId,
            storage_backend: state.storage_backend,
            capabilities,
            height: state.height,
            finalized_height: state.finalized_height,
            head_root: state.head_hash,
            checkpoint_hash: state.finalized_hash,
            pvk_sha256: state.pvk_sha256,
            soloEnabled,
            soloReqPerDay,
            soloMaxClients,
            soloMinIntervalS,
            nowSec: now,
            ttlSeconds: PEER_CARD_MAX_TTL_SECONDS,
          },
          seed,
        );
      } catch (err) {
        logPeersSignError(env, err);
        // Signing failed (e.g. non-https public URL): serve only stored cards, fail closed.
        const body = JSON.stringify({ cards: stored.slice(0, PEERS_MAX), self_signed: false, node_id: null });
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        const headers: Record<string, string> = {
          'Cache-Control': `public, max-age=${cacheTtl}`,
          ETag: etagFor(body),
        };
        if (request.headers.get('if-none-match') === headers.ETag) {
          return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
        }
        return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
      }
      const merged = [selfCard, ...stored.filter((c) => (c as { node_id?: string })?.node_id?.toLowerCase() !== nodeId)].slice(
        0,
        PEERS_MAX,
      );
      const body = JSON.stringify({ cards: merged, self_signed: true, node_id: nodeId });
      const etag = etagFor(body);
      const expiresAtSec = Math.min(now + cacheTtl, selfCard.valid_until - 60);
      selfRegistryCache = { cacheKey, body, etag, signedAtSec: now, expiresAtSec, nodeId };
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = {
        'Cache-Control': `public, max-age=${cacheTtl}`,
        ETag: etag,
      };
      if (request.headers.get('if-none-match') === etag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- GET /v1/subtrees?pool&start&count ----
    if (method === 'GET' && path === '/v1/subtrees') {
      const poolRaw = url.searchParams.get('pool');
      const startRaw = url.searchParams.get('start');
      const countRaw = url.searchParams.get('count');
      const pool = poolRaw === null ? 1 : Number(poolRaw);
      const start = startRaw === null ? 0 : Number(startRaw);
      const count = countRaw === null ? 4 : Number(countRaw);
      if (!Number.isSafeInteger(pool) || pool < 0 || pool > 255) {
        throw new LecError('E-1103', `subtrees: pool must be an integer in [0, 255] (got ${String(poolRaw)})`);
      }
      if (!Number.isSafeInteger(start) || start < 0) {
        throw new LecError('E-1103', `subtrees: start must be a non-negative safe integer (got ${String(startRaw)})`);
      }
      if (!Number.isSafeInteger(count) || count < 1 || count > 64) {
        throw new LecError('E-1103', `subtrees: count must be in [1, 64] (got ${String(countRaw)})`);
      }
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/subtrees?pool=${pool}&start=${start}&count=${count}`);
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify(r.body);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=15', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- GET /v1/compact?start&count ----
    if (method === 'GET' && path === '/v1/compact') {
      const startRaw = url.searchParams.get('start');
      const countRaw = url.searchParams.get('count');
      const start = startRaw === null ? 0 : Number(startRaw);
      const count = countRaw === null ? 20 : Number(countRaw);
      if (!Number.isSafeInteger(start) || start < 0) {
        throw new LecError('E-1103', `compact: start must be a non-negative safe integer (got ${String(startRaw)})`);
      }
      if (!Number.isSafeInteger(count) || count < 1 || count > 64) {
        throw new LecError('E-1103', `compact: count must be in [1, 64] (got ${String(countRaw)})`);
      }
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/compact?start=${start}&count=${count}`);
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify(r.body);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=5', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- GET /v1/headers/:height ----
    const headerMatch = /^\/v1\/headers\/(\d+)$/.exec(path);
    if (method === 'GET' && headerMatch) {
      const heightParam = headerMatch[1]!;
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, `/internal/headers/${heightParam}`);
      if (r.status === 404) {
        const err = new LecError('E-0404', `header for height ${heightParam} not found`);
        return finalize(errorResponse(err, baseCtx()), headerCtx);
      }
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ok: true, ...(r.body as Record<string, unknown>) });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=30', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- GET /v1/value-pools (alias /v1/turnstile) ----
    if (method === 'GET' && (path === '/v1/value-pools' || path === '/v1/turnstile')) {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, '/internal/value-pools');
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ok: true, ...(r.body as Record<string, unknown>) });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=15', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    // ---- GET /v1/fee-schedule ----
    if (method === 'GET' && path === '/v1/fee-schedule') {
      const readLease = await quota.acquire('rows_read');
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume('rows_read', 2);
      const r = await doRpc(env, '/internal/fee-schedule');
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ok: true, ...(r.body as Record<string, unknown>) });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers: Record<string, string> = { 'Cache-Control': 'public, max-age=15', ETag: etagFor(body) };
      if (request.headers.get('if-none-match') === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }

    throw new LecError('E-0404', `unknown route ${method} ${path}`);
  } catch (err) {
    if (err instanceof LecError) {
      return finalize(errorResponse(err, headerCtx), headerCtx);
    }
    const msg = err instanceof Error ? err.message : String(err);
    const lecErr = new LecError('E-1102', `edge failure: ${msg}`);
    return finalize(errorResponse(lecErr, headerCtx), headerCtx);
  } finally {
    const finalStatus = response! ? response!.status : 500;
    try {
      logRequest(env, { method, path, status: finalStatus, ms: Date.now() - t0 });
    } catch {
      /* logging never breaks a response */
    }
  }
}

/**
 * Phase 23A (G-5) — every HTTPS response leaves the Worker with HSTS
 * (`Strict-Transport-Security: max-age=31536000; includeSubDomains`). Plain-HTTP
 * requests (local dev/tests) are left untouched: HSTS is only meaningful over TLS.
 */
export const STRICT_TRANSPORT_SECURITY = 'max-age=31536000; includeSubDomains';

export async function handleRequest(request: Request, env: WorkerEnv, ctx: WorkerContextLike = {}): Promise<Response> {
  // Phase 24F (F-02, @bob #903) — plain HTTP to a non-local host is never served:
  // GET/HEAD → 301 to https (same path+query), every other method → 403 HTTPS_REQUIRED.
  // Runs before any routing/quota/body work; local hostnames bypass unchanged.
  const httpsEnforced = httpsEnforcementResponse(request);
  if (httpsEnforced) return httpsEnforced;
  const res = await handleRequestInner(request, env, ctx);
  try {
    if (new URL(request.url).protocol === 'https:') {
      res.headers.set('Strict-Transport-Security', STRICT_TRANSPORT_SECURITY);
    }
  } catch {
    /* immutable/synthetic response headers — never break the response */
  }
  return res;
}

function mapDoError(r: { status: number; body: unknown }): LecError {
  const b = (r.body ?? {}) as {
    error?: { lec_code?: string; message?: string };
    retry_after_s?: number;
    retry_after_sec?: number;
  };
  const code = (b.error?.lec_code ?? 'E-1102') as LecError['lecCode'];
  const known = code in ERROR_HTTP_STATUS ? code : 'E-1102';
  const retryRaw = typeof b.retry_after_s === 'number' ? b.retry_after_s : b.retry_after_sec;
  const retry =
    typeof retryRaw === 'number' && Number.isFinite(retryRaw) && retryRaw > 0
      ? { retryAfterSeconds: retryRaw }
      : {};
  // Preserve an explicit DO HTTP status (e.g. 422 INPUT_OWNER_MISMATCH / 403 MINT_NOT_ALLOWED).
  const statusOverride = r.status >= 400 && r.status <= 599 ? r.status : undefined;
  return new LecError(known, b.error?.message ?? `DO returned HTTP ${r.status}`, {
    ...retry,
    ...(statusOverride !== undefined && statusOverride !== ERROR_HTTP_STATUS[known] ? { httpStatus: statusOverride } : {}),
  });
}

function commonHeaderObject(ctx: HeaderContext): Record<string, string> {
  const h = new Headers();
  applyCommonHeaders(h, ctx);
  const out: Record<string, string> = {};
  h.forEach((v, k) => {
    out[k] = v;
  });
  return out;
}

// ───────────────────────────── Worker entry ─────────────────────────────

/**
 * Layer-1 watchdog cron (`every-15-min cron`): query account usage (optional
 * `CF_ANALYTICS_TOKEN`), persist the snapshot in ChainDO (`watchdog_state`), and
 * return it. Failures fail-safe to `state: 'unknown'` /`external_ratio: 0`.
 */
export async function runWatchdogCron(env: WorkerEnv, nowSec?: number): Promise<UsageSnapshot> {
  const now = nowSec ?? nowOf(env);
  const snap = await fetchAccountUsage(env, now, env.FETCH);
  try {
    await persistWatchdog((p, init) => doRpc(env, p, init), snap);
  } catch {
    /* DO persistence failure never breaks the cron */
  }
  if (env.LOGGER) {
    env.LOGGER.log(JSON.stringify({ event: 'watchdog_cron', state: snap.state, external_ratio: snap.external_ratio }));
  }
  return snap;
}

export default {
  async fetch(request: Request, env: WorkerEnv, ctx?: WorkerContextLike): Promise<Response> {
    return handleRequest(request, env, ctx ?? {});
  },
  async scheduled(controller: unknown, env: WorkerEnv, ctx?: WorkerContextLike): Promise<void> {
    void controller;
    const p = runWatchdogCron(env).then(() => finalizeTip(env)).catch(() => undefined);
    if (ctx?.waitUntil) ctx.waitUntil(p);
    else await p;
  },
};

// Keep the wire-length lock referenced (checked by bundle.ts; exported for tests).
export const WORKER_ACTION_V1_WIRE_LEN = ACTION_V1_WIRE_LEN;

// Wrangler requires the Durable Object class to be exported from the entry module.
export { ChainDO } from './chain-do';
