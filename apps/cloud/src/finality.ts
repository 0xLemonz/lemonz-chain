/**
 * Phase 8 Wave 2A — real testnet finality QC (honest single-operator bootstrap set).
 *
 * The 7 bootstrap validator keys are all held by one testnet operator. This is
 * NOT decentralization: every surface labels it
 * **"single-operator testnet bootstrap set (7 keys, 5/7)"** (`FINALITY_MODEL`).
 * What IS real: each of the ≥5 signatures in a QuorumCertificate is a real
 * Ed25519 signature over a domain-separated binary digest, verified with
 * WebCrypto, and the ChainDO advances `finalized_height` per height only after
 * that verification.
 *
 * QC digest (binary, never JSON):
 *   qc_msg = SHA-256("LEC_QC_V1\0" || utf8(chain_id) || u8(network_id) ||
 *                    genesis_hash[32] || u64le(epoch) || u64le(height) ||
 *                    checkpoint_hash[32] || validator_set_root[32])
 *
 * Phase 8B Wave 7C-1 (Jack #717 — `qc.roots` signing integrity): the optional
 * `roots` commitment is now bound INSIDE the signed digest under a distinct domain:
 *   qc_msg = SHA-256("LEC_QC_V2\0" || utf8(chain_id) || u8(network_id) ||
 *                    genesis_hash[32] || u64le(epoch) || u64le(height) ||
 *                    checkpoint_hash[32] || validator_set_root[32] || roots[32])
 * QCs without `roots` keep the exact `LEC_QC_V1` digest, so live finalizer QCs
 * (height: 7 / finalized_height: 7) remain 100% compatible. A supplied `qc.roots`
 * can no longer be tampered with outside the 5/7 Ed25519 quorum signature.
 *
 * aggregate_sig = hex of 7 × 64-byte slots (slot i = validator i, 64 zero
 * bytes for non-signers, signer order = index order). signer_bitmap keeps the
 * existing little-endian bit order (bit i = validator i).
 *
 * Key configuration (all secrets, never hardcoded, never logged):
 *   - `BOOTSTRAP_VALIDATORS` (var/secret): JSON array of 7 distinct hex pubkeys; or
 *     derived from the seed secrets below.
 *   - `VALIDATOR_SEED_KEYS` (secret): JSON array of 7 hex 32-byte Ed25519 seeds; or
 *   - `BOOTSTRAP_VALIDATOR_MASTER_SEED` (secret): single master seed string from
 *     which the 7 keys are derived:
 *       seed_i = SHA-256("LEC_BOOTSTRAP_VALIDATOR_KEY_V1" || master || u8(i))
 *   - `FAUCET_SIGNING_KEY` (secret) pins the faucet mint key; absent ⇒ derived:
 *       faucet_seed = SHA-256("LEC_FAUCET_KEY_V1" || NODE_SIGNING_KEY_seed)
 *   - `FAUCET_OPERATOR_PUBKEY` (var) optional explicit pin of that pubkey.
 */

import {
  BOOTSTRAP_QUORUM,
  BOOTSTRAP_VALIDATORS,
  EPOCH_BLOCKS,
  LecError,
  QC_SIGNING_DOMAIN,
} from './types';
import { fromHex, isHexOfLength, sha256, toHex, utf8Encode } from './crypto';
import {
  deriveEd25519PublicKey,
  getCachedSigningKey,
  parseNodeSigningKey,
} from './peer-card-signer';
import { verifyEd25519 } from './lect1';

export interface FinalityQcLike {
  phase: 'bootstrap_5_7' | 'bft_43_64';
  epoch: number;
  height: number;
  checkpoint_hash: string;
  validator_set_root: string;
  signer_bitmap: string;
  total_validators: number;
  aggregate_sig: string;
  /** Optional roots commitment; when present it is bound inside the signed digest (`LEC_QC_V2`). */
  roots?: string;
  round?: number;
}

export interface FinalityEnvLike {
  CHAIN_ID?: string;
  NETWORK_ID?: string;
  BOOTSTRAP_VALIDATORS?: string;
  VALIDATOR_SEED_KEYS?: string;
  BOOTSTRAP_VALIDATOR_MASTER_SEED?: string;
  FAUCET_SIGNING_KEY?: string;
  NODE_SIGNING_KEY?: string;
  FAUCET_OPERATOR_PUBKEY?: string;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u64le(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, Number(v & 0xffffffffn), true);
  dv.setUint32(4, Number((v >> 32n) & 0xffffffffn), true);
  return out;
}

function isZero64(slot: Uint8Array): boolean {
  for (let i = 0; i < slot.length; i++) if (slot[i] !== 0) return false;
  return true;
}

// ───────────────────────────── Validator keys ─────────────────────────────

/** Resolve the 7 Ed25519 seeds from secrets, or null when nothing is configured. */
export function deriveValidatorSeeds(env: FinalityEnvLike): Uint8Array[] | null {
  const rawKeys = env.VALIDATOR_SEED_KEYS?.trim();
  if (rawKeys) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawKeys);
    } catch {
      throw new LecError('E-1103', 'QC_INVALID: VALIDATOR_SEED_KEYS is not valid JSON');
    }
    if (!Array.isArray(parsed) || parsed.length !== BOOTSTRAP_VALIDATORS) {
      throw new LecError('E-1103', `QC_INVALID: VALIDATOR_SEED_KEYS must be a JSON array of ${BOOTSTRAP_VALIDATORS} hex seeds`);
    }
    return parsed.map((k, i) => {
      if (typeof k !== 'string' || !isHexOfLength(k.trim(), 32)) {
        throw new LecError('E-1103', `QC_INVALID: VALIDATOR_SEED_KEYS[${i}] must be a 32-byte hex seed`);
      }
      return fromHex(k.trim());
    });
  }
  const master = env.BOOTSTRAP_VALIDATOR_MASTER_SEED?.trim();
  if (master) {
    const masterBytes = /^[0-9a-fA-F]{64}$/.test(master) ? fromHex(master) : utf8Encode(master);
    // Phase 8B Wave 7C-1 (Jack #717 — min entropy): fail closed on a short master seed.
    // 64 hex chars = 32 decoded bytes (the live secret was set with `openssl rand -hex 32`),
    // otherwise the UTF-8 byte length itself must be >= 32 B.
    if (masterBytes.length < 32) {
      throw new LecError(
        'E-1103',
        `QC_INVALID: BOOTSTRAP_VALIDATOR_MASTER_SEED must provide at least 32 bytes of entropy (got ${masterBytes.length} B; use 64 hex chars or >= 32 UTF-8 bytes)`,
      );
    }
    const seeds: Uint8Array[] = [];
    for (let i = 0; i < BOOTSTRAP_VALIDATORS; i++) {
      seeds.push(sha256(concatBytes([utf8Encode('LEC_BOOTSTRAP_VALIDATOR_KEY_V1'), masterBytes, Uint8Array.from([i])])));
    }
    return seeds;
  }
  return null;
}

/** Parse `BOOTSTRAP_VALIDATORS` (JSON array of 7 distinct 32-byte hex pubkeys), or null. */
export function parseValidatorPubkeysEnv(raw: string | undefined): string[] | null {
  const s = raw?.trim();
  if (!s) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(s);
  } catch {
    throw new LecError('E-1103', 'QC_INVALID: BOOTSTRAP_VALIDATORS is not valid JSON');
  }
  if (!Array.isArray(parsed) || parsed.length !== BOOTSTRAP_VALIDATORS) {
    throw new LecError('E-1103', `QC_INVALID: BOOTSTRAP_VALIDATORS must be a JSON array of ${BOOTSTRAP_VALIDATORS} hex pubkeys`);
  }
  const out: string[] = [];
  for (let i = 0; i < parsed.length; i++) {
    const k = parsed[i];
    if (typeof k !== 'string' || !isHexOfLength(k.trim(), 32)) {
      throw new LecError('E-1103', `QC_INVALID: BOOTSTRAP_VALIDATORS[${i}] must be a 32-byte hex pubkey`);
    }
    out.push(k.trim().toLowerCase());
  }
  if (new Set(out).size !== out.length) {
    throw new LecError('E-1103', 'QC_INVALID: BOOTSTRAP_VALIDATORS contains duplicate validator pubkeys');
  }
  return out;
}

/** Resolve the 7 validator pubkeys (hex) from env vars or the seed secrets; null when unconfigured. */
export async function resolveValidatorPubkeys(env: FinalityEnvLike): Promise<string[] | null> {
  const fromEnv = parseValidatorPubkeysEnv(env.BOOTSTRAP_VALIDATORS);
  if (fromEnv) return fromEnv;
  const seeds = deriveValidatorSeeds(env);
  if (!seeds) return null;
  const pubkeys: string[] = [];
  for (const seed of seeds) pubkeys.push((await deriveEd25519PublicKey(seed)).toLowerCase());
  if (new Set(pubkeys).size !== pubkeys.length) {
    throw new LecError('E-1103', 'QC_INVALID: derived validator pubkeys are not distinct');
  }
  return pubkeys;
}

/** Derive the 7 validator pubkeys without throwing (for read-only `/v1/status`). */
export async function tryResolveValidatorPubkeys(env: FinalityEnvLike): Promise<string[] | null> {
  try {
    return await resolveValidatorPubkeys(env);
  } catch {
    return null;
  }
}

// ───────────────────────────── QC digest / verify / sign ─────────────────────────────

/** Domain tag for a QC digest that includes the `roots` commitment. */
export const QC_ROOTS_SIGNING_DOMAIN = 'LEC_QC_V2\0';

export interface QcDigestParams {
  chainId: string;
  networkId: number;
  genesisHash: string;
  epoch: number;
  height: number;
  checkpointHash: string;
  validatorSetRoot: string;
  /** Optional roots commitment; when supplied it is bound into the digest (V2 domain). */
  roots?: string;
}

export function qcMessageDigest(p: QcDigestParams): Uint8Array {
  if (!Number.isSafeInteger(p.epoch) || p.epoch < 0) throw new LecError('E-1103', 'QC_INVALID: bad epoch');
  if (!Number.isSafeInteger(p.height) || p.height < 0) throw new LecError('E-1103', 'QC_INVALID: bad height');
  if (!isHexOfLength(p.genesisHash, 32) || !isHexOfLength(p.checkpointHash, 32) || !isHexOfLength(p.validatorSetRoot, 32)) {
    throw new LecError('E-1103', 'QC_INVALID: 32-byte hex field expected');
  }
  const roots = p.roots === undefined || p.roots === null ? null : p.roots;
  if (roots !== null && !isHexOfLength(roots, 32)) {
    throw new LecError('E-1103', 'QC_INVALID: qc.roots must be 32-byte hex');
  }
  return sha256(
    concatBytes([
      utf8Encode(roots === null ? QC_SIGNING_DOMAIN : QC_ROOTS_SIGNING_DOMAIN),
      utf8Encode(p.chainId),
      Uint8Array.from([p.networkId & 0xff]),
      fromHex(p.genesisHash),
      u64le(BigInt(p.epoch)),
      u64le(BigInt(p.height)),
      fromHex(p.checkpointHash),
      fromHex(p.validatorSetRoot),
      ...(roots === null ? [] : [fromHex(roots)]),
    ]),
  );
}

function decodeSignerBitmap(bitmapHex: string, totalValidators: number): { count: number; ok: boolean; reason?: string } {
  if (typeof bitmapHex !== 'string' || bitmapHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(bitmapHex)) {
    return { count: 0, ok: false, reason: 'signer_bitmap is not hex' };
  }
  const bytes = fromHex(bitmapHex);
  const expectedBytes = Math.ceil(totalValidators / 8);
  if (bytes.length !== expectedBytes) return { count: 0, ok: false, reason: 'signer_bitmap length mismatch' };
  for (let i = totalValidators; i < expectedBytes * 8; i++) {
    if ((bytes[i >> 3]! >> (i & 7)) & 1) return { count: 0, ok: false, reason: 'signer_bitmap padding bit set' };
  }
  let count = 0;
  for (let i = 0; i < totalValidators; i++) if ((bytes[i >> 3]! >> (i & 7)) & 1) count++;
  return { count, ok: true };
}

export interface VerifyQcContext {
  chainId: string;
  networkId: number;
  genesisHash: string;
  validatorSetRoot: string;
  validatorPubkeys: string[] | null;
}

export interface VerifyQcResult {
  ok: boolean;
  count: number;
  required: number;
  reason?: string;
}

/**
 * Verify a real 5/7 bootstrap QuorumCertificate (Jack #683 / Bob #685):
 *  - phase `bootstrap_5_7`, total_validators 7, validator_set_root matches chain meta;
 *  - `qc.epoch === floor(qc.height / EPOCH_BLOCKS)`;
 *  - bitmap valid, ≥5 signers, no duplicate/unknown signer;
 *  - aggregate_sig exactly 7×64 bytes; non-signer slots all zero;
 *  - every signer slot is a strict-canonical Ed25519 signature over `qcMessageDigest`.
 */
export async function verifyFinalityQc(qc: FinalityQcLike, ctx: VerifyQcContext): Promise<VerifyQcResult> {
  const required = BOOTSTRAP_QUORUM;
  const fail = (reason: string, count = 0): VerifyQcResult => ({ ok: false, count, required, reason });
  if (!qc || typeof qc !== 'object') return fail('QC_NOT_OBJECT');
  if (qc.phase !== 'bootstrap_5_7') return fail('QC_PHASE_MISMATCH');
  if (qc.total_validators !== BOOTSTRAP_VALIDATORS) return fail('QC_TOTAL_VALIDATORS_MISMATCH');
  if (!isHexOfLength(qc.checkpoint_hash, 32)) return fail('QC_BAD_CHECKPOINT_HASH');
  if (!isHexOfLength(qc.validator_set_root, 32)) return fail('QC_BAD_SET_ROOT');
  if (qc.validator_set_root.toLowerCase() !== ctx.validatorSetRoot.toLowerCase()) {
    return fail('QC_WRONG_VALIDATOR_SET_ROOT');
  }
  if (!Number.isSafeInteger(qc.height) || qc.height < 0) return fail('QC_BAD_HEIGHT');
  if (!Number.isSafeInteger(qc.epoch) || qc.epoch < 0) return fail('QC_BAD_EPOCH');
  if (qc.epoch !== Math.floor(qc.height / EPOCH_BLOCKS)) {
    return fail(`QC_EPOCH_MISMATCH: epoch ${qc.epoch} != floor(${qc.height}/${EPOCH_BLOCKS})`);
  }
  // Phase 8B Wave 7C-1 (Jack #717): `qc.roots` is part of the signed digest (V2 domain)
  // when present — a malformed value is rejected fail-closed.
  const rootsPresent = qc.roots !== undefined && qc.roots !== null;
  if (rootsPresent && (typeof qc.roots !== 'string' || !isHexOfLength(qc.roots, 32))) {
    return fail('QC_BAD_ROOTS: qc.roots must be 32-byte hex when present');
  }
  const pubkeys = ctx.validatorPubkeys;
  if (!pubkeys || pubkeys.length !== BOOTSTRAP_VALIDATORS) {
    return fail('QC_VALIDATORS_UNCONFIGURED: BOOTSTRAP_VALIDATORS / validator seed secret is not configured');
  }
  if (new Set(pubkeys.map((p) => p.toLowerCase())).size !== BOOTSTRAP_VALIDATORS) {
    return fail('QC_VALIDATORS_DUPLICATE');
  }
  const bm = decodeSignerBitmap(qc.signer_bitmap, BOOTSTRAP_VALIDATORS);
  if (!bm.ok) return fail(`QC_BITMAP_INVALID: ${bm.reason}`);
  if (bm.count < BOOTSTRAP_QUORUM) {
    return fail(`BOOTSTRAP_QUORUM_NOT_MET: ${bm.count}/${required}`, bm.count);
  }
  if (typeof qc.aggregate_sig !== 'string' || qc.aggregate_sig.length !== BOOTSTRAP_VALIDATORS * 64 * 2 || !/^[0-9a-fA-F]*$/.test(qc.aggregate_sig)) {
    return fail(
      `QC_BAD_AGGREGATE_SIG: aggregate_sig must be ${BOOTSTRAP_VALIDATORS}×64 B hex slots (got ${typeof qc.aggregate_sig === 'string' ? qc.aggregate_sig.length / 2 : 0} B)`,
    );
  }
  const agg = fromHex(qc.aggregate_sig);
  const digest = qcMessageDigest({
    chainId: ctx.chainId,
    networkId: ctx.networkId,
    genesisHash: ctx.genesisHash,
    epoch: qc.epoch,
    height: qc.height,
    checkpointHash: qc.checkpoint_hash.toLowerCase(),
    validatorSetRoot: qc.validator_set_root.toLowerCase(),
    ...(rootsPresent ? { roots: (qc.roots as string).toLowerCase() } : {}),
  });
  const bitmapBytes = fromHex(qc.signer_bitmap);
  const seenSig = new Set<string>();
  let verifiedCount = 0;
  for (let i = 0; i < BOOTSTRAP_VALIDATORS; i++) {
    const signed = ((bitmapBytes[i >> 3]! >> (i & 7)) & 1) === 1;
    const slot = agg.subarray(i * 64, (i + 1) * 64);
    if (!signed) {
      if (!isZero64(slot)) return fail(`QC_NON_SIGNER_SLOT_NOT_ZERO: validator ${i} is not in the bitmap but has a signature slot`);
      continue;
    }
    const sigHex = toHex(slot);
    if (seenSig.has(sigHex)) return fail(`QC_DUPLICATE_SIGNER: identical signature in two signer slots (index ${i})`);
    seenSig.add(sigHex);
    const ok = await verifyEd25519(fromHex(pubkeys[i]!), slot, digest);
    if (!ok) return fail(`QC_SIGNATURE_INVALID: Ed25519 verification failed for validator ${i}`, verifiedCount);
    verifiedCount += 1;
  }
  if (verifiedCount < BOOTSTRAP_QUORUM) {
    return fail(`BOOTSTRAP_QUORUM_NOT_MET: ${verifiedCount}/${required}`, verifiedCount);
  }
  return { ok: true, count: verifiedCount, required };
}

export interface BuildQcParams {
  chainId: string;
  networkId: number;
  genesisHash: string;
  validatorSetRoot: string;
  height: number;
  hash: string;
  seeds: Uint8Array[];
  /** Optional roots commitment; when present it is signed inside the digest (`LEC_QC_V2`). */
  roots?: string;
  /** Epoch defaults to `floor(height / EPOCH_BLOCKS)`. */
  epoch?: number;
}

/**
 * Build a real signed QC over the 7 validator seeds (all 7 sign → 7/7 ≥ 5/7).
 * Only the holder of the operator secret can produce this; it is honestly a
 * single-operator testnet set.
 */
export async function buildFinalityQc(p: BuildQcParams): Promise<FinalityQcLike> {
  const epoch = p.epoch ?? Math.floor(p.height / EPOCH_BLOCKS);
  if (p.seeds.length !== BOOTSTRAP_VALIDATORS) {
    throw new LecError('E-1103', `QC_INVALID: ${BOOTSTRAP_VALIDATORS} validator seeds required to build a QC`);
  }
  const roots = p.roots === undefined || p.roots === null ? undefined : p.roots.toLowerCase();
  const digest = qcMessageDigest({
    chainId: p.chainId,
    networkId: p.networkId,
    genesisHash: p.genesisHash,
    epoch,
    height: p.height,
    checkpointHash: p.hash.toLowerCase(),
    validatorSetRoot: p.validatorSetRoot.toLowerCase(),
    ...(roots !== undefined ? { roots } : {}),
  });
  const slots: Uint8Array[] = [];
  const bitmap = new Uint8Array(Math.ceil(BOOTSTRAP_VALIDATORS / 8));
  for (let i = 0; i < BOOTSTRAP_VALIDATORS; i++) {
    const { key } = await getCachedSigningKey(p.seeds[i]!);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, digest));
    if (sig.length !== 64) throw new LecError('E-1103', 'QC_INVALID: Ed25519 sign produced a non-64-byte signature');
    slots.push(sig);
    bitmap[i >> 3]! |= 1 << (i & 7);
  }
  const agg = new Uint8Array(BOOTSTRAP_VALIDATORS * 64);
  slots.forEach((s, i) => agg.set(s, i * 64));
  return {
    phase: 'bootstrap_5_7',
    epoch,
    height: p.height,
    checkpoint_hash: p.hash.toLowerCase(),
    validator_set_root: p.validatorSetRoot.toLowerCase(),
    signer_bitmap: toHex(bitmap),
    total_validators: BOOTSTRAP_VALIDATORS,
    aggregate_sig: toHex(agg),
    ...(roots !== undefined ? { roots } : {}),
    round: 0,
  };
}

// ───────────────────────────── Faucet operator key ─────────────────────────────

/** Resolve the faucet mint Ed25519 seed from secrets (`FAUCET_SIGNING_KEY` or a domain key of `NODE_SIGNING_KEY`). */
export function resolveFaucetSeed(env: FinalityEnvLike): Uint8Array | null {
  const explicit = env.FAUCET_SIGNING_KEY?.trim();
  if (explicit) return parseNodeSigningKey(explicit);
  const nodeSeedRaw = env.NODE_SIGNING_KEY?.trim();
  if (nodeSeedRaw) {
    const nodeSeed = parseNodeSigningKey(nodeSeedRaw);
    return sha256(concatBytes([utf8Encode('LEC_FAUCET_KEY_V1'), nodeSeed]));
  }
  return null;
}

/** Resolve the pinned faucet operator pubkey (hex), or null when unconfigured. */
export async function resolveFaucetOperatorPubkey(env: FinalityEnvLike): Promise<string | null> {
  const pinned = env.FAUCET_OPERATOR_PUBKEY?.trim();
  if (pinned) {
    if (!isHexOfLength(pinned, 32)) {
      throw new LecError('E-1103', 'FAUCET_OPERATOR_PUBKEY must be a 32-byte hex Ed25519 public key');
    }
    return pinned.toLowerCase();
  }
  const seed = resolveFaucetSeed(env);
  if (!seed) return null;
  return (await deriveEd25519PublicKey(seed)).toLowerCase();
}

/**
 * Phase 23A — resolve the faucet operator PUBLIC key without throwing (for the
 * read-only public `/v1/status` and `/v1/shielded/status` views). Never returns
 * the private seed; a malformed pin simply reports `null` instead of failing status.
 */
export async function tryResolveFaucetOperatorPubkey(env: FinalityEnvLike): Promise<string | null> {
  try {
    return await resolveFaucetOperatorPubkey(env);
  } catch {
    return null;
  }
}
