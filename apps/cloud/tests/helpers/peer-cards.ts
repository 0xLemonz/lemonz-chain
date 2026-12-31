/**
 * Shared helpers for Phase 7 Wave 2 tests: signed PeerCard factory (with the new
 * `pvk_sha256` + `solo_admission` fields) and fake `/v1/work` / `/v1/block`
 * fetch factories.
 */

import { peerCardSigningBytes } from '../../src/peer-card';
import { toHex } from '../../src/crypto';

export const TEST_GENESIS = 'ab'.repeat(32);
export const TEST_PVK = 'cd'.repeat(32);
export const TEST_CHAIN = 'lec-cloud-1';
export const TEST_NETWORK = 1;

export interface SignedCardOpts {
  /** Override any card field (undefined values are dropped). */
  overrides?: Record<string, unknown>;
  /** Deterministic signer seed (32 bytes) so calls are reproducible. */
  seed?: Uint8Array;
  now?: number;
}

let keyCounter = 0;

/** Generate a fresh Ed25519 keypair and build a fully signed PeerCard. */
export async function signCard(opts: SignedCardOpts = {}): Promise<Record<string, unknown> & { sig: string; node_id: string }> {
  const now = opts.now ?? 1_800_000_000;
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pub = toHex(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)));
  keyCounter += 1;
  const unsigned: Record<string, unknown> = {
    node_id: pub,
    url: `https://node${keyCounter}.example.org`,
    genesis_hash: TEST_GENESIS,
    chain_id: TEST_CHAIN,
    network_id: TEST_NETWORK,
    operator_id: `op${keyCounter}.example.org`,
    storage_backend: 'do',
    capabilities: ['edge'],
    height: 10,
    finalized_height: 8,
    head_root: '11'.repeat(32),
    checkpoint_hash: '22'.repeat(32),
    pvk_sha256: TEST_PVK,
    solo_admission: { enabled: true, req_per_day: 6500, max_clients: 4, min_interval_s: 60 },
    ts: now - 10,
    valid_until: now + 900,
    ...(opts.overrides ?? {}),
  };
  for (const k of Object.keys(unsigned)) if (unsigned[k] === undefined) delete unsigned[k];
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, peerCardSigningBytes(unsigned)));
  return { ...unsigned, sig: toHex(sig) } as Record<string, unknown> & { sig: string; node_id: string };
}

/** Re-sign an arbitrary card payload with its own key (for tamper tests). */
export async function resignCard(
  card: Record<string, unknown>,
  kp?: CryptoKeyPair,
): Promise<Record<string, unknown> & { sig: string }> {
  const pair = kp ?? ((await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair);
  if (!kp) {
    card = { ...card, node_id: toHex(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))) };
  }
  const { sig: _drop, ...unsigned } = card;
  void _drop;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, peerCardSigningBytes(unsigned)));
  return { ...unsigned, sig: toHex(sig) };
}

export interface WorkBodyOverride {
  [key: string]: unknown;
}

/** A valid `/v1/work` body (all roots zeroed, target 2^52, height 0). */
export function workBody(now = 1_800_000_000, overrides: WorkBodyOverride = {}): Record<string, unknown> {
  return {
    ok: true,
    chain_id: TEST_CHAIN,
    network_id: TEST_NETWORK,
    genesis_hash: TEST_GENESIS,
    pvk_sha256: TEST_PVK,
    circuit_version: 3,
    height: 0,
    next_height: 1,
    hash: '33'.repeat(32),
    prev_hash: '00'.repeat(32),
    timestamp: now - 5,
    note_root: '00'.repeat(32),
    nullifier_root: '00'.repeat(32),
    value_pools_root: '00'.repeat(32),
    turnstile_root: '00'.repeat(32),
    validator_set_root: '44'.repeat(32),
    note_tree_size: 0,
    nullifier_tree_size: 0,
    fee_step: 1,
    tip_target: String(1n << 52n),
    expected_target: String(1n << 52n),
    ts: now,
    ...overrides,
  };
}

export function jsonRes(
  body: unknown,
  init: { status?: number; headers?: Record<string, string> } = {},
): Response {
  const headers = new Headers({ 'content-type': 'application/json; charset=utf-8', ...(init.headers ?? {}) });
  return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status: init.status ?? 200, headers });
}

export function okWorkHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    'x-lec-load': 'ok',
    'x-lec-quota': 'read=1;write=2;req=3;solo=0;reset=1800057600',
    ...extra,
  };
}

export type FetchCall = { url: string; init?: RequestInit };

export function makeFetch(
  handler: (url: string, init?: RequestInit) => Promise<Response> | Response,
): { fetchImpl: (url: string, init?: RequestInit) => Promise<Response>; calls: FetchCall[] } {
  const calls: FetchCall[] = [];
  const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> => {
    calls.push({ url, init });
    return handler(url, init);
  };
  return { fetchImpl, calls };
}
