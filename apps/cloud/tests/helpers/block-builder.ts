/**
 * Shared block/header builders for the Light-PoW, worker `/v1/block` and BYOC miner
 * test suites.
 */
import {
  encodeLightPowHeader,
  powHash,
  solveLightPow,
  type LightPowHeader,
  type PowDomain,
} from '../../src/light-pow';
import { sha256, toHex, utf8Encode, fromHex } from '../../src/crypto';

export function hashHex(label: string): string {
  return toHex(sha256(utf8Encode(label)));
}

export function bytes32(label: string): Uint8Array {
  return sha256(utf8Encode(label));
}

export interface TipLike {
  height: number;
  hash: string;
  timestamp: number;
  note_root: string;
  nullifier_root: string;
  value_pools_root: string;
  turnstile_root: string;
  validator_set_root: string;
  note_tree_size: number;
  nullifier_tree_size: number;
  fee_step: number;
}

export interface HeaderForTipParams {
  networkId: number;
  circuitVersion: number;
  target: bigint;
  timestamp?: bigint;
  nonce?: bigint;
  minerPk?: Uint8Array;
  payoutAddrHash?: Uint8Array;
  href?: Partial<Pick<LightPowHeader, 'height' | 'prevHash' | 'noteRoot' | 'target'>>;
}

export function headerForTip(tip: TipLike, p: HeaderForTipParams): LightPowHeader {
  return {
    version: 1,
    networkId: p.networkId,
    height: p.href?.height ?? BigInt(tip.height + 1),
    prevHash: p.href?.prevHash ?? fromHex(tip.hash),
    timestamp: p.timestamp ?? BigInt(Math.max(tip.timestamp + 1, 0)),
    noteRoot: p.href?.noteRoot ?? fromHex(tip.note_root),
    nullifierRoot: fromHex(tip.nullifier_root),
    valuePoolsRoot: fromHex(tip.value_pools_root),
    turnstileRoot: fromHex(tip.turnstile_root),
    validatorSetRoot: fromHex(tip.validator_set_root),
    noteTreeSize: BigInt(tip.note_tree_size),
    nullifierTreeSize: BigInt(tip.nullifier_tree_size),
    feeStep: BigInt(tip.fee_step),
    circuitVersion: p.circuitVersion,
    minerPk: p.minerPk ?? bytes32('miner-pk'),
    payoutAddrHash: p.payoutAddrHash ?? bytes32('payout-addr'),
    target: p.href?.target ?? p.target,
    nonce: p.nonce ?? 0n,
  };
}

export interface MinedHeader {
  header: LightPowHeader;
  bytes: Uint8Array;
  hash: Uint8Array;
  hashHex: string;
  nonce: bigint;
  iterations: number;
}

export async function mineHeader(
  header: LightPowHeader,
  domain: PowDomain,
  maxIterations = 5_000_000n,
): Promise<MinedHeader> {
  const solved = await solveLightPow(header, domain, { maxIterations });
  const withNonce: LightPowHeader = { ...header, nonce: solved.nonce };
  const bytes = encodeLightPowHeader(withNonce);
  const hash = powHash(bytes, solved.nonce, domain);
  return {
    header: withNonce,
    bytes,
    hash,
    hashHex: toHex(hash),
    nonce: solved.nonce,
    iterations: solved.iterations,
  };
}

export function powWindowTip(tip: {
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
}): TipLike & Record<string, unknown> {
  return tip;
}
