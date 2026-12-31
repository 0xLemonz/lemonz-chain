/**
 * Phase 10 Wave 2A — unified public-tx dispatcher for the existing
 * `public_txs` block section: `LECT1` (kind 1/2/3), `LECTK1` (kind 4) and
 * `LECAMM1` (kind 5). `light-pow.ts` stays content-agnostic.
 */

import { LecError } from './types';
import { lect1Txid, parseLect1Tx, verifyLect1Signatures, type Lect1Tx } from './lect1';
import {
  hasLectK1Magic,
  parseLectK1Tx,
  verifyLectK1Signature,
  type ParsedLectK1Tx,
  type UtxoInput,
} from './tokens';
import {
  hasLecAmm1Magic,
  parseLecAmm1Tx,
  verifyLecAmm1Signature,
  type ParsedLecAmm1Tx,
} from './amm';

export type PublicTxFamily = 'lect1' | 'lectk1' | 'lecamm1';

export interface AnyPublicTx {
  family: PublicTxFamily;
  /** `public_txs.kind`: 1/2/3 for LECT1, 4 for LECTK1, 5 for LECAMM1. */
  publicKind: number;
  raw: Uint8Array;
  txid: Uint8Array;
  txidHex: string;
  inputs: UtxoInput[];
  genesisHash: Uint8Array;
  expiryHeight: bigint;
  lect1?: Lect1Tx;
  lectk1?: ParsedLectK1Tx;
  lecamm1?: ParsedLecAmm1Tx;
}

export function parsePublicTxAny(bytes: Uint8Array): AnyPublicTx {
  if (hasLectK1Magic(bytes)) {
    const tx = parseLectK1Tx(bytes);
    return {
      family: 'lectk1',
      publicKind: 4,
      raw: bytes,
      txid: tx.txid,
      txidHex: tx.txidHex,
      inputs: tx.inputs ?? [],
      genesisHash: tx.genesisHash,
      expiryHeight: tx.expiryHeight,
      lectk1: tx,
    };
  }
  if (hasLecAmm1Magic(bytes)) {
    const tx = parseLecAmm1Tx(bytes);
    return {
      family: 'lecamm1',
      publicKind: 5,
      raw: bytes,
      txid: tx.txid,
      txidHex: tx.txidHex,
      inputs: tx.inputs ?? [],
      genesisHash: tx.genesisHash,
      expiryHeight: tx.expiryHeight,
      lecamm1: tx,
    };
  }
  const tx = parseLect1Tx(bytes);
  const txid = lect1Txid(tx);
  const txidHex = Array.from(txid, (b) => b.toString(16).padStart(2, '0')).join('');
  return {
    family: 'lect1',
    publicKind: tx.kind,
    raw: bytes,
    txid,
    txidHex,
    inputs: tx.inputs.map((i) => ({ prevTxid: i.prevTxid, prevVout: i.prevVout })),
    genesisHash: tx.genesisHash,
    expiryHeight: tx.expiryHeight,
    lect1: tx,
  };
}

export async function verifyPublicTxAny(any: AnyPublicTx): Promise<{ ok: boolean; reason?: string }> {
  if (any.family === 'lectk1') return verifyLectK1Signature(any.lectk1!);
  if (any.family === 'lecamm1') return verifyLecAmm1Signature(any.lecamm1!);
  return verifyLect1Signatures(any.lect1!);
}

export function isTokenPublicFamily(family: PublicTxFamily): boolean {
  return family === 'lectk1' || family === 'lecamm1';
}

export function publicKindOfBytes(bytes: Uint8Array): number {
  if (hasLectK1Magic(bytes)) return 4;
  if (hasLecAmm1Magic(bytes)) return 5;
  if (bytes.length > 6) return bytes[6]!;
  throw new LecError('E-1103', 'PUBLIC_TX_INVALID: truncated public tx');
}
