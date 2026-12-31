/**
 * Deterministic Lemonz address builder for faucet tests (bech32m, mirrors
 * `apps/web/packages/core/src/address.ts`). No WASM dependency: builds a unified
 * shielded `zu…` address (Orchard 43 + PQ 1602 + QK 32 receivers) or a 22-byte
 * transparent `tu…` address with a valid bech32m checksum.
 */

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;

function polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = (((chk & 0x01ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if (((b >>> i) & 1) === 1) chk = (chk ^ GEN[i]!) >>> 0;
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >>> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}

function convertBits(data: ArrayLike<number>, from: number, to: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const maxv = (1 << to) - 1;
  for (let i = 0; i < data.length; i++) {
    const v = data[i]!;
    acc = ((acc << from) | v) >>> 0;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad && bits > 0) out.push((acc << (to - bits)) & maxv);
  return out;
}

export function bech32mEncodeRaw(hrp: string, payload: Uint8Array): string {
  const data = convertBits(payload, 8, 5, true);
  const values = [...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0];
  const pm = (polymod(values) ^ BECH32M_CONST) >>> 0;
  let out = hrp + '1';
  for (const d of data) out += CHARSET[d]!;
  for (let i = 0; i < 6; i++) out += CHARSET[(pm >>> (5 * (5 - i))) & 31]!;
  return out;
}

const HRPS: Record<number, { zu: string; tu: string }> = {
  0x4c: { zu: 'zu', tu: 'tu' },
  0x54: { zu: 'zut', tu: 'tut' },
  0x44: { zu: 'zud', tu: 'tud' },
  0x52: { zu: 'zur', tu: 'tur' },
};

function fill(len: number, seed: number, offset: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = (seed * 31 + offset + i * 7) & 0xff;
  return out;
}

/** Deterministic valid unified shielded address (2,710 chars for `zu`). */
export function makeShieldedAddress(seed: number, networkId = 0x4c): string {
  const hrp = HRPS[networkId]!.zu;
  const orchard = fill(43, seed, 1);
  const pq = fill(1602, seed, 47);
  const qk = fill(32, seed, 1700);
  const total = 2 + (3 + orchard.length) + (3 + pq.length) + (3 + qk.length);
  const p = new Uint8Array(total);
  let pos = 0;
  p[pos++] = 1;
  p[pos++] = networkId;
  p[pos++] = 1;
  p[pos++] = orchard.length & 0xff;
  p[pos++] = (orchard.length >>> 8) & 0xff;
  p.set(orchard, pos);
  pos += orchard.length;
  p[pos++] = 2;
  p[pos++] = pq.length & 0xff;
  p[pos++] = (pq.length >>> 8) & 0xff;
  p.set(pq, pos);
  pos += pq.length;
  p[pos++] = 3;
  p[pos++] = qk.length & 0xff;
  p[pos++] = (qk.length >>> 8) & 0xff;
  p.set(qk, pos);
  return bech32mEncodeRaw(hrp, p);
}

/** Deterministic valid transparent address (45 chars for `tu`). */
export function makeTransparentAddress(seed: number, networkId = 0x4c): string {
  const hrp = HRPS[networkId]!.tu;
  const p = new Uint8Array(22);
  p[0] = 1;
  p[1] = networkId;
  for (let i = 0; i < 20; i++) p[2 + i] = (seed * 17 + i * 5) & 0xff;
  return bech32mEncodeRaw(hrp, p);
}
