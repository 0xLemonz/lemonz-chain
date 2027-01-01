/**
 * Phase 14D — **Private MASP v3 Token Factory** (`LECMA1`).
 *
 * Replaces the old public `LECTK1`/`LECAMM1` screens entirely: there are no `tut…`
 * accounts, no transparent balances and no public AMM forms on the Shielded-Only chain.
 *
 *  - **Assets**: private tokens held as MASP v3 `cm3` shielded notes (grouped locally).
 *  - **Create**: `LECMA1 CREATE_ASSET` (has_mint = 0) with an atomic **5 LEC** fee-burn
 *    (`LECW3F` → `prove_lecs3`) inside the same envelope; one-time creator Ed25519 key
 *    generated locally (seed stored ONLY inside the encrypted vault body); optional
 *    PNG/WebP icon (≤ 32 KiB) uploaded to the same-origin `/v1/tokens/icon` ONLY after
 *    an explicit privacy warning — by default a purely local Identicon is shown.
 *  - **Manage**: `LECMA1 RENOUNCE_MINT` / `TRANSFER_OWNER` signed by the one-time
 *    creator authority key, plus **`LECMA1 MINT` (op 2)** — a generic `MintNoteCircuit`
 *    proof (pinned 368 KB `pk_mint_v3` key, ~0.4 s in the browser worker) into the
 *    canonical 264-byte embedded mint bundle, verified on chain by gate-v3
 *    `verify_mint_note` (`vk_mint_v3`, live since Phase 14F). The minted `cm3` note is
 *    pre-saved encrypted in IndexedDB before the single `POST /v1/submit`.
 *
 * `LECMA1 CREATE_ASSET` here still creates with `has_mint = 0` (zero initial supply,
 * atomic 5 LEC fee burn); mint afterwards in Owner controls.
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Banner,
  Button,
  Field,
  SectionCard,
  TransportController,
  cx,
  formatLem,
  hexToBytesStrict,
  inputClass,
  toHexLower,
  validateIconBytes,
  type CloudStatusResponse,
  type CreatorKeyRecord,
  type Lang,
  type MaspAssetView,
  type OneTimeAddressRecord,
  type ShieldedLeafRow,
  type ShieldedNoteRecord,
} from '@lec/core';
import { CopyHash } from '@lec/ui';
import {
  FEE_BURN_LEM,
  LECMA1_OP_RENOUNCE_MINT,
  LECMA1_OP_TRANSFER_OWNER,
  ShieldedV3Error,
  assetIdFromTag,
  chainIdHashOfV3,
  computeAssetMetadataHashV3,
  decodeShieldedAddress,
  deriveAssetTagV3,
  encodeLecma1CreateBody,
  isCanonicalFrHexV3,
} from '@lec/core';
import {
  ShieldedV3WitnessError,
  assetTagOfNote,
  buildLecma1CreateFeeWitness,
  buildLecma1MintWitness,
  encodeSignedLecma1Create,
  encodeSignedLecma1Mint,
  encodeSignedLecma1OwnerOp,
} from './shielded-v3-witness';
import { ShieldedProverClient } from './prover-client';
import { ProverError, sha256HexOf, type ProverProgress } from './prover-protocol';
import { formatUnitsPlain, parseAssetUnits } from './screens';

export type TokenSubTab = 'assets' | 'create' | 'manage';

const LEC_ASSET_ID_HEX = '0'.repeat(64);

function randomBytes(n: number): Uint8Array {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (!c?.getRandomValues) throw new Error('crypto.getRandomValues is unavailable');
  const out = new Uint8Array(n);
  c.getRandomValues(out);
  return out;
}

function randomFrHexLocal(): string {
  const b = randomBytes(32);
  b[31] = b[31]! & 0x1f; // keep < 2^253 < q
  return toHexLower(b);
}

/** Deterministic local Identicon (zero network calls, zero external URLs). */
export function TokenIdenticon({ assetId, size = 40, label }: { assetId: string; size?: number; label?: string }) {
  const cells = useMemo(() => {
    const h = assetId.replace(/[^0-9a-f]/gi, '').toLowerCase();
    const out: boolean[] = [];
    for (let i = 0; i < 25; i++) {
      const ch = h.charCodeAt((i * 7) % Math.max(1, h.length)) || 0;
      out.push(((ch + i * 13) % 5) < 2);
    }
    return out;
  }, [assetId]);
  const hue = parseInt(assetId.slice(0, 2), 16) || 200;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 5 5"
      role="img"
      aria-label={label ?? 'identicon'}
      data-testid="token-identicon"
      className="shrink-0 rounded-field border border-borderSubtle"
      style={{ background: `hsl(${hue} 45% 12%)` }}
    >
      {cells.map((on, i) =>
        on ? (
          <rect
            key={i}
            x={i % 5}
            y={Math.floor(i / 5)}
            width={1}
            height={1}
            fill={`hsl(${(hue + 40) % 360} 70% 60%)`}
          />
        ) : null,
      )}
    </svg>
  );
}

export interface ProcessedIcon {
  bytes: Uint8Array;
  mime: 'image/png' | 'image/webp';
  width: number;
  height: number;
  sha256Hex: string;
}

/**
 * Validate a user-chosen icon file: PNG/WebP binary ONLY (magic byte), ≤ 32 KiB,
 * then re-encode through `<canvas>` to ≤128×128 PNG to strip EXIF metadata.
 */
export async function processIconFile(file: File): Promise<ProcessedIcon> {
  const declared = (file.type || '').toLowerCase();
  if (declared && declared !== 'image/png' && declared !== 'image/webp') {
    throw new Error('ICON_INVALID_MAGIC: only PNG or WebP icons are accepted (SVG/JPEG rejected)');
  }
  const raw = new Uint8Array(await file.arrayBuffer());
  const validated = validateIconBytes(raw, declared || undefined);
  if (validated.byte_len > 32768) throw new Error('PAYLOAD_TOO_LARGE: icon exceeds 32 KiB');
  let out: Uint8Array = raw;
  let mime: 'image/png' | 'image/webp' = validated.mime;
  try {
    if (typeof document !== 'undefined' && typeof createImageBitmap === 'function') {
      const bmp = await createImageBitmap(new Blob([raw as unknown as BlobPart], { type: validated.mime }));
      const scale = Math.min(1, 128 / Math.max(bmp.width, bmp.height));
      const w = Math.max(1, Math.round(bmp.width * scale));
      const h = Math.max(1, Math.round(bmp.height * scale));
      const canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.clearRect(0, 0, w, h);
        ctx.drawImage(bmp, 0, 0, w, h);
        const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob((b) => resolve(b), 'image/png'));
        if (blob) {
          const re = new Uint8Array(await blob.arrayBuffer());
          const v2 = validateIconBytes(re, 'image/png');
          if (v2.byte_len <= 32768) {
            out = re;
            mime = 'image/png';
          }
        }
      }
    }
  } catch {
    /* keep the validated original */
  }
  return {
    bytes: out,
    mime,
    width: validated.width,
    height: validated.height,
    sha256Hex: await sha256HexOf(out),
  };
}

export interface TokensScreenProps {
  lang: Lang;
  transport: TransportController;
  liveNode: CloudStatusResponse | null;
  notes: ShieldedNoteRecord[];
  shieldedIdentity: { nkHex: string; ownerPkHex: string } | null;
  otAddresses: OneTimeAddressRecord[];
  creatorKeys: CreatorKeyRecord[];
  /** Live `GET /v1/masp/assets` registry (`undefined` when offline/unfetched). */
  maspAssets?: readonly MaspAssetView[];
  /** Apply the next note list, or a functional updater resolved atomically against the latest vault notes. */
  onApplyNotes: (
    next: ShieldedNoteRecord[] | ((prev: ShieldedNoteRecord[]) => ShieldedNoteRecord[]),
  ) => Promise<boolean>;
  onSaveCreatorKey: (key: CreatorKeyRecord) => Promise<boolean>;
  onFetchLeaves: () => Promise<{ leaves: ShieldedLeafRow[]; noteRoot: string | null }>;
  onStatusRefresh?: () => void;
  blocked: boolean;
  initialSubTab?: TokenSubTab;
  /** v2 shielded address network id (defaults to LEC 0x54). */
  networkId?: number;
}

interface AssetRow {
  assetIdHex: string;
  symbol: string;
  decimals: number;
  spendable: bigint;
  pending: bigint;
  noteCount: number;
  /** Creator key exists in the encrypted vault but no live cm3 note row for this asset yet. */
  createdOnly?: boolean;
  /** This wallet holds the one-time creator key for the asset. */
  hasCreatorKey?: boolean;
  /** Honest registry state from `GET /v1/masp/assets` when available. */
  status?: 'live' | 'pending' | 'created';
}

export function TokensScreen(props: TokensScreenProps) {
  const { lang, initialSubTab } = props;
  const fa = lang === 'fa';
  const [subTab, setSubTab] = useState<TokenSubTab>(initialSubTab ?? 'assets');
  useEffect(() => {
    if (initialSubTab) setSubTab(initialSubTab);
  }, [initialSubTab]);

  const tabs: Array<{ key: TokenSubTab; label: string }> = [
    { key: 'assets', label: fa ? 'دارایی‌های خصوصی' : 'Private assets' },
    { key: 'create', label: fa ? 'ساخت توکن خصوصی' : 'Create private token' },
    { key: 'manage', label: fa ? 'مدیریت مالکیت' : 'Owner controls' },
  ];

  return (
    <div className="space-y-4" data-testid="tokens-screen">
      <div className="flex flex-wrap gap-1.5" role="tablist" aria-label={fa ? 'بخش‌های توکن' : 'Token sections'}>
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            role="tab"
            aria-selected={subTab === t.key}
            data-testid={`token-tab-${t.key}`}
            onClick={() => setSubTab(t.key)}
            className={cx(
              'min-h-[40px] rounded-field border px-3 text-xs font-semibold transition-colors',
              subTab === t.key
                ? 'border-accent bg-accent/10 text-accent'
                : 'border-borderSubtle text-fg3 hover:text-fg',
            )}
          >
            {t.label}
          </button>
        ))}
      </div>
      {subTab === 'assets' ? <PrivateAssetsCard {...props} /> : null}
      {subTab === 'create' ? <CreatePrivateTokenCard {...props} /> : null}
      {subTab === 'manage' ? <ManageTokensCard {...props} /> : null}
    </div>
  );
}

function aggregateAssets(
  notes: readonly ShieldedNoteRecord[],
  creatorKeys: readonly CreatorKeyRecord[] = [],
  maspAssets?: readonly MaspAssetView[],
): AssetRow[] {
  const map = new Map<string, AssetRow>();
  for (const n of notes) {
    if (n.status === 'spent') continue;
    if (!n.asset_id_hex || n.asset_id_hex === LEC_ASSET_ID_HEX) continue;
    const assetHex = n.asset_id_hex.toLowerCase();
    const cur = map.get(assetHex) ?? {
      assetIdHex: assetHex,
      symbol: n.asset_symbol ?? 'TOKEN',
      decimals: n.asset_decimals ?? 0,
      spendable: 0n,
      pending: 0n,
      noteCount: 0,
    };
    const v = BigInt(n.value_lem);
    if (n.status === 'confirmed') {
      cur.spendable += v;
      cur.noteCount += 1;
    } else {
      cur.pending += v;
    }
    map.set(assetHex, cur);
  }
  // A token created with `LECMA1 CREATE_ASSET` (has_mint = 0) has a creator key in the
  // encrypted vault before any cm3 note exists: show it honestly (0 balance, no notes
  // yet) instead of hiding it behind "No private token yet". `CreatorKeyRecord` carries
  // only asset_id_hex, seed_hex, creator_ot_pk_hex + optional symbol/decimals/max_supply/
  // created_at — never invent fields it does not have.
  for (const key of creatorKeys) {
    if (!key.asset_id_hex || key.asset_id_hex === LEC_ASSET_ID_HEX) continue;
    const assetHex = key.asset_id_hex.toLowerCase();
    const existing = map.get(assetHex);
    if (existing) {
      existing.hasCreatorKey = true;
      if ((existing.symbol === 'TOKEN' || !existing.symbol) && key.symbol && key.symbol.trim().length > 0) {
        existing.symbol = key.symbol;
      }
      continue;
    }
    const symbol =
      key.symbol && key.symbol.trim().length > 0 ? key.symbol : `${key.asset_id_hex.slice(0, 10)}…`;
    map.set(assetHex, {
      assetIdHex: assetHex,
      symbol,
      decimals: typeof key.decimals === 'number' ? key.decimals : 0,
      spendable: 0n,
      pending: 0n,
      noteCount: 0,
      createdOnly: true,
      hasCreatorKey: true,
    });
  }
  // When the live `/v1/masp/assets` registry is available, distinguish an unmined token
  // (in `creatorKeys` but not in the registry yet → Pending · awaiting next mined block)
  // from a mined 0-supply token (in the registry with no minted notes yet → Created).
  const registry = maspAssets ? new Map(maspAssets.map((a) => [a.asset_id.toLowerCase(), a])) : null;
  for (const row of map.values()) {
    const reg = registry?.get(row.assetIdHex);
    if (reg) {
      if ((row.symbol === 'TOKEN' || !row.symbol) && reg.symbol) row.symbol = reg.symbol;
      if (row.noteCount === 0 && row.pending === 0n && typeof reg.decimals === 'number') row.decimals = reg.decimals;
    }
    if (!registry) continue;
    const hasNotes = row.noteCount > 0 || row.pending > 0n;
    if (reg) {
      row.status = hasNotes || BigInt(reg.total_supply || '0') > 0n ? 'live' : 'created';
    } else if (row.hasCreatorKey && row.noteCount === 0) {
      row.status = 'pending';
    } else {
      row.status = hasNotes ? 'live' : 'created';
    }
  }
  return [...map.values()];
}

/**
 * True ONLY for a local, not-yet-confirmed note that belongs to the private token
 * `assetHex`: never native LEC (`0x00…00`), never `confirmed`, never `spent`.
 * Used by the safe “Clear pending” button in `PrivateAssetsCard` so a stuck local
 * `pending` note can be dismissed without touching balances, `spent` history, creator
 * keys, LEC notes or anything else in the encrypted vault.
 */
export function isClearablePendingTokenNote(n: ShieldedNoteRecord, assetHex: string): boolean {
  const target = assetHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(target) || target === LEC_ASSET_ID_HEX) return false;
  if ((n.asset_id_hex ?? '').toLowerCase() !== target) return false;
  return n.status !== 'confirmed' && n.status !== 'spent';
}

function PrivateAssetsCard({ lang, notes, creatorKeys, maspAssets, onApplyNotes }: TokensScreenProps) {
  const fa = lang === 'fa';
  const rows = useMemo(() => aggregateAssets(notes, creatorKeys, maspAssets), [notes, creatorKeys, maspAssets]);
  const [confirmAsset, setConfirmAsset] = useState<string | null>(null);
  const [clearingAsset, setClearingAsset] = useState<string | null>(null);
  const [clearNotice, setClearNotice] = useState<{ ok: boolean; text: string } | null>(null);

  /**
   * Remove ONLY the local non-confirmed token notes of one asset via a functional
   * updater (resolved atomically against the latest vault list). `confirmed`, `spent`,
   * native LEC notes and `creatorKeys` are never touched. If the encrypted save fails,
   * the in-memory rollback restores the previous list and nothing is reported as cleared.
   */
  const clearPendingFor = async (row: AssetRow) => {
    if (clearingAsset) return;
    const assetHex = row.assetIdHex.toLowerCase();
    const removed = notes.filter((n) => isClearablePendingTokenNote(n, assetHex)).length;
    let before: ShieldedNoteRecord[] | null = null;
    setClearingAsset(assetHex);
    setClearNotice(null);
    try {
      const persisted = await onApplyNotes((prev) => {
        before = prev;
        return prev.filter((n) => !isClearablePendingTokenNote(n, assetHex));
      });
      if (!persisted) {
        if (before) {
          try {
            await onApplyNotes(before);
          } catch {
            /* best effort rollback */
          }
        }
        setClearNotice({
          ok: false,
          text: fa
            ? 'ذخیره در Vault رمزگذاری‌شده انجام نشد؛ چیزی حذف نشد.'
            : 'Could not save to the encrypted vault; nothing was removed.',
        });
        return;
      }
      setConfirmAsset(null);
      setClearNotice({
        ok: true,
        text: fa
          ? `یادداشت pending محلی ${row.symbol} حذف شد${removed > 0 ? ` (${removed})` : ''}.`
          : `Local pending note of ${row.symbol} removed${removed > 0 ? ` (${removed})` : ''}.`,
      });
    } catch {
      setClearNotice({
        ok: false,
        text: fa
          ? 'حذف یادداشت pending انجام نشد؛ دوباره تلاش کن.'
          : 'Could not clear the pending note; try again.',
      });
    } finally {
      setClearingAsset(null);
    }
  };

  return (
    <SectionCard
      title={fa ? 'دارایی‌های خصوصی MASP v3' : 'Private MASP v3 assets'}
      subtitle={
        fa
          ? 'توکن‌ها فقط به‌صورت یادداشت‌های محرمانهٔ cm3 در Vault رمزگذاری‌شدهٔ تو هستند — هیچ موجودی شفاف یا آدرسی روی زنجیره نیست.'
          : 'Tokens live only as private cm3 shielded notes inside your encrypted vault — no transparent balance or address exists on chain.'
      }
      testId="token-assets-card"
    >
      {rows.length === 0 ? (
        <p className="text-[11px] leading-5 text-fg3" data-testid="token-assets-empty">
          {fa
            ? 'هنوز توکن خصوصی نداری. در بخش «ساخت توکن خصوصی» با کارخانهٔ LECMA1 یکی بساز (کارمزد ۵ LEC به‌صورت سوزاندن اتمی از یادداشت محرمانه).'
            : 'No private token yet. Create one in “Create private token” with the LECMA1 factory (atomic 5 LEC fee burn from a shielded note).'}
        </p>
      ) : (
        <ul className="space-y-1.5" data-testid="token-assets-list">
          {rows.map((r) => (
            <li
              key={r.assetIdHex}
              data-testid="token-asset-row"
              data-asset-id={r.assetIdHex}
              className="flex flex-wrap items-center justify-between gap-2 rounded-field border border-borderSubtle bg-canvas px-2.5 py-2"
            >
              <div className="flex min-w-0 items-center gap-2">
                <TokenIdenticon assetId={r.assetIdHex} size={34} label={r.symbol} />
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-fg">{r.symbol}</div>
                  <div className="break-all font-mono text-[10px] text-fg3" dir="ltr">
                    {r.assetIdHex}
                  </div>
                </div>
              </div>
              <div className="text-right">
                <div className="font-mono text-xs tabular-nums text-fg" dir="ltr" data-testid="token-asset-spendable">
                  {formatUnitsPlain(r.spendable, r.decimals)}
                </div>
                {r.status === 'pending' ? (
                  <div className="text-[10px] text-warning" data-testid="token-asset-pending">
                    {fa ? 'در انتظار · منتظر بلاک استخراج بعدی' : 'Pending · awaiting next mined block'}
                  </div>
                ) : r.createdOnly || r.status === 'created' ? (
                  <div className="text-[10px] text-fg3" data-testid="token-asset-created-only">
                    {fa ? 'ساخته‌شده · هنوز یادداشت ضرب‌شده‌ای ندارد' : 'Created · no minted notes yet'}
                  </div>
                ) : (
                  <>
                    {r.status === 'live' ? (
                      <div className="text-[10px] font-semibold text-success" data-testid="token-asset-live">
                        {fa ? 'زنده' : 'Live'}
                      </div>
                    ) : null}
                    <div className="text-[10px] text-fg3">
                      {fa ? `${r.noteCount} یادداشت خصوصی` : `${r.noteCount} private note${r.noteCount === 1 ? '' : 's'}`}
                      {r.pending > 0n ? (fa ? ' · در انتظار' : ' · pending') : ''}
                    </div>
                  </>
                )}
                {r.pending > 0n ? (
                  <div className="mt-1 flex justify-end">
                    <button
                      type="button"
                      data-testid="token-asset-clear-pending"
                      data-asset-id={r.assetIdHex}
                      disabled={clearingAsset !== null}
                      aria-label={fa ? `پاک کردن یادداشت pending ${r.symbol}` : `Clear pending note of ${r.symbol}`}
                      onClick={() => {
                        setConfirmAsset(confirmAsset === r.assetIdHex ? null : r.assetIdHex);
                        setClearNotice(null);
                      }}
                      className="min-h-[28px] rounded-field border border-borderSubtle px-2 text-[10px] font-semibold text-fg2 transition-colors hover:border-warning/50 hover:text-warning disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {fa ? 'پاک کردن pending' : 'Clear pending'}
                    </button>
                  </div>
                ) : null}
              </div>
              {confirmAsset === r.assetIdHex ? (
                <div
                  className="w-full rounded-field border border-warning/40 bg-warning/5 p-2"
                  data-testid="token-asset-clear-pending-confirm"
                  role="alertdialog"
                  aria-label={fa ? 'تأیید پاک کردن pending' : 'Confirm clear pending'}
                >
                  <p className="text-[10px] leading-4 text-fg2" data-testid="token-asset-clear-pending-warning">
                    {fa
                      ? 'این فقط یادداشت pending محلی این دارایی را حذف می‌کند؛ اگر هنوز روی شبکه است با Sync برمی‌گردد.'
                      : 'This only removes this asset’s local pending note; if it is still on the network it comes back with Sync.'}
                  </p>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      data-testid="token-asset-clear-pending-confirm-yes"
                      disabled={clearingAsset !== null}
                      onClick={() => void clearPendingFor(r)}
                      className="min-h-[32px] rounded-field border border-warning/50 bg-warning/10 px-2.5 text-[10px] font-semibold text-warning transition-colors hover:bg-warning/20 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {clearingAsset === r.assetIdHex
                        ? fa
                          ? 'در حال حذف…'
                          : 'Clearing…'
                        : fa
                          ? 'بله، حذف کن'
                          : 'Yes, clear'}
                    </button>
                    <button
                      type="button"
                      data-testid="token-asset-clear-pending-confirm-no"
                      disabled={clearingAsset !== null}
                      onClick={() => setConfirmAsset(null)}
                      className="min-h-[32px] rounded-field border border-borderSubtle px-2.5 text-[10px] font-semibold text-fg2 transition-colors hover:text-fg disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {fa ? 'انصراف' : 'Cancel'}
                    </button>
                  </div>
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {clearNotice ? (
        <p
          className={cx('mt-2 text-[11px]', clearNotice.ok ? 'text-success' : 'text-danger')}
          data-testid="token-asset-clear-pending-msg"
          role="status"
        >
          {clearNotice.text}
        </p>
      ) : null}
      {creatorKeys.length > 0 ? (
        <div className="mt-3 rounded-field border border-borderSubtle bg-canvas p-2.5 text-[11px]" data-testid="token-creator-keys-summary">
          <div className="font-semibold text-fg">
            {fa ? `کلیدهای سازندهٔ تو (${creatorKeys.length})` : `Your creator keys (${creatorKeys.length})`}
          </div>
          <p className="mt-0.5 text-[10px] leading-4 text-fg3">
            {fa
              ? 'کلید یک‌بارمصرف Ed25519 هر توکن فقط رمزگذاری‌شده در Vault نگه داشته می‌شود؛ در بخش «مدیریت مالکیت» می‌توانی حق ضرب را لغو یا مالکیت را منتقل کنی.'
              : 'Each token’s one-time Ed25519 authority key lives only inside the encrypted vault; use “Owner controls” to renounce mint or transfer ownership.'}
          </p>
        </div>
      ) : null}
      <Banner tone="info" className="mt-3">
        <span data-testid="token-privacy-note">
          {fa
            ? 'حریم خصوصی: مقدار و مالک یادداشت‌های تو پنهان است، ولی کل عرضه و سقف هر توکن (turnstile) و رویداد ساخت دارایی روی زنجیره عمومی است — این محدودیت عمدی ضد تورم است.'
            : 'Privacy boundary: your note amounts and owners stay hidden, but each token’s total/max supply (turnstile) and the asset-creation event are public on chain — an intentional anti-inflation invariant.'}
        </span>
      </Banner>
    </SectionCard>
  );
}

type CreatePhase = 'idle' | 'downloading_pk' | 'preparing_witness' | 'proving_groth16' | 'submitting_lecs3' | 'submitting_lecm3' | 'done' | 'error';

function CreatePrivateTokenCard({
  lang,
  transport,
  liveNode,
  notes,
  shieldedIdentity,
  otAddresses,
  onApplyNotes,
  onSaveCreatorKey,
  onFetchLeaves,
  onStatusRefresh,
  blocked,
}: TokensScreenProps) {
  const fa = lang === 'fa';
  const [name, setName] = useState('');
  const [symbol, setSymbol] = useState('');
  const [description, setDescription] = useState('');
  const [decimals, setDecimals] = useState('0');
  const [maxSupplyText, setMaxSupplyText] = useState('1000000');
  const [icon, setIcon] = useState<ProcessedIcon | null>(null);
  const [iconWarningAck, setIconWarningAck] = useState(false);
  const [iconBusy, setIconBusy] = useState(false);
  const [iconMessage, setIconMessage] = useState<string | null>(null);
  const [phase, setPhase] = useState<CreatePhase>('idle');
  const [elapsedMs, setElapsedMs] = useState(0);
  const [message, setMessage] = useState<string | null>(null);
  const [result, setResult] = useState<{ assetIdHex: string; txid: string | null; symbol: string } | null>(null);
  const proverRef = useRef<ShieldedProverClient | null>(null);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const startRef = useRef(0);

  useEffect(
    () => () => {
      if (timerRef.current) clearInterval(timerRef.current);
      proverRef.current?.dispose();
    },
    [],
  );

  const decimalsNum = /^[0-9]$/.test(decimals.trim()) ? Number(decimals.trim()) : NaN;
  const maxSupplyUnits = Number.isInteger(decimalsNum) ? parseAssetUnits(maxSupplyText, decimalsNum) : null;
  const feeNotes = useMemo(
    () =>
      notes
        .filter((n) => n.status === 'confirmed' && assetTagOfNote(n) === 0n && BigInt(n.value_lem) >= FEE_BURN_LEM)
        .sort((a, b) => (BigInt(b.value_lem) > BigInt(a.value_lem) ? 1 : -1)),
    [notes],
  );
  const feeNote = feeNotes[0] ?? null;

  const nameOk = name.trim().length >= 1 && name.trim().length <= 32;
  const symbolOk = /^[A-Z0-9]{2,10}$/.test(symbol.trim());
  const descOk = description.length <= 160;
  const supplyOk = maxSupplyUnits !== null && maxSupplyUnits > 0n && maxSupplyUnits <= 9_000_000_000_000_000n;
  const formOk =
    !blocked &&
    !!shieldedIdentity &&
    !!feeNote &&
    nameOk &&
    symbolOk &&
    descOk &&
    supplyOk &&
    Number.isInteger(decimalsNum);
  const busy = phase !== 'idle' && phase !== 'done' && phase !== 'error';

  const beginTimer = () => {
    startRef.current = Date.now();
    setElapsedMs(0);
    if (timerRef.current) clearInterval(timerRef.current);
    timerRef.current = setInterval(() => setElapsedMs(Date.now() - startRef.current), 100);
  };
  const endTimer = () => {
    if (timerRef.current) {
      clearInterval(timerRef.current);
      timerRef.current = null;
    }
  };

  const onPickIcon = async (file: File | null) => {
    setIconMessage(null);
    if (!file) {
      setIcon(null);
      return;
    }
    try {
      setIconBusy(true);
      const processed = await processIconFile(file);
      setIcon(processed);
      setIconMessage(
        fa
          ? `آیکون محلی آماده شد (${processed.width}×${processed.height}، ${processed.mime}). فقط با تأیید هشدار زیر به /v1/tokens/icon فرستاده می‌شود.`
          : `Local icon ready (${processed.width}×${processed.height}, ${processed.mime}). It is only sent to /v1/tokens/icon after you accept the warning below.`,
      );
    } catch (e) {
      setIcon(null);
      setIconMessage(e instanceof Error ? e.message : String(e));
    } finally {
      setIconBusy(false);
    }
  };

  const onCreate = async () => {
    if (!formOk || !shieldedIdentity || !feeNote || maxSupplyUnits === null) return;
    if (busy) return;
    // G-13 — fail closed on a zero/invalid shielded owner_pk BEFORE any icon upload, vault
    // write or proof work: the fee change output would be unspendable and the 5 LEC burn lost.
    const ownerPkHex = String(shieldedIdentity.ownerPkHex ?? '').trim().toLowerCase();
    if (ownerPkHex === '0'.repeat(64)) {
      setPhase('error');
      setMessage(
        'E-1103 — shielded owner_pk is all-zero (000…000); refusing to build the CREATE_ASSET proof before any fee is burned (zero-key change output would be unspendable).',
      );
      return;
    }
    let witness: Uint8Array | null = null;
    setMessage(null);
    setResult(null);
    setPhase('preparing_witness');
    beginTimer();
    try {
      // Resolve chain context (chain_id + genesis_hash) — required for the LECMA1 envelope.
      const client = new IndexerClientLite(transport);
      const status = liveNode && liveNode.genesis_hash && liveNode.chain_id ? liveNode : await client.status();
      const genesisHashHex = (status.genesis_hash ?? '').toLowerCase();
      const chainId = status.chain_id ?? '';
      if (!/^[0-9a-f]{64}$/.test(genesisHashHex) || chainId.length === 0) {
        throw new ShieldedV3WitnessError('E-1102', 'chain genesis_hash / chain_id unavailable from /v1/status');
      }

      // 1) One-time creator Ed25519 authority key + creation salt (CSPRNG, local only).
      const seed = randomBytes(32);
      const seedHex = toHexLower(seed);
      const { derivePublicEd25519KeypairFromSeed } = await import('@lec/core');
      const kp = await derivePublicEd25519KeypairFromSeed(seed);
      const creatorOtPkHex = toHexLower(kp.publicKey);
      const creationSaltHex = randomFrHexLocal();
      const nonceBuf = randomBytes(8);
      let nonce = 0n;
      for (let i = 7; i >= 0; i--) nonce = (nonce << 8n) | BigInt(nonceBuf[i]!);
      nonce &= (1n << 62n) - 1n;
      if (nonce === 0n) nonce = 1n;

      // 2) Optional icon: metadata goes into the create digest now, but the upload itself
      //    happens AFTER the proof succeeds (G-13) so a failed proof never leaves an orphan
      //    icon on /v1/tokens/icon. The explicit privacy ack is still enforced before any work.
      let iconMime = 0;
      let iconSha256Hex: string | null = null;
      if (icon) {
        if (!iconWarningAck) {
          throw new ShieldedV3WitnessError(
            'E-1103',
            'accept the icon-upload privacy warning first, or remove the icon to use the local Identicon only',
          );
        }
        iconMime = icon.mime === 'image/png' ? 1 : 2;
        iconSha256Hex = icon.sha256Hex;
      }

      // 3) Leaves + LECW3F fee-burn witness (atomic 5 LEC).
      setPhase('preparing_witness');
      const { leaves, noteRoot } = await onFetchLeaves();
      if (!noteRoot) throw new ShieldedV3WitnessError('E-1109', 'server did not return note_root');
      const built = buildLecma1CreateFeeWitness({
        chainId,
        genesisHashHex,
        creatorSeedHex: seedHex,
        creatorOtPkHex,
        creationSaltHex,
        nonce: nonce.toString(),
        name: name.trim(),
        symbol: symbol.trim(),
        description,
        decimals: decimalsNum,
        maxSupply: maxSupplyUnits,
        iconMime,
        iconSha256Hex,
        feeNote,
        nkHex: shieldedIdentity.nkHex,
        staticOwnerPkHex: shieldedIdentity.ownerPkHex,
        otAddresses,
        leavesHex: leaves.map((l) => l.cm_hex.toLowerCase()),
        expectedRootHex: noteRoot,
      });
      witness = built.feeWitness;

      // 4) Pre-save the change note (encrypted) BEFORE proving. Phase 16F (BUG-B) — use a
      //    functional updater so the change note merges atomically into the LATEST note
      //    list (never overwrites notes appended by a concurrent sync/flow).
      const extra = built.feeChangeNote ? [built.feeChangeNote] : [];
      const persisted = await onApplyNotes((prev) => [...prev, ...extra]);
      if (!persisted) {
        throw new ShieldedV3WitnessError('E-0702', 'set a vault password first so the change note is saved encrypted before proving');
      }

      // 5) Prove the 5 LEC FEE_BURN (LECW3F → 420 B LECS3) inside the browser worker.
      if (!proverRef.current) proverRef.current = new ShieldedProverClient();
      let bundle: Uint8Array;
      try {
        bundle = await proverRef.current.prove(witness, (p: ProverProgress) => {
          if (p.stage === 'downloading_pk' || p.stage === 'preparing_witness' || p.stage === 'proving_groth16') setPhase(p.stage);
          setElapsedMs(p.elapsedMs);
        }, 'lecs3');
      } finally {
        try {
          witness.fill(0);
        } catch {
          /* detached */
        }
        witness = null;
      }

      // 5b) G-13 — upload the optional icon only after the proof succeeded (no orphan on
      //     proof failure) and verify the content-addressed SHA-256 returned by the server.
      if (icon) {
        setIconBusy(true);
        try {
          const res = await transport.fetch('/v1/tokens/icon', {
            method: 'POST',
            headers: { Accept: 'application/json', 'Content-Type': icon.mime },
            body: icon.bytes as unknown as BodyInit,
          });
          if (!res.ok) throw new ShieldedV3WitnessError('E-0404', `icon upload failed (HTTP ${res.status})`);
          const body = (await res.json().catch(() => null)) as { icon?: { sha256?: unknown } } | null;
          const returnedSha = typeof body?.icon?.sha256 === 'string' ? body.icon.sha256.toLowerCase() : '';
          if (!/^[0-9a-f]{64}$/.test(returnedSha) || returnedSha !== icon.sha256Hex.toLowerCase()) {
            throw new ShieldedV3WitnessError(
              'E-1109',
              `icon upload SHA-256 mismatch: server ${returnedSha ? `${returnedSha.slice(0, 16)}…` : '(missing)'} != local ${icon.sha256Hex.slice(0, 16)}…`,
            );
          }
        } finally {
          setIconBusy(false);
        }
      }

      // 6) Sign + submit the LECMA1 CREATE_ASSET envelope (contains the fee bundle).
      setPhase('submitting_lecs3');
      const tx = await encodeSignedLecma1Create({
        chainId,
        genesisHashHex,
        creatorSeedHex: seedHex,
        creatorOtPkHex,
        creationSaltHex,
        nonce: nonce.toString(),
        name: name.trim(),
        symbol: symbol.trim(),
        description,
        decimals: decimalsNum,
        maxSupply: maxSupplyUnits,
        iconMime,
        iconSha256Hex,
        feeBundle: bundle,
        sign: async (digest) => {
          const sig = await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, digest as unknown as BufferSource);
          return new Uint8Array(sig);
        },
      });
      const response = await client.submitLecma1(tx);
      // 7) Mark the fee note spent + keep the one-time creator key in the encrypted vault.
      //    Phase 16F (BUG-B) — resolve against the LATEST note list (which includes the
      //    freshly appended fee-change note) instead of the stale render-time `notes` prop.
      await onApplyNotes((prev) =>
        prev.map((n) => (n.cm_hex === feeNote.cm_hex ? { ...n, status: 'spent' as const } : n)),
      );
      await onSaveCreatorKey({
        asset_id_hex: built.assetIdHex,
        seed_hex: seedHex,
        creator_ot_pk_hex: creatorOtPkHex,
        symbol: symbol.trim(),
        decimals: decimalsNum,
        max_supply: maxSupplyUnits.toString(),
        created_at: Math.floor(Date.now() / 1000),
      });
      setPhase('done');
      setResult({ assetIdHex: built.assetIdHex, txid: response.txid ?? null, symbol: symbol.trim() });
      seed.fill(0);
      onStatusRefresh?.();
    } catch (e) {
      if (witness) {
        try {
          witness.fill(0);
        } catch {
          /* detached */
        }
      }
      setPhase('error');
      const code = e instanceof ProverError ? e.code : e instanceof ShieldedV3WitnessError ? e.code : 'E-1103';
      setMessage(`${code} — ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      endTimer();
    }
  };

  return (
    <SectionCard
      title={fa ? 'ساخت توکن خصوصی — کارخانهٔ MASP v3 (LECMA1)' : 'Create private token — MASP v3 factory (LECMA1)'}
      subtitle={
        fa
          ? 'ساخت اتمی دارایی: کارمزد ۵ LEC به‌صورت FEE_BURN از یک یادداشت محرمانه سوزانده می‌شود؛ کلید سازندهٔ یک‌بارمصرف Ed25519 محلی ساخته و فقط رمزگذاری‌شده در Vault نگه داشته می‌شود.'
          : 'Atomic asset creation: a 5 LEC FEE_BURN is proved from one shielded note; a one-time Ed25519 creator key is generated locally and kept only inside the encrypted vault.'
      }
      testId="token-create-card"
    >
      <Banner tone="warn">
        <span data-testid="token-create-honesty">
          {fa
            ? 'ساخت توکن با عرضهٔ اولیهٔ صفر (has_mint=0) انجام می‌شود و کارمزد ۵ LEC به‌صورت سوزاندن اتمی پرداخت می‌شود. ضرب توکن (MINT / op 2) اکنون زنده و تأییدشده روی زنجیره است — بعد از ساخت، در «مدیریت مالکیت» → Mint یادداشت‌های خصوصی cm3 را با اثبات واقعی MintNoteCircuit ضرب کن.'
            : 'Tokens are created with zero initial supply (has_mint=0) and the 5 LEC fee is burned atomically. Minting (MINT / op 2) is now live and verified on chain — after creating, open “Owner controls” → Mint to issue private cm3 notes with a real MintNoteCircuit proof.'}
        </span>
      </Banner>

      <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
        <Field label={fa ? 'نام توکن' : 'Token name'} hint={fa ? '۱ تا ۳۲ کاراکتر' : '1–32 chars'}>
          <input
            className={inputClass}
            value={name}
            onChange={(e) => setName(e.target.value)}
            data-testid="token-create-name"
            placeholder={fa ? 'مثلاً Lemon Private' : 'e.g. Lemon Private'}
          />
        </Field>
        <Field label={fa ? 'نماد' : 'Symbol'} hint={fa ? '۲ تا ۱۰ حرف بزرگ/رقم' : '2–10 uppercase letters/digits'}>
          <input
            className={cx(inputClass, 'font-mono')}
            dir="ltr"
            value={symbol}
            onChange={(e) => setSymbol(e.target.value.toUpperCase())}
            data-testid="token-create-symbol"
            placeholder="LEMON"
          />
        </Field>
        <Field label={fa ? 'اعشار' : 'Decimals'} hint="0–9">
          <input
            className={cx(inputClass, 'font-mono')}
            dir="ltr"
            inputMode="numeric"
            value={decimals}
            onChange={(e) => setDecimals(e.target.value.replace(/[^0-9]/g, '').slice(0, 1))}
            data-testid="token-create-decimals"
          />
        </Field>
        <Field label={fa ? 'سقف عرضه (واحد کامل توکن)' : 'Max supply (whole tokens)'} hint={fa ? 'حداکثر ۹٬۰۰۰٬۰۰۰٬۰۰۰٬۰۰۰٬۰۰۰' : 'up to 9,000,000,000,000,000'}>
          <input
            className={cx(inputClass, 'font-mono')}
            dir="ltr"
            inputMode="numeric"
            value={maxSupplyText}
            onChange={(e) => setMaxSupplyText(e.target.value)}
            data-testid="token-create-max-supply"
          />
        </Field>
      </div>
      <div className="mt-2">
        <Field label={fa ? 'توضیحات (اختیاری)' : 'Description (optional)'} hint={fa ? 'حداکثر ۱۶۰ کاراکتر' : 'max 160 chars'}>
          <input
            className={inputClass}
            value={description}
            onChange={(e) => setDescription(e.target.value.slice(0, 160))}
            data-testid="token-create-description"
          />
        </Field>
      </div>

      <div className="mt-3 rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid="token-icon-section">
        <div className="flex items-center gap-2">
          <TokenIdenticon assetId={symbol || '00'} size={36} label={fa ? 'آیکون محلی' : 'local identicon'} />
          <div className="text-[11px] leading-4 text-fg3">
            {fa
              ? 'به‌صورت پیش‌فرض فقط همین Identicon محلی استفاده می‌شود — هیچ چیزی آپلود نمی‌شود.'
              : 'By default only this local Identicon is used — nothing is uploaded.'}
          </div>
        </div>
        <div className="mt-2">
          <Field label={fa ? 'آیکون PNG/WebP (اختیاری، ≤ ۳۲ KiB)' : 'Optional PNG/WebP icon (≤ 32 KiB)'} hint=".png / .webp">
            <input
              type="file"
              accept="image/png,image/webp"
              className="block w-full text-[11px] text-fg2 file:me-2 file:rounded-field file:border file:border-borderSubtle file:bg-surface2 file:px-2 file:py-1 file:text-[11px] file:text-fg"
              onChange={(e) => void onPickIcon(e.target.files?.[0] ?? null)}
              data-testid="token-icon-input"
            />
          </Field>
        </div>
        {icon ? (
          <div className="mt-2 space-y-1.5 rounded-field border border-warning/40 bg-warning/5 p-2 text-[11px]" data-testid="token-icon-warning">
            <p className="leading-5 text-fg2">
              {fa
                ? 'هشدار حریم: آپلود آیکون به /v1/tokens/icon یعنی لبه زمان آپلود و بایت‌های تصویر را می‌بیند و می‌تواند آن را با تراکنش ساخت دارایی هم‌زمان کند. تصویر فقط content-addressed ذخیره می‌شود (بدون لاگ IP/UA)، ولی اگر حریم کامل می‌خواهی آیکون را حذف کن و Identicon محلی را نگه دار.'
                : 'Privacy warning: uploading the icon to /v1/tokens/icon lets the edge see the upload time and image bytes and correlate it with your asset-creation tx. The icon is stored content-addressed only (no IP/UA logs), but for maximum privacy remove the icon and keep the local Identicon.'}
            </p>
            <label className="flex items-start gap-2 text-[11px] text-fg2">
              <input
                type="checkbox"
                checked={iconWarningAck}
                onChange={(e) => setIconWarningAck(e.target.checked)}
                data-testid="token-icon-ack"
              />
              <span>
                {fa
                  ? 'می‌دانم و می‌خواهم آیکون را در زمان ساخت به /v1/tokens/icon آپلود کنم.'
                  : 'I understand and want the icon uploaded to /v1/tokens/icon when creating.'}
              </span>
            </label>
          </div>
        ) : null}
        {iconMessage ? (
          <p className="mt-1 break-words text-[10px] leading-4 text-fg3" data-testid="token-icon-message">
            {iconMessage}
          </p>
        ) : null}
        {iconBusy ? <p className="mt-1 text-[10px] text-fg3">{fa ? 'در حال آماده‌سازی آیکون…' : 'Preparing icon…'}</p> : null}
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-fg3" data-testid="token-create-fee-line">
        <span>
          {fa ? 'کارمزد ساخت (سوزاندن اتمی):' : 'Atomic create fee burn:'}{' '}
          <bdi dir="ltr" className="font-mono font-semibold text-fg">
            {formatLem(FEE_BURN_LEM)} LEC
          </bdi>
        </span>
        <span data-testid="token-create-fee-notes">
          {feeNote
            ? fa
              ? `از یادداشت ${formatLem(BigInt(feeNote.value_lem))} LEC`
              : `from a ${formatLem(BigInt(feeNote.value_lem))} LEC note`
            : fa
              ? 'یادداشت تأییدشدهٔ ≥ ۵ LEC نداری'
              : 'no confirmed note ≥ 5 LEC'}
        </span>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={() => void onCreate()} disabled={!formOk || busy || iconBusy} data-testid="token-create-button">
          {busy
            ? fa
              ? 'در حال ساخت توکن خصوصی…'
              : 'Creating private token…'
            : fa
              ? 'ساخت توکن خصوصی (LECMA1)'
              : 'Create private token (LECMA1)'}
        </Button>
        {busy ? (
          <span className="text-[11px] text-fg3" data-testid="token-create-progress">
            {phase} · <bdi dir="ltr" className="font-mono">{(elapsedMs / 1000).toFixed(1)}s</bdi>
          </span>
        ) : null}
        {blocked ? (
          <span className="text-[11px] text-warning">{fa ? 'مسیر فعلی مسدود است' : 'Current route is blocked'}</span>
        ) : null}
      </div>

      {phase === 'done' && result ? (
        <div className="mt-2 rounded-field border border-success/40 bg-success/5 p-2.5 text-[11px]" data-testid="token-create-result">
          <div className="font-semibold text-success">
            {fa ? `توکن خصوصی ${result.symbol} ساخته شد` : `Private token ${result.symbol} created`}
          </div>
          <div className="mt-0.5 text-[10px] text-warning" data-testid="token-create-pending">
            {fa
              ? 'در انتظار · با استخراج بلاک بعدی در رجیستری زنده ثبت می‌شود'
              : 'Pending · awaiting next block — it enters the live registry once mined.'}
          </div>
          <div className="mt-1 text-[10px]" data-testid="token-create-asset-id">
            <div className="font-mono text-fg3">asset_id</div>
            <CopyHash
              value={result.assetIdHex}
              lang={lang}
              breakAll
              testId="token-create-asset-id-copy"
              buttonTestId="token-create-asset-id-copy-button"
            />
          </div>
          {result.txid ? (
            <div className="mt-1 text-[10px]" data-testid="token-create-txid">
              <div className="font-mono text-fg3">txid</div>
              <CopyHash
                value={result.txid}
                lang={lang}
                breakAll
                testId="token-create-txid-copy"
                buttonTestId="token-create-txid-copy-button"
              />
            </div>
          ) : null}
        </div>
      ) : null}
      {phase === 'error' && message ? (
        <div role="alert" className="mt-2 break-words rounded-field border border-danger/40 bg-danger/5 p-2.5 text-[11px] text-danger" data-testid="token-create-error">
          {message}
        </div>
      ) : null}
    </SectionCard>
  );
}

type MintPhase =
  | 'idle'
  | 'downloading_pk'
  | 'preparing_witness'
  | 'proving_groth16'
  | 'submitting_lecma1'
  | 'done'
  | 'error';

export class Lecma1SubmitRejectedError extends Error {
  constructor(
    readonly code: string,
    readonly httpStatus: number,
    message: string,
  ) {
    super(message);
    this.name = 'Lecma1SubmitRejectedError';
  }
}

function ManageTokensCard({
  lang,
  transport,
  liveNode,
  notes,
  shieldedIdentity,
  creatorKeys,
  networkId: networkIdProp,
  onApplyNotes,
  onStatusRefresh,
  blocked,
}: TokensScreenProps) {
  const fa = lang === 'fa';
  const networkId = networkIdProp ?? 0x54;
  const [busyId, setBusyId] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [transferTo, setTransferTo] = useState<Record<string, string>>({});
  // Phase 14F — generic LECMA1 MINT (op 2) state
  const [mintAmounts, setMintAmounts] = useState<Record<string, string>>({});
  const [mintRecipients, setMintRecipients] = useState<Record<string, string>>({});
  const [mintBusyId, setMintBusyId] = useState<string | null>(null);
  const [mintPhase, setMintPhase] = useState<MintPhase>('idle');
  const [mintElapsedMs, setMintElapsedMs] = useState(0);
  const [mintMessage, setMintMessage] = useState<string | null>(null);
  const [mintResult, setMintResult] = useState<{
    assetIdHex: string;
    symbol: string;
    amount: string;
    cmHex: string;
    txid: string | null;
  } | null>(null);
  const mintProverRef = useRef<ShieldedProverClient | null>(null);
  const mintTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const mintStartRef = useRef(0);

  useEffect(
    () => () => {
      if (mintTimerRef.current) clearInterval(mintTimerRef.current);
      mintProverRef.current?.dispose();
    },
    [],
  );

  const beginMintTimer = () => {
    mintStartRef.current = Date.now();
    setMintElapsedMs(0);
    if (mintTimerRef.current) clearInterval(mintTimerRef.current);
    mintTimerRef.current = setInterval(() => setMintElapsedMs(Date.now() - mintStartRef.current), 100);
  };
  const endMintTimer = () => {
    if (mintTimerRef.current) {
      clearInterval(mintTimerRef.current);
      mintTimerRef.current = null;
    }
  };

  /** Resolve a `zuot1…` / `zu21…` address (or 64-hex owner_pk) to a canonical owner_pk; blank = self. */
  const resolveRecipientOwnerPk = (raw: string): string => {
    const t = raw.trim();
    if (!t) {
      if (!shieldedIdentity) throw new ShieldedV3WitnessError('E-1102', 'shielded identity unavailable');
      return shieldedIdentity.ownerPkHex.toLowerCase();
    }
    const lower = t.toLowerCase();
    if (/^(zuot1|zu21)/i.test(lower)) {
      const candidates = Array.from(new Set([networkId, 0x54, 0x4c]));
      let lastReason = 'invalid shielded address';
      for (const net of candidates) {
        const dec = decodeShieldedAddress(lower, net);
        if (dec.ok) return dec.ownerPkHex.toLowerCase();
        lastReason = dec.message;
      }
      throw new ShieldedV3WitnessError('E-1103', `recipient address invalid: ${lastReason}`);
    }
    if (/^[0-9a-f]{64}$/.test(lower) && isCanonicalFrHexV3(lower) && lower !== '0'.repeat(64)) {
      return lower;
    }
    throw new ShieldedV3WitnessError(
      'E-1103',
      'recipient must be a zuot1… / zu21… shielded address (blank = your static key) or a canonical owner_pk hex',
    );
  };

  const runMint = async (key: CreatorKeyRecord) => {
    if (mintBusyId || busyId || blocked) return;
    setMessage(null);
    setMintMessage(null);
    setMintResult(null);
    setMintPhase('preparing_witness');
    setMintBusyId(key.asset_id_hex);
    beginMintTimer();
    let witness: Uint8Array | null = null;
    let pendingNote: ShieldedNoteRecord | null = null;
    try {
      if (!shieldedIdentity) throw new ShieldedV3WitnessError('E-1102', 'shielded identity unavailable');
      const decimals = typeof key.decimals === 'number' ? key.decimals : 0;
      const amountText = mintAmounts[key.asset_id_hex] ?? '';
      const amount = parseAssetUnits(amountText, decimals);
      if (amount === null || amount <= 0n) {
        throw new ShieldedV3WitnessError('E-1103', 'enter a positive mint amount');
      }
      if (amount > 0xffffffffffffffffn) {
        throw new ShieldedV3WitnessError('E-1103', 'mint amount exceeds u64');
      }
      if (key.max_supply && /^\d+$/.test(key.max_supply) && amount > BigInt(key.max_supply)) {
        throw new ShieldedV3WitnessError(
          'E-1103',
          `MAX_SUPPLY_EXCEEDED — amount ${amount.toString()} exceeds max_supply ${key.max_supply}`,
        );
      }
      const recipientPk = resolveRecipientOwnerPk(mintRecipients[key.asset_id_hex] ?? '');

      const client = new IndexerClientLite(transport);
      const status = liveNode && liveNode.genesis_hash && liveNode.chain_id ? liveNode : await client.status();
      const genesisHashHex = (status.genesis_hash ?? '').toLowerCase();
      const chainId = status.chain_id ?? '';
      if (!/^[0-9a-f]{64}$/.test(genesisHashHex) || !chainId) {
        throw new ShieldedV3WitnessError('E-1102', 'chain genesis_hash / chain_id unavailable from /v1/status');
      }

      // 1) Build the generic LEMW3 mint witness + pending cm3 note (CSPRNG rcm, zero rho).
      const built = buildLecma1MintWitness({
        assetIdHex: key.asset_id_hex,
        amount,
        recipientOwnerPkHex: recipientPk,
        chainId,
        genesisHashHex,
        assetSymbol: key.symbol,
        assetDecimals: decimals,
      });
      witness = built.witness;
      pendingNote = built.note;

      // 2) Prove the 264-byte embedded MintNoteCircuit bundle in the browser worker
      //    (cached pk_mint_v3_compressed.bin, ~0.4 s).
      if (!mintProverRef.current) mintProverRef.current = new ShieldedProverClient();
      let bundle: Uint8Array;
      try {
        bundle = await mintProverRef.current.prove(
          witness,
          (p: ProverProgress) => {
            if (p.stage === 'downloading_pk' || p.stage === 'preparing_witness' || p.stage === 'proving_groth16') {
              setMintPhase(p.stage);
            }
            setMintElapsedMs(p.elapsedMs);
          },
          'mint_note',
        );
      } finally {
        try {
          witness.fill(0);
        } catch {
          /* detached */
        }
        witness = null;
      }

      // 3) Pre-save the minted cm3 note encrypted in IndexedDB BEFORE POST /v1/submit
      //    so it can never be lost if the tab closes after the single submit.
      setMintPhase('submitting_lecma1');
      if (!pendingNote) throw new ShieldedV3WitnessError('E-1103', 'minted note missing');
      const mintedNote: ShieldedNoteRecord = pendingNote;
      // Phase 16F (BUG-B) — functional updater merges against the latest vault notes.
      const persisted = await onApplyNotes((prev) => [...prev, mintedNote]);
      if (!persisted) {
        throw new ShieldedV3WitnessError(
          'E-0702',
          'set a vault password first so the minted note is saved encrypted before submitting',
        );
      }

      // 4) Sign LECMA1 MINT (op 2) with the vault's one-time mint authority key.
      const { derivePublicEd25519KeypairFromSeed } = await import('@lec/core');
      const seed = hexToBytesStrict(key.seed_hex, 32);
      try {
        const kp = await derivePublicEd25519KeypairFromSeed(seed);
        if (toHexLower(kp.publicKey) !== key.creator_ot_pk_hex.toLowerCase()) {
          throw new ShieldedV3WitnessError('E-1109', 'stored mint authority key does not match creator_ot_pk');
        }
        const tx = await encodeSignedLecma1Mint({
          assetIdHex: key.asset_id_hex,
          amount,
          mintBundle: bundle,
          chainId,
          genesisHashHex,
          sign: async (digest) =>
            new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, digest as unknown as BufferSource)),
        });
        // 5) Single POST, no retry.
        const response = await client.submitLecma1(tx);
        setMintPhase('done');
        setMintResult({
          assetIdHex: key.asset_id_hex,
          symbol: key.symbol ?? 'TOKEN',
          amount: formatUnitsPlain(amount, decimals),
          cmHex: pendingNote.cm_hex,
          txid: response.txid ?? null,
        });
        onStatusRefresh?.();
      } finally {
        seed.fill(0);
      }
    } catch (e) {
      // Explicit server rejection after pre-save ⇒ roll the pending note back.
      // Ambiguous transport failures keep it pending so sync can match it if it landed.
      if (pendingNote && e instanceof Lecma1SubmitRejectedError) {
        try {
          const cmToDrop = pendingNote.cm_hex;
          await onApplyNotes((prev) => prev.filter((n) => n.cm_hex !== cmToDrop));
        } catch {
          /* best effort */
        }
      }
      setMintPhase('error');
      const code =
        e instanceof ProverError
          ? e.code
          : e instanceof ShieldedV3WitnessError
            ? e.code
            : e instanceof Lecma1SubmitRejectedError
              ? e.code
              : 'E-1103';
      const rawMsg = e instanceof Error ? e.message : String(e);
      setMintMessage(rawMsg.includes(code) ? rawMsg : `${code} — ${rawMsg}`);
    } finally {
      if (witness) {
        try {
          witness.fill(0);
        } catch {
          /* detached */
        }
      }
      endMintTimer();
      setMintBusyId(null);
    }
  };

  const runOp = async (key: CreatorKeyRecord, op: typeof LECMA1_OP_RENOUNCE_MINT | typeof LECMA1_OP_TRANSFER_OWNER) => {
    if (busyId || mintBusyId) return;
    setMessage(null);
    setBusyId(key.asset_id_hex);
    try {
      const { derivePublicEd25519KeypairFromSeed } = await import('@lec/core');
      const seed = hexToBytesStrict(key.seed_hex, 32);
      const kp = await derivePublicEd25519KeypairFromSeed(seed);
      const client = new IndexerClientLite(transport);
      const status = liveNode && liveNode.genesis_hash && liveNode.chain_id ? liveNode : await client.status();
      const genesisHashHex = (status.genesis_hash ?? '').toLowerCase();
      const chainId = status.chain_id ?? '';
      if (!/^[0-9a-f]{64}$/.test(genesisHashHex) || !chainId) throw new Error('chain genesis_hash / chain_id unavailable');
      let newOwnerPkHex: string | undefined;
      if (op === LECMA1_OP_TRANSFER_OWNER) {
        newOwnerPkHex = (transferTo[key.asset_id_hex] ?? '').trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(newOwnerPkHex)) throw new Error('new owner pk must be 64-hex (32 bytes)');
        if (newOwnerPkHex === '0'.repeat(64)) {
          throw new Error('new owner pk must not be all-zero (000…000) — use Renounce mint to permanently burn mint authority');
        }
      }
      const tx = await encodeSignedLecma1OwnerOp({
        op,
        assetIdHex: key.asset_id_hex,
        newOwnerPkHex,
        chainId,
        genesisHashHex,
        sign: async (digest) => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, digest as unknown as BufferSource)),
      });
      const res = await client.submitLecma1(tx);
      setMessage(`${op === LECMA1_OP_RENOUNCE_MINT ? 'RENOUNCE_MINT' : 'TRANSFER_OWNER'} ok${res.txid ? ` · txid ${res.txid}` : ''}`);
      seed.fill(0);
      onStatusRefresh?.();
    } catch (e) {
      setMessage(`${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <SectionCard
      title={fa ? 'مدیریت مالکیت و ضرب توکن‌های خصوصی (LECMA1)' : 'Private token ownership & mint (LECMA1)'}
      subtitle={
        fa
          ? 'حق ضرب (RENOUNCE_MINT) را برای همیشه لغو کن، مالکیت را منتقل کن (TRANSFER_OWNER)، یا با MINT (op 2) یادداشت‌های خصوصی cm3 جدید ضرب کن — همه امضاها با کلید یک‌بارمصرف Ed25519 که فقط در Vault رمزگذاری‌شده است.'
          : 'Permanently renounce mint (RENOUNCE_MINT), transfer ownership (TRANSFER_OWNER), or mint fresh private cm3 notes with MINT (op 2) — all signed with the one-time Ed25519 key kept only in the encrypted vault.'
      }
      testId="token-manage-card"
    >
      {creatorKeys.length === 0 ? (
        <p className="text-[11px] leading-5 text-fg3" data-testid="token-manage-empty">
          {fa
            ? 'هنوز کلید سازنده‌ای نداری — توکن‌هایی که خودت با کارخانهٔ LECMA1 بسازی اینجا ظاهر می‌شوند.'
            : 'No creator key yet — tokens you create with the LECMA1 factory appear here.'}
        </p>
      ) : (
        <ul className="space-y-2" data-testid="token-manage-list">
          {creatorKeys.map((key) => {
            const decimals = typeof key.decimals === 'number' ? key.decimals : 0;
            const symbol = key.symbol ?? 'TOKEN';
            const mintingThis = mintBusyId === key.asset_id_hex;
            return (
              <li key={key.asset_id_hex} className="rounded-field border border-borderSubtle bg-canvas p-2.5 text-[11px]" data-testid="token-manage-row">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-fg">{symbol}</div>
                    <div className="break-all font-mono text-[10px] text-fg3" dir="ltr">
                      {key.asset_id_hex}
                    </div>
                  </div>
                  <span className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px] text-fg3">
                    ot_pk {key.creator_ot_pk_hex.slice(0, 10)}…
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <Button
                    variant="secondary"
                    onClick={() => void runOp(key, LECMA1_OP_RENOUNCE_MINT)}
                    disabled={blocked || busyId !== null || mintBusyId !== null}
                    data-testid="token-manage-renounce"
                  >
                    {fa ? 'لغو دائمی حق ضرب' : 'Renounce mint'}
                  </Button>
                </div>
                <div className="mt-2 flex flex-wrap items-end gap-2">
                  <Field label={fa ? 'کلید مالک جدید (۶۴ hex)' : 'New owner pk (64 hex)'}>
                    <input
                      className={cx(inputClass, 'font-mono text-[11px]')}
                      dir="ltr"
                      placeholder={fa ? 'owner_pk یک‌بارمصرف تازه' : 'fresh one-time owner_pk'}
                      value={transferTo[key.asset_id_hex] ?? ''}
                      onChange={(e) => setTransferTo((prev) => ({ ...prev, [key.asset_id_hex]: e.target.value }))}
                      data-testid="token-manage-transfer-to"
                    />
                  </Field>
                  <Button
                    variant="secondary"
                    onClick={() => void runOp(key, LECMA1_OP_TRANSFER_OWNER)}
                    disabled={blocked || busyId !== null || mintBusyId !== null}
                    data-testid="token-manage-transfer"
                  >
                    {fa ? 'انتقال مالکیت' : 'Transfer owner'}
                  </Button>
                </div>

                {/* Phase 14F — generic MINT (op 2) with real MintNoteCircuit proof */}
                <div className="mt-3 rounded-field border border-accent/30 bg-accent/5 p-2.5" data-testid="token-manage-mint-section">
                  <div className="text-xs font-semibold text-fg">
                    {fa ? `ضرب توکن خصوصی ${symbol} (MINT / LECMA1 op 2)` : `Mint ${symbol} private tokens (MINT / LECMA1 op 2)`}
                  </div>
                  <p className="mt-0.5 text-[10px] leading-4 text-fg3">
                    {fa
                      ? `مبلغ به واحد کامل ${symbol} (اعشار ${decimals}) وارد کن؛ یادداشت‌های cm3 تازه با اثبات واقعی MintNoteCircuit در همین مرورگر ساخته می‌شوند (کلید اثبات ۳۶۸ کیلوبایتی، ~۰٫۴ ثانیه). سقف عرضه و مجوز مالکیت روی زنجیره بررسی می‌شود.`
                      : `Enter an amount in whole ${symbol} units (decimals ${decimals}); fresh cm3 notes are proved in this browser with the real MintNoteCircuit (368 KB proving key, ~0.4 s). Supply caps and mint authority are enforced on chain.`}
                  </p>
                  <div className="mt-2 flex flex-wrap items-end gap-2">
                    <Field
                      label={fa ? `مبلغ (${symbol})` : `Amount (${symbol})`}
                      hint={key.max_supply ? `max_supply ${key.max_supply}` : undefined}
                    >
                      <input
                        className={cx(inputClass, 'w-36 font-mono')}
                        dir="ltr"
                        inputMode="decimal"
                        placeholder="0"
                        value={mintAmounts[key.asset_id_hex] ?? ''}
                        onChange={(e) => setMintAmounts((prev) => ({ ...prev, [key.asset_id_hex]: e.target.value }))}
                        data-testid="token-manage-mint-amount"
                      />
                    </Field>
                    <Field
                      label={fa ? 'گیرنده — zuot1…/zu21… (خالی = خودت)' : 'Recipient — zuot1…/zu21… (blank = self)'}
                      hint={fa ? 'پیش‌فرض: کلید ثابت خودت' : 'default: your static key'}
                    >
                      <input
                        className={cx(inputClass, 'w-64 font-mono text-[11px]')}
                        dir="ltr"
                        placeholder={fa ? 'خالی = کلید ثابت خودت' : 'blank = your static key'}
                        value={mintRecipients[key.asset_id_hex] ?? ''}
                        onChange={(e) => setMintRecipients((prev) => ({ ...prev, [key.asset_id_hex]: e.target.value }))}
                        data-testid="token-manage-mint-recipient"
                      />
                    </Field>
                    <Button
                      onClick={() => void runMint(key)}
                      disabled={blocked || busyId !== null || mintBusyId !== null}
                      data-testid="token-manage-mint-button"
                    >
                      {mintingThis
                        ? fa
                          ? 'در حال ضرب…'
                          : 'Minting…'
                        : fa
                          ? 'ضرب (Mint)'
                          : 'Mint'}
                    </Button>
                  </div>
                  {mintingThis ? (
                    <div className="mt-1 text-[11px] text-fg3" data-testid="token-manage-mint-progress">
                      {mintPhase} · <bdi dir="ltr" className="font-mono">{(mintElapsedMs / 1000).toFixed(1)}s</bdi>
                    </div>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {message ? (
        <p className="mt-2 break-words text-[11px] text-fg2" data-testid="token-manage-message">
          {message}
        </p>
      ) : null}
      {mintPhase === 'done' && mintResult ? (
        <div className="mt-2 rounded-field border border-success/40 bg-success/5 p-2.5 text-[11px]" data-testid="token-manage-mint-result">
          <div className="font-semibold text-success">
            {fa
              ? `${mintResult.amount} ${mintResult.symbol} برای ضرب ارسال شد`
              : `${mintResult.amount} ${mintResult.symbol} mint submitted`}
          </div>
          <div className="mt-0.5 text-[10px] text-warning" data-testid="token-manage-mint-pending">
            {fa
              ? 'در انتظار · یادداشت ضرب‌شده پس از استخراج بلاک بعدی تأیید می‌شود'
              : 'Pending · the minted note confirms after the next mined block.'}
          </div>
          <div className="mt-1 text-[10px]" data-testid="token-manage-mint-cm">
            <div className="font-mono text-fg3">cm</div>
            <CopyHash
              value={mintResult.cmHex}
              lang={lang}
              breakAll
              testId="token-manage-mint-cm-copy"
              buttonTestId="token-manage-mint-cm-copy-button"
            />
          </div>
          {mintResult.txid ? (
            <div className="mt-1 text-[10px]" data-testid="token-manage-mint-txid">
              <div className="font-mono text-fg3">txid</div>
              <CopyHash
                value={mintResult.txid}
                lang={lang}
                breakAll
                testId="token-manage-mint-txid-copy"
                buttonTestId="token-manage-mint-txid-copy-button"
              />
            </div>
          ) : null}
        </div>
      ) : null}
      {mintPhase === 'error' && mintMessage ? (
        <div role="alert" className="mt-2 break-words rounded-field border border-danger/40 bg-danger/5 p-2.5 text-[11px] text-danger" data-testid="token-manage-mint-error">
          {mintMessage}
        </div>
      ) : null}
      <p className="mt-3 text-[10px] leading-4 text-fg3" data-testid="token-manage-mint-note">
        {fa
          ? 'ضرب (MINT / op 2) زنده و تأییدشده روی زنجیره است: اثبات MintNoteCircuit در مرورگر ساخته می‌شود (باندل جاسازی‌شدهٔ ۲۶۴ بایتی) و گیت لبه آن را با verify_mint_note و vk_mint_v3 بررسی می‌کند. یادداشت ضرب‌شده پیش از تنها POST /v1/submit به‌صورت رمزگذاری‌شده در Vault ذخیره می‌شود. خطاهای ممکن: UNKNOWN_MASP_ASSET، MAX_SUPPLY_EXCEEDED، MINT_NOT_AUTHORIZED.'
          : 'MINT (op 2) is live and verified on chain: the MintNoteCircuit proof is built in this browser (264-byte embedded bundle) and the edge gate verifies it with verify_mint_note against vk_mint_v3. The minted note is saved encrypted in your vault before the single POST /v1/submit. Possible errors: UNKNOWN_MASP_ASSET, MAX_SUPPLY_EXCEEDED, MINT_NOT_AUTHORIZED.'}
      </p>
    </SectionCard>
  );
}

/** Minimal wrapper so this module only needs `transport.status()` + submit calls. */
class IndexerClientLite {
  constructor(private readonly transport: TransportController) {}
  async status(): Promise<CloudStatusResponse> {
    const res = await this.transport.fetch('/v1/status', { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error(`/v1/status HTTP ${res.status}`);
    return (await res.json()) as CloudStatusResponse;
  }
  async submitLecma1(bytes: Uint8Array): Promise<{ ok: boolean; txid?: string; duplicate?: boolean }> {
    if (!(bytes instanceof Uint8Array) || bytes.length < 126 || bytes.length > 4096) {
      throw new Error('LECMA1 envelope must be 126..4096 B');
    }
    for (let i = 0; i < 6; i++) {
      if (bytes[i] !== 'LECMA1'.charCodeAt(i)) throw new Error('LECMA1 magic mismatch');
    }
    const res = await this.transport.fetch('/v1/submit', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/lecma1' },
      body: bytes as unknown as BodyInit,
    });
    const body = (await res.json().catch(() => null)) as { ok?: boolean; txid?: string; duplicate?: boolean; error?: { lec_code?: string; message?: string } } | null;
    if (!res.ok || !body?.ok) {
      const code = body?.error?.lec_code ?? 'E-0404';
      throw new Lecma1SubmitRejectedError(
        code,
        res.status,
        `${code} — ${body?.error?.message ?? `HTTP ${res.status}`}`,
      );
    }
    return { ok: body.ok, ...(body.txid ? { txid: body.txid } : {}), ...(body.duplicate ? { duplicate: body.duplicate } : {}) };
  }
}

// Re-exported helpers used by the Create card (kept here to avoid circular imports in tests).
export { computeAssetMetadataHashV3, deriveAssetTagV3, assetIdFromTag, chainIdHashOfV3, encodeLecma1CreateBody, ShieldedV3Error };
