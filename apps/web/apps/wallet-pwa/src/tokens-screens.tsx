/**
 * Phase 10 Wave 2B — wallet token surfaces:
 *   Token Gallery · Create Token · My Tokens owner dashboard · AMM Swap · Add/Remove Liquidity.
 *
 * Everything here is PUBLIC/TRANSPARENT (`tut…`) in v1 — never presented as shielded.
 * Signing happens locally with the wallet's unlocked Ed25519 key (WebCrypto); no
 * secret ever leaves the device. Logos come only from the same-origin
 * `/v1/tokens/:asset_id/icon` route, with a deterministic local identicon fallback
 * (zero external URLs).
 */
import { useCallback, useEffect, useMemo, useState, type ReactElement } from 'react';
import {
  ASSET_CREATION_FEE_LEM,
  ASSET_MAX_SUPPLY_BASE,
  Banner,
  Button,
  ErrorCard,
  Field,
  IndexerClient,
  LECT1_MAX_VALUE_LEM,
  LECT1_NETWORK_ID,
  LECAMM1_OP_ADD_LIQUIDITY,
  LECAMM1_OP_REMOVE_LIQUIDITY,
  LECAMM1_OP_SWAP,
  LECTK1_FLAG_FREEZABLE,
  LECTK1_FLAG_METADATA_MUTABLE,
  LECTK1_OP_BURN,
  LECTK1_OP_CREATE,
  LECTK1_OP_FREEZE,
  LECTK1_OP_LOCK_METADATA,
  LECTK1_OP_MINT,
  LECTK1_OP_RENOUNCE_AUTHORITY,
  LECTK1_OP_TRANSFER_OWNERSHIP,
  LECTK1_OP_UNFREEZE,
  LECTK1_OP_UPDATE_METADATA,
  MAX_ASSET_OP_INPUTS,
  MAX_ASSET_OP_OUTPUTS,
  MAX_ICON_BYTES,
  RESERVED_SYMBOLS,
  SectionCard,
  TransportController,
  addLiquidityFirst,
  addLiquidityNext,
  assetIdHexToBytes,
  chainIdHashOf,
  cx,
  formatLem,
  formatTokenAmount,
  getAmountOut,
  hexToBytesStrict,
  iconMimeToCode,
  inputClass,
  lemViewToBigInt,
  parseTokenAmount,
  priceImpactBps,
  removeLiquidityCalc,
  shortAssetId,
  signLectK1Tx,
  signLecAmm1Tx,
  toHexLower,
  utf8Encode,
  validateAssetDescriptionBytes,
  validateAssetNameBytes,
  validateIconBytes,
  type CloudStatusResponse,
  type Lang,
  type LectK1TxData,
  type LecAmm1TxData,
  type PoolQuoteResponse,
  type PoolView,
  type PublicAccountResponse,
  type PublicEd25519Keypair,
  type TokenBalancesResponse,
  type TokenView,
  type UtxoInput,
  type UtxoOutput,
} from '@lec/core';

// ───────────────────────────── shared helpers ─────────────────────────────

export type TokenSubTab = 'gallery' | 'create' | 'owner' | 'swap';

interface SpendableUtxo {
  txid: string;
  vout: number;
  valueLem: bigint;
}

function spendableFromAccount(account: PublicAccountResponse | null): SpendableUtxo[] {
  if (!account) return [];
  const out: SpendableUtxo[] = [];
  for (const u of account.utxos) {
    if (!u.spendable) continue;
    const v = lemViewToBigInt(u.value_lem);
    if (v === null || v <= 0n) continue;
    out.push({ txid: u.txid, vout: u.vout, valueLem: v });
  }
  return out;
}

function randomNonce(): bigint {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (c?.getRandomValues) {
    const arr = new Uint32Array(2);
    c.getRandomValues(arr);
    return (BigInt(arr[0] ?? 0) << 31n) + BigInt((arr[1] ?? 0) & 0x7fffffff) + 1n;
  }
  return BigInt(Date.now()) + 1n;
}

function changeOutputs(totalLem: bigint, accountId: Uint8Array): UtxoOutput[] {
  const outs: UtxoOutput[] = [];
  let rest = totalLem;
  while (rest > 0n) {
    const v = rest > LECT1_MAX_VALUE_LEM ? LECT1_MAX_VALUE_LEM : rest;
    outs.push({ valueLem: v, accountId: new Uint8Array(accountId) });
    rest -= v;
    if (outs.length > MAX_ASSET_OP_OUTPUTS) return [];
  }
  return outs;
}

export type UtxoSelection = { ok: true; inputs: UtxoInput[]; inSum: bigint; change: bigint } | { ok: false; reason: 'insufficient' | 'too_many_inputs' };

/** Largest-first coin selection for an exact net LEC amount (fee/inputs left to caller). */
export function selectUtxosForNet(utxos: readonly SpendableUtxo[], netLem: bigint, maxInputs = MAX_ASSET_OP_INPUTS): UtxoSelection {
  if (netLem <= 0n) return { ok: false, reason: 'insufficient' };
  const usable = utxos
    .filter((u) => u.valueLem > 0n && /^[0-9a-fA-F]{64}$/.test(u.txid))
    .slice()
    .sort((a, b) => (a.valueLem !== b.valueLem ? (a.valueLem > b.valueLem ? -1 : 1) : a.txid < b.txid ? -1 : 1));
  const selected: SpendableUtxo[] = [];
  let inSum = 0n;
  for (const u of usable) {
    if (selected.length >= maxInputs) break;
    selected.push(u);
    inSum += u.valueLem;
    if (inSum >= netLem) break;
  }
  if (inSum < netLem) {
    return { ok: false, reason: selected.length >= maxInputs && usable.length > selected.length ? 'too_many_inputs' : 'insufficient' };
  }
  const inputs = selected.map((u) => ({ prevTxid: hexToBytesStrict(u.txid, 32), prevVout: u.vout }));
  return { ok: true, inputs, inSum, change: inSum - netLem };
}

// ───────────────────────────── identicon / logo ─────────────────────────────

/** Deterministic local identicon derived from `asset_id` — zero network, zero external URL. */
export function TokenIdenticon({ assetId, size = 40, label }: { assetId: string; size?: number; label?: string }) {
  const cells = useMemo(() => {
    const clean = (assetId || '').toLowerCase().replace(/[^0-9a-f]/g, '').padEnd(32, '0');
    const grid: boolean[] = [];
    const color = `#${clean.slice(0, 6) || '888888'}`;
    for (let row = 0; row < 5; row++) {
      for (let col = 0; col < 3; col++) {
        const idx = (row * 3 + col) % clean.length;
        const bit = parseInt(clean[idx] ?? '0', 16);
        grid.push((bit >> (col % 4)) % 2 === 1);
      }
    }
    return { grid, color };
  }, [assetId]);
  const rects: ReactElement[] = [];
  for (let row = 0; row < 5; row++) {
    for (let col = 0; col < 3; col++) {
      if (!cells.grid[row * 3 + col]) continue;
      rects.push(<rect key={`l-${row}-${col}`} x={col} y={row} width={1} height={1} fill={cells.color} />);
      if (col < 2) rects.push(<rect key={`r-${row}-${col}`} x={4 - col} y={row} width={1} height={1} fill={cells.color} />);
    }
  }
  return (
    <svg
      data-testid={label ?? 'token-identicon'}
      data-asset-id={assetId}
      width={size}
      height={size}
      viewBox="0 0 5 5"
      role="img"
      aria-label="identicon"
      className="shrink-0 rounded-md border border-borderSubtle bg-canvas"
    >
      <rect x={0} y={0} width={5} height={5} fill="#0b0d10" />
      {rects}
    </svg>
  );
}

/** Real logo from same-origin `/v1/tokens/:id/icon`, falling back to the local identicon on error. */
export function TokenLogo({
  assetId,
  iconUrl,
  size = 40,
}: {
  assetId: string;
  iconUrl?: string | null;
  size?: number;
}) {
  const [failed, setFailed] = useState(false);
  useEffect(() => setFailed(false), [iconUrl]);
  if (iconUrl && !failed) {
    return (
      <img
        data-testid="token-logo"
        src={iconUrl}
        alt=""
        width={size}
        height={size}
        loading="lazy"
        className="shrink-0 rounded-md border border-borderSubtle bg-canvas object-cover"
        onError={() => setFailed(true)}
      />
    );
  }
  return <TokenIdenticon assetId={assetId} size={size} />;
}

/** Anti-spoof badge — identity is the asset_id, never symbol alone. */
export function TokenTrustBadge({ officialTestnet, lang }: { officialTestnet: boolean; lang: Lang }) {
  return officialTestnet ? (
    <span
      data-testid="token-badge-testnet"
      className="rounded-chip border border-warning/50 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning"
    >
      {lang === 'fa' ? 'TESTNET DEMO' : 'TESTNET DEMO'}
    </span>
  ) : (
    <span
      data-testid="token-badge-unverified"
      className="rounded-chip border border-danger/50 bg-danger/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-danger"
    >
      UNVERIFIED
    </span>
  );
}

// ───────────────────────────── Create Token validation ─────────────────────────────

export interface CreateTokenFormState {
  name: string;
  symbol: string;
  decimals: string;
  initialSupply: string;
  maxSupply: string;
  description: string;
  metadataMutable: boolean;
  freezable: boolean;
  mintable: boolean;
}

export const EMPTY_CREATE_TOKEN_FORM: CreateTokenFormState = {
  name: '',
  symbol: '',
  decimals: '0',
  initialSupply: '',
  maxSupply: '',
  description: '',
  metadataMutable: true,
  freezable: false,
  mintable: true,
};

export interface ValidatedCreateToken {
  name: string;
  symbol: string;
  decimals: number;
  initialSupply: bigint;
  maxSupply: bigint;
  description: string;
  flags: number;
  creationFeeLem: bigint;
}

export type CreateTokenValidation =
  | { ok: true; value: ValidatedCreateToken }
  | { ok: false; field: keyof CreateTokenFormState | 'form'; message: string };

/** Pure validation for the Create Token form (mirrors cloud rules before anything is signed). */
export function validateCreateTokenForm(f: CreateTokenFormState): CreateTokenValidation {
  let name: string;
  try {
    name = validateAssetNameBytes(utf8Encode(f.name.trim()));
  } catch (e) {
    return { ok: false, field: 'name', message: e instanceof Error ? e.message : 'name invalid' };
  }
  const symbol = f.symbol.trim();
  if (!/^[A-Z0-9]{2,10}$/.test(symbol)) {
    return { ok: false, field: 'symbol', message: 'SYMBOL_INVALID: symbol must match ^[A-Z0-9]{2,10}$' };
  }
  if (RESERVED_SYMBOLS.has(symbol)) {
    return { ok: false, field: 'symbol', message: `SYMBOL_RESERVED: ${symbol} is reserved for the pinned testnet issuer` };
  }
  if (!/^\d$/.test(f.decimals.trim()) || Number(f.decimals) < 0 || Number(f.decimals) > 9) {
    return { ok: false, field: 'decimals', message: 'DECIMALS_RANGE: decimals must be an integer 0..9' };
  }
  const decimals = Number(f.decimals);
  const initialStr = f.initialSupply.trim();
  const maxStr = f.maxSupply.trim();
  if (!/^\d{1,17}$/.test(initialStr)) {
    return { ok: false, field: 'initialSupply', message: 'SUPPLY_INVALID: initial supply must be a decimal integer (base units)' };
  }
  if (!/^\d{1,17}$/.test(maxStr)) {
    return { ok: false, field: 'maxSupply', message: 'SUPPLY_INVALID: max supply must be a decimal integer (base units)' };
  }
  const initialSupply = BigInt(initialStr);
  const maxSupply = BigInt(maxStr);
  if (initialSupply <= 0n || initialSupply > ASSET_MAX_SUPPLY_BASE) {
    return { ok: false, field: 'initialSupply', message: `SUPPLY_INVALID: initial supply must be 1..${ASSET_MAX_SUPPLY_BASE.toString()}` };
  }
  if (maxSupply <= 0n || maxSupply > ASSET_MAX_SUPPLY_BASE) {
    return { ok: false, field: 'maxSupply', message: `SUPPLY_INVALID: max supply must be 1..${ASSET_MAX_SUPPLY_BASE.toString()}` };
  }
  if (initialSupply > maxSupply) {
    return { ok: false, field: 'initialSupply', message: 'SUPPLY_INVALID: initial supply cannot exceed max supply' };
  }
  let description: string;
  try {
    description = validateAssetDescriptionBytes(utf8Encode(f.description));
  } catch (e) {
    return { ok: false, field: 'description', message: e instanceof Error ? e.message : 'description invalid' };
  }
  const flags =
    (f.metadataMutable ? LECTK1_FLAG_METADATA_MUTABLE : 0) | (f.freezable ? LECTK1_FLAG_FREEZABLE : 0);
  return {
    ok: true,
    value: { name, symbol, decimals, initialSupply, maxSupply, description, flags, creationFeeLem: ASSET_CREATION_FEE_LEM },
  };
}

export interface ProcessedIcon {
  bytes: Uint8Array;
  mime: 'image/png' | 'image/webp';
  width: number;
  height: number;
  reencoded: boolean;
}

/**
 * Validate a user-chosen icon file: PNG/WebP binary ONLY (SVG/JPEG/HTML rejected at
 * the magic byte), then re-encode through `<canvas>` to ≤128×128 PNG to strip EXIF
 * metadata. Falls back to the validated original when canvas is unavailable.
 */
export async function processIconFile(file: File): Promise<ProcessedIcon> {
  const declared = (file.type || '').toLowerCase();
  if (declared && declared !== 'image/png' && declared !== 'image/webp') {
    throw new Error('ICON_INVALID_MAGIC: only PNG or WebP icons are accepted (SVG/JPEG rejected)');
  }
  const raw = new Uint8Array(await file.arrayBuffer());
  const validated = validateIconBytes(raw, declared || undefined);
  if (validated.byte_len > MAX_ICON_BYTES) throw new Error('PAYLOAD_TOO_LARGE: icon exceeds 32 KiB');
  // Try the canvas re-encode (strips EXIF, caps at 128x128). Unavailable in jsdom → keep raw.
  try {
    if (typeof document === 'undefined' || typeof createImageBitmap !== 'function') {
      return { bytes: raw, mime: validated.mime, width: validated.width, height: validated.height, reencoded: false };
    }
    const bmp = await createImageBitmap(new Blob([raw as unknown as BlobPart], { type: validated.mime }));
    const scale = Math.min(1, 128 / Math.max(bmp.width, bmp.height));
    const w = Math.max(1, Math.round(bmp.width * scale));
    const h = Math.max(1, Math.round(bmp.height * scale));
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('no canvas 2d context');
    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(bmp, 0, 0, w, h);
    const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob((b) => resolve(b), 'image/png'));
    if (!blob) throw new Error('canvas.toBlob returned null');
    const out = new Uint8Array(await blob.arrayBuffer());
    const v2 = validateIconBytes(out, 'image/png');
    if (v2.byte_len <= MAX_ICON_BYTES) {
      return { bytes: out, mime: 'image/png', width: v2.width, height: v2.height, reencoded: true };
    }
  } catch {
    /* fall through to the validated original */
  }
  return { bytes: raw, mime: validated.mime, width: validated.width, height: validated.height, reencoded: false };
}

// ───────────────────────────── Token Gallery ─────────────────────────────

export function TokenGalleryCard({
  lang,
  balances,
  loading,
  error,
  onRefresh,
}: {
  lang: Lang;
  balances: TokenBalancesResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}) {
  const list = balances?.balances ?? [];
  return (
    <SectionCard
      title={lang === 'fa' ? 'گالری توکن‌ها' : 'Token Gallery'}
      subtitle={lang === 'fa' ? 'دارایی‌های عمومی و شفاف — هرگز خصوصی نیستند' : 'Public/transparent assets — never shielded'}
      testId="token-gallery"
    >
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Button variant="secondary" onClick={onRefresh} disabled={loading} data-testid="tokens-refresh">
          {lang === 'fa' ? 'به‌روزرسانی' : 'Refresh'}
        </Button>
        {loading ? <span className="text-xs text-fg3">{lang === 'fa' ? 'در حال بارگذاری…' : 'Loading…'}</span> : null}
      </div>
      {error ? <ErrorCard code={error} lang={lang} /> : null}
      {!error && list.length === 0 && !loading ? (
        <div className="rounded-card border border-borderSubtle bg-canvas p-4 text-sm text-fg2" data-testid="token-gallery-empty">
          {lang === 'fa'
            ? 'هنوز هیچ توکنی در این حساب نیست. از تب «ساخت توکن» اولین توکن را بساز یا از استخرها بخر.'
            : 'No tokens held by this account yet. Create the first one in “Create Token” or swap from a pool.'}
        </div>
      ) : null}
      <ul className="space-y-2">
        {list.map((b) => (
          <li
            key={b.asset_id}
            data-testid={`token-row-${b.asset_id}`}
            className="flex items-center gap-3 rounded-card border border-borderSubtle bg-canvas p-3"
          >
            <TokenLogo assetId={b.asset_id} iconUrl={b.icon?.url ?? null} size={40} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-bold text-fg">{b.symbol}</span>
                <TokenTrustBadge officialTestnet={b.official_testnet} lang={lang} />
                {b.frozen ? (
                  <span className="rounded-chip border border-danger/50 bg-danger/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-danger">
                    FROZEN
                  </span>
                ) : null}
              </div>
              <div className="truncate text-xs text-fg3">{b.name}</div>
              <bdi dir="ltr" className="font-mono text-[11px] text-fg3" data-testid="token-asset-id-short">
                {shortAssetId(b.asset_id)}
              </bdi>
            </div>
            <div className="text-end" dir="ltr">
              <div className="font-mono text-sm font-semibold tabular-nums text-fg" data-testid="token-balance-exact">
                {formatTokenAmount(b.balance, b.decimals)}
              </div>
              <div className="font-mono text-[10px] text-fg3">{b.balance} base</div>
            </div>
          </li>
        ))}
      </ul>
    </SectionCard>
  );
}

// ───────────────────────────── TokensScreen (all four subtabs) ─────────────────────────────

export interface TokensScreenProps {
  lang: Lang;
  transport: TransportController;
  publicKeypair: PublicEd25519Keypair | null;
  publicAccount: PublicAccountResponse | null;
  liveNode: CloudStatusResponse | null;
  initialSubTab?: TokenSubTab;
  onRefreshPublic?: () => void | Promise<void>;
}

type ActionState = { phase: 'idle' } | { phase: 'busy' } | { phase: 'ok'; txid: string; message: string } | { phase: 'error'; code: string; message: string };

function errCode(e: unknown, fallback = 'E-1103'): string {
  const c = (e as { code?: unknown })?.code;
  if (typeof c === 'string' && /^E-\d{4}$/.test(c)) return c;
  const msg = e instanceof Error ? e.message : '';
  const m = /^E-\d{4}/.exec(msg);
  return m ? m[0] : fallback;
}
function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function TokensScreen({
  lang,
  transport,
  publicKeypair,
  publicAccount,
  liveNode,
  initialSubTab = 'gallery',
  onRefreshPublic,
}: TokensScreenProps) {
  const fa = lang === 'fa';
  const [sub, setSub] = useState<TokenSubTab>(initialSubTab);
  useEffect(() => {
    setSub(initialSubTab);
  }, [initialSubTab]);

  const [balances, setBalances] = useState<TokenBalancesResponse | null>(null);
  const [allTokens, setAllTokens] = useState<TokenView[]>([]);
  const [pools, setPools] = useState<PoolView[]>([]);
  const [loading, setLoading] = useState(false);
  const [galleryError, setGalleryError] = useState<string | null>(null);
  const [poolsError, setPoolsError] = useState<string | null>(null);
  const [ownerTokens, setOwnerTokens] = useState<TokenView[]>([]);
  const [ownerError, setOwnerError] = useState<string | null>(null);

  const accountHex = publicKeypair?.accountIdHex ?? '';
  const utxos = useMemo(() => spendableFromAccount(publicAccount), [publicAccount]);
  const genesisHash = liveNode?.genesis_hash ?? null;
  const chainId = liveNode?.chain_id ?? null;
  const tipHeight = liveNode?.height ?? null;
  OWNER_CONTEXT.genesisHash = genesisHash;
  OWNER_CONTEXT.chainId = chainId;
  OWNER_CONTEXT.tipHeight = tipHeight;

  const refreshTokens = useCallback(async () => {
    setLoading(true);
    setGalleryError(null);
    setPoolsError(null);
    setOwnerError(null);
    const client = new IndexerClient(transport);
    if (accountHex) {
      try {
        const bal = await client.getAccountTokenBalances(accountHex);
        setBalances(bal);
      } catch (e) {
        setBalances(null);
        setGalleryError(errCode(e, 'E-0404'));
      }
    }
    try {
      const res = await client.listTokens({ limit: 100 });
      setAllTokens(res.tokens);
      const mine = res.tokens.filter((t) => t.mint_authority_pkh === accountHex || t.creator_pkh === accountHex);
      setOwnerTokens(mine);
    } catch (e) {
      setAllTokens([]);
      setOwnerTokens([]);
      setOwnerError(errCode(e, 'E-0404'));
    }
    try {
      const p = await client.listPools({ limit: 100 });
      setPools(p.pools);
    } catch (e) {
      setPools([]);
      setPoolsError(errCode(e, 'E-0404'));
    }
    setLoading(false);
  }, [transport, accountHex]);

  useEffect(() => {
    void refreshTokens();
  }, [refreshTokens]);

  useEffect(() => {
    if (sub === 'gallery') void refreshTokens();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sub]);

  const tabs: Array<{ key: TokenSubTab; label: string }> = [
    { key: 'gallery', label: fa ? 'گالری' : 'Gallery' },
    { key: 'create', label: fa ? 'ساخت توکن' : 'Create Token' },
    { key: 'owner', label: fa ? 'توکن‌های من' : 'My Tokens' },
    { key: 'swap', label: fa ? 'مبادله (AMM)' : 'Swap (AMM)' },
  ];

  return (
    <div className="space-y-4" data-testid="tokens-screen">
      <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label={fa ? 'بخش‌های توکن' : 'Token sections'}>
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            role="tab"
            aria-selected={sub === t.key}
            data-testid={`tokens-tab-${t.key}`}
            onClick={() => setSub(t.key)}
            className={cx(
              'rounded-field border px-3 py-1.5 text-xs font-semibold transition',
              sub === t.key
                ? 'border-accent/60 bg-accent/15 text-accent'
                : 'border-borderSubtle bg-surface1 text-fg2 hover:text-fg',
            )}
          >
            {t.label}
          </button>
        ))}
      </div>

      <Banner tone="info" data-testid="tokens-public-notice">
        {fa
          ? 'در v1 همهٔ توکن‌ها و معاملات AMM عمومی و شفاف (`tut…`) هستند — نه خصوصی و نه Shielded. کارمزد ساخت توکن ۵ LEC است که می‌سوزد.'
          : 'In v1, all tokens and AMM trades are Public/Transparent (`tut…`) — not shielded. Creating a token burns a 5 LEC fee.'}
      </Banner>

      {sub === 'gallery' ? (
        <TokenGalleryCard
          lang={lang}
          balances={balances}
          loading={loading}
          error={galleryError}
          onRefresh={() => void refreshTokens()}
        />
      ) : null}

      {sub === 'create' ? (
        <CreateTokenCard
          lang={lang}
          transport={transport}
          publicKeypair={publicKeypair}
          utxos={utxos}
          genesisHash={genesisHash}
          chainId={chainId}
          onDone={() => {
            void refreshTokens();
            void onRefreshPublic?.();
          }}
        />
      ) : null}

      {sub === 'owner' ? (
        <OwnerDashboardCard
          lang={lang}
          transport={transport}
          publicKeypair={publicKeypair}
          tokens={ownerTokens}
          allTokens={allTokens}
          loading={loading}
          error={ownerError}
          onRefresh={() => void refreshTokens()}
        />
      ) : null}

      {sub === 'swap' ? (
        <>
          <SwapCard
            lang={lang}
            transport={transport}
            publicKeypair={publicKeypair}
            utxos={utxos}
            pools={pools}
            poolsError={poolsError}
            tipHeight={tipHeight}
            genesisHash={genesisHash}
            chainId={chainId}
            loading={loading}
            onRefresh={() => void refreshTokens()}
            onDone={() => {
              void refreshTokens();
              void onRefreshPublic?.();
            }}
          />
          <LiquidityCard
            lang={lang}
            transport={transport}
            publicKeypair={publicKeypair}
            utxos={utxos}
            pools={pools}
            allTokens={allTokens}
            tipHeight={tipHeight}
            genesisHash={genesisHash}
            chainId={chainId}
            onDone={() => {
              void refreshTokens();
              void onRefreshPublic?.();
            }}
          />
        </>
      ) : null}
    </div>
  );
}

// ───────────────────────────── Create Token card ─────────────────────────────

export function CreateTokenCard({
  lang,
  transport,
  publicKeypair,
  utxos,
  genesisHash,
  chainId,
  onDone,
}: {
  lang: Lang;
  transport: TransportController;
  publicKeypair: PublicEd25519Keypair | null;
  utxos: readonly SpendableUtxo[];
  genesisHash: string | null;
  chainId: string | null;
  onDone: () => void;
}) {
  const fa = lang === 'fa';
  const [form, setForm] = useState<CreateTokenFormState>(EMPTY_CREATE_TOKEN_FORM);
  const [icon, setIcon] = useState<ProcessedIcon | null>(null);
  const [iconError, setIconError] = useState<string | null>(null);
  const [state, setState] = useState<ActionState>({ phase: 'idle' });
  const [touched, setTouched] = useState(false);

  const validation = useMemo(() => validateCreateTokenForm(form), [form]);
  const spendableLem = utxos.reduce((s, u) => s + u.valueLem, 0n);
  const feeOk = spendableLem >= ASSET_CREATION_FEE_LEM;

  const onPickIcon = async (file: File | null) => {
    setIconError(null);
    setIcon(null);
    if (!file) return;
    try {
      const processed = await processIconFile(file);
      setIcon(processed);
    } catch (e) {
      setIconError(errMsg(e));
    }
  };

  const handleCreate = async () => {
    setTouched(true);
    if (!publicKeypair) {
      setState({ phase: 'error', code: 'E-0702', message: 'wallet key not unlocked' });
      return;
    }
    if (!genesisHash || !chainId) {
      setState({ phase: 'error', code: 'E-0404', message: 'node genesis/chain_id not loaded yet — refresh node status first' });
      return;
    }
    const v = validateCreateTokenForm(form);
    if (!v.ok) {
      setState({ phase: 'error', code: 'E-1103', message: v.message });
      return;
    }
    if (!feeOk) {
      setState({ phase: 'error', code: 'E-0102', message: 'insufficient public LEC for the 5 LEC creation fee' });
      return;
    }
    setState({ phase: 'busy' });
    try {
      let iconShaHex: string | null = null;
      let iconMimeCode = 0;
      if (icon) {
        const client = new IndexerClient(transport);
        const up = await client.uploadTokenIcon(icon.bytes, icon.mime);
        const sha = up.icon?.sha256 ?? up.sha256;
        if (!sha || !/^[0-9a-f]{64}$/.test(sha)) throw new Error('icon upload returned no sha256');
        iconShaHex = sha;
        iconMimeCode = iconMimeToCode(up.icon?.mime ?? icon.mime);
      }
      const sel = selectUtxosForNet(utxos, ASSET_CREATION_FEE_LEM);
      if (!sel.ok) throw new Error(`insufficient public LEC (${sel.reason})`);
      const outputs: UtxoOutput[] = sel.change > 0n ? changeOutputs(sel.change, publicKeypair.accountId) : [];
      if (outputs.length > MAX_ASSET_OP_OUTPUTS) throw new Error('change requires too many outputs');
      const tx: LectK1TxData = {
        op: LECTK1_OP_CREATE,
        chainIdHash: chainIdHashOf(chainId),
        genesisHash: hexToBytesStrict(genesisHash, 32),
        networkId: LECT1_NETWORK_ID,
        expiryHeight: 0n,
        signerPk: publicKeypair.publicKey,
        nonce: randomNonce(),
        signature: new Uint8Array(64),
        name: v.value.name,
        symbol: v.value.symbol,
        decimals: v.value.decimals,
        initialSupply: v.value.initialSupply,
        maxSupply: v.value.maxSupply,
        flags: v.value.flags,
        iconMimeCode,
        iconSha256: iconShaHex ? hexToBytesStrict(iconShaHex, 32) : null,
        description: v.value.description,
        creationFeeLem: ASSET_CREATION_FEE_LEM,
        inputs: sel.inputs,
        outputs,
      };
      const signed = await signLectK1Tx(tx, publicKeypair);
      const client = new IndexerClient(transport);
      const res = await client.submitLectK1(signed.bytes);
      setState({
        phase: 'ok',
        txid: res.txid ?? signed.txidHex,
        message: `created ${v.value.symbol} · asset_id ${signed.assetId ?? ''}`,
      });
      setForm(EMPTY_CREATE_TOKEN_FORM);
      setIcon(null);
      setTouched(false);
      onDone();
    } catch (e) {
      setState({ phase: 'error', code: errCode(e), message: errMsg(e) });
    }
  };

  return (
    <SectionCard
      title={fa ? 'ساخت توکن جدید (LECTK1)' : 'Create Token (LECTK1)'}
      subtitle={fa ? 'کارمزد ۵ LEC — سوخته می‌شود؛ شبکهٔ کارمزد صفر' : '5 LEC creation fee — burned (network fee 0)'}
      testId="create-token-card"
    >
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label={fa ? 'نام (۱ تا ۳۲ بایت)' : 'Name (1–32 bytes)'} error={touched && !validation.ok && validation.field === 'name' ? validation.message : undefined}>
          <input
            className={inputClass}
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
            data-testid="create-token-name"
            placeholder="Lemonz Demo"
          />
        </Field>
        <Field label={fa ? 'نماد [A-Z0-9]{2,10}' : 'Symbol [A-Z0-9]{2,10}'} error={touched && !validation.ok && validation.field === 'symbol' ? validation.message : undefined}>
          <input
            className={inputClass}
            dir="ltr"
            value={form.symbol}
            onChange={(e) => setForm({ ...form, symbol: e.target.value.toUpperCase() })}
            data-testid="create-token-symbol"
            placeholder="LEMD"
          />
        </Field>
        <Field
          label={fa ? 'اعشار (۰..۹ — پس از ساخت تغییرناپذیر)' : 'Decimals (0..9 — immutable after create)'}
          error={touched && !validation.ok && validation.field === 'decimals' ? validation.message : undefined}
        >
          <input
            className={inputClass}
            dir="ltr"
            inputMode="numeric"
            value={form.decimals}
            onChange={(e) => setForm({ ...form, decimals: e.target.value.replace(/[^0-9]/g, '').slice(0, 1) })}
            data-testid="create-token-decimals"
          />
        </Field>
        <Field
          label={fa ? 'عرضهٔ اولیه (واحد پایه)' : 'Initial supply (base units)'}
          error={touched && !validation.ok && validation.field === 'initialSupply' ? validation.message : undefined}
        >
          <input
            className={inputClass}
            dir="ltr"
            inputMode="numeric"
            value={form.initialSupply}
            onChange={(e) => setForm({ ...form, initialSupply: e.target.value.replace(/[^0-9]/g, '') })}
            data-testid="create-token-initial"
            placeholder="1000000000000000000"
          />
        </Field>
        <Field
          label={fa ? 'حداکثر عرضه (واحد پایه)' : 'Max supply (base units)'}
          error={touched && !validation.ok && validation.field === 'maxSupply' ? validation.message : undefined}
        >
          <input
            className={inputClass}
            dir="ltr"
            inputMode="numeric"
            value={form.maxSupply}
            onChange={(e) => setForm({ ...form, maxSupply: e.target.value.replace(/[^0-9]/g, '') })}
            data-testid="create-token-max"
            placeholder="1000000000000000000"
          />
        </Field>
        <Field
          label={fa ? 'توضیحات (≤ ۲۵۶ بایت)' : 'Description (≤ 256 bytes)'}
          error={touched && !validation.ok && validation.field === 'description' ? validation.message : undefined}
        >
          <input
            className={inputClass}
            value={form.description}
            onChange={(e) => setForm({ ...form, description: e.target.value })}
            data-testid="create-token-description"
            placeholder={fa ? 'توکن آزمایشی — نه دارایی واقعی' : 'Test token — not a real asset'}
          />
        </Field>
      </div>

      <div className="mt-3 flex flex-wrap gap-4">
        <label className="flex items-center gap-2 text-xs text-fg2">
          <input
            type="checkbox"
            checked={form.mintable}
            onChange={(e) => setForm({ ...form, mintable: e.target.checked })}
            data-testid="create-token-mintable"
          />
          {fa ? 'قابل ضرب (Mintable)' : 'Mintable'}
        </label>
        <label className="flex items-center gap-2 text-xs text-fg2">
          <input
            type="checkbox"
            checked={form.freezable}
            onChange={(e) => setForm({ ...form, freezable: e.target.checked })}
            data-testid="create-token-freezable"
          />
          {fa ? 'قابل انسداد (Freezable)' : 'Freezable'}
        </label>
        <label className="flex items-center gap-2 text-xs text-fg2">
          <input
            type="checkbox"
            checked={!form.metadataMutable}
            onChange={(e) => setForm({ ...form, metadataMutable: !e.target.checked })}
            data-testid="create-token-metadata-immutable"
          />
          {fa ? 'متادیتای تغییرناپذیر (Immutable metadata)' : 'Immutable metadata'}
        </label>
      </div>
      {!form.mintable ? (
        <p className="mt-2 text-xs text-warning" data-testid="create-token-mintable-note">
          {fa
            ? 'اختیار ضرب هنگام ساخت همیشه به کلید شما داده می‌شود؛ برای عرضهٔ ثابت، بلافاصله پس از ساخت در «توکن‌های من» → Renounce mint authority را امضا کنید.'
            : 'Mint authority is always assigned to your key at creation; to make supply fixed, submit Renounce mint authority in “My Tokens” right after creating.'}
        </p>
      ) : null}

      <div className="mt-3">
        <Field label={fa ? 'آیکون (PNG/WebP — حداکثر ۳۲KB، ≤۲۵۶×۲۵۶)' : 'Icon (PNG/WebP — ≤32 KiB, ≤256×256)'}>
          <input
            type="file"
            accept="image/png,image/webp"
            className="text-xs text-fg2"
            onChange={(e) => void onPickIcon(e.target.files?.[0] ?? null)}
            data-testid="create-token-icon-input"
          />
        </Field>
        {iconError ? <p className="mt-1 text-xs text-danger" data-testid="create-token-icon-error">{iconError}</p> : null}
        {icon ? (
          <p className="mt-1 text-xs text-success" data-testid="create-token-icon-ok">
            {icon.mime} · {icon.width}×{icon.height} · {icon.bytes.length} B{icon.reencoded ? ' · re-encoded (EXIF stripped)' : ''}
          </p>
        ) : null}
      </div>

      <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs text-fg2" data-testid="create-token-fee-preview">
        <div className="flex flex-wrap justify-between gap-2">
          <span>{fa ? 'کارمزد ساخت (سوخته می‌شود)' : 'Creation fee (burned)'}</span>
          <bdi dir="ltr" className="font-mono font-semibold text-fg">{formatLem(ASSET_CREATION_FEE_LEM)} LEC</bdi>
        </div>
        <p className="mt-1 text-fg3">
          {fa
            ? 'عمومی — نه خصوصی: نام، نماد و موجودی‌ها روی زنجیرهٔ عمومی دیده می‌شوند.'
            : 'Public — not private: name, symbol and balances are visible on the public ledger.'}
        </p>
      </div>

      {state.phase === 'error' ? <ErrorCard code={state.code} lang={lang} className="mt-3" /> : null}
      {state.phase === 'error' && state.message ? (
        <p className="mt-1 break-all text-xs text-fg3" data-testid="create-token-error-message">{state.message}</p>
      ) : null}
      {state.phase === 'ok' ? (
        <Banner tone="success" className="mt-3">
          <span data-testid="create-token-success">{state.message}</span>
        </Banner>
      ) : null}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={() => void handleCreate()} disabled={state.phase === 'busy'} data-testid="create-token-submit">
          {state.phase === 'busy' ? (fa ? 'در حال امضا و ارسال…' : 'Signing & submitting…') : fa ? 'ساخت توکن (۵ LEC)' : 'Create Token (5 LEC)'}
        </Button>
        {!feeOk ? (
          <span className="text-xs text-warning" data-testid="create-token-fee-short">
            {fa ? 'موجودی عمومی LEC کافی نیست (۵ LEC لازم است)' : 'Not enough public LEC (5 LEC required)'}
          </span>
        ) : null}
      </div>
    </SectionCard>
  );
}

// ───────────────────────────── Owner Dashboard ─────────────────────────────

export function OwnerDashboardCard({
  lang,
  transport,
  publicKeypair,
  tokens,
  allTokens,
  loading,
  error,
  onRefresh,
}: {
  lang: Lang;
  transport: TransportController;
  publicKeypair: PublicEd25519Keypair | null;
  tokens: TokenView[];
  allTokens: TokenView[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}) {
  const fa = lang === 'fa';
  const [selectedId, setSelectedId] = useState<string>('');
  useEffect(() => {
    if (tokens.length > 0 && !tokens.some((t) => t.asset_id === selectedId)) {
      setSelectedId(tokens[0]?.asset_id ?? '');
    }
  }, [tokens, selectedId]);
  const selected = tokens.find((t) => t.asset_id === selectedId) ?? null;
  const [action, setAction] = useState<'mint' | 'burn' | 'freeze' | 'unfreeze' | 'metadata' | 'lock' | 'ownership' | 'renounce'>('mint');
  const [amount, setAmount] = useState('');
  const [target, setTarget] = useState('');
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newOwnerPk, setNewOwnerPk] = useState('');
  const [state, setState] = useState<ActionState>({ phase: 'idle' });
  void allTokens; void transport;

  useEffect(() => {
    if (selected) {
      setNewName(selected.name);
      setNewDesc(selected.description ?? '');
    }
    setState({ phase: 'idle' });
  }, [selectedId]); // eslint-disable-line react-hooks/exhaustive-deps


  return (
    <SectionCard
      title={fa ? 'داشبورد مالک — توکن‌های من' : 'My Tokens — Owner Dashboard'}
      subtitle={fa ? 'امضا با کلید Ed25519 ولت بازشده — بدون رمز یا حساب مرکزی' : 'Signed with your unlocked Vault Ed25519 key — no passwords or accounts'}
      testId="owner-dashboard"
    >
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Button variant="secondary" onClick={onRefresh} disabled={loading} data-testid="owner-refresh">
          {fa ? 'به‌روزرسانی' : 'Refresh'}
        </Button>
      </div>
      {error ? <ErrorCard code={error} lang={lang} /> : null}
      {!error && tokens.length === 0 && !loading ? (
        <div className="rounded-card border border-borderSubtle bg-canvas p-4 text-sm text-fg2" data-testid="owner-empty">
          {fa ? 'هنوز مالک هیچ توکنی نیستید.' : 'You do not own any token yet.'}
        </div>
      ) : null}
      {tokens.length > 0 ? (
        <>
          <Field label={fa ? 'توکن' : 'Token'}>
            <select
              className={inputClass}
              value={selectedId}
              onChange={(e) => setSelectedId(e.target.value)}
              data-testid="owner-token-select"
            >
              {tokens.map((t) => (
                <option key={t.asset_id} value={t.asset_id}>
                  {t.symbol} · {shortAssetId(t.asset_id)}
                </option>
              ))}
            </select>
          </Field>
          {selected ? (
            <div className="mt-2 flex items-center gap-3 rounded-card border border-borderSubtle bg-canvas p-2 text-xs">
              <TokenLogo assetId={selected.asset_id} iconUrl={selected.icon?.url ?? null} size={32} />
              <div>
                <div className="font-semibold text-fg">{selected.name} ({selected.symbol})</div>
                <bdi dir="ltr" className="font-mono text-[11px] text-fg3">{selected.asset_id}</bdi>
                <div className="text-fg3">
                  supply {formatTokenAmount(selected.total_supply, selected.decimals)} / max {formatTokenAmount(selected.max_supply, selected.decimals)}
                  {selected.mint_authority_pkh === null ? ' · mint renounced' : ''}
                </div>
              </div>
            </div>
          ) : null}
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label={fa ? 'عملیات' : 'Action'}>
              <select
                className={inputClass}
                value={action}
                onChange={(e) => setAction(e.target.value as typeof action)}
                data-testid="owner-action-select"
              >
                <option value="mint">Mint</option>
                <option value="burn">Burn</option>
                <option value="freeze">Freeze</option>
                <option value="unfreeze">Unfreeze</option>
                <option value="metadata">Update metadata</option>
                <option value="lock">Lock metadata</option>
                <option value="ownership">Transfer ownership</option>
                <option value="renounce">Renounce mint authority</option>
              </select>
            </Field>
            {action === 'mint' || action === 'burn' ? (
              <Field label={fa ? 'مقدار (واحد پایه)' : 'Amount (base units)'}>
                <input className={inputClass} dir="ltr" inputMode="numeric" value={amount}
                  onChange={(e) => setAmount(e.target.value.replace(/[^0-9]/g, ''))} data-testid="owner-amount" />
              </Field>
            ) : null}
            {action === 'mint' || action === 'freeze' || action === 'unfreeze' ? (
              <Field label={action === 'mint' ? (fa ? 'حساب گیرنده (۴۰hex)' : 'To account (40 hex)') : fa ? 'حساب هدف (۴۰hex)' : 'Target account (40 hex)'}>
                <input className={inputClass} dir="ltr" value={target}
                  onChange={(e) => setTarget(e.target.value.trim().toLowerCase())} data-testid="owner-target"
                  placeholder={publicKeypair?.accountIdHex ?? ''} />
              </Field>
            ) : null}
            {action === 'metadata' ? (
              <>
                <Field label={fa ? 'نام جدید' : 'New name'}>
                  <input className={inputClass} value={newName} onChange={(e) => setNewName(e.target.value)} data-testid="owner-new-name" />
                </Field>
                <Field label={fa ? 'توضیحات جدید' : 'New description'}>
                  <input className={inputClass} value={newDesc} onChange={(e) => setNewDesc(e.target.value)} data-testid="owner-new-desc" />
                </Field>
              </>
            ) : null}
            {action === 'ownership' ? (
              <Field label={fa ? 'کلید عمومی مالک جدید (۶۴hex)' : 'New owner public key (64 hex)'}>
                <input className={inputClass} dir="ltr" value={newOwnerPk}
                  onChange={(e) => setNewOwnerPk(e.target.value.trim().toLowerCase())} data-testid="owner-new-pk" />
              </Field>
            ) : null}
          </div>

          <p className="mt-1 text-[11px] text-fg3">
            {fa
              ? 'توجه: «Lock metadata» و «Renounce mint authority» برگشت‌ناپذیرند.'
              : 'Note: “Lock metadata” and “Renounce mint authority” are irreversible.'}
          </p>
          {action === 'lock' || action === 'renounce' ? (
            <Banner tone="warn" className="mt-3" data-testid="owner-irreversible-warning">
              {action === 'lock'
                ? fa
                  ? '⚠️ برگشت‌ناپذیر: قفل‌کردن متادیتا برای همیشه نام/توضیحات/آیکون را ثابت می‌کند.'
                  : '⚠️ Irreversible: locking metadata freezes name/description/icon forever.'
                : fa
                  ? '⚠️ برگشت‌ناپذیر: لغو اختیار ضرب برای همیشه supply را ثابت می‌کند؛ دیگر هرگز نمی‌توانید توکن ضرب کنید.'
                  : '⚠️ Irreversible: renouncing mint authority fixes the supply forever; you can never mint again.'}
            </Banner>
          ) : null}

          {state.phase === 'error' ? <ErrorCard code={state.code} lang={lang} className="mt-3" /> : null}
          {state.phase === 'error' ? <p className="mt-1 break-all text-xs text-fg3">{state.message}</p> : null}
          {state.phase === 'ok' ? (
            <Banner tone="success" className="mt-3">
              <span data-testid="owner-action-success">{state.message} · txid {state.txid}</span>
            </Banner>
          ) : null}

          <div className="mt-3">
            <OwnerActionButton
              lang={lang}
              action={action}
              selected={selected as TokenView}
              publicKeypair={publicKeypair}
              amount={amount}
              target={target || publicKeypair?.accountIdHex || ''}
              newName={newName}
              newDesc={newDesc}
              newOwnerPk={newOwnerPk}
              transport={transport}
              onState={setState}
              onDone={onRefresh}
            />
          </div>
        </>
      ) : null}
    </SectionCard>
  );
}

/** Build the exact signed payload for any owner-dashboard action (pure, testable). */
export function buildOwnerActionTx(args: {
  action: 'mint' | 'burn' | 'freeze' | 'unfreeze' | 'metadata' | 'lock' | 'ownership' | 'renounce';
  selected: TokenView;
  publicKeypair: PublicEd25519Keypair;
  amount: bigint;
  target: string;
  newName: string;
  newDesc: string;
  newOwnerPk: string;
  chainId: string;
  genesisHash: string;
  nonce: bigint;
}): LectK1TxData {
  const assetId = assetIdHexToBytes(args.selected.asset_id);
  const base: LectK1TxData = {
    op: LECTK1_OP_MINT,
    chainIdHash: chainIdHashOf(args.chainId),
    genesisHash: hexToBytesStrict(args.genesisHash, 32),
    networkId: LECT1_NETWORK_ID,
    expiryHeight: 0n,
    signerPk: args.publicKeypair.publicKey,
    nonce: args.nonce,
    signature: new Uint8Array(64),
    assetId,
  };
  switch (args.action) {
    case 'mint':
      return { ...base, op: LECTK1_OP_MINT, toAccount: hexToBytesStrict(args.target, 20), amount: args.amount };
    case 'burn':
      return { ...base, op: LECTK1_OP_BURN, amount: args.amount };
    case 'freeze':
      return { ...base, op: LECTK1_OP_FREEZE, targetAccount: hexToBytesStrict(args.target, 20) };
    case 'unfreeze':
      return { ...base, op: LECTK1_OP_UNFREEZE, targetAccount: hexToBytesStrict(args.target, 20) };
    case 'metadata':
      return {
        ...base,
        op: LECTK1_OP_UPDATE_METADATA,
        name: args.newName.trim(),
        description: args.newDesc,
        iconMimeCode: iconMimeToCode(args.selected.icon_mime),
        iconSha256: args.selected.icon_sha256 ? hexToBytesStrict(args.selected.icon_sha256, 32) : null,
      };
    case 'lock':
      return { ...base, op: LECTK1_OP_LOCK_METADATA };
    case 'ownership':
      return { ...base, op: LECTK1_OP_TRANSFER_OWNERSHIP, newOwnerPk: hexToBytesStrict(args.newOwnerPk, 32) };
    case 'renounce':
    default:
      return { ...base, op: LECTK1_OP_RENOUNCE_AUTHORITY, scope: 1 };
  }
}

/**
 * Single entry button for owner actions. Kept as a small component so the actual
 * signing/submission logic is isolated and easy to test.
 */
export function OwnerActionButton({
  lang,
  action,
  selected,
  publicKeypair,
  amount,
  target,
  newName,
  newDesc,
  newOwnerPk,
  transport,
  onState,
  onDone,
}: {
  lang: Lang;
  action: 'mint' | 'burn' | 'freeze' | 'unfreeze' | 'metadata' | 'lock' | 'ownership' | 'renounce';
  selected: TokenView;
  publicKeypair: PublicEd25519Keypair | null;
  amount: string;
  target: string;
  newName: string;
  newDesc: string;
  newOwnerPk: string;
  transport: TransportController;
  onState: (s: ActionState) => void;
  onDone: () => void;
}) {
  const fa = lang === 'fa';
  const [busy, setBusy] = useState(false);
  void transport;
  const run = async () => {
    if (!publicKeypair) {
      onState({ phase: 'error', code: 'E-0702', message: 'wallet key not locked/unavailable' });
      return;
    }
    setBusy(true);
    onState({ phase: 'busy' });
    try {
      const amt = /^\d{1,17}$/.test(amount.trim()) ? BigInt(amount.trim()) : 0n;
      if ((action === 'mint' || action === 'burn') && (amt <= 0n || amt > ASSET_MAX_SUPPLY_BASE)) {
        throw new Error('AMOUNT_INVALID: amount must be a positive base-unit integer');
      }
      if ((action === 'mint' || action === 'freeze' || action === 'unfreeze') && !/^[0-9a-f]{40}$/.test(target)) {
        throw new Error('ACCOUNT_INVALID: account must be 40 hex chars');
      }
      if (action === 'metadata') {
        validateAssetNameBytes(utf8Encode(newName.trim()));
        validateAssetDescriptionBytes(utf8Encode(newDesc));
      }
      if (action === 'ownership' && !/^[0-9a-f]{64}$/.test(newOwnerPk)) {
        throw new Error('PUBKEY_INVALID: new owner public key must be 64 hex chars');
      }
      // NOTE: owner actions need the node's genesis + chain_id; they are filled by the caller's liveNode
      // through the token context snapshot below.
      const ctx = OWNER_CONTEXT;
      if (!ctx.genesisHash || !ctx.chainId) throw new Error('E-0404: node genesis/chain_id not loaded yet');
      const tx = buildOwnerActionTx({
        action,
        selected,
        publicKeypair,
        amount: amt,
        target,
        newName,
        newDesc,
        newOwnerPk,
        chainId: ctx.chainId,
        genesisHash: ctx.genesisHash,
        nonce: randomNonce(),
      });
      const signed = await signLectK1Tx(tx, publicKeypair);
      const res = await new IndexerClient(transport).submitLectK1(signed.bytes);
      onState({ phase: 'ok', txid: res.txid ?? signed.txidHex, message: `${action} submitted for ${selected.symbol}` });
      onDone();
    } catch (e) {
      onState({ phase: 'error', code: errCode(e), message: errMsg(e) });
    }
    setBusy(false);
  };
  return (
    <Button onClick={() => void run()} disabled={busy} data-testid="owner-action-submit">
      {busy ? (fa ? 'در حال امضا…' : 'Signing…') : fa ? 'امضا و ارسال' : 'Sign & submit'}
    </Button>
  );
}

/** Live node context used by owner actions (set once by TokensScreen via a tiny module store). */
export const OWNER_CONTEXT: { genesisHash: string | null; chainId: string | null; tipHeight: number | null } = {
  genesisHash: null,
  chainId: null,
  tipHeight: null,
};

// ───────────────────────────── Swap (AMM) card ─────────────────────────────

/** Pure reserve-based swap preview (exact BigInt, mirrors the on-chain math). */
export function computeSwapPreview(
  pool: PoolView,
  direction: 0 | 1,
  amountIn: bigint,
  slippageBps: number,
): { out: bigint; impactBps: number; minReceived: bigint } | null {
  if (amountIn <= 0n) return null;
  const reserveIn = BigInt(direction === 0 ? pool.reserve_a : pool.reserve_b);
  const reserveOut = BigInt(direction === 0 ? pool.reserve_b : pool.reserve_a);
  try {
    const out = getAmountOut(amountIn, reserveIn, reserveOut);
    if (out <= 0n) return null;
    const impactBps = priceImpactBps(amountIn, reserveIn, reserveOut, out);
    const minReceived = (out * BigInt(10000 - slippageBps)) / 10000n;
    return { out, impactBps, minReceived };
  } catch {
    return null;
  }
}

export function SwapCard({
  lang,
  transport,
  publicKeypair,
  utxos,
  pools,
  poolsError,
  tipHeight,
  genesisHash,
  chainId,
  loading,
  onRefresh,
  onDone,
}: {
  lang: Lang;
  transport: TransportController;
  publicKeypair: PublicEd25519Keypair | null;
  utxos: readonly SpendableUtxo[];
  pools: PoolView[];
  poolsError: string | null;
  tipHeight: number | null;
  genesisHash: string | null;
  chainId: string | null;
  loading: boolean;
  onRefresh: () => void;
  onDone: () => void;
}) {
  const fa = lang === 'fa';
  OWNER_CONTEXT.genesisHash = genesisHash;
  OWNER_CONTEXT.chainId = chainId;
  OWNER_CONTEXT.tipHeight = tipHeight;
  const [pairId, setPairId] = useState(() => pools[0]?.pair_id ?? '');
  useEffect(() => {
    if (pools.length > 0 && !pools.some((p) => p.pair_id === pairId)) setPairId(pools[0]?.pair_id ?? '');
  }, [pools, pairId]);
  const pool = pools.find((p) => p.pair_id === pairId) ?? null;
  const [direction, setDirection] = useState<0 | 1>(0);
  const [amountIn, setAmountIn] = useState('');
  const [slippageBps, setSlippageBps] = useState<50 | 100 | 300>(50);
  const [deadlineBlocks, setDeadlineBlocks] = useState('40');
  const [quote, setQuote] = useState<PoolQuoteResponse | null>(null);
  const [quoteState, setQuoteState] = useState<'idle' | 'loading' | 'error'>('idle');
  const [state, setState] = useState<ActionState>({ phase: 'idle' });
  const [busy, setBusy] = useState(false);

  const inAsset = pool ? (direction === 0 ? pool.asset_a : pool.asset_b) : null;
  const outAsset = pool ? (direction === 0 ? pool.asset_b : pool.asset_a) : null;
  const reserveIn = pool ? BigInt(direction === 0 ? pool.reserve_a : pool.reserve_b) : 0n;
  const reserveOut = pool ? BigInt(direction === 0 ? pool.reserve_b : pool.reserve_a) : 0n;
  const amountBig = /^\d{1,17}$/.test(amountIn.trim()) ? BigInt(amountIn.trim()) : null;
  const liveQuote = useMemo(() => {
    if (!pool || reserveIn <= 0n || reserveOut <= 0n || amountBig === null || amountBig <= 0n) return null;
    const p = computeSwapPreview(pool, direction, amountBig, slippageBps);
    return p ? { out: p.out, impact: p.impactBps, minOut: p.minReceived } : null;
  }, [pool, direction, reserveIn, reserveOut, amountBig, slippageBps]);

  const fillQuote = async () => {
    if (!pool || amountBig === null || amountBig <= 0n) return;
    setQuoteState('loading');
    try {
      const q = await new IndexerClient(transport).quoteSwap(pool.pair_id, direction, amountBig);
      setQuote(q);
      setQuoteState('idle');
    } catch {
      setQuote(null);
      setQuoteState('error');
    }
  };

  // Use server quote when it matches the current direction/amount, otherwise the local BigInt quote.
  const shownOut = quote && quote.direction === direction && quote.amount_in === amountIn.trim() ? { out: BigInt(quote.amount_out), impact: quote.price_impact_bps } : liveQuote ? { out: liveQuote.out, impact: liveQuote.impact } : null;
  const minReceived = shownOut ? (shownOut.out * BigInt(10000 - slippageBps)) / 10000n : 0n;
  const impactColor = !shownOut ? '' : shownOut.impact >= 1000 ? 'text-danger' : shownOut.impact >= 300 ? 'text-warning' : 'text-success';

  const spendableLem = utxos.reduce((s, u) => s + u.valueLem, 0n);
  const inIsLec = inAsset?.native === true;
  const outIsLec = outAsset?.native === true;

  const handleSwap = async () => {
    if (!pool || !publicKeypair || !shownOut || amountBig === null || amountBig <= 0n) return;
    if (!genesisHash || !chainId || tipHeight === null) {
      setState({ phase: 'error', code: 'E-0404', message: 'node genesis/height not loaded yet' });
      return;
    }
    if (minReceived <= 0n) {
      setState({ phase: 'error', code: 'E-1103', message: 'Min Received is 0 — increase amount or slippage' });
      return;
    }
    if (inIsLec && spendableLem < amountBig) {
      setState({ phase: 'error', code: 'E-0102', message: 'insufficient public LEC balance' });
      return;
    }
    const deadline = Math.min(720, Math.max(1, Number(deadlineBlocks) || 40));
    setBusy(true);
    setState({ phase: 'busy' });
    try {
      let inputs: UtxoInput[] = [];
      let outputs: UtxoOutput[] = [];
      if (inIsLec) {
        const sel = selectUtxosForNet(utxos, amountBig);
        if (!sel.ok) throw new Error(`insufficient LEC (${sel.reason})`);
        inputs = sel.inputs;
        outputs = sel.change > 0n ? changeOutputs(sel.change, publicKeypair.accountId) : [];
      } else if (outIsLec) {
        outputs = [{ valueLem: shownOut.out, accountId: new Uint8Array(publicKeypair.accountId) }];
      }
      const tx: LecAmm1TxData = {
        op: LECAMM1_OP_SWAP,
        chainIdHash: chainIdHashOf(chainId),
        genesisHash: hexToBytesStrict(genesisHash, 32),
        networkId: LECT1_NETWORK_ID,
        expiryHeight: BigInt(tipHeight + deadline),
        signerPk: publicKeypair.publicKey,
        nonce: randomNonce(),
        signature: new Uint8Array(64),
        assetA: assetIdHexToBytes(pool.asset_a.asset_id),
        assetB: assetIdHexToBytes(pool.asset_b.asset_id),
        direction,
        amountIn: amountBig,
        minAmountOut: minReceived,
        inputs,
        outputs,
      };
      const signed = await signLecAmm1Tx(tx, publicKeypair);
      const res = await new IndexerClient(transport).submitLecAmm1(signed.bytes);
      setState({ phase: 'ok', txid: res.txid ?? signed.txidHex, message: `swap submitted on ${pairId.slice(0, 8)}…` });
      setAmountIn('');
      setQuote(null);
      onDone();
    } catch (e) {
      setState({ phase: 'error', code: errCode(e), message: errMsg(e) });
    }
    setBusy(false);
  };

  return (
    <SectionCard
      title={fa ? 'مبادلهٔ AMM (x·y=k)' : 'Swap (AMM x·y=k)'}
      subtitle={fa ? 'قیمت فقط نسبت زندهٔ ذخایر استخر است — هیچ اوراکل دلاری وجود ندارد' : 'Price is the live pool reserve ratio only — no USD oracle'}
      testId="swap-card"
    >
      <Banner tone="info" className="mb-3" data-testid="swap-honest-notice">
        {fa
          ? 'در v1، توکن‌ها و معاملات AMM عمومی/شفاف (`tut…`) هستند، نه Shielded.'
          : 'In v1, token & AMM swaps are Public/Transparent (`tut…`), not shielded.'}
      </Banner>
      {poolsError ? <ErrorCard code={poolsError} lang={lang} /> : null}
      {!poolsError && pools.length === 0 && !loading ? (
        <div className="rounded-card border border-borderSubtle bg-canvas p-4 text-sm text-fg2" data-testid="swap-empty">
          {fa ? 'هنوز استخری وجود ندارد. از پنل «افزودن نقدینگی» اولین استخر را بسازید.' : 'No AMM pools exist yet. Create the first pool in “Add Liquidity” below.'}
        </div>
      ) : null}
      {pools.length > 0 ? (
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <Field label={fa ? 'استخر' : 'Pool'}>
              <select className={inputClass} value={pairId} onChange={(e) => setPairId(e.target.value)} data-testid="swap-pool">
                {pools.map((p) => (
                  <option key={p.pair_id} value={p.pair_id}>
                    {p.asset_a.symbol} / {p.asset_b.symbol} {p.seed === 'official_testnet' ? '· TESTNET' : ''}
                  </option>
                ))}
              </select>
            </Field>
            <Field label={fa ? 'جهت' : 'Direction'}>
              <select className={inputClass} value={direction} onChange={(e) => setDirection(Number(e.target.value) === 1 ? 1 : 0)} data-testid="swap-direction">
                <option value={0}>{pool ? `${pool.asset_a.symbol} → ${pool.asset_b.symbol}` : 'A → B'}</option>
                <option value={1}>{pool ? `${pool.asset_b.symbol} → ${pool.asset_a.symbol}` : 'B → A'}</option>
              </select>
            </Field>
            <Field label={inAsset ? (fa ? `مقدار ${inAsset.symbol} (واحد پایه)` : `Amount ${inAsset.symbol} (base units)`) : 'Amount'}>
              <input className={inputClass} dir="ltr" inputMode="numeric" value={amountIn}
                onChange={(e) => setAmountIn(e.target.value.replace(/[^0-9]/g, ''))} data-testid="swap-amount" />
            </Field>
            <Field label={fa ? 'تلورانس لغزش' : 'Slippage tolerance'}>
              <div className="flex gap-1.5" data-testid="swap-slippage">
                {([50, 100, 300] as const).map((bps) => (
                  <button
                    key={bps}
                    type="button"
                    onClick={() => setSlippageBps(bps)}
                    data-testid={`swap-slippage-${bps}`}
                    aria-pressed={slippageBps === bps}
                    className={cx(
                      'rounded-field border px-2.5 py-1 font-mono text-xs',
                      slippageBps === bps ? 'border-accent/60 bg-accent/15 text-accent' : 'border-borderSubtle bg-surface1 text-fg2',
                    )}
                  >
                    {bps / 100}%
                  </button>
                ))}
              </div>
            </Field>
            <Field label={fa ? 'مهلت (بلاک، ≤ ۷۲۰)' : 'Deadline (blocks, ≤ 720)'}>
              <input className={inputClass} dir="ltr" inputMode="numeric" value={deadlineBlocks}
                onChange={(e) => setDeadlineBlocks(e.target.value.replace(/[^0-9]/g, '').slice(0, 3))} data-testid="swap-deadline" />
            </Field>
            <div className="flex items-end pb-2">
              <Button variant="secondary" onClick={() => void fillQuote()} disabled={!liveQuote} data-testid="swap-get-quote">
                {fa ? 'گرفتن قیمت زنده' : 'Live quote'}
              </Button>
            </div>
          </div>

          {pool ? (
            <div className="mt-2 text-[11px] text-fg3" data-testid="swap-reserves">
              reserves: <bdi dir="ltr" className="font-mono">{formatTokenAmount(pool.reserve_a, pool.asset_a.decimals)} {pool.asset_a.symbol}</bdi> ·{' '}
              <bdi dir="ltr" className="font-mono">{formatTokenAmount(pool.reserve_b, pool.asset_b.decimals)} {pool.asset_b.symbol}</bdi> · LP supply <bdi dir="ltr" className="font-mono">{pool.lp_supply}</bdi> · fee {pool.fee_bps} bps
            </div>
          ) : null}

          {shownOut ? (
            <div className="mt-3 grid grid-cols-2 gap-2 rounded-card border border-borderSubtle bg-canvas p-3 text-xs sm:grid-cols-3" data-testid="swap-quote-panel">
              <div>
                <div className="text-[10px] uppercase text-fg3">{fa ? 'دریافت تخمینی' : 'Estimated Out'}</div>
                <bdi dir="ltr" className="font-mono font-semibold tabular-nums text-fg" data-testid="swap-estimated-out">
                  {formatTokenAmount(shownOut.out, outAsset?.decimals ?? 0)}
                </bdi>
                <div className="text-[10px] text-fg3">{outAsset?.symbol}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-fg3">{fa ? 'اثر قیمت' : 'Price Impact'}</div>
                <bdi dir="ltr" className={cx('font-mono font-semibold tabular-nums', impactColor)} data-testid="swap-price-impact" data-impact-bps={shownOut.impact}>
                  {(shownOut.impact / 100).toFixed(2)}%
                </bdi>
              </div>
              <div>
                <div className="text-[10px] uppercase text-fg3">{fa ? 'حداقل دریافت' : 'Min Received'}</div>
                <bdi dir="ltr" className="font-mono font-semibold tabular-nums text-fg" data-testid="swap-min-received">
                  {formatTokenAmount(minReceived, outAsset?.decimals ?? 0)}
                </bdi>
              </div>
            </div>
          ) : null}
          {quoteState === 'error' ? <p className="mt-1 text-xs text-warning">{fa ? 'قیمت سرور در دسترس نیست — محاسبهٔ محلی BigInt استفاده شد.' : 'Server quote unavailable — local BigInt math used.'}</p> : null}

          {state.phase === 'error' ? <ErrorCard code={state.code} lang={lang} className="mt-3" /> : null}
          {state.phase === 'error' ? <p className="mt-1 break-all text-xs text-fg3">{state.message}</p> : null}
          {state.phase === 'ok' ? (
            <Banner tone="success" className="mt-3">
              <span data-testid="swap-success">{state.message} · txid {state.txid}</span>
            </Banner>
          ) : null}

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button onClick={() => void handleSwap()} disabled={busy || !shownOut || minReceived <= 0n} data-testid="swap-submit">
              {busy ? (fa ? 'در حال امضا…' : 'Signing…') : fa ? 'امضا و مبادله' : 'Sign & Swap'}
            </Button>
            <Button variant="secondary" onClick={onRefresh} disabled={loading} data-testid="swap-refresh">
              {fa ? 'به‌روزرسانی استخرها' : 'Refresh pools'}
            </Button>
            <span className="text-[11px] text-fg3">deadline_height = {tipHeight !== null ? tipHeight + Math.min(720, Math.max(1, Number(deadlineBlocks) || 40)) : '—'}</span>
          </div>
        </>
      ) : null}
    </SectionCard>
  );
}

// ───────────────────────────── Add / Remove Liquidity ─────────────────────────────

export function LiquidityCard({
  lang,
  transport,
  publicKeypair,
  utxos,
  pools,
  allTokens,
  tipHeight,
  genesisHash,
  chainId,
  onDone,
}: {
  lang: Lang;
  transport: TransportController;
  publicKeypair: PublicEd25519Keypair | null;
  utxos: readonly SpendableUtxo[];
  pools: PoolView[];
  allTokens: TokenView[];
  tipHeight: number | null;
  genesisHash: string | null;
  chainId: string | null;
  onDone: () => void;
}) {
  const fa = lang === 'fa';
  const [mode, setMode] = useState<'add' | 'remove'>('add');
  const [tokenId, setTokenId] = useState('');
  useEffect(() => {
    if (allTokens.length > 0 && !allTokens.some((t) => t.asset_id === tokenId)) setTokenId(allTokens[0]?.asset_id ?? '');
  }, [allTokens, tokenId]);
  const [poolId, setPoolId] = useState('');
  useEffect(() => {
    if (pools.length > 0 && !pools.some((p) => p.pair_id === poolId)) setPoolId(pools[0]?.pair_id ?? '');
  }, [pools, poolId]);
  const [lecAmount, setLecAmount] = useState('');
  const [tokAmount, setTokAmount] = useState('');
  const [lpBurn, setLpBurn] = useState('');
  const [slippageBps, setSlippageBps] = useState(50);
  const [state, setState] = useState<ActionState>({ phase: 'idle' });
  const [busy, setBusy] = useState(false);
  void transport;

  const selectedPool = pools.find((p) => p.pair_id === poolId) ?? null;
  const token = allTokens.find((t) => t.asset_id === tokenId) ?? null;
  const addPair = useMemo(() => {
    if (!token) return null;
    // LEC native (0x00…00) is always asset A for LEC/token pairs.
    return { assetAHex: '00'.repeat(32), assetBHex: token.asset_id };
  }, [token]);

  const submit = async () => {
    if (!publicKeypair) return;
    if (!genesisHash || !chainId || tipHeight === null) {
      setState({ phase: 'error', code: 'E-0404', message: 'node genesis/height not loaded yet' });
      return;
    }
    setBusy(true);
    setState({ phase: 'busy' });
    try {
      const deadline = BigInt(tipHeight + 40);
      let tx: LecAmm1TxData;
      if (mode === 'add') {
        if (!addPair || !token) throw new Error('AMOUNT_INVALID: choose a token first');
        const maxA = /^\d{1,17}$/.test(lecAmount.trim()) ? BigInt(lecAmount.trim()) : 0n;
        const maxB = /^\d{1,17}$/.test(tokAmount.trim()) ? BigInt(tokAmount.trim()) : 0n;
        if (maxA <= 0n || maxB <= 0n) throw new Error('AMOUNT_INVALID: LEC and token amounts must be > 0');
        const existing = pools.find(
          (p) => p.asset_a.asset_id === addPair.assetAHex && p.asset_b.asset_id === addPair.assetBHex,
        );
        let minLp: bigint;
        if (existing) {
          const calc = addLiquidityNext(maxA, maxB, BigInt(existing.reserve_a), BigInt(existing.reserve_b), BigInt(existing.lp_supply));
          minLp = (calc.lpUser * BigInt(10000 - slippageBps)) / 10000n;
          if (minLp <= 0n) minLp = 1n;
        } else {
          const first = addLiquidityFirst(maxA, maxB);
          minLp = (first.lpUser * BigInt(10000 - slippageBps)) / 10000n;
          if (minLp <= 0n) minLp = 1n;
        }
        const sel = selectUtxosForNet(utxos, maxA);
        if (!sel.ok) throw new Error(`insufficient LEC (${sel.reason})`);
        const outputs = sel.change > 0n ? changeOutputs(sel.change, publicKeypair.accountId) : [];
        tx = {
          op: LECAMM1_OP_ADD_LIQUIDITY,
          chainIdHash: chainIdHashOf(chainId),
          genesisHash: hexToBytesStrict(genesisHash, 32),
          networkId: LECT1_NETWORK_ID,
          expiryHeight: deadline,
          signerPk: publicKeypair.publicKey,
          nonce: randomNonce(),
          signature: new Uint8Array(64),
          assetA: assetIdHexToBytes(addPair.assetAHex),
          assetB: assetIdHexToBytes(addPair.assetBHex),
          maxA,
          maxB,
          minLp,
          inputs: sel.inputs,
          outputs,
        };
      } else {
        if (!selectedPool) throw new Error('POOL_NOT_FOUND: choose a pool first');
        const lp = /^\d{1,17}$/.test(lpBurn.trim()) ? BigInt(lpBurn.trim()) : 0n;
        if (lp <= 0n) throw new Error('AMOUNT_INVALID: lp_to_burn must be > 0');
        const rA = BigInt(selectedPool.reserve_a);
        const rB = BigInt(selectedPool.reserve_b);
        const S = BigInt(selectedPool.lp_supply);
        const calc = removeLiquidityCalc(lp, rA, rB, S);
        const minAOut = (calc.outA * BigInt(10000 - slippageBps)) / 10000n || 1n;
        const minBOut = (calc.outB * BigInt(10000 - slippageBps)) / 10000n || 1n;
        const aIsLec = selectedPool.asset_a.native === true;
        const outputs = aIsLec ? [{ valueLem: calc.outA, accountId: new Uint8Array(publicKeypair.accountId) }] : [];
        tx = {
          op: LECAMM1_OP_REMOVE_LIQUIDITY,
          chainIdHash: chainIdHashOf(chainId),
          genesisHash: hexToBytesStrict(genesisHash, 32),
          networkId: LECT1_NETWORK_ID,
          expiryHeight: deadline,
          signerPk: publicKeypair.publicKey,
          nonce: randomNonce(),
          signature: new Uint8Array(64),
          assetA: assetIdHexToBytes(selectedPool.asset_a.asset_id),
          assetB: assetIdHexToBytes(selectedPool.asset_b.asset_id),
          lpToBurn: lp,
          minAOut,
          minBOut,
          inputs: [],
          outputs,
        };
      }
      const signed = await signLecAmm1Tx(tx, publicKeypair);
      const res = await new IndexerClient(transport).submitLecAmm1(signed.bytes);
      setState({ phase: 'ok', txid: res.txid ?? signed.txidHex, message: mode === 'add' ? 'add_liquidity submitted' : 'remove_liquidity submitted' });
      onDone();
    } catch (e) {
      setState({ phase: 'error', code: errCode(e), message: errMsg(e) });
    }
    setBusy(false);
  };

  return (
    <SectionCard
      title={fa ? 'افزودن / برداشت نقدینگی (LP)' : 'Add / Remove Liquidity (LP)'}
      subtitle={fa ? 'سهم‌های LP در v1 قابل انتقال نیستند · حداقل ۱۰۰۰ LP برای همیشه قفل می‌شود' : 'LP shares are non-transferable in v1 · first 1,000 LP locked forever'}
      testId="liquidity-card"
    >
      <div className="mb-3 flex gap-2">
        <button type="button" onClick={() => setMode('add')} data-testid="liquidity-mode-add"
          className={cx('rounded-field border px-3 py-1 text-xs font-semibold', mode === 'add' ? 'border-accent/60 bg-accent/15 text-accent' : 'border-borderSubtle bg-surface1 text-fg2')}>
          {fa ? 'افزودن' : 'Add'}
        </button>
        <button type="button" onClick={() => setMode('remove')} data-testid="liquidity-mode-remove"
          className={cx('rounded-field border px-3 py-1 text-xs font-semibold', mode === 'remove' ? 'border-accent/60 bg-accent/15 text-accent' : 'border-borderSubtle bg-surface1 text-fg2')}>
          {fa ? 'برداشت' : 'Remove'}
        </button>
      </div>

      {mode === 'add' ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label={fa ? 'توکن (جفت با LEC)' : 'Token (paired with LEC)'}>
            <select className={inputClass} value={tokenId} onChange={(e) => setTokenId(e.target.value)} data-testid="liquidity-token">
              {allTokens.length === 0 ? <option value="">—</option> : null}
              {allTokens.map((t) => (
                <option key={t.asset_id} value={t.asset_id}>{t.symbol} · {shortAssetId(t.asset_id)}</option>
              ))}
            </select>
          </Field>
          <Field label={fa ? 'مقدار LEC (lem)' : 'LEC amount (lem)'}>
            <input className={inputClass} dir="ltr" inputMode="numeric" value={lecAmount}
              onChange={(e) => setLecAmount(e.target.value.replace(/[^0-9]/g, ''))} data-testid="liquidity-lec-amount" />
          </Field>
          <Field label={token ? `${token.symbol} (base units)` : 'Token amount (base units)'}>
            <input className={inputClass} dir="ltr" inputMode="numeric" value={tokAmount}
              onChange={(e) => setTokAmount(e.target.value.replace(/[^0-9]/g, ''))} data-testid="liquidity-token-amount" />
          </Field>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label={fa ? 'استخر' : 'Pool'}>
            <select className={inputClass} value={poolId} onChange={(e) => setPoolId(e.target.value)} data-testid="liquidity-pool">
              {pools.length === 0 ? <option value="">—</option> : null}
              {pools.map((p) => (
                <option key={p.pair_id} value={p.pair_id}>{p.asset_a.symbol} / {p.asset_b.symbol}</option>
              ))}
            </select>
          </Field>
          <Field label={fa ? 'مقدار LP برای سوزاندن' : 'LP amount to burn'}>
            <input className={inputClass} dir="ltr" inputMode="numeric" value={lpBurn}
              onChange={(e) => setLpBurn(e.target.value.replace(/[^0-9]/g, ''))} data-testid="liquidity-lp-burn" />
          </Field>
          {selectedPool ? (
            <div className="text-xs text-fg3 sm:col-span-2" data-testid="liquidity-remove-preview">
              LP supply {selectedPool.lp_supply} · reserves {selectedPool.reserve_a} / {selectedPool.reserve_b}
            </div>
          ) : null}
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Field label={fa ? 'لغزش (bps)' : 'Slippage (bps)'}>
          <select className={inputClass} value={slippageBps} onChange={(e) => setSlippageBps(Number(e.target.value))} data-testid="liquidity-slippage">
            <option value={50}>0.5% (50 bps)</option>
            <option value={100}>1% (100 bps)</option>
            <option value={300}>3% (300 bps)</option>
          </select>
        </Field>
      </div>

      {state.phase === 'error' ? <ErrorCard code={state.code} lang={lang} className="mt-3" /> : null}
      {state.phase === 'error' ? <p className="mt-1 break-all text-xs text-fg3">{state.message}</p> : null}
      {state.phase === 'ok' ? (
        <Banner tone="success" className="mt-3">
          <span data-testid="liquidity-success">{state.message} · txid {state.txid}</span>
        </Banner>
      ) : null}

      <div className="mt-3">
        <Button onClick={() => void submit()} disabled={busy} data-testid="liquidity-submit">
          {busy ? (fa ? 'در حال امضا…' : 'Signing…') : mode === 'add' ? (fa ? 'افزودن نقدینگی' : 'Add Liquidity') : fa ? 'برداشت نقدینگی' : 'Remove Liquidity'}
        </Button>
      </div>
    </SectionCard>
  );
}

void parseTokenAmount;
