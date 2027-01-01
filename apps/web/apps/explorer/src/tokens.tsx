/**
 * Phase 10 Wave 2B — Explorer `Tokens & Pools` tab (read-only).
 * Live `/v1/tokens` + `/v1/pools` with logos/identicons, anti-spoof badges,
 * reserves, LP supply, spot ratio and honest empty states.
 */
import { useEffect, useMemo, useState, type ReactElement } from 'react';
import {
  Banner,
  Button,
  ErrorCard,
  SectionCard,
  cx,
  formatTokenAmount,
  shortAssetId,
  type Lang,
  type MaspAssetView,
  type PoolView,
  type TokenView,
} from '@lec/core';
import { CopyHash } from '@lec/ui';

export function ExplorerTokenIdenticon({ assetId, size = 36 }: { assetId: string; size?: number }) {
  const cells = useMemo(() => {
    const clean = (assetId || '').toLowerCase().replace(/[^0-9a-f]/g, '').padEnd(32, '0');
    const grid: boolean[] = [];
    for (let row = 0; row < 5; row++) {
      for (let col = 0; col < 3; col++) {
        const bit = parseInt(clean[(row * 3 + col) % clean.length] ?? '0', 16);
        grid.push((bit >> (col % 4)) % 2 === 1);
      }
    }
    return { grid, color: `#${clean.slice(0, 6) || '888888'}` };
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
    <svg data-testid="explorer-token-identicon" width={size} height={size} viewBox="0 0 5 5" aria-label="identicon"
      className="shrink-0 rounded-md border border-borderSubtle bg-canvas">
      <rect x={0} y={0} width={5} height={5} fill="#0b0d10" />
      {rects}
    </svg>
  );
}

export function ExplorerTokenLogo({ assetId, iconUrl, size = 36 }: { assetId: string; iconUrl?: string | null; size?: number }) {
  const [failed, setFailed] = useState(false);
  useEffect(() => setFailed(false), [iconUrl]);
  if (iconUrl && !failed) {
    return (
      <img data-testid="explorer-token-logo" src={iconUrl} alt="" width={size} height={size} loading="lazy"
        className="shrink-0 rounded-md border border-borderSubtle bg-canvas object-cover" onError={() => setFailed(true)} />
    );
  }
  return <ExplorerTokenIdenticon assetId={assetId} size={size} />;
}

/**
 * Phase 14C — Explorer `/tokens` live list of registered MASP v3 private assets
 * (`GET /v1/masp/assets`). Shows ONLY public turnstile metadata (asset_id, symbol,
 * name, total/max supply, creation height, mint authority state) with honest
 * loading / empty / error states — never owner keys, note data or amounts.
 */
export function MaspAssetsCard({
  lang,
  assets,
  status,
  errorCode,
  pendingCount,
  onRetry,
}: {
  lang: Lang;
  assets: MaspAssetView[];
  status: 'idle' | 'loading' | 'ok' | 'error';
  errorCode: string | null;
  pendingCount?: number | null;
  onRetry: () => void;
}) {
  const fa = lang === 'fa';
  const loading = status === 'idle' || status === 'loading';
  return (
    <SectionCard
      title={fa ? 'دارایی‌های خصوصی ثبت‌شده (MASP v3)' : 'Registered private MASP v3 assets'}
      subtitle={
        fa
          ? 'زنده از /v1/masp/assets — فقط فرادادهٔ عمومی ضدتورم: شناسه، نماد، نام، عرضه/سقف (turnstile) و ارتفاع ساخت. هیچ کلید مالک یا یادداشتی افشا نمی‌شود.'
          : 'Live from /v1/masp/assets — public anti-inflation metadata only: asset_id, symbol, name, total/max supply (turnstile) and creation height. No owner key or note is ever exposed.'
      }
      testId="explorer-masp-assets-card"
    >
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Button variant="secondary" onClick={onRetry} data-testid="explorer-masp-assets-refresh">
          {fa ? 'به‌روزرسانی' : 'Refresh'}
        </Button>
        {loading ? (
          <span className="text-xs text-fg3" data-testid="explorer-masp-assets-loading">
            {fa ? 'در حال بارگذاری…' : 'Loading…'}
          </span>
        ) : null}
        {typeof pendingCount === 'number' && pendingCount > 0 ? (
          <span
            className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px] text-fg3"
            data-testid="explorer-masp-pending-count"
          >
            {fa ? `${pendingCount} مورد MASP در صف` : `${pendingCount} pending MASP item${pendingCount === 1 ? '' : 's'}`}
          </span>
        ) : null}
      </div>
      {errorCode ? (
        <div data-testid="explorer-masp-assets-error">
          <ErrorCard code={errorCode} lang={lang} />
        </div>
      ) : null}
      {!errorCode && !loading && assets.length === 0 ? (
        <div
          className="rounded-card border border-borderSubtle bg-canvas p-4 text-sm text-fg2"
          data-testid="explorer-masp-assets-empty"
        >
          {fa ? 'هنوز هیچ دارایی خصوصی MASP v3 ثبت نشده است.' : 'No private MASP v3 asset has been registered on-chain yet.'}
        </div>
      ) : null}
      {!errorCode && assets.length > 0 ? (
        <ul className="space-y-2" data-testid="explorer-masp-assets-list">
          {assets.map((a) => (
            <li
              key={a.asset_id}
              data-testid={`explorer-masp-asset-${a.asset_id}`}
              className="flex flex-wrap items-center gap-3 rounded-card border border-borderSubtle bg-canvas p-3"
            >
              <ExplorerTokenIdenticon assetId={a.asset_id} size={36} />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-sm font-bold text-fg" data-testid="explorer-masp-asset-symbol">
                    {a.symbol}
                  </span>
                  <span
                    className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px] text-fg3"
                    data-testid="explorer-masp-asset-mint"
                  >
                    {a.mint_enabled
                      ? fa
                        ? 'اختیار ضرب باقی است'
                        : 'mint authority present'
                      : fa
                        ? 'ضرب دائماً لغو شده'
                        : 'mint renounced'}
                  </span>
                </div>
                <div className="truncate text-xs text-fg3" data-testid="explorer-masp-asset-name">
                  {a.name}
                </div>
                <div className="mt-0.5 min-w-0">
                  <CopyHash
                    value={a.asset_id}
                    lang={lang}
                    truncate
                    testId="explorer-masp-asset-id"
                    buttonTestId="explorer-masp-asset-id-copy"
                  />
                  <span className="sr-only" data-testid="explorer-masp-asset-id-full">
                    {a.asset_id}
                  </span>
                </div>
              </div>
              <div className="text-end text-xs" dir="ltr">
                <div className="font-mono text-fg" data-testid="explorer-masp-asset-turnstile">
                  {formatTokenAmount(a.total_supply, a.decimals)} / {formatTokenAmount(a.max_supply, a.decimals)}
                </div>
                <div className="font-mono text-fg3" data-testid="explorer-masp-asset-created-height">
                  created #{a.created_height}
                </div>
              </div>
            </li>
          ))}
        </ul>
      ) : null}
    </SectionCard>
  );
}

function TrustBadge({ official, lang }: { official: boolean; lang: Lang }) {
  void lang;
  return official ? (
    <span data-testid="explorer-token-badge-testnet"
      className="rounded-chip border border-warning/50 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning">
      TESTNET DEMO
    </span>
  ) : (
    <span data-testid="explorer-token-badge-unverified"
      className="rounded-chip border border-danger/50 bg-danger/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-danger">
      UNVERIFIED
    </span>
  );
}

export function TokensPoolsPanel({
  lang,
  tokens,
  tokensError,
  tokensStatus,
  pools,
  poolsError,
  poolsStatus,
  onRetry,
}: {
  lang: Lang;
  tokens: TokenView[];
  tokensError: string | null;
  tokensStatus: 'idle' | 'loading' | 'ok' | 'error';
  pools: PoolView[];
  poolsError: string | null;
  poolsStatus: 'idle' | 'loading' | 'ok' | 'error';
  onRetry: () => void;
}) {
  const fa = lang === 'fa';
  return (
    <div className="space-y-4" data-testid="explorer-tokens-pools">
      <SectionCard
        title={fa ? 'توکن‌ها' : 'Tokens'}
        subtitle={fa ? 'زنده از /v1/tokens — هویت هر توکن asset_id است نه نماد' : 'Live from /v1/tokens — token identity is the asset_id, never the symbol'}
        testId="explorer-tokens-card"
      >
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <Button variant="secondary" onClick={onRetry} data-testid="explorer-tokens-refresh">
            {fa ? 'به‌روزرسانی' : 'Refresh'}
          </Button>
          {tokensStatus === 'loading' ? <span className="text-xs text-fg3">Loading…</span> : null}
        </div>
        {tokensError ? <ErrorCard code={tokensError} lang={lang} /> : null}
        {!tokensError && tokensStatus !== 'loading' && tokens.length === 0 ? (
          <div className="rounded-card border border-borderSubtle bg-canvas p-4 text-sm text-fg2" data-testid="explorer-tokens-empty">
            {fa ? 'هنوز هیچ توکنی روی زنجیره ساخته نشده است.' : 'No tokens have been created on-chain yet.'}
          </div>
        ) : null}
        <ul className="space-y-2">
          {tokens.map((t) => (
            <li key={t.asset_id} data-testid={`explorer-token-${t.asset_id}`}
              className="flex flex-wrap items-center gap-3 rounded-card border border-borderSubtle bg-canvas p-3">
              <ExplorerTokenLogo assetId={t.asset_id} iconUrl={t.icon?.url ?? null} size={36} />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-sm font-bold text-fg">{t.symbol}</span>
                  <TokenBadgeList t={t} lang={lang} />
                </div>
                <div className="truncate text-xs text-fg3">{t.name}</div>
                <bdi dir="ltr" className="font-mono text-[11px] text-fg3">{shortAssetId(t.asset_id)}</bdi>
              </div>
              <div className="text-end text-xs" dir="ltr">
                <div className="font-mono text-fg">supply {formatTokenAmount(t.total_supply, t.decimals)}</div>
                <div className="font-mono text-fg3">max {formatTokenAmount(t.max_supply, t.decimals)} · dec {t.decimals}</div>
              </div>
            </li>
          ))}
        </ul>
      </SectionCard>

      <SectionCard
        title={fa ? 'استخرهای AMM' : 'AMM Pools'}
        subtitle={fa ? 'زنده از /v1/pools — قیمت فقط نسبت ذخایر است' : 'Live from /v1/pools — price is the reserve ratio only'}
        testId="explorer-pools-card"
      >
        {poolsError ? <ErrorCard code={poolsError} lang={lang} /> : null}
        {!poolsError && poolsStatus !== 'loading' && pools.length === 0 ? (
          <div className="rounded-card border border-borderSubtle bg-canvas p-4 text-sm text-fg2" data-testid="explorer-pools-empty">
            {fa ? 'هنوز هیچ استخر AMM وجود ندارد.' : 'No AMM pools exist yet.'}
          </div>
        ) : null}
        <ul className="space-y-2">
          {pools.map((p) => (
            <li key={p.pair_id} data-testid={`explorer-pool-${p.pair_id}`}
              className="rounded-card border border-borderSubtle bg-canvas p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-bold text-fg">{p.asset_a.symbol} / {p.asset_b.symbol}</span>
                {p.seed === 'official_testnet' || p.labels?.includes('TESTNET LIQUIDITY') ? (
                  <span data-testid="explorer-pool-testnet-badge"
                    className="rounded-chip border border-warning/50 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning">
                    TESTNET LIQUIDITY
                  </span>
                ) : null}
              </div>
              <bdi dir="ltr" className="mt-1 block font-mono text-[10px] text-fg3">{p.pair_id}</bdi>
              <dl className="mt-2 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
                <div>
                  <dt className="text-[10px] uppercase text-fg3">reserve {p.asset_a.symbol}</dt>
                  <dd><bdi dir="ltr" className="font-mono tabular-nums text-fg">{formatTokenAmount(p.reserve_a, p.asset_a.decimals)}</bdi></dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-fg3">reserve {p.asset_b.symbol}</dt>
                  <dd><bdi dir="ltr" className="font-mono tabular-nums text-fg">{formatTokenAmount(p.reserve_b, p.asset_b.decimals)}</bdi></dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-fg3">LP supply</dt>
                  <dd><bdi dir="ltr" className="font-mono tabular-nums text-fg">{p.lp_supply}</bdi></dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-fg3">spot {p.asset_b.symbol}/{p.asset_a.symbol}</dt>
                  <dd><bdi dir="ltr" className="font-mono tabular-nums text-fg">{p.spot.asset_b_per_asset_a}</bdi></dd>
                </div>
              </dl>
            </li>
          ))}
        </ul>
      </SectionCard>
    </div>
  );
}

function TokenBadgeList({ t, lang }: { t: TokenView; lang: Lang }) {
  const fa = lang === 'fa';
  return (
    <>
      <TrustBadge official={t.official_testnet} lang={lang} />
      <span className={cx('rounded-chip border px-1.5 py-0.5 font-mono text-[10px]',
        t.mint_authority_pkh ? 'border-borderSubtle bg-surface1 text-fg2' : 'border-success/50 bg-success/10 text-success')}>
        {t.mint_authority_pkh ? 'mintable' : fa ? 'عرضه ثابت' : 'fixed supply'}
      </span>
      {t.freeze_authority_pkh ? (
        <span className="rounded-chip border border-borderSubtle bg-surface1 px-1.5 py-0.5 font-mono text-[10px] text-fg2">freezable</span>
      ) : null}
      {t.metadata_locked ? (
        <span className="rounded-chip border border-success/50 bg-success/10 px-1.5 py-0.5 font-mono text-[10px] text-success">locked</span>
      ) : null}
    </>
  );
}

void Banner;
