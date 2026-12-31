/**
 * Phase 10 Wave 2B — Portal live AMM market section.
 *
 * Shows real live pools from `/v1/pools` with a live reserve-based quote via
 * `/v1/pools/quote` (Estimated Out / Price Impact / Slippage), an honest
 * Public/Transparent v1 notice, and a deep link to the Wallet for signing
 * (the Portal never collects private keys or seeds).
 */
import { useState } from 'react';
import {
  Banner,
  Button,
  ErrorCard,
  Field,
  cx,
  formatTokenAmount,
  inputClass,
  type Lang,
  type PoolQuoteResponse,
  type PoolView,
} from '@lec/core';

export function PortalAmmSection({
  lang,
  pools,
  loading,
  errorCode,
  walletUrl,
  selectedPairId,
  onSelectPair,
  direction,
  onDirection,
  amount,
  onAmount,
  slippageBps,
  onSlippageBps,
  onQuote,
  quote,
  quoteLoading,
  quoteError,
}: {
  lang: Lang;
  pools: PoolView[];
  loading: boolean;
  errorCode: string | null;
  walletUrl: string;
  selectedPairId: string;
  onSelectPair: (id: string) => void;
  direction: 0 | 1;
  onDirection: (d: 0 | 1) => void;
  amount: string;
  onAmount: (v: string) => void;
  slippageBps: number;
  onSlippageBps: (bps: number) => void;
  onQuote: () => void;
  quote: PoolQuoteResponse | null;
  quoteLoading: boolean;
  quoteError: string | null;
}) {
  const fa = lang === 'fa';
  const pool = pools.find((p) => p.pair_id === selectedPairId) ?? pools[0] ?? null;
  const walletSwapHref = `${walletUrl.replace(/\/+$/, '')}/#swap`;
  return (
    <section className="space-y-3 rounded-card border border-borderSubtle bg-surface1 p-4" data-testid="portal-amm-section">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-bold text-fg">{fa ? 'بازار زندهٔ AMM (x·y=k)' : 'Live AMM Market (x·y=k)'}</h2>
          <p className="text-xs text-fg3">
            {fa ? 'قیمت فقط نسبت زندهٔ ذخایر استخر است — هیچ اوراکل دلاری وجود ندارد.' : 'Price is the live pool reserve ratio only — no USD oracle.'}
          </p>
        </div>
        <a
          href={walletSwapHref}
          data-testid="portal-amm-open-wallet"
          className="inline-flex items-center gap-1 rounded-field border border-accent/60 bg-accent/15 px-3 py-1.5 text-xs font-semibold text-accent hover:bg-accent/25"
        >
          {fa ? 'باز کردن در کیف‌پول برای امضا و مبادله ←' : 'Open in Wallet to sign & swap →'}
        </a>
      </div>

      <div data-testid="portal-amm-public-notice">
        <Banner tone="info">
          {fa
            ? 'در v1، توکن‌ها و معاملات AMM عمومی/شفاف (`tut…`) هستند، نه Shielded. پورتال هرگز کلید خصوصی یا عبارت بازیابی نمی‌گیرد.'
            : 'In v1, token & AMM swaps are Public/Transparent (`tut…`), not shielded. The Portal never collects private keys or seed phrases.'}
        </Banner>
      </div>

      {errorCode ? <ErrorCard code={errorCode} lang={lang} /> : null}
      {loading ? <p className="text-xs text-fg3" data-testid="portal-amm-loading">{fa ? 'در حال بارگذاری استخرها…' : 'Loading live pools…'}</p> : null}

      {!loading && !errorCode && pools.length === 0 ? (
        <div className="rounded-card border border-borderSubtle bg-canvas p-4 text-sm text-fg2" data-testid="portal-amm-empty">
          {fa
            ? 'هنوز هیچ استخر AMM روی زنجیره وجود ندارد — عدد ساختگی نمایش داده نمی‌شود. اولین استخر را از کیف‌پول (افزودن نقدینگی) بسازید.'
            : 'No AMM pools exist on-chain yet — no invented numbers are shown. Create the first pool from the Wallet (Add Liquidity).'}
        </div>
      ) : null}

      {pools.length > 0 ? (
        <>
          <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3" data-testid="portal-amm-pools">
            {pools.map((p) => {
              const active = pool?.pair_id === p.pair_id;
              return (
                <li key={p.pair_id}>
                  <button
                    type="button"
                    onClick={() => onSelectPair(p.pair_id)}
                    data-testid={`portal-amm-pool-${p.pair_id}`}
                    className={cx(
                      'w-full rounded-card border p-3 text-start transition',
                      active ? 'border-accent/60 bg-accent/10' : 'border-borderSubtle bg-canvas hover:border-accent/40',
                    )}
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-sm font-bold text-fg">
                        {p.asset_a.symbol} / {p.asset_b.symbol}
                      </span>
                      {p.seed === 'official_testnet' ? (
                        <span
                          data-testid="portal-amm-testnet-liquidity"
                          className="rounded-chip border border-warning/50 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning"
                        >
                          TESTNET LIQUIDITY
                        </span>
                      ) : null}
                    </div>
                    <bdi dir="ltr" className="mt-1 block font-mono text-[10px] text-fg3">{p.pair_id.slice(0, 16)}…</bdi>
                    <dl className="mt-2 space-y-0.5 text-[11px] text-fg2">
                      <div className="flex justify-between gap-2">
                        <dt>{p.asset_a.symbol}</dt>
                        <dd><bdi dir="ltr" className="font-mono tabular-nums">{formatTokenAmount(p.reserve_a, p.asset_a.decimals)}</bdi></dd>
                      </div>
                      <div className="flex justify-between gap-2">
                        <dt>{p.asset_b.symbol}</dt>
                        <dd><bdi dir="ltr" className="font-mono tabular-nums">{formatTokenAmount(p.reserve_b, p.asset_b.decimals)}</bdi></dd>
                      </div>
                      <div className="flex justify-between gap-2">
                        <dt>LP supply</dt>
                        <dd><bdi dir="ltr" className="font-mono tabular-nums">{p.lp_supply}</bdi></dd>
                      </div>
                      <div className="flex justify-between gap-2">
                        <dt>{fa ? 'نسبت لحظه‌ای' : 'Spot ratio'}</dt>
                        <dd><bdi dir="ltr" className="font-mono tabular-nums">{p.spot.asset_b_per_asset_a}</bdi></dd>
                      </div>
                    </dl>
                  </button>
                </li>
              );
            })}
          </ul>

          {pool ? (
            <div className="rounded-card border border-borderSubtle bg-canvas p-3" data-testid="portal-amm-quote-form">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Field label={fa ? 'جهت' : 'Direction'}>
                  <select
                    className={inputClass}
                    value={direction}
                    onChange={(e) => onDirection(Number(e.target.value) === 1 ? 1 : 0)}
                    data-testid="portal-amm-direction"
                  >
                    <option value={0}>{pool.asset_a.symbol} → {pool.asset_b.symbol}</option>
                    <option value={1}>{pool.asset_b.symbol} → {pool.asset_a.symbol}</option>
                  </select>
                </Field>
                <Field label={fa ? 'مقدار ورودی (واحد پایه)' : 'Amount in (base units)'}>
                  <input
                    className={inputClass}
                    dir="ltr"
                    inputMode="numeric"
                    value={amount}
                    onChange={(e) => onAmount(e.target.value.replace(/[^0-9]/g, ''))}
                    data-testid="portal-amm-amount"
                  />
                </Field>
                <Field label={fa ? 'تلورانس لغزش' : 'Slippage tolerance'}>
                  <select
                    className={inputClass}
                    value={slippageBps}
                    onChange={(e) => onSlippageBps(Number(e.target.value))}
                    data-testid="portal-amm-slippage"
                  >
                    <option value={50}>0.5%</option>
                    <option value={100}>1%</option>
                    <option value={300}>3%</option>
                  </select>
                </Field>
                <div className="flex items-end pb-1">
                  <Button onClick={onQuote} disabled={quoteLoading} data-testid="portal-amm-get-quote">
                    {quoteLoading ? (fa ? 'در حال گرفتن قیمت…' : 'Quoting…') : fa ? 'قیمت زنده' : 'Live quote'}
                  </Button>
                </div>
              </div>

              {quoteError ? <ErrorCard code={quoteError} lang={lang} className="mt-3" /> : null}
              {quote ? (
                <div className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4" data-testid="portal-amm-quote">
                  <div>
                    <div className="text-[10px] uppercase text-fg3">{fa ? 'دریافت تخمینی' : 'Estimated Out'}</div>
                    <bdi dir="ltr" className="font-mono font-semibold text-fg" data-testid="portal-amm-estimated-out">{quote.amount_out}</bdi>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-fg3">{fa ? 'اثر قیمت' : 'Price Impact'}</div>
                    <bdi
                      dir="ltr"
                      data-testid="portal-amm-price-impact"
                      data-impact-bps={quote.price_impact_bps}
                      className={cx(
                        'font-mono font-semibold',
                        quote.price_impact_bps >= 1000 ? 'text-danger' : quote.price_impact_bps >= 300 ? 'text-warning' : 'text-success',
                      )}
                    >
                      {(quote.price_impact_bps / 100).toFixed(2)}%
                    </bdi>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-fg3">{fa ? 'حداقل دریافت' : 'Min Received'}</div>
                    <bdi dir="ltr" className="font-mono font-semibold text-fg" data-testid="portal-amm-min-received">
                      {((BigInt(quote.amount_out) * BigInt(10000 - slippageBps)) / 10000n).toString()}
                    </bdi>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-fg3">{fa ? 'نسبت لحظه‌ای' : 'Spot price'}</div>
                    <bdi dir="ltr" className="font-mono text-fg2">{quote.spot_price}</bdi>
                  </div>
                </div>
              ) : null}
              {quote?.note ? <p className="mt-2 text-[11px] text-fg3">{quote.note}</p> : null}
            </div>
          ) : null}
        </>
      ) : null}
    </section>
  );
}
