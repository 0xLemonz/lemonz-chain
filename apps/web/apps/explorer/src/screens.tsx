import {
  Banner,
  Button,
  ErrorCard,
  Field,
  MonoAddress,
  SectionCard,
  TrustBadge,
  cx,
  formatLem,
  inputClass,
  type CloudStatusResponse,
  type CompactPageResponse,
  type DecodedCompactTx,
  type FeeScheduleResponse,
  type Lang,
  type TipResponse,
  type TrustState,
  type ValuePools,
} from '@lec/core';

export type LoadStatus = 'idle' | 'loading' | 'ok' | 'error';

function lemStr(s: string | number | null | undefined): string | null {
  if (s === null || s === undefined) return null;
  if (typeof s === 'number') {
    if (!Number.isFinite(s) || !Number.isInteger(s) || s < 0) return null;
    try {
      return formatLem(BigInt(s));
    } catch {
      return null;
    }
  }
  if (!/^\d+$/.test(s)) return null;
  try {
    return formatLem(BigInt(s));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------
// Turnstile & Value Pools live audit card
// ---------------------------------------------------------------------------------------------

export function ValuePoolsCard({
  pools,
  status,
  errorCode,
  provenance,
  lang = 'en',
  onRetry,
}: {
  pools: ValuePools | null;
  status: LoadStatus;
  errorCode: string | null;
  provenance: 'state' | 'fetch' | null;
  lang?: Lang;
  onRetry?: () => void;
}) {
  const row = (labelEn: string, labelFa: string, value: string | null, testId: string) => (
    <div className="rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid={testId}>
      <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{lang === 'fa' ? labelFa : labelEn}</div>
      <div className="mt-0.5">
        {value !== null ? (
          <span className="inline-flex items-baseline gap-1">
            <bdi dir="ltr" className="font-mono text-sm font-semibold tabular-nums text-fg">
              {value}
            </bdi>
            <span className="text-[10px] text-fg3">LEC</span>
          </span>
        ) : (
          <span className="inline-flex items-baseline gap-1.5 text-fg3" data-testid={`${testId}-unknown`}>
            <bdi dir="ltr" className="font-mono text-sm tabular-nums">
              —
            </bdi>
            <span className="rounded-chip border border-warning/40 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] text-warning">
              E-0404
            </span>
          </span>
        )}
      </div>
    </div>
  );
  return (
    <SectionCard
      title={lang === 'fa' ? 'کارت حسابرسی زنده: Turnstile و استخرهای ارزش' : 'Live audit card: Turnstile & Value Pools'}
      subtitle={
        lang === 'fa'
          ? 'تراز ارزش‌ها با ریشهٔ Turnstile و تعهد کلید رمزنگاری هر دور'
          : 'Value conservation with the Turnstile root and per-epoch encryption key commitment'
      }
      testId="value-pools-card"
    >
      {status === 'error' && errorCode ? (
        <div className="mb-3">
          <ErrorCard code={errorCode} lang={lang} onRetry={onRetry} />
        </div>
      ) : null}
      {provenance ? (
        <div className="mb-3 flex flex-wrap items-center gap-2 text-[11px] text-fg3">
          <span
            className={cx(
              'rounded-chip border px-1.5 py-0.5 font-mono',
              provenance === 'state' ? 'border-success/50 bg-success/10 text-success' : 'border-warning/50 bg-warning/10 text-warning',
            )}
            data-testid="provenance"
          >
            {provenance === 'state' ? 'provenance=State (Fetch == State parity)' : 'provenance=Fetch (unverified)'}
          </span>
          {pools?.snapshot ? (
            <span>
              snapshot #{pools.snapshot.height} ·{' '}
              <bdi dir="ltr" className="font-mono">
                {pools.snapshot.hash.slice(0, 12)}…
              </bdi>
            </span>
          ) : null}
        </div>
      ) : null}
      <div
        className="mb-2 flex flex-wrap items-center gap-2 text-[11px]"
        data-testid="projection-label"
      >
        <span className="rounded-chip border border-warning/60 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning">
          {lang === 'fa'
            ? 'پیش‌بینی جدول صدور (جدا از جمع‌های زندهٔ فاست/بریج)'
            : 'Issuance schedule projection (distinct from live faucet/bridge sums)'}
        </span>
        <span className="text-fg3">
          {lang === 'fa'
            ? 'این شش عدد تابع ارتفاع‌اند — دفتر UTXO نیستند'
            : 'these six numbers are a function of height — not a UTXO ledger'}
        </span>
      </div>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3" data-testid="projection-values">
        {row('Transparent supply', 'عرضهٔ شفاف', lemStr(pools?.transparent_supply), 'pool-transparent')}
        {row('Shielded pool supply', 'عرضهٔ استخر محرمانه', lemStr(pools?.shielded_pool_supply), 'pool-shielded')}
        {row('Lockbox supply', 'عرضهٔ Lockbox (پاداش ترک)', lemStr(pools?.lockbox_supply), 'pool-lockbox')}
        {row('Total supply', 'کل عرضه', lemStr(pools?.total_supply), 'pool-total')}
        {row('Cumulative issuance', 'صدور تجمعی', lemStr(pools?.cumulative_issuance), 'pool-issued')}
        {row('Cumulative fees', 'کارمزد تجمعی', lemStr(pools?.cumulative_fees), 'pool-fees')}
      </div>
      <div className="mt-3 grid grid-cols-1 gap-2 text-[11px] sm:grid-cols-2">
        <div className="rounded-field border border-borderSubtle bg-canvas p-2">
          <div className="text-fg3">turnstile_root</div>
          <MonoAddress value={pools?.turnstile_root ?? '—'} full testId="turnstile-root" />
        </div>
        <div className="rounded-field border border-borderSubtle bg-canvas p-2">
          <div className="text-fg3">value_pools_root</div>
          <MonoAddress value={pools?.value_pools_root ?? '—'} full testId="value-pools-root" />
        </div>
        <div className="rounded-field border border-borderSubtle bg-canvas p-2">
          <div className="text-fg3">epoch_enc_key_commitment</div>
          <MonoAddress value={pools?.epoch_enc_key_commitment ?? '—'} full />
        </div>
        <div className="rounded-field border border-borderSubtle bg-canvas p-2">
          <div className="text-fg3">{lang === 'fa' ? 'ارتفاع / دور' : 'height / epoch'}</div>
          <bdi dir="ltr" className="font-mono tabular-nums text-fg2">
            {pools ? `${pools.height} / ${pools.epoch}` : '— / —'}
          </bdi>
        </div>
      </div>
      {pools ? (
        <div className="mt-3 rounded-field border border-borderSubtle bg-canvas p-3" data-testid="public-onchain-pools">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <span
              className="rounded-chip border border-warning/60 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning"
              data-testid="public-onchain-badge"
            >
              Legacy pre-cutover — retired
            </span>
            <span className="text-[11px] text-fg3">
              {lang === 'fa'
                ? 'مقادیر واقعی روی زنجیره (مسیر LECT1 شفاف) — جدا از پیش‌بینی جدول بالا'
                : 'real on-chain sums (transparent LECT1 path) — distinct from the schedule projection above'}
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-field border border-borderSubtle bg-surface2/60 p-2" data-testid="vp-public-supply">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{lang === 'fa' ? 'عرضهٔ UTXO عمومی' : 'public_utxo_supply'}</div>
              <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
                {lemStr(pools.public_utxo_supply_lem) !== null ? `${lemStr(pools.public_utxo_supply_lem)} LEC` : '—'}
              </bdi>
            </div>
            <div className="rounded-field border border-borderSubtle bg-surface2/60 p-2" data-testid="vp-faucet-minted">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{lang === 'fa' ? 'فاست mint شده' : 'faucet_minted'}</div>
              <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
                {lemStr(pools.testnet_faucet_minted_lem) !== null ? `${lemStr(pools.testnet_faucet_minted_lem)} LEC` : '—'}
              </bdi>
            </div>
            <div className="rounded-field border border-borderSubtle bg-surface2/60 p-2" data-testid="vp-public-tx-count">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{lang === 'fa' ? 'تعداد تراکنش عمومی' : 'public_tx_count'}</div>
              <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
                {typeof pools.public_tx_count === 'number' ? pools.public_tx_count : '—'}
              </bdi>
            </div>
            <div className="rounded-field border border-borderSubtle bg-surface2/60 p-2" data-testid="vp-public-utxo-count">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{lang === 'fa' ? 'تعداد UTXO عمومی' : 'public_utxo_count'}</div>
              <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
                {typeof pools.public_utxo_count === 'number' ? pools.public_utxo_count : '—'}
              </bdi>
            </div>
          </div>
        </div>
      ) : null}
      <Banner tone="info" className="mt-3">
        {lang === 'fa'
          ? 'اعداد از ایندکسر/نود محلی خوانده می‌شوند؛ اگر ایندکسری متصل نباشد مقدار «—» با کد E-0404 نمایش داده می‌شود، نه عدد ساختگی.'
          : 'Numbers come from the indexer / local node; when no indexer is connected the card shows “—” with E-0404, never invented numbers.'}
      </Banner>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// PoW + Trailing BFT block/QC feed
// ---------------------------------------------------------------------------------------------

export function FinalityBadge({ finality }: { finality: string }) {
  const finalized = finality === 'FINALIZED_QC';
  const label = finalized ? 'FINALIZED_QC' : finality === 'POW_UNFINALIZED' ? 'POW_UNFINALIZED' : 'UNKNOWN';
  return (
    <span
      data-testid="finality-badge"
      data-finality={label}
      className={cx(
        'inline-flex items-center gap-1 rounded-chip border px-1.5 py-0.5 font-mono text-[10px] font-semibold',
        finalized ? 'border-success/50 bg-success/10 text-success' : 'border-warning/50 bg-warning/10 text-warning',
      )}
    >
      {label}
    </span>
  );
}

export function BlockFeed({
  page,
  tip,
  genesisHash = null,
  nodeStatus = null,
  shieldedOnlyHeight = 0,
  status,
  errorCode,
  lang = 'en',
  onSelect,
  onRetry,
}: {
  page: CompactPageResponse | null;
  tip: TipResponse | null;
  genesisHash?: string | null;
  /** Phase 8 Wave 4 (P2): live /v1/status snapshot — validators/quorum come from here, never hardcoded. */
  nodeStatus?: CloudStatusResponse | null;
  /** Phase 14D — blocks `< shielded_only_height` are calm `Legacy Pre-Cutover Block`s. */
  shieldedOnlyHeight?: number;
  status: LoadStatus;
  errorCode: string | null;
  lang?: Lang;
  onSelect?: (height: number) => void;
  onRetry?: () => void;
}) {
  const blocks = page ? [...page.blocks].reverse() : [];
  // Live values from /v1/status; “—” when the node does not report them (never invented 64/43).
  const validatorsText = typeof nodeStatus?.validator_count === 'number' ? String(nodeStatus.validator_count) : '—';
  const quorumText =
    typeof nodeStatus?.finality_quorum === 'string' && nodeStatus.finality_quorum.trim()
      ? nodeStatus.finality_quorum.trim().slice(0, 16)
      : '—';
  return (
    <SectionCard
      title={lang === 'fa' ? 'خوراک بلاک‌ها و QC (PoW + Trailing BFT)' : 'PoW + Trailing BFT block / QC feed'}
      subtitle={
        tip
          ? lang === 'fa'
            ? `نوک: بلاک ${tip.height} · دور ${tip.epoch} · نهایی‌شده تا ${tip.finalized_height}`
            : `Tip: block ${tip.height} · epoch ${tip.epoch} · finalized height ${tip.finalized_height}`
          : lang === 'fa'
            ? 'ایندکسری متصل نیست'
            : 'No indexer connected'
      }
      testId="block-feed"
    >
      {status === 'error' && errorCode ? (
        <div className="mb-3">
          <ErrorCard code={errorCode} lang={lang} onRetry={onRetry} />
        </div>
      ) : null}
      {status === 'ok' && blocks.length === 0 ? (
        <p className="text-xs text-fg3">{lang === 'fa' ? 'هیچ بلاکی در این صفحه نیست.' : 'No blocks in this page.'}</p>
      ) : null}
      {blocks.length > 0 ? (
        <>
          <div className="hidden overflow-x-auto sm:block">
            <table className="w-full min-w-[640px] border-collapse text-start text-xs">
            <thead>
              <tr className="border-b border-borderSubtle text-[10px] uppercase tracking-wide text-fg3">
                <th className="py-1.5 pe-2">height</th>
                <th className="py-1.5 pe-2">hash</th>
                <th className="py-1.5 pe-2">epoch</th>
                <th className="py-1.5 pe-2">txs</th>
                <th className="py-1.5 pe-2">shielded (b / lf)</th>
                <th className="py-1.5 pe-2">finality</th>
                <th className="py-1.5">timestamp</th>
              </tr>
            </thead>
            <tbody>
              {blocks.map((b) => (
                <tr key={b.height} className="border-b border-borderSubtle/60 hover:bg-surface2/60" data-testid="feed-row">
                  <td className="py-2 pe-2">
                    <button
                      type="button"
                      onClick={() => onSelect?.(b.height)}
                      className="min-h-[32px] font-mono tabular-nums text-accent underline-offset-2 hover:underline"
                    >
                      <bdi dir="ltr">{b.height}</bdi>
                    </button>
                    {shieldedOnlyHeight > 0 && b.height < shieldedOnlyHeight ? (
                      <span
                        data-testid="feed-legacy-chip"
                        className="ms-1 inline-block rounded-chip border border-borderSubtle bg-surface2 px-1.5 py-0.5 text-[10px] text-fg3"
                      >
                        {lang === 'fa' ? 'بلاک تاریخی پیش از کات‌اور' : 'Legacy Pre-Cutover Block'}
                      </span>
                    ) : null}
                  </td>
                  <td className="py-2 pe-2">
                    <MonoAddress value={`${b.hash.slice(0, 10)}…${b.hash.slice(-6)}`} />
                  </td>
                  <td className="py-2 pe-2 font-mono tabular-nums text-fg2">
                    <bdi dir="ltr">{Math.floor(b.height / 60)}</bdi>
                  </td>
                  <td className="py-2 pe-2 font-mono tabular-nums text-fg2">
                    <bdi dir="ltr">{b.txs.length}</bdi>
                  </td>
                  <td className="py-2 pe-2 font-mono tabular-nums text-violet" data-testid="feed-shielded">
                    <bdi dir="ltr">
                      {typeof b.shielded_bundle_count === 'number' ? b.shielded_bundle_count : '—'} /{' '}
                      {typeof b.shielded_leaf_count === 'number' ? b.shielded_leaf_count : '—'}
                    </bdi>
                  </td>
                  <td className="py-2 pe-2">
                    <FinalityBadge finality={b.finality} />
                  </td>
                  <td className="py-2 font-mono tabular-nums text-fg3">
                    <bdi dir="ltr">{b.timestamp}</bdi>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
          {/* <480px: the feed becomes stacked cards instead of a scrollable table (locked breakpoint rule). */}
          <ul className="divide-y divide-borderSubtle/60 sm:hidden" data-testid="feed-cards">
            {blocks.map((b) => (
              <li key={b.height} className="py-2.5" data-testid="feed-card">
                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => onSelect?.(b.height)}
                    className="min-h-[32px] font-mono tabular-nums text-accent underline-offset-2 hover:underline"
                  >
                    <bdi dir="ltr">#{b.height}</bdi>
                  </button>
                  <FinalityBadge finality={b.finality} />
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-fg3">
                  <MonoAddress value={`${b.hash.slice(0, 10)}…${b.hash.slice(-6)}`} />
                  <span>
                    epoch <bdi dir="ltr" className="font-mono tabular-nums text-fg2">{Math.floor(b.height / 60)}</bdi>
                  </span>
                  <span>
                    txs <bdi dir="ltr" className="font-mono tabular-nums text-fg2">{b.txs.length}</bdi>
                  </span>
                  <span className="text-violet" data-testid="feed-card-shielded">
                    shielded{' '}
                    <bdi dir="ltr" className="font-mono tabular-nums">
                      {typeof b.shielded_bundle_count === 'number' ? b.shielded_bundle_count : '—'} b /{' '}
                      {typeof b.shielded_leaf_count === 'number' ? b.shielded_leaf_count : '—'} lf
                    </bdi>
                  </span>
                  <span className="ms-auto font-mono tabular-nums">
                    <bdi dir="ltr">{b.timestamp}</bdi>
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {tip ? (
        <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px] text-fg3" data-testid="block-feed-tip-summary">
          <FinalityBadge finality={tip.finality_state} />
          <span data-testid="block-feed-validators-quorum">
            {lang === 'fa'
              ? `نوک فعلی · ویرایش‌گرها: ${validatorsText} · حد نصاب: ${quorumText}`
              : `Current tip · validators: ${validatorsText} · quorum: ${quorumText}`}
          </span>
        </div>
      ) : null}
      <div className="mt-3 rounded-field border border-borderSubtle bg-canvas p-2 text-[11px]">
        <div className="text-fg3">{lang === 'fa' ? 'هش جنسیس (بلاک ۰)' : 'Genesis hash (block 0)'}</div>
        <MonoAddress value={genesisHash ?? '—'} full testId="genesis-hash" />
      </div>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Local WASM decode panel (no txid/viewkey in URL, no /v1/tx/{txid})
// ---------------------------------------------------------------------------------------------

export type DecodeKind = 'compact-tx' | 'memo';

export interface DecodeResult {
  kind: DecodeKind;
  ok: boolean;
  errorCode?: string;
  tx?: DecodedCompactTx;
  memoText?: string;
  memoBytes?: number;
}

export function LocalDecodePanel({
  kind,
  onKind,
  input,
  onInput,
  onDecode,
  result,
  lang = 'en',
}: {
  kind: DecodeKind;
  onKind: (kind: DecodeKind) => void;
  input: string;
  onInput: (v: string) => void;
  onDecode: () => void;
  result: DecodeResult | null;
  lang?: Lang;
}) {
  return (
    <SectionCard
      title={lang === 'fa' ? 'رمزگشایی محلی تراکنش / memo' : 'Local tx / memo decode'}
      subtitle={
        lang === 'fa'
          ? 'همه‌چیز در مرورگر شما (WASM) انجام می‌شود — هیچ txid یا کلیدی در URL و تاریخچه قرار نمی‌گیرد'
          : 'Everything runs in your browser (WASM) — no txid or key ever goes into the URL or history'
      }
      testId="local-decode-panel"
    >
      <Banner tone="info" className="mb-3">
        {lang === 'fa'
          ? 'اکسپلورر عمداً /v1/tx/{txid} را صدا نمی‌زند؛ JSON فشردهٔ تراکنش یا hex مربوط به memo را از بلاک فشرده اینجا بچسبان.'
          : 'The explorer deliberately never calls /v1/tx/{txid}; paste a compact-tx JSON or memo hex from a compact block here.'}
      </Banner>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Field label={lang === 'fa' ? 'نوع داده' : 'Input kind'}>
          <select className={inputClass} value={kind} onChange={(e) => onKind(e.target.value as DecodeKind)} data-testid="decode-kind">
            <option value="compact-tx">{lang === 'fa' ? 'تراکنش فشرده (JSON)' : 'Compact tx (JSON)'}</option>
            <option value="memo">{lang === 'fa' ? 'memo (hex)' : 'Memo (hex)'}</option>
          </select>
        </Field>
        <div className="sm:col-span-2 sm:self-end">
          <Button onClick={onDecode} data-testid="decode-button">
            {lang === 'fa' ? 'رمزگشایی محلی' : 'Decode locally'}
          </Button>
        </div>
      </div>
      <div className="mt-3">
        <Field label={lang === 'fa' ? 'ورودی (هرگز ارسال یا در URL ذخیره نمی‌شود)' : 'Input (never sent or stored in URL)'}>
          <textarea
            className={cx(inputClass, 'min-h-[120px] py-2 font-mono text-[12px]')}
            dir="ltr"
            spellCheck={false}
            placeholder={kind === 'memo' ? '68656c6c6f' : '{"txid":"…","actions":[…] }'}
            value={input}
            onChange={(e) => onInput(e.target.value)}
            data-testid="decode-input"
          />
        </Field>
      </div>
      {result ? (
        <div className="mt-3" data-testid="decode-result">
          {!result.ok ? (
            <ErrorCard
              code={result.errorCode ?? 'E-0611'}
              lang={lang}
              title={
                result.kind === 'memo'
                  ? lang === 'fa'
                    ? 'ورودی memo معتبر نیست — hex با طول زوج (بایت‌های کامل) وارد کن.'
                    : 'Invalid memo input — paste an even-length hex string of complete bytes.'
                  : lang === 'fa'
                    ? 'ورودی JSON معتبر نیست — تراکنش فشرده قابل تجزیه نبود.'
                    : 'Invalid JSON input — the compact-tx JSON could not be parsed.'
              }
              action={
                result.kind === 'memo'
                  ? lang === 'fa'
                    ? 'مثال: 68656c6c6f (بدون فاصله یا 0x).'
                    : 'Example: 68656c6c6f (no spaces, no 0x prefix).'
                  : lang === 'fa'
                    ? 'شیء JSON تراکنش فشرده را از بلاک فشرده اینجا بچسبان (نقل‌قول‌ها و آکولادها را بررسی کن).'
                    : 'Paste the compact-tx JSON object from a compact block (double-check quotes and braces).'
              }
            />
          ) : result.kind === 'memo' ? (
            <div className="rounded-card border border-borderSubtle bg-canvas p-3">
              <div className="text-[11px] text-fg3">
                {lang === 'fa' ? `memo · ${result.memoBytes ?? 0} بایت` : `memo · ${result.memoBytes ?? 0} bytes`}
              </div>
              <bdi dir="ltr" className="mt-1 block break-words font-mono text-sm text-fg">
                {result.memoText}
              </bdi>
            </div>
          ) : result.tx ? (
            <div className="rounded-card border border-borderSubtle bg-canvas p-3">
              <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
                <div>
                  <div className="text-[10px] uppercase text-fg3">txid</div>
                  <MonoAddress value={result.tx.txid} full />
                </div>
                <div>
                  <div className="text-[10px] uppercase text-fg3">fee_lem</div>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg2">
                    {result.tx.feeLem}
                  </bdi>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-fg3">action_slots</div>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg2">
                    {result.tx.actionSlots}
                  </bdi>
                </div>
              </div>
              <div className="mt-3 space-y-2">
                {result.tx.actions.map((a) => (
                  <div key={a.index} className="rounded-field border border-borderSubtle bg-surface2/50 p-2 text-[11px]">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-fg">action #{a.index}</span>
                      <span className="text-fg3">cmx</span>
                      <MonoAddress value={`${a.cmx.slice(0, 12)}…${a.cmx.slice(-8)}`} />
                      {a.viewTag ? (
                        <span className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-fg2">
                          vt {a.viewTag}
                        </span>
                      ) : null}
                      {a.prefixOnly ? (
                        <span
                          data-testid="prefix-only-badge"
                          className="rounded-chip border border-warning/50 bg-warning/10 px-1.5 py-0.5 font-mono text-warning"
                        >
                          prefix-only · E-0403
                        </span>
                      ) : (
                        <span className="rounded-chip border border-success/50 bg-success/10 px-1.5 py-0.5 font-mono text-success">
                          ciphertext {a.ciphertextBytes} B
                        </span>
                      )}
                    </div>
                    <div className="mt-1 text-fg3">
                      ephemeral key {a.ephemeralKeyPresent ? 'present' : 'absent'} · nullifier{' '}
                      {a.nullifier ? 'present' : 'absent'} · view tag scan{' '}
                      {a.ephemeralKeyPresent ? 'possible locally' : 'not possible (prefix only)'}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Epoch & FeeSchedule
// ---------------------------------------------------------------------------------------------

export function EpochFeeScheduleCard({
  tip,
  fee,
  status,
  errorCode,
  lang = 'en',
  onRetry,
}: {
  tip: TipResponse | null;
  fee: FeeScheduleResponse | null;
  status: LoadStatus;
  errorCode: string | null;
  lang?: Lang;
  onRetry?: () => void;
}) {
  const epoch = tip ? tip.epoch : null;
  const blocksInEpoch = tip ? tip.height % 60 : null;
  const feeLem = fee ? fee.marginal_fee_lem : tip ? tip.marginal_fee_lem : null;
  const step = fee ? fee.step : tip ? tip.fee_step : null;
  const interval = fee ? fee.blocks_in_interval : null;
  return (
    <SectionCard
      title={lang === 'fa' ? 'دور (Epoch) و برنامهٔ کارمزد' : 'Epoch & FeeSchedule'}
      subtitle={
        lang === 'fa'
          ? 'هر دور = ۶۰ بلاک (~۱ ساعت) · کارمزد کوانتیزهٔ دقیق، بدون کارمزد اولویت‌دار'
          : 'Epoch = 60 blocks (~1 h) · exact quantized fee, no priority fee'
      }
      testId="epoch-fee-card"
    >
      {status === 'error' && errorCode ? (
        <div className="mb-3">
          <ErrorCard code={errorCode} lang={lang} onRetry={onRetry} />
        </div>
      ) : null}
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { l: lang === 'fa' ? 'دور فعلی' : 'Current epoch', v: epoch !== null ? String(epoch) : null, id: 'epoch' },
          {
            l: lang === 'fa' ? 'بلاک در دور' : 'Block in epoch',
            v: blocksInEpoch !== null ? `${blocksInEpoch} / 60` : null,
            id: 'epoch-progress',
          },
          { l: lang === 'fa' ? 'گام FeeSchedule' : 'FeeSchedule step', v: step !== null ? String(step) : null, id: 'fee-step' },
          {
            l: lang === 'fa' ? 'کارمزد حاشیه‌ای (lem)' : 'Marginal fee (lem)',
            v: feeLem !== null ? String(feeLem) : null,
            id: 'marginal-fee',
          },
        ].map((x) => (
          <div key={x.id} className="rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid={x.id}>
            <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{x.l}</div>
            <div className="mt-0.5">
              {x.v !== null ? (
                <bdi dir="ltr" className="font-mono text-sm font-semibold tabular-nums text-fg">
                  {x.v}
                </bdi>
              ) : (
                <span className="inline-flex items-baseline gap-1.5 text-fg3">
                  <bdi dir="ltr" className="font-mono text-sm tabular-nums">
                    —
                  </bdi>
                  <span className="rounded-chip border border-warning/40 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] text-warning">
                    E-0404
                  </span>
                </span>
              )}
            </div>
          </div>
        ))}
      </div>
      <p className="mt-3 text-[11px] text-fg3">
        {lang === 'fa'
          ? `فاصلهٔ فعلی: ${interval ?? '—'} بلاک · کارمزد تجمعی هر دور به استخر پاداش می‌رود؛ ۱۰٪ صندوق تاب‌آوری/بلوغ قطع می‌شود.`
          : `Current interval: ${interval ?? '—'} blocks · epoch fees accrue to the epoch reward pool; 10% is cut to the tail resilience pool.`}
      </p>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// ZIP-311 disclosure verification (local only, viewing-key permanence warning)
// ---------------------------------------------------------------------------------------------

export function DisclosureVerifyPanel({
  input,
  onInput,
  onVerify,
  fingerprint,
  errorCode,
  lang = 'en',
}: {
  input: string;
  onInput: (v: string) => void;
  onVerify: () => void;
  fingerprint: string | null;
  errorCode: string | null;
  lang?: Lang;
}) {
  return (
    <SectionCard
      title={lang === 'fa' ? 'تأیید افشای ZIP-311 (محلی)' : 'ZIP-311 disclosure verification (local)'}
      subtitle={lang === 'fa' ? 'کلید مشاهده در URL یا سرور قرار نمی‌گیرد' : 'Viewing key never goes into a URL or to a server'}
      testId="disclosure-panel"
    >
      <Banner tone="danger" className="mb-3">
        {lang === 'fa'
          ? 'هشدار: دسترسی مشاهده پس از افشا هرگز قابل لغو نیست. FVK/IVK همهٔ یادداشت‌ها، مبلغ‌ها و memoهای گذشته و آیندهٔ حساب را نشان می‌دهد.'
          : 'Warning: viewing access cannot be revoked once disclosed. An FVK/IVK decrypts every note, amount and memo of the account — past and future.'}
      </Banner>
      <Field label={lang === 'fa' ? 'کلید نمایشی FVK/IVK (hex) — فقط در حافظهٔ مرورگر' : 'FVK/IVK hex — kept in browser memory only'}>
        <textarea
          className={cx(inputClass, 'min-h-[96px] py-2 font-mono text-[12px]')}
          dir="ltr"
          spellCheck={false}
          value={input}
          onChange={(e) => onInput(e.target.value)}
          data-testid="disclosure-input"
        />
      </Field>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={onVerify} data-testid="disclosure-verify">
          {lang === 'fa' ? 'بررسی محلی' : 'Check locally'}
        </Button>
        <TrustBadge state="local" lang={lang} />
      </div>
      {errorCode ? (
        <div className="mt-3">
          <ErrorCard code={errorCode} lang={lang} />
        </div>
      ) : null}
      {fingerprint ? (
        <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs" data-testid="disclosure-fingerprint">
          <div className="text-[10px] uppercase text-fg3">{lang === 'fa' ? 'اثر انگشت کلید (نمایشی)' : 'Key fingerprint (display only)'}</div>
          <MonoAddress value={fingerprint} full />
          <p className="mt-1 text-[11px] text-fg3">
            {lang === 'fa'
              ? 'قالب معتبر است. تأیید کامل اثبات (IVK/FVK check) با نود محلی شما انجام می‌شود؛ هیچ داده‌ای ارسال نشد.'
              : 'Format is valid. Full IVK/FVK proof check runs against your own local node; nothing was sent.'}
          </p>
        </div>
      ) : null}
    </SectionCard>
  );
}


// ---------------------------------------------------------------------------------------------
// P1-5 — honest /dex and /mempool views (never a blank page)
// ---------------------------------------------------------------------------------------------

export function ExplorerDexCard({ lang, portalUrl }: { lang?: Lang; portalUrl: string }) {
  const fa = lang === 'fa';
  return (
    <SectionCard
      title={fa ? 'مبدل محرمانه در پورتال است' : 'Shielded Swap lives in the Portal'}
      subtitle={
        fa
          ? 'این اکسپلورر مبدل (DEX) نیست — پیش‌نمایش تعاملی مبدل در پورتال رسمی میزبانی می‌شود'
          : 'This explorer does not run a DEX — the interactive swap preview is hosted in the official Portal'
      }
      testId="dex-redirect"
    >
      <Banner tone="warn" className="mb-3">
        {fa
          ? 'Lemonz Shielded Swap در پورتال فعلاً فقط یک پیش‌نمایش تعاملی سمت کلاینت است (شبیه‌سازی Commit / Reveal / Settle — هنوز روی زنجیرهٔ زنده اجرا نمی‌شود)؛ اکسپلورر فقط زنجیره و داده‌های عمومی را نشان می‌دهد.'
          : 'The Lemonz Shielded Swap in the Portal is currently an interactive client-side preview only (Commit / Reveal / Settle are simulated — not submitted to the live chain yet); the explorer only shows public chain data.'}
      </Banner>
      <p className="text-xs leading-5 text-fg2">
        {fa
          ? 'برای باز کردن مبدل محرمانه، دکمهٔ زیر را بزن.'
          : 'Use the link below to open the Shielded Swap in the Portal.'}
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <a
          href={`${portalUrl}/dex`}
          className="press-scale inline-flex min-h-[44px] items-center rounded-field bg-accent px-4 text-sm font-semibold text-onAccent hover:bg-accentHover"
          data-testid="open-portal-dex"
        >
          {fa ? 'باز کردن مبدل محرمانه در پورتال ←' : 'Open Shielded Swap in Portal →'}
        </a>
      </div>
    </SectionCard>
  );
}

export function ExplorerMempoolCard({ lang, onHome }: { lang?: Lang; onHome: () => void }) {
  const fa = lang === 'fa';
  return (
    <SectionCard
      title={fa ? 'mempool خصوصی و محلی است' : 'Mempool is private / local'}
      subtitle={
        fa
          ? 'هیچ لیست عمومی mempool روی clearnet منتشر نمی‌شود — برای حریم خصوصی'
          : 'No clearnet mempool list is exposed — for privacy'
      }
      testId="mempool-info"
    >
      <Banner tone="info" className="mb-3">
        {fa
          ? 'تراکنش‌های در انتظار در بسته‌های رمزنگاری‌شده (EncryptedMempool) می‌مانند تا در زمان batch آشکار شوند؛ اکسپلورر عمداً mempool عمومی نشان نمی‌دهد و /v1/tx/{txid} را صدا نمی‌زند.'
          : 'Pending intents stay inside encrypted batches (EncryptedMempool) until the batch reveal; the explorer deliberately exposes no public mempool and never calls /v1/tx/{txid}.'}
      </Banner>
      <p className="text-xs leading-5 text-fg2">
        {fa
          ? 'برای دیدن بلاک‌ها، استخرهای ارزش و وضعیت نود به صفحهٔ اصلی برگرد.'
          : 'Return to the explorer home for blocks, value pools and node status.'}
      </p>
      <div className="mt-3">
        <Button variant="secondary" onClick={onHome} data-testid="mempool-back-home">
          {fa ? 'بازگشت به خانهٔ اکسپلورر' : 'Back to Explorer home'}
        </Button>
      </div>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// P1-6 — block detail card (header-fetch 404 stays scoped to this card)
// ---------------------------------------------------------------------------------------------

export interface BlockDetailBlock {
  height: number;
  hash: string;
  prev_hash: string;
  note_root?: string;
  note_tree_size?: number;
  value_pools_root?: string;
  /** Phase 8B Wave 3/4 — `LECS1` shielded bundles/leaves admitted at this height. */
  shielded_bundle_count?: number;
  shielded_leaf_count?: number;
  /** Phase 9 Wave 2A — `LECT1 kind=3` SHIELD (t→z) txs admitted at this height. */
  shield_tx_count?: number;
  body_root?: string;
  block_id?: string;
  txs: unknown[];
}

interface PublicTxEntry {
  txid?: string;
  public?: {
    type?: string;
    in_count?: number;
    out_count?: number;
    inputs?: Array<{ txid?: string; vout?: number }>;
    outputs?: Array<{ value_lem?: number | string; account_id?: string }>;
    /** Phase 9 — kind=3 SHIELD row: net amount entering the pool + note commitment. */
    shield_value_lem?: number | string;
    cm_out?: string;
  };
}

function asPublicTx(tx: unknown): PublicTxEntry | null {
  if (!tx || typeof tx !== 'object') return null;
  const t = tx as Record<string, unknown>;
  if (t.kind !== 'public' || !t.public || typeof t.public !== 'object') return null;
  return t as unknown as PublicTxEntry;
}

export function BlockDetailCard({
  height,
  block,
  lang = 'en',
  errorCode,
  shieldedOnlyHeight = 0,
  onFetchHeader,
}: {
  height: number;
  block: BlockDetailBlock | null;
  lang?: Lang;
  errorCode: string | null;
  /** Phase 14D — blocks `< shielded_only_height` are labelled `Legacy Pre-Cutover Block`. */
  shieldedOnlyHeight?: number;
  onFetchHeader: () => void;
}) {
  const fa = lang === 'fa';
  const publicTxs = block ? block.txs.map(asPublicTx).filter((x): x is PublicTxEntry => x !== null) : [];
  return (
    <section className="rounded-card border border-borderSubtle bg-surface1 p-4 text-xs text-fg2" data-testid="block-detail">
      <div className="text-sm font-semibold text-fg">{fa ? `بلاک #${height}` : `Block #${height}`}</div>
      {shieldedOnlyHeight > 0 && height < shieldedOnlyHeight ? (
        <div
          data-testid="block-legacy-banner"
          className="mt-1 inline-block rounded-chip border border-borderSubtle bg-surface2 px-2 py-0.5 text-[10px] text-fg3"
        >
          {fa
            ? `Legacy Pre-Cutover Block — بلاک تاریخی پیش از کات‌اور Shielded-Only (H = ${shieldedOnlyHeight})`
            : `Legacy Pre-Cutover Block — historical block before the Shielded-Only cutover (H = ${shieldedOnlyHeight})`}
        </div>
      ) : null}
      {block ? (
        <div className="mt-2 space-y-1">
          <div>
            hash <bdi dir="ltr" className="break-all font-mono">{block.hash}</bdi>
          </div>
          <div>
            prev <bdi dir="ltr" className="break-all font-mono">{block.prev_hash}</bdi>
          </div>
          <div>
            note_root <bdi dir="ltr" className="break-all font-mono">{block.note_root ?? '—'}</bdi>
          </div>
          <div>
            value_pools_root <bdi dir="ltr" className="break-all font-mono">{block.value_pools_root ?? '—'}</bdi>
          </div>
          <div>
            note_tree_size{' '}
            <bdi dir="ltr" className="font-mono tabular-nums">{block.note_tree_size ?? '—'}</bdi> · txs{' '}
            <bdi dir="ltr" className="font-mono tabular-nums">{block.txs.length}</bdi>
          </div>
          {typeof block.shielded_bundle_count === 'number' || typeof block.shielded_leaf_count === 'number' ? (
            <div className="text-violet" data-testid="block-shielded-counts">
              shielded bundles{' '}
              <bdi dir="ltr" className="font-mono tabular-nums">
                {typeof block.shielded_bundle_count === 'number' ? block.shielded_bundle_count : '—'}
              </bdi>{' '}
              · shielded leaves{' '}
              <bdi dir="ltr" className="font-mono tabular-nums">
                {typeof block.shielded_leaf_count === 'number' ? block.shielded_leaf_count : '—'}
              </bdi>
            </div>
          ) : null}
          {typeof block.shield_tx_count === 'number' && block.shield_tx_count > 0 ? (
            <div className="mt-2 flex flex-wrap items-center gap-2" data-testid="block-shield-row">
              <span
                className="rounded-chip border border-accent/60 bg-accent/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-accent"
                data-testid="block-shield-badge"
              >
                SHIELD
              </span>
              <span className="text-[11px] text-fg3">
                {fa ? 'ورودی تاریخی Shield (t→z) پیش از کات‌اور در این بلاک: ' : 'Legacy pre-cutover Shield (t→z) deposits in this block: '}
                <bdi dir="ltr" className="font-mono tabular-nums text-fg" data-testid="block-shield-count">
                  {block.shield_tx_count}
                </bdi>
              </span>
              <span className="text-[11px] text-fg3">
                {fa
                  ? 'فقط مبلغ و cm_out عمومی است — بدون لینک تراکنش خصوصی'
                  : 'only amount + cm_out are public — no private tx link'}
              </span>
            </div>
          ) : null}
          {block.body_root ? (
            <div data-testid="block-body-root">
              body_root <bdi dir="ltr" className="break-all font-mono">{block.body_root}</bdi>
            </div>
          ) : null}
          {publicTxs.length > 0 ? (
            <div className="mt-2 rounded-field border border-warning/50 bg-warning/5 p-2" data-testid="block-public-txs">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className="rounded-chip border border-warning/60 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning"
                  data-testid="block-public-badge"
                >
                  Legacy pre-cutover — retired
                </span>
                <span className="text-[11px] text-fg3">
                  {fa ? 'تراکنش‌های تاریخی LECT1 پیش از کات‌اور در این بلاک: ' : 'legacy pre-cutover LECT1 txs in this block: '}
                  <bdi dir="ltr" className="font-mono text-fg" data-testid="block-public-tx-count">
                    {publicTxs.length}
                  </bdi>
                </span>
              </div>
              <div className="mt-2 space-y-1.5">
                {publicTxs.map((pt, i) => {
                  const kindLabel = pt.public?.type === 'mint' ? 'mint' : pt.public?.type === 'shield' ? 'shield' : 'transfer';
                  const outputs = pt.public?.outputs ?? [];
                  let outSum = 0n;
                  for (const o of outputs) {
                    const v = o.value_lem;
                    if (typeof v === 'number' && Number.isFinite(v) && Number.isInteger(v) && v >= 0) outSum += BigInt(v);
                    else if (typeof v === 'string' && /^\d+$/.test(v)) outSum += BigInt(v);
                  }
                  const shieldNet = kindLabel === 'shield' ? pt.public?.shield_value_lem : undefined;
                  return (
                    <div
                      key={`${pt.txid ?? i}`}
                      className="rounded-field border border-borderSubtle bg-canvas p-2 text-[11px]"
                      data-testid="block-public-tx-row"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={cx(
                            'rounded-chip px-1.5 py-0.5 font-mono text-[10px] font-semibold',
                            kindLabel === 'shield' ? 'border border-accent/60 bg-accent/10 text-accent' : 'bg-surface2 text-fg2',
                          )}
                          data-testid="block-public-tx-kind"
                        >
                          {kindLabel}
                        </span>
                        <bdi dir="ltr" className="break-all font-mono text-fg2">
                          {pt.txid ?? '—'}
                        </bdi>
                      </div>
                      <div className="mt-1 text-fg3">
                        in{' '}
                        <bdi dir="ltr" className="font-mono">
                          {pt.public?.in_count ?? pt.public?.inputs?.length ?? '—'}
                        </bdi>{' '}
                        → out{' '}
                        <bdi dir="ltr" className="font-mono">
                          {pt.public?.out_count ?? outputs.length}
                        </bdi>{' '}
                        · {kindLabel === 'shield' ? (fa ? 'مبلغ خالص Shield ' : 'net shielded ') : 'Σout '}
                        <bdi dir="ltr" className="font-mono text-fg2">
                          {kindLabel === 'shield'
                            ? `${lemStr(shieldNet) !== null ? lemStr(shieldNet) : '—'} LEC`
                            : `${formatLem(outSum)} LEC`}
                        </bdi>
                      </div>
                      {outputs.length > 0 ? (
                        <ul className="mt-1 space-y-0.5">
                          {outputs.slice(0, 4).map((o, j) => (
                            <li key={j} className="flex flex-wrap justify-between gap-2">
                              <bdi dir="ltr" className="font-mono text-fg2">
                                {lemStr(o.value_lem) !== null ? `${lemStr(o.value_lem)} LEC` : '—'}
                              </bdi>
                              <bdi dir="ltr" className="font-mono text-fg3">
                                → {typeof o.account_id === 'string' ? `${o.account_id.slice(0, 12)}…` : '—'}
                              </bdi>
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            </div>
          ) : null}
        </div>
      ) : (
        <p className="mt-1 text-fg3">
          {fa ? 'این بلاک در صفحهٔ فعلی فشرده نیست.' : 'This block is not in the current compact page.'}{' '}
          <button type="button" className="text-accent underline" onClick={onFetchHeader} data-testid="block-fetch-header">
            {fa ? 'خواندن هدر بلاک' : 'Fetch header'}
          </button>
        </p>
      )}
      {errorCode ? (
        <div className="mt-3" data-testid="block-detail-error">
          <ErrorCard
            code={errorCode}
            lang={lang}
            title={
              errorCode === 'E-0404'
                ? fa
                  ? `بلاک #${height} روی زنجیره پیدا نشد.`
                  : `Block #${height} not found on chain.`
                : undefined
            }
            action={
              errorCode === 'E-0404'
                ? fa
                  ? 'ارتفاع را بررسی کن یا تا رسیدن ایندکسر به این ارتفاع صبر کن؛ هیچ داده‌ای ساخته نشد.'
                  : 'Check the height or wait for the indexer to reach it; nothing was invented.'
                : undefined
            }
          />
        </div>
      ) : null}
    </section>
  );
}
