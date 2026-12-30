import {
  Banner,
  Button,
  CONSENSUS,
  ErrorCard,
  Field,
  MonoAddress,
  SectionCard,
  TrustBadge,
  cx,
  formatLem,
  inputClass,
  type Lang,
  type TipResponse,
  type TrustState,
} from '@lec/core';
import {
  DEX_LEAKAGE_NOTICE,
  DEX_STEPS,
  type DexPhase,
  type DexState,
} from './dex';

export const WALLET_URL = 'https://wallet.lemonz.example';
export const EXPLORER_URL = 'https://explorer.lemonz.example';

// ---------------------------------------------------------------------------------------------
// Hero
// ---------------------------------------------------------------------------------------------

export function HeroSection({ lang, onOpenDex }: { lang: Lang; onOpenDex: () => void }) {
  const stats = [
    { v: `${CONSENSUS.blockTimeSeconds}s`, l: lang === 'fa' ? 'زمان بلاک' : 'Block time' },
    { v: `${CONSENSUS.validatorCount}/${CONSENSUS.quorumVotes}`, l: lang === 'fa' ? 'ویرایشگر / حد نصاب' : 'Validators / quorum' },
    { v: `${(CONSENSUS.frameBucket2 / 1024).toLocaleString('en-US')} KB`, l: lang === 'fa' ? 'باکت تک‌فریم ۲-اکشن' : '2-action single frame' },
    { v: '160,000 lem', l: lang === 'fa' ? 'کارمزد حاشیه‌ای اولیه' : 'Initial marginal fee' },
  ];
  return (
    <section className="rounded-card border border-borderSubtle bg-surface1 p-5 shadow-e2 sm:p-7" data-testid="hero">
      <div className="max-w-3xl">
        <div className="mb-2 inline-flex items-center gap-2 rounded-chip border border-accent/40 bg-accent/10 px-2 py-0.5 text-[11px] font-semibold text-accent">
          <span>{lang === 'fa' ? 'تست‌نت v0.1.0' : 'Testnet v0.1.0'}</span>
          <span aria-hidden="true">·</span>
          <span>PoW + Trailing BFT</span>
          <span aria-hidden="true">·</span>
          <span>Shielded-first</span>
        </div>
        <h1 className="text-2xl font-bold tracking-tight text-fg sm:text-4xl">
          {lang === 'fa' ? 'زنجیرهٔ لیمونز (LEC)' : 'Lemonz Chain (LEC)'}
        </h1>
        <p className="mt-2 text-sm leading-6 text-fg2 sm:text-base">
          {lang === 'fa'
            ? 'زنجیرهٔ حریم خصوصیِ خودحاکم: تراکنش‌های محرمانهٔ Orchard + PQ، کارمزد دقیق و کوانتیزه، اجماع PoW با نهایی‌سازی Trailing BFT، والت PWA بدون نگهدارنده و مبدل محرمانه.'
            : 'A self-sovereign privacy chain: Orchard + PQ shielded transactions, exact quantized fees, PoW with Trailing BFT finality, a non-custodial PWA wallet and a shielded swap.'}
        </p>
        <div className="mt-4 flex flex-wrap gap-2">
          <a
            href={WALLET_URL}
            className="inline-flex min-h-[44px] items-center rounded-field bg-accent px-4 text-sm font-semibold text-[#171516] hover:bg-[#ffb02e]"
            data-testid="open-wallet"
          >
            {lang === 'fa' ? 'باز کردن کیف‌پول (PWA)' : 'Open Wallet (PWA)'}
          </a>
          <a
            href={EXPLORER_URL}
            className="inline-flex min-h-[44px] items-center rounded-field border border-borderSubtle bg-surface2 px-4 text-sm font-semibold text-fg hover:border-borderStrong"
          >
            {lang === 'fa' ? 'اکسپلورر زنجیره' : 'LEC Explorer'}
          </a>
          <Button variant="secondary" onClick={onOpenDex} data-testid="open-dex">
            {lang === 'fa' ? 'مبدل محرمانه (Shielded Swap)' : 'Shielded Swap (DEX)'}
          </Button>
        </div>
        <dl className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {stats.map((s) => (
            <div key={s.l} className="rounded-field border border-borderSubtle bg-canvas p-3">
              <dd>
                <bdi dir="ltr" className="font-mono text-lg font-semibold tabular-nums text-fg">
                  {s.v}
                </bdi>
              </dd>
              <dt className="mt-0.5 text-[11px] text-fg3">{s.l}</dt>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------------------------

export interface DownloadArtifact {
  platform: 'linux' | 'windows' | 'android';
  title: string;
  components: string[];
  filename: string;
  buildFromSource: string;
  requirements: string;
}

export const DOWNLOADS: DownloadArtifact[] = [
  {
    platform: 'linux',
    title: 'Linux (x86_64)',
    components: ['lemonzd', 'lemonz-miner'],
    filename: 'lemonz-chain-v0.1.0-linux-x86_64.tar.gz',
    buildFromSource: 'cargo build --release -p lemonzd -p lemonz-miner && ./target/release/lemonzd --network testnet',
    requirements: 'Ubuntu 22.04+ / glibc 2.35+ · systemd unit included · 4 GB RAM · 160 GB SSD (pruned mode supported)',
  },
  {
    platform: 'windows',
    title: 'Windows 10/11 (x86_64)',
    components: ['lemonzd.exe', 'lemonz-miner.exe'],
    filename: 'lemonz-chain-v0.1.0-windows-x86_64.zip',
    buildFromSource: 'cargo build --release -p lemonzd -p lemonz-miner',
    requirements: 'Windows 10 1909+ · WebView2 not required (CLI) · run as standard user; firewall rule for P2P 27100',
  },
  {
    platform: 'android',
    title: 'Android Cloud Miner',
    components: ['LemonzCloudMiner.apk'],
    filename: 'lemonz-cloud-miner-v0.1.0-arm64.apk',
    buildFromSource: 'cd apps/android-cloud-miner && ./gradlew assembleRelease',
    requirements: 'Android 12+ (API 31+) · foreground service · battery-optimization exemption optional · no hashing/solver in app',
  },
];

export function DownloadsSection({ lang }: { lang: Lang }) {
  return (
    <SectionCard
      title={lang === 'fa' ? 'دانلودها' : 'Downloads'}
      subtitle={
        lang === 'fa'
          ? 'باینری‌های منتشرشده با مانیفست امضاشدهٔ Ed25519 و اثبات ساخت Sigstore/SLSA'
          : 'Published binaries ship with an Ed25519-signed manifest and Sigstore/SLSA build provenance'
      }
      testId="downloads-section"
    >
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        {DOWNLOADS.map((d) => (
          <div key={d.platform} className="flex flex-col rounded-card border border-borderSubtle bg-surface2/60 p-3" data-testid={`download-${d.platform}`}>
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-fg">{d.title}</h3>
              <span className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px] text-fg3">
                v0.1.0 testnet
              </span>
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1">
              {d.components.map((c) => (
                <span key={c} className="rounded-chip bg-surface1 px-1.5 py-0.5 font-mono text-[11px] text-fg2">
                  {c}
                </span>
              ))}
            </div>
            <MonoAddress value={d.filename} className="mt-2 text-[11px]" full />
            <p className="mt-2 text-[11px] leading-4 text-fg3">{d.requirements}</p>
            <details className="mt-2 text-[11px] text-fg2">
              <summary className="cursor-pointer text-accent">
                {lang === 'fa' ? 'ساخت از سورس' : 'Build from source'}
              </summary>
              <code className="mt-1 block overflow-x-auto rounded-field border border-borderSubtle bg-canvas p-2 font-mono text-[10px] text-fg2" dir="ltr">
                {d.buildFromSource}
              </code>
            </details>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <a
                href={`/downloads/${d.filename}`}
                className="inline-flex min-h-[44px] items-center rounded-field border border-borderSubtle bg-surface1 px-3 text-xs font-semibold text-fg hover:border-accent"
                data-testid={`download-link-${d.platform}`}
              >
                {lang === 'fa' ? 'دریافت بستهٔ منتشرشده' : 'Download release bundle'}
              </a>
            </div>
          </div>
        ))}
      </div>
      <div className="mt-4 rounded-card border border-info/40 bg-info/5 p-3 text-xs leading-5 text-fg2" data-testid="verify-checklist">
        <div className="mb-1 font-semibold text-fg">
          {lang === 'fa' ? 'قبل از اجرا تأیید کن' : 'Verify before you run'}
        </div>
        <ul className="list-disc space-y-1 ps-5">
          <li>
            {lang === 'fa'
              ? 'SHA-256 بسته را با مقدار موجود در مانیفست امضاشده مقایسه کن.'
              : 'Compare the bundle SHA-256 with the value in the signed release manifest.'}
          </li>
          <li>
            {lang === 'fa'
              ? 'امضای Ed25519 مانیفست را با کلید ریشهٔ منتشرشده در مخزن تأیید کن (مانند Android PinnedConfig).'
              : 'Verify the Ed25519 manifest signature with the release root key published in the repository (same model as Android PinnedConfig).'}
          </li>
          <li>
            {lang === 'fa'
              ? 'گواهی Sigstore/SLSA provenance را بررسی کن و hex بسته‌ها با مسیر build مطابقت داشته باشد.'
              : 'Check the Sigstore/SLSA provenance attestation; the release manifest pins the expected workflow and commit.'}
          </li>
          <li>
            {lang === 'fa'
              ? 'اپ اندروید هیچ الگوریتم هش/PoW ندارد — فقط کنترل OHTTP/HPKE، بررسی امضا و پرداخت.'
              : 'The Android Cloud Miner contains no hashing/PoW solver — only OHTTP/HPKE control-plane, Ed25519 verification and payouts.'}
          </li>
        </ul>
      </div>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Network parameters
// ---------------------------------------------------------------------------------------------

export function ParametersSection({ lang }: { lang: Lang }) {
  const rows: Array<[string, string, string]> = [
    ['Block time', lang === 'fa' ? 'زمان بلاک' : 'Block time', `${CONSENSUS.blockTimeSeconds} s`],
    ['Epoch', lang === 'fa' ? 'دور' : 'Epoch', `${CONSENSUS.epochBlocks} blocks (~1 h)`],
    ['Validators / quorum', lang === 'fa' ? 'ویرایشگر / حد نصاب' : 'Validators / quorum', `${CONSENSUS.validatorCount} / ${CONSENSUS.quorumVotes} votes`],
    ['Validator bond', lang === 'fa' ? 'وثیقهٔ ویرایشگر' : 'Validator bond', `${CONSENSUS.validatorBondLec.toLocaleString('en-US')} LEC`],
    ['2-action frame bucket', '2-action frame bucket', `${CONSENSUS.frameBucket2.toLocaleString('en-US')} B (k=13)`],
    ['8-action frame bucket', '8-action frame bucket', `${CONSENSUS.frameBucket8.toLocaleString('en-US')} B (k=15)`],
    ['Subtree depth / VERIFY_EVERY', 'Subtree depth / VERIFY_EVERY', `${CONSENSUS.subtreeDepth} / ${CONSENSUS.verifyEvery} (${CONSENSUS.subtreeLeaves.toLocaleString('en-US')} leaves)`],
    ['Anchor window', lang === 'fa' ? 'پنجرهٔ لنگر' : 'Anchor window', `${CONSENSUS.anchorWindowBlocks.toLocaleString('en-US')} blocks / ${Math.round(CONSENSUS.anchorMaxAgeSeconds / 3600)} h`],
    ['Initial block reward', lang === 'fa' ? 'پاداش اولیهٔ بلاک' : 'Initial block reward', `${formatLem(CONSENSUS.initialBlockRewardLem)} LEC`],
    ['Initial marginal fee', lang === 'fa' ? 'کارمزد حاشیه‌ای اولیه' : 'Initial marginal fee', `${CONSENSUS.marginalFeeInitialLem.toLocaleString('en-US')} lem`],
    ['Tail emission', 'Tail emission', `${formatLem(CONSENSUS.tailEmissionLem)} LEC / block`],
    ['Halving interval / 5th halving', 'Halving interval / 5th halving', `${CONSENSUS.halvingIntervalBlocks.toLocaleString('en-US')} blocks / height ${CONSENSUS.fifthHalvingHeight.toLocaleString('en-US')}`],
    ['Memo retention', 'Memo retention', `${CONSENSUS.memoRetentionBlocks.toLocaleString('en-US')} blocks (~24 h)`],
    ['Coinbase maturity', 'Coinbase maturity', `${CONSENSUS.coinbaseMaturityBlocks} blocks`],
  ];
  return (
    <SectionCard
      title={lang === 'fa' ? 'پارامترهای شبکه' : 'Network parameters'}
      subtitle={lang === 'fa' ? 'مقادیر ثابت اجماع (Consensus v1)' : 'Consensus v1 constants'}
      testId="parameters-section"
    >
      <div className="overflow-x-auto">
        <table className="w-full min-w-[520px] border-collapse text-left text-xs">
          <tbody>
            {rows.map(([en, label, value]) => (
              <tr key={en} className="border-b border-borderSubtle/60">
                <th scope="row" className="py-2 pe-3 text-start font-medium text-fg2">
                  {lang === 'fa' ? label : en}
                </th>
                <td className="py-2">
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {value}
                  </bdi>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Shielded Swap (DEX) panel
// ---------------------------------------------------------------------------------------------

export interface DexForm {
  pair: 'LEC/BTC' | 'LEC/XMR';
  side: 'sell_lec' | 'buy_lec';
  amount: string;
  expiryBlocks: string;
  slippageBps: string;
  midPriceScaled: string;
}

export function DexPanel({
  lang,
  form,
  onForm,
  onQuote,
  onIntent,
  onCommit,
  onReveal,
  onSettle,
  onRefund,
  onReset,
  state,
  errorCode,
  errorMessage,
  quotePreview,
}: {
  lang: Lang;
  form: DexForm;
  onForm: (f: DexForm) => void;
  onQuote: () => void;
  onIntent: () => void;
  onCommit: () => void;
  onReveal: () => void;
  onSettle: () => void;
  onRefund: () => void;
  onReset: () => void;
  state: DexState;
  errorCode: string | null;
  errorMessage: string | null;
  quotePreview: {
    expectedOut: string;
    minOut: string;
    solverFee: string;
    expiryHeight: number;
    refundHeight: number;
  } | null;
}) {
  const phaseIndex = (phase: DexPhase): number => {
    switch (phase) {
      case 'intent_created':
        return 0;
      case 'committed':
        return 1;
      case 'revealed':
        return 2;
      case 'settled':
        return 4;
      default:
        return -1;
    }
  };
  const idx = phaseIndex(state.phase);
  const asset = form.pair.split('/')[1] ?? 'BTC';
  return (
    <div className="space-y-4" data-testid="dex-panel">
      <SectionCard
        title={lang === 'fa' ? 'مبدل محرمانه — Lemonz Shielded Swap' : 'Lemonz Shielded Swap'}
        subtitle={
          lang === 'fa'
            ? 'نیت‌های محرمانه در EncryptedMempool · تسویهٔ محرمانهٔ سمت LEC · غیرامانی'
            : 'Shielded intents via EncryptedMempool · shielded LEC settlement · non-custodial'
        }
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <Field label={lang === 'fa' ? 'جفت معامله' : 'Pair'}>
            <select
              className={inputClass}
              value={form.pair}
              onChange={(e) => onForm({ ...form, pair: e.target.value as DexForm['pair'] })}
              data-testid="dex-pair"
            >
              <option value="LEC/BTC">LEC / BTC</option>
              <option value="LEC/XMR">LEC / XMR</option>
            </select>
          </Field>
          <Field label={lang === 'fa' ? 'جهت' : 'Side'}>
            <select
              className={inputClass}
              value={form.side}
              onChange={(e) => onForm({ ...form, side: e.target.value as DexForm['side'] })}
              data-testid="dex-side"
            >
              <option value="sell_lec">{lang === 'fa' ? `فروش LEC → ${asset}` : `Sell LEC → ${asset}`}</option>
              <option value="buy_lec">{lang === 'fa' ? `خرید LEC با ${asset}` : `Buy LEC with ${asset}`}</option>
            </select>
          </Field>
          <Field
            label={form.side === 'sell_lec' ? (lang === 'fa' ? 'مبلغ LEC (lem)' : 'Amount LEC (lem)') : lang === 'fa' ? `${asset} (sats)` : `${asset} (sats)`}
          >
            <input
              className={inputClass}
              dir="ltr"
              inputMode="numeric"
              placeholder={form.side === 'sell_lec' ? '100000000' : '50000'}
              value={form.amount}
              onChange={(e) => onForm({ ...form, amount: e.target.value })}
              data-testid="dex-amount"
            />
          </Field>
          <Field label={lang === 'fa' ? 'انقضا (بلاک، ۱۰ تا ۲۴۰)' : 'Expiry (blocks, 10–240)'}>
            <input
              className={inputClass}
              dir="ltr"
              inputMode="numeric"
              value={form.expiryBlocks}
              onChange={(e) => onForm({ ...form, expiryBlocks: e.target.value })}
              data-testid="dex-expiry"
            />
          </Field>
          <Field label={lang === 'fa' ? 'لغزش مجاز (bps)' : 'Slippage tolerance (bps)'}>
            <input
              className={inputClass}
              dir="ltr"
              inputMode="numeric"
              value={form.slippageBps}
              onChange={(e) => onForm({ ...form, slippageBps: e.target.value })}
              data-testid="dex-slippage"
            />
          </Field>
          <Field label={lang === 'fa' ? 'قیمت میانی (1e8-scaled)' : 'Mid price (1e8-scaled)'}>
            <input
              className={inputClass}
              dir="ltr"
              inputMode="numeric"
              value={form.midPriceScaled}
              onChange={(e) => onForm({ ...form, midPriceScaled: e.target.value })}
              data-testid="dex-mid"
            />
          </Field>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button onClick={onQuote} data-testid="dex-get-quote">
            {lang === 'fa' ? 'گرفتن قیمت' : 'Get quote'}
          </Button>
          {state.phase !== 'idle' ? (
            <Button variant="secondary" onClick={onReset} data-testid="dex-reset">
              {lang === 'fa' ? 'شروع دوباره' : 'Reset'}
            </Button>
          ) : null}
        </div>
        {errorCode ? (
          <div className="mt-3">
            <ErrorCard code={errorCode} lang={lang} />
          </div>
        ) : (
          errorMessage && (
            <Banner tone="danger" className="mt-3">
              {errorMessage}
            </Banner>
          )
        )}
        {quotePreview ? (
          <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs" data-testid="dex-quote">
            <div className="font-semibold text-fg">{lang === 'fa' ? 'پیش‌نمایش قیمت' : 'Quote preview'}</div>
            <dl className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div>
                <dt className="text-[10px] uppercase text-fg3">{lang === 'fa' ? 'دریافت مورد انتظار' : 'Expected out'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">{quotePreview.expectedOut}</bdi>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase text-fg3">min_out</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">{quotePreview.minOut}</bdi>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase text-fg3">{lang === 'fa' ? 'کارمزد حل‌کننده' : 'Solver fee'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">{quotePreview.solverFee}</bdi>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase text-fg3">expiry / refund</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {quotePreview.expiryHeight} / {quotePreview.refundHeight}
                  </bdi>
                </dd>
              </div>
            </dl>
          </div>
        ) : null}
      </SectionCard>

      <SectionCard
        title={lang === 'fa' ? 'جریان EncryptedMempool / نیت‌های محرمانه' : 'EncryptedMempool / Shielded Intents flow'}
        testId="dex-flow"
      >
        <ol className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {DEX_STEPS.map((s, i) => {
            const done = idx > i;
            const active = idx === i;
            return (
              <li
                key={s.key}
                data-testid={`dex-step-${s.key}`}
                data-step-state={done ? 'done' : active ? 'active' : 'pending'}
                className={cx(
                  'rounded-card border p-3',
                  done
                    ? 'border-success/50 bg-success/5'
                    : active
                      ? 'border-accent/60 bg-accent/5'
                      : 'border-borderSubtle bg-surface2/50',
                )}
              >
                <div className="flex items-center gap-2">
                  <span
                    className={cx(
                      'inline-flex h-6 w-6 items-center justify-center rounded-full font-mono text-xs font-bold',
                      done ? 'bg-success text-[#171516]' : active ? 'bg-accent text-[#171516]' : 'bg-surface1 text-fg3',
                    )}
                  >
                    {done ? '✓' : i + 1}
                  </span>
                  <span className="text-xs font-semibold text-fg">{lang === 'fa' ? s.labelFa : s.labelEn}</span>
                </div>
                <p className="mt-1.5 text-[11px] leading-4 text-fg2">{lang === 'fa' ? s.detailFa : s.detailEn}</p>
              </li>
            );
          })}
        </ol>
        {state.intent ? (
          <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs" data-testid="dex-intent">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-fg">{lang === 'fa' ? 'نیت آمادهٔ امضا' : 'Intent ready for wallet signature'}</span>
              <span
                data-testid="dex-phase"
                className={cx(
                  'rounded-chip border px-1.5 py-0.5 font-mono text-[10px]',
                  state.phase === 'settled'
                    ? 'border-success/50 bg-success/10 text-success'
                    : state.phase === 'failed' || state.phase === 'refunded'
                      ? 'border-warning/50 bg-warning/10 text-warning'
                      : 'border-accent/50 bg-accent/10 text-accent',
                )}
              >
                {state.phase}
              </span>
            </div>
            <div className="mt-2 grid grid-cols-1 gap-1 sm:grid-cols-2">
              <div>
                <span className="text-fg3">intent_id </span>
                <bdi dir="ltr" className="font-mono text-fg2">{state.intent.intentId}</bdi>
              </div>
              <div>
                <span className="text-fg3">pair / side </span>
                <bdi dir="ltr" className="font-mono text-fg2">
                  {state.intent.pair} · {state.intent.side}
                </bdi>
              </div>
              <div>
                <span className="text-fg3">min_out </span>
                <bdi dir="ltr" className="font-mono tabular-nums text-fg2">{state.intent.minOut}</bdi>
              </div>
              <div>
                <span className="text-fg3">expiry / refund </span>
                <bdi dir="ltr" className="font-mono tabular-nums text-fg2">
                  {state.intent.expiryHeight} / {state.intent.refundHeight}
                </bdi>
              </div>
            </div>
            <Banner tone="info" className="mt-2">
              {lang === 'fa'
                ? 'پورتال هرگز کلید یا دارایی را نگه نمی‌دارد: نیت را کیف‌پول Lemonz امضا و به EncryptedMempool می‌فرستد.'
                : 'The portal never holds keys or funds: Lemonz Wallet signs the intent and submits it to the EncryptedMempool.'}
            </Banner>
          </div>
        ) : null}
        <div className="mt-3 flex flex-wrap gap-2">
          <Button
            variant="secondary"
            onClick={onIntent}
            disabled={state.phase !== 'quoted'}
            data-testid="dex-create-intent"
          >
            {lang === 'fa' ? 'ساخت نیت' : 'Create intent'}
          </Button>
          <Button variant="secondary" onClick={onCommit} disabled={state.phase !== 'intent_created'} data-testid="dex-commit">
            {lang === 'fa' ? 'Commit به EncryptedMempool' : 'Commit to EncryptedMempool'}
          </Button>
          <Button variant="secondary" onClick={onReveal} disabled={state.phase !== 'committed'} data-testid="dex-reveal">
            {lang === 'fa' ? 'افشا در دسته' : 'Reveal in batch'}
          </Button>
          <Button variant="secondary" onClick={onSettle} disabled={state.phase !== 'revealed'} data-testid="dex-settle">
            {lang === 'fa' ? 'تسویه شد' : 'Mark settled'}
          </Button>
          <Button
            variant="ghost"
            onClick={onRefund}
            disabled={!['intent_created', 'committed', 'revealed'].includes(state.phase)}
            data-testid="dex-refund"
          >
            {lang === 'fa' ? 'بازگشت پس از انقضا' : 'Refund after expiry'}
          </Button>
        </div>
        {state.phase === 'settled' ? (
          <Banner tone="success" className="mt-3">
            {lang === 'fa'
              ? 'تسویه ثبت شد. به یاد داشته باش: مبلغ/جفت/زمان در افشای دسته‌ای عمومی شد.'
              : 'Settlement recorded. Remember: amount, pair and timing became public at batch reveal.'}
          </Banner>
        ) : null}
        {state.phase === 'refunded' ? (
          <Banner tone="warn" className="mt-3">
            {lang === 'fa'
              ? 'بازگشت پس از انقضا ثبت شد؛ بازگشت‌ها نیز عمومی هستند.'
              : 'Refund after expiry recorded; refunds are public too.'}
          </Banner>
        ) : null}
      </SectionCard>

      <section className="rounded-card border border-warning/50 bg-warning/5 p-4" data-testid="dex-leakage">
        <h2 className="text-sm font-semibold text-warning">
          {lang === 'fa' ? DEX_LEAKAGE_NOTICE.titleFa : DEX_LEAKAGE_NOTICE.titleEn}
        </h2>
        <p className="mt-1.5 text-xs leading-5 text-fg2">
          {lang === 'fa' ? DEX_LEAKAGE_NOTICE.bodyFa : DEX_LEAKAGE_NOTICE.bodyEn}
        </p>
        <ul className="mt-2 list-disc space-y-1 ps-5 text-[11px] leading-4 text-fg3">
          {(lang === 'fa' ? DEX_LEAKAGE_NOTICE.leakageFa : DEX_LEAKAGE_NOTICE.leakageEn).map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Portal network status card (indexer / protected route)
// ---------------------------------------------------------------------------------------------

export function PortalStatusCard({
  lang,
  trustState,
  tip,
  status,
  errorCode,
  onRetry,
}: {
  lang: Lang;
  trustState: TrustState;
  tip: TipResponse | null;
  status: 'idle' | 'loading' | 'ok' | 'error';
  errorCode: string | null;
  onRetry: () => void;
}) {
  return (
    <SectionCard
      title={lang === 'fa' ? 'وضعیت شبکه' : 'Network status'}
      subtitle={lang === 'fa' ? 'از مسیر محافظت‌شده؛ بدون دادهٔ ساختگی' : 'Over the protected route; never invented data'}
      testId="status-card"
      actions={<TrustBadge state={trustState} lang={lang} onRetry={onRetry} />}
    >
      {status === 'error' && errorCode ? (
        <ErrorCard code={errorCode} lang={lang} onRetry={onRetry} />
      ) : tip ? (
        <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
          <div>
            <div className="text-[10px] uppercase text-fg3">tip height</div>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg">{tip.height}</bdi>
          </div>
          <div>
            <div className="text-[10px] uppercase text-fg3">epoch</div>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg">{tip.epoch}</bdi>
          </div>
          <div>
            <div className="text-[10px] uppercase text-fg3">finalized height</div>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg">{tip.finalized_height}</bdi>
          </div>
          <div>
            <div className="text-[10px] uppercase text-fg3">marginal fee</div>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg">{tip.marginal_fee_lem} lem</bdi>
          </div>
        </div>
      ) : (
        <p className="text-xs text-fg3">
          {status === 'loading'
            ? lang === 'fa'
              ? 'در حال خواندن…'
              : 'Loading…'
            : lang === 'fa'
              ? 'برای دیدن وضعیت زنده، مسیر محافظت‌شده (نود محلی / OHTTP) را در کیف‌پول یا اکسپلورر تنظیم کن.'
              : 'Configure a protected route (local node / OHTTP) in the wallet or explorer to see live status.'}
        </p>
      )}
    </SectionCard>
  );
}
