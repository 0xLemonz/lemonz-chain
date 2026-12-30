import { useCallback, useEffect, useMemo, useReducer, useState } from 'react';
import {
  AppShell,
  Button,
  Field,
  IndexerClient,
  LangToggle,
  TransportController,
  TrustBadge,
  cx,
  inputClass,
  loadWasm,
  parseJson,
  type Lang,
  type OhttpSealer,
  type TipResponse,
  type TransportConfig,
} from '@lec/core';
import {
  DownloadsSection,
  DexPanel,
  HeroSection,
  ParametersSection,
  PortalStatusCard,
  type DexForm,
} from './screens';
import {
  computeDexQuote,
  dexReducer,
  initialDexState,
  previewIntent,
  type DexQuote,
} from './dex';

const DEFAULT_TRANSPORT: TransportConfig = { mode: 'ohttp' };

type PortalRoute = 'home' | 'dex';

function parseRoute(pathname: string): PortalRoute {
  return pathname.replace(/\/+$/, '') === '/dex' ? 'dex' : 'home';
}

export default function App() {
  const [lang, setLang] = useState<Lang>('en');
  const [route, setRoute] = useState<PortalRoute>(() => parseRoute(window.location.pathname));
  const [transportConfig, setTransportConfig] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [draft, setDraft] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [showRoute, setShowRoute] = useState(false);
  const [trustTick, setTrustTick] = useState(0);
  const [wasmReady, setWasmReady] = useState(false);

  const [tip, setTip] = useState<TipResponse | null>(null);
  const [status, setStatus] = useState<'idle' | 'loading' | 'ok' | 'error'>('idle');
  const [statusError, setStatusError] = useState<string | null>(null);

  const [form, setForm] = useState<DexForm>({
    pair: 'LEC/BTC',
    side: 'sell_lec',
    amount: '100000000',
    expiryBlocks: '40',
    slippageBps: '50',
    midPriceScaled: '2500000',
  });
  const [refTipHeight, setRefTipHeight] = useState('');
  const [dexState, dispatchDex] = useReducer(dexReducer, initialDexState);
  const [dexQuote, setDexQuote] = useState<DexQuote | null>(null);
  const [dexError, setDexError] = useState<{ code: string; message: string } | null>(null);

  useEffect(() => {
    document.documentElement.lang = lang === 'fa' ? 'fa' : 'en';
    document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  }, [lang]);

  useEffect(() => {
    loadWasm()
      .then(() => setWasmReady(true))
      .catch(() => undefined);
    const onPop = () => setRoute(parseRoute(window.location.pathname));
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const ohttpSealer: OhttpSealer | null = useMemo(() => {
    if (!wasmReady) return null;
    return {
      async seal(configListHex, bucket, method, authority, path, contentType, payloadHex) {
        const w = await loadWasm();
        return parseJson(w.ohttp_seal_request_json(configListHex, bucket, method, authority, path, contentType, payloadHex));
      },
      async open(requestId, encResponseHex) {
        const w = await loadWasm();
        return parseJson(w.ohttp_open_response_json(requestId, encResponseHex));
      },
      async abort(requestId) {
        const w = await loadWasm();
        w.ohttp_abort_request(requestId);
      },
    };
  }, [wasmReady]);

  const transport = useMemo(
    () => new TransportController(transportConfig, (input, init) => fetch(input, init), ohttpSealer),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [transportConfig, ohttpSealer, trustTick],
  );
  const trustState = transport.trustState;

  const refreshStatus = useCallback(async () => {
    if (transport.trustState === 'blocked') {
      setStatus('error');
      setStatusError('E-0501');
      return;
    }
    setStatus('loading');
    try {
      const t = await new IndexerClient(transport).tip();
      setTip(t);
      setStatus('ok');
      setStatusError(null);
    } catch (e) {
      const err = e as Error & { code?: string };
      setStatus('error');
      setStatusError(err?.code && /^E-\d{4}$/.test(err.code) ? err.code : 'E-0404');
      setTip(null);
    }
  }, [transport]);

  useEffect(() => {
    if (wasmReady) void refreshStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trustState, wasmReady, refreshStatus]);

  const navigate = (next: PortalRoute) => {
    setRoute(next);
    const path = next === 'dex' ? '/dex' : '/';
    try {
      window.history.pushState(null, '', path);
    } catch {
      /* ignore */
    }
  };

  const handleQuote = () => {
    setDexError(null);
    setDexQuote(null);
    const tipHeight = tip?.height ?? Number(refTipHeight || '0');
    const amount = /^\d+$/.test(form.amount.trim()) ? BigInt(form.amount.trim()) : 0n;
    const res = computeDexQuote({
      pair: form.pair,
      side: form.side,
      amountInLem: form.side === 'sell_lec' ? amount : undefined,
      amountInAsset: form.side === 'buy_lec' ? amount : undefined,
      midPriceScaled: /^\d+$/.test(form.midPriceScaled.trim()) ? BigInt(form.midPriceScaled.trim()) : 0n,
      solverFeeBps: 25,
      slippageBps: Number(form.slippageBps || '0'),
      tipHeight,
      expiryBlocks: Number(form.expiryBlocks || '0'),
    });
    if (!res.ok) {
      setDexError({ code: res.code, message: res.message });
      dispatchDex({ type: 'reset' });
      return;
    }
    setDexQuote(res.quote);
    dispatchDex({ type: 'quote', quote: res.quote });
  };

  const handleCreateIntent = () => {
    if (!dexQuote) return;
    const nonceBytes = crypto.getRandomValues(new Uint8Array(16));
    const nonceHex = Array.from(nonceBytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    dispatchDex({ type: 'create_intent', intent: previewIntent(dexQuote, nonceHex) });
  };

  const nav = [
    { key: 'home', label: lang === 'fa' ? 'خانه' : 'Home', href: '/', active: route === 'home' },
    { key: 'dex', label: lang === 'fa' ? 'مبدل محرمانه (DEX)' : 'Shielded Swap', href: '/dex', active: route === 'dex' },
    { key: 'downloads', label: lang === 'fa' ? 'دانلودها' : 'Downloads', href: '/#downloads', active: false },
    { key: 'params', label: lang === 'fa' ? 'پارامترها' : 'Parameters', href: '/#parameters', active: false },
  ];

  const quotePreview =
    dexQuote && dexState.phase !== 'idle'
      ? {
          expectedOut: dexQuote.expectedOut.toString(),
          minOut: dexQuote.minOut.toString(),
          solverFee: dexQuote.solverFee.toString(),
          expiryHeight: dexQuote.expiryHeight,
          refundHeight: dexQuote.refundHeight,
        }
      : null;

  return (
    <AppShell
      appName="Lemonz Chain"
      tagline="Official Portal · LEC"
      lang={lang}
      nav={nav.map((n) => ({ ...n, key: n.key, label: n.label, href: n.href, active: n.active }))}
      headerRight={
        <>
          <TrustBadge state={trustState} compact lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
          <Button variant="ghost" onClick={() => setShowRoute((s) => !s)}>
            {lang === 'fa' ? 'مسیر' : 'Route'}
          </Button>
          <LangToggle lang={lang} onChange={setLang} />
        </>
      }
      footer={
        <div className="space-y-1">
          <p>
            Lemonz Chain (LEC) · Official Portal · v0.1.0 testnet ·{' '}
            {lang === 'fa' ? 'بدون نگهدارنده، بدون کوکی تحلیلی' : 'non-custodial, no analytics cookies'}
          </p>
          <p>
            {lang === 'fa'
              ? 'کدها و مانیفست امضاشده در مخزن عمومی منتشر می‌شوند؛ پیش از اجرا امضا و SHA-256 را بررسی کن.'
              : 'Code and signed manifests are published in the public repository; verify signatures and SHA-256 before running.'}
          </p>
        </div>
      }
    >
      {showRoute ? (
        <section className="mb-4 rounded-card border border-borderSubtle bg-surface1 p-4 shadow-e2" data-testid="portal-route">
          <h2 className="mb-2 text-sm font-semibold text-fg">
            {lang === 'fa' ? 'مسیر محافظت‌شده برای وضعیت شبکه' : 'Protected route for network status'}
          </h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label={lang === 'fa' ? 'حالت' : 'Mode'}>
              <select className={inputClass} value={draft.mode} onChange={(e) => setDraft({ ...draft, mode: e.target.value as TransportConfig['mode'] })}>
                <option value="local">{lang === 'fa' ? 'نود محلی (127.0.0.1)' : 'Local node (127.0.0.1)'}</option>
                <option value="ohttp">OHTTP</option>
                <option value="tor">Tor</option>
              </select>
            </Field>
            {draft.mode === 'local' ? (
              <Field label="Local node URL">
                <input className={inputClass} dir="ltr" placeholder="http://127.0.0.1:17101" value={draft.localUrl ?? ''} onChange={(e) => setDraft({ ...draft, localUrl: e.target.value })} />
              </Field>
            ) : null}
            {draft.mode === 'ohttp' ? (
              <>
                <Field label="Gateway URL (https)">
                  <input className={inputClass} dir="ltr" value={draft.ohttpGateway ?? ''} onChange={(e) => setDraft({ ...draft, ohttpGateway: e.target.value })} />
                </Field>
                <Field label="OHTTP config list (hex)">
                  <input className={inputClass} dir="ltr" value={draft.ohttpConfigListHex ?? ''} onChange={(e) => setDraft({ ...draft, ohttpConfigListHex: e.target.value })} />
                </Field>
              </>
            ) : null}
            {draft.mode === 'tor' ? (
              <Field label="Tor proxy URL">
                <input className={inputClass} dir="ltr" placeholder="http://127.0.0.1:8118" value={draft.torUrl ?? ''} onChange={(e) => setDraft({ ...draft, torUrl: e.target.value })} />
              </Field>
            ) : null}
          </div>
          <div className="mt-3 flex items-center gap-2">
            <Button onClick={() => { setTransportConfig(draft); setTrustTick((t) => t + 1); }}>
              {lang === 'fa' ? 'اعمال' : 'Apply route'}
            </Button>
            <TrustBadge state={trustState} lang={lang} />
          </div>
        </section>
      ) : null}

      {route === 'home' ? (
        <div className="space-y-4">
          <HeroSection lang={lang} onOpenDex={() => navigate('dex')} />
          <PortalStatusCard
            lang={lang}
            trustState={trustState}
            tip={tip}
            status={status}
            errorCode={statusError}
            onRetry={() => void refreshStatus()}
          />
          <div id="downloads">
            <DownloadsSection lang={lang} />
          </div>
          <div id="parameters">
            <ParametersSection lang={lang} />
          </div>
          <section className="rounded-card border border-borderSubtle bg-surface1 p-4 text-xs leading-5 text-fg2" data-testid="disclosures-section">
            <h2 className="mb-2 text-sm font-semibold text-fg">
              {lang === 'fa' ? 'شفافیت، افشا و حریم خصوصی' : 'Transparency, disclosures & privacy'}
            </h2>
            <ul className="list-disc space-y-1 ps-5">
              <li>
                {lang === 'fa'
                  ? 'پورتال هیچ تحلیلی، کوکی ردیابی یا حساب کاربری نمی‌سازد.'
                  : 'The portal loads no analytics, no tracking cookies and no user accounts.'}
              </li>
              <li>
                {lang === 'fa'
                  ? 'پرداخت‌های محرمانه به آدرس zu… می‌روند؛ آدرس شفاف tu… مبلغ را عمومی می‌کند.'
                  : 'Shielded payments go to zu… addresses; a transparent tu… address makes the amount public.'}
              </li>
              <li>
                {lang === 'fa'
                  ? 'کلید مشاهده (VFV/IVK/ZIP-311) هرگز قابل لغو نیست؛ قبل از افشا هشدار صریح داده می‌شود.'
                  : 'Viewing access (FVK/IVK/ZIP-311) can never be revoked; an explicit warning precedes any disclosure.'}
              </li>
              <li>
                {lang === 'fa'
                  ? 'DEX ادعای حریم خصوصیِ در-flight ندارد؛ EncryptedMempool تا افشای دسته‌ای محتوا را پنهان می‌کند.'
                  : 'The DEX makes no privacy-in-flight claim; EncryptedMempool hides intent contents until the batch reveal.'}
              </li>
            </ul>
          </section>
        </div>
      ) : null}

      {route === 'dex' ? (
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h1 className="text-xl font-bold tracking-tight text-fg sm:text-2xl">
              {lang === 'fa' ? 'مبدل محرمانه Lemonz' : 'Lemonz Shielded Swap'}
            </h1>
            <Button variant="secondary" onClick={() => navigate('home')}>
              {lang === 'fa' ? 'بازگشت به پورتال' : 'Back to portal'}
            </Button>
          </div>
          <section className="rounded-card border border-borderSubtle bg-surface1 p-4" data-testid="dex-ref-height">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field
                label={lang === 'fa' ? 'ارتفاع مرجع نوک (اگر ایندکسر وصل نیست)' : 'Reference tip height (if no indexer is connected)'}
                hint={
                  tip
                    ? lang === 'fa'
                      ? `نوک فعلی از ایندکسری: ${tip.height}`
                      : `Live tip from indexer: ${tip.height}`
                    : lang === 'fa'
                      ? 'بدون ارتفاع مرجع، قیمت‌دهی با E-0404 رد می‌شود — عدد ساختگی ساخته نمی‌شود.'
                      : 'Without a reference height quoting fails with E-0404 — no invented numbers.'
                }
              >
                <input
                  className={inputClass}
                  dir="ltr"
                  inputMode="numeric"
                  placeholder={tip ? String(tip.height) : '1234'}
                  value={refTipHeight}
                  onChange={(e) => setRefTipHeight(e.target.value.replace(/[^0-9]/g, ''))}
                  data-testid="ref-tip-height"
                />
              </Field>
            </div>
          </section>
          <DexPanel
            lang={lang}
            form={form}
            onForm={setForm}
            onQuote={handleQuote}
            onIntent={handleCreateIntent}
            onCommit={() => dispatchDex({ type: 'commit', batchId: Math.max(1, Math.floor((tip?.height ?? Number(refTipHeight || '0')) / 60)) })}
            onReveal={() => dispatchDex({ type: 'reveal' })}
            onSettle={() => dispatchDex({ type: 'settle' })}
            onRefund={() => dispatchDex({ type: 'refund' })}
            onReset={() => {
              dispatchDex({ type: 'reset' });
              setDexQuote(null);
              setDexError(null);
            }}
            state={dexState}
            errorCode={dexError?.code ?? null}
            errorMessage={dexError?.message ?? null}
            quotePreview={quotePreview}
          />
        </div>
      ) : null}
    </AppShell>
  );
}

void cx;
