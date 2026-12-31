import { useCallback, useEffect, useMemo, useReducer, useState } from 'react';
import {
  AppShell,
  Button,
  ErrorCard,
  Field,
  IndexerClient,
  LangToggle,
  OhttpClient,
  TransportController,
  TrustBadge,
  attachResumeRefresh,
  fetchErrorCode,
  isAbortError,
  cx,
  inputClass,
  loadWasm,
  validateByocNodeUrl,
  type ByocNodeValidation,
  type CloudStatusResponse,
  type EdgeTelemetry,
  type Lang,
  type PoolQuoteResponse,
  type PoolView,
  type TipResponse,
  type TransportConfig,
} from '@lec/core';
import { PortalAmmSection } from './amm';
import {
  Icon,
  LoadBadge,
  SidebarNav,
  StatusPill,
  type AppSwitcherItem,
  type LoadBadgeInfo,
  type NavItem as UiNavItem,
} from '@lec/ui';
import {
  ByocChecklistSection,
  ByocNodePanel,
  DexPanel,
  DownloadsSection,
  HeroSection,
  MinerControlCard,
  ParametersSection,
  PortalStatusCard,
  type ByocVerifyResult,
  type DexForm,
} from './screens';
import {
  computeDexQuote,
  dexReducer,
  initialDexState,
  previewIntent,
  type DexQuote,
} from './dex';

const DEFAULT_TRANSPORT: TransportConfig = { mode: 'live' };

const PORTAL_VITE_ENV = (import.meta as unknown as { env?: Record<string, string | undefined> }).env ?? {};
// Wave 5 (Agent #662): real deployed Pages origins (dead *.lemonz.example removed).
export const PORTAL_WALLET_URL = PORTAL_VITE_ENV.VITE_WALLET_URL || 'https://lemonz-wallet-3kz.pages.dev';
export const PORTAL_EXPLORER_URL = PORTAL_VITE_ENV.VITE_EXPLORER_URL || 'https://lemonz-explorer-6zt.pages.dev';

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
  const [telemetry, setTelemetry] = useState<EdgeTelemetry | null>(null);

  const [tip, setTip] = useState<TipResponse | null>(null);
  const [status, setStatus] = useState<'idle' | 'loading' | 'ok' | 'error'>('idle');
  const [statusError, setStatusError] = useState<string | null>(null);
  const [cloudStatus, setCloudStatus] = useState<CloudStatusResponse | null>(null);

  const [byocUrl, setByocUrl] = useState('');
  const [byocValidating, setByocValidating] = useState(false);
  const [byocResult, setByocResult] = useState<ByocVerifyResult | null>(null);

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
  // Phase 10 Wave 2B — live AMM pools + quote (read-only; signing happens in Wallet).
  const [ammPools, setAmmPools] = useState<PoolView[]>([]);
  const [ammPoolsLoading, setAmmPoolsLoading] = useState(false);
  const [ammPoolsError, setAmmPoolsError] = useState<string | null>(null);
  const [ammPairId, setAmmPairId] = useState('');
  const [ammDirection, setAmmDirection] = useState<0 | 1>(0);
  const [ammAmount, setAmmAmount] = useState('');
  const [ammSlippageBps, setAmmSlippageBps] = useState(50);
  const [ammQuote, setAmmQuote] = useState<PoolQuoteResponse | null>(null);
  const [ammQuoteLoading, setAmmQuoteLoading] = useState(false);
  const [ammQuoteError, setAmmQuoteError] = useState<string | null>(null);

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

  const ohttpClient: OhttpClient | null = useMemo(() => {
    if (!wasmReady) return null;
    return new OhttpClient(() => loadWasm(), { keyId: transportConfig.ohttpKeyId ?? null });
  }, [wasmReady, transportConfig.ohttpKeyId]);

  const transport = useMemo(
    () =>
      new TransportController(
        transportConfig,
        (input, init) => fetch(input, init),
        ohttpClient,
        (t) => setTelemetry((prev) => (t.load === 'unknown' && prev && t.status === null ? { ...t, load: prev.load } : t)),
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [transportConfig, ohttpClient, trustTick],
  );
  const trustState = transport.trustState;

  const diagnostics: LoadBadgeInfo | null = telemetry
    ? {
        level: telemetry.load,
        raw: telemetry.rawLoad,
        quota: telemetry.quota,
        failoverUrl: telemetry.failoverUrl,
        nodeId: telemetry.nodeId,
        genesis: telemetry.genesis,
      }
    : null;
  // P2: when the route is blocked (E-0501) never show a green/sidebar "load: ok" contradiction.
  const liveDiagnostics: LoadBadgeInfo | null = trustState === 'blocked' ? null : diagnostics;

  const refreshStatus = useCallback(async () => {
    if (transport.trustState === 'blocked') {
      setStatus('error');
      setStatusError('E-0501');
      setCloudStatus(null);
      return;
    }
    setStatus('loading');
    const client = new IndexerClient(transport);
    try {
      const t = await client.tip();
      setTip(t);
      setStatus('ok');
      setStatusError(null);
    } catch (e) {
      // Tab suspend / bfcache abort (Android Chrome resume bug #8599): keep the last valid
      // tip instead of flashing a fake fail-closed error; the resume refresh retries.
      if (isAbortError(e)) return;
      setStatus('error');
      setStatusError(fetchErrorCode(e, 'E-0404'));
      setTip(null);
    }
    try {
      setCloudStatus(await client.status());
    } catch (e) {
      if (isAbortError(e)) return;
      setCloudStatus(null);
    }
  }, [transport]);

  useEffect(() => {
    if (wasmReady) void refreshStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trustState, wasmReady, refreshStatus]);

  // Tab-resume recovery (#8599): refresh once when the tab becomes visible again / bfcache.
  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (trustState === 'blocked') return;
    return attachResumeRefresh(
      { win: window, doc: typeof document !== 'undefined' ? document : null },
      () => void refreshStatus(),
    );
  }, [trustState, refreshStatus]);

  const navigate = (next: PortalRoute) => {
    setRoute(next);
    const path = next === 'dex' ? '/dex' : '/';
    try {
      window.history.pushState(null, '', path);
    } catch {
      /* ignore */
    }
  };

  const scrollToTop = () => {
    try {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch {
      /* ignore */
    }
  };

  const scrollToSection = (id: string) => {
    if (route !== 'home') {
      navigate('home');
      setTimeout(() => {
        try {
          document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        } catch {
          /* ignore */
        }
      }, 30);
      return;
    }
    try {
      document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch {
      /* ignore */
    }
  };

  const byocValidation: ByocNodeValidation | null = byocUrl.trim() ? validateByocNodeUrl(byocUrl) : null;

  const handleVerifyByoc = async () => {
    const v = validateByocNodeUrl(byocUrl);
    if (!v.ok) return;
    setByocValidating(true);
    setByocResult(null);
    const tempConfig: TransportConfig =
      v.kind === 'loopback' ? { mode: 'local', localUrl: v.normalized } : { mode: 'byoc', byocNodeUrl: v.normalized };
    const temp = new TransportController(tempConfig, (input, init) => fetch(input, init), null);
    try {
      const st = await new IndexerClient(temp).status();
      const refGenesis = cloudStatus?.genesis_hash ?? null;
      const refPvk = cloudStatus?.pvk_sha256 ?? null;
      let pinMatch: boolean | null = null;
      if (refGenesis && st.genesis_hash) pinMatch = refGenesis.toLowerCase() === st.genesis_hash.toLowerCase();
      if (pinMatch !== false && refPvk && st.pvk_sha256) {
        pinMatch = refPvk.toLowerCase() === st.pvk_sha256.toLowerCase();
      }
      setByocResult({
        ok: true,
        height: st.height,
        genesisHash: st.genesis_hash ?? null,
        pvkSha256: st.pvk_sha256 ?? null,
        pinMatch,
      });
    } catch (e) {
      const err = e as Error & { code?: string };
      setByocResult({ ok: false, code: err?.code && /^E-\d{4}$/.test(err.code) ? err.code : 'E-0404' });
    }
    setByocValidating(false);
  };

  const refreshAmmPools = useCallback(async () => {
    if (transport.trustState === 'blocked') {
      setAmmPools([]);
      setAmmPoolsError('E-0501');
      return;
    }
    setAmmPoolsLoading(true);
    try {
      const res = await new IndexerClient(transport).listPools({ limit: 100 });
      const list = Array.isArray(res.pools) ? res.pools : [];
      setAmmPools(list);
      setAmmPoolsError(null);
      setAmmPairId((prev) => (list.some((p) => p.pair_id === prev) ? prev : list[0]?.pair_id ?? ''));
    } catch (e) {
      if (isAbortError(e)) return;
      setAmmPools([]);
      setAmmPoolsError(fetchErrorCode(e, 'E-0404'));
    }
    setAmmPoolsLoading(false);
  }, [transport]);

  // Phase 14D — Shielded-Only: no public pool list (/v1/pools is 410 E-1116).

  const handleAmmQuote = async () => {
    setAmmQuoteError('E-1116');
    setAmmQuote(null);
    return;
    // eslint-disable-next-line no-unreachable
    setAmmQuote(null);
    const poolId = ammPairId || ammPools[0]?.pair_id || '';
    const amt = ammAmount.trim();
    if (!/^[0-9a-f]{64}$/.test(poolId)) {
      setAmmQuoteError('E-0404');
      return;
    }
    if (!/^\d{1,17}$/.test(amt) || BigInt(amt) <= 0n) {
      setAmmQuoteError('E-1103');
      return;
    }
    setAmmQuoteLoading(true);
    try {
      const q = await new IndexerClient(transport).quoteSwap(poolId, ammDirection, amt);
      setAmmQuote(q);
    } catch (e) {
      if (isAbortError(e)) {
        setAmmQuoteLoading(false);
        return;
      }
      setAmmQuoteError(fetchErrorCode(e, 'E-0404'));
    }
    setAmmQuoteLoading(false);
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

  const homeNav: UiNavItem[] = [
    {
      key: 'home',
      label: lang === 'fa' ? 'خانه' : 'Home',
      href: '/',
      active: route === 'home',
      icon: 'home',
      onSelect: () => {
        navigate('home');
        scrollToTop();
      },
    },
    {
      key: 'downloads',
      label: lang === 'fa' ? 'دانلودها' : 'Downloads',
      href: '/#downloads',
      active: false,
      icon: 'download',
      onSelect: () => scrollToSection('downloads'),
    },
    {
      key: 'parameters',
      label: lang === 'fa' ? 'پارامترها' : 'Parameters',
      href: '/#parameters',
      active: false,
      icon: 'book',
      onSelect: () => scrollToSection('parameters'),
    },
    {
      key: 'byoc',
      label: lang === 'fa' ? 'استقرار BYOC' : 'BYOC deploy',
      href: '/#byoc',
      active: false,
      icon: 'cloud-lock',
      onSelect: () => scrollToSection('byoc'),
    },
    {
      key: 'dex',
      label: lang === 'fa' ? 'مبدل محرمانه' : 'Shielded Swap',
      href: '/dex',
      active: route === 'dex',
      icon: 'dex',
      onSelect: () => navigate('dex'),
    },
  ];

  const bottomNav: UiNavItem[] = [
    homeNav[0]!,
    homeNav[1]!,
    homeNav[2]!,
    homeNav[4]!,
    {
      key: 'more',
      label: lang === 'fa' ? 'بیشتر' : 'More',
      href: '/#byoc',
      active: false,
      icon: 'menu',
      onSelect: () => scrollToSection('byoc'),
    },
  ];

  const appSwitcher: AppSwitcherItem[] = [
    { key: 'wallet', label: lang === 'fa' ? 'کیف‌پول' : 'Wallet', href: PORTAL_WALLET_URL, icon: 'wallet' },
    { key: 'explorer', label: lang === 'fa' ? 'اکسپلورر' : 'Explorer', href: PORTAL_EXPLORER_URL, icon: 'explorer' },
    { key: 'portal', label: lang === 'fa' ? 'پورتال' : 'Portal', href: '/', icon: 'portal', active: true },
    { key: 'dex', label: lang === 'fa' ? 'مبدل محرمانه' : 'Shielded Swap', href: '/dex', icon: 'dex' },
  ];

  const sidebar = (
    <div className="flex h-full flex-col">
      <div className="flex items-center gap-2.5 px-4 pb-3 pt-4">
        <span aria-hidden="true" className="inline-flex h-8 w-8 items-center justify-center rounded-field bg-accent/12 text-accent">
          <Icon name="portal" size={18} />
        </span>
        <div className="min-w-0">
          <div className="truncate text-[13px] font-bold text-fg">{lang === 'fa' ? 'پورتال Lemonz' : 'Lemonz Portal'}</div>
          <div className="truncate text-[11px] text-fg3">Official · v0.1.0 testnet</div>
        </div>
      </div>
      <div className="mx-3 mb-3 rounded-field border border-borderSubtle bg-surface1/70 p-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusPill tone={trustState === 'blocked' ? 'danger' : 'ok'} dot testId="network-pill">
            {trustState === 'blocked'
              ? lang === 'fa' ? 'مسیر مسدود' : 'Route blocked'
              : trustState === 'live'
                ? lang === 'fa'
                  ? 'تست‌نت زنده'
                  : 'Live Testnet'
                : trustState === 'local'
                  ? lang === 'fa'
                    ? 'نود محلی'
                    : 'Local node'
                  : trustState === 'ohttp'
                    ? 'OHTTP'
                    : trustState === 'tor'
                      ? 'Tor'
                      : trustState === 'byoc'
                        ? 'BYOC'
                        : 'Live'}
          </StatusPill>
          <LoadBadge info={liveDiagnostics} lang={lang} compact testId="sidebar-load-badge" />
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-3">
        <SidebarNav items={homeNav} ariaLabel={lang === 'fa' ? 'بخش‌های پورتال' : 'Portal sections'} />
      </div>
      <div className="m-3 rounded-card border border-borderSubtle bg-surface1/70 p-3">
        <TrustBadge state={trustState} lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
        <div className="mt-2 text-[11px] text-fg3">v0.1.0 · non-custodial</div>
      </div>
    </div>
  );

  const toc = (
    <div className="space-y-3">
      <div className="rounded-card border border-borderSubtle bg-surface1 p-3">
        <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-fg3">{lang === 'fa' ? 'فهرست صفحه' : 'On this page'}</div>
        <nav aria-label={lang === 'fa' ? 'فهرست مطالب' : 'Table of contents'} className="flex flex-col gap-1 text-[12px]">
          {[
            { id: 'top', label: lang === 'fa' ? 'معرفی' : 'Overview' },
            { id: 'status', label: lang === 'fa' ? 'وضعیت شبکه' : 'Network status' },
            { id: 'downloads', label: lang === 'fa' ? 'دانلودها' : 'Downloads' },
            { id: 'parameters', label: lang === 'fa' ? 'پارامترهای اجماع' : 'Consensus parameters' },
            { id: 'byoc', label: lang === 'fa' ? 'استقرار BYOC' : 'BYOC deployment' },
            { id: 'disclosures', label: lang === 'fa' ? 'شفافیت و حریم' : 'Disclosures & privacy' },
          ].map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => scrollToSection(s.id === 'top' ? 'main' : s.id)}
              className="min-h-[32px] rounded-field px-2 text-start text-fg2 hover:bg-surface2 hover:text-fg"
            >
              {s.label}
            </button>
          ))}
        </nav>
      </div>
      <div className="rounded-card border border-borderSubtle bg-surface1 p-3 text-[11px] leading-5 text-fg3">
        <div className="mb-1 text-xs font-semibold text-fg">{lang === 'fa' ? 'X-LEC-* (تشخیص)' : 'X-LEC-* diagnostics'}</div>
        <div className="font-mono tabular-nums">
          load: {liveDiagnostics?.level ?? '—'}
          {liveDiagnostics?.quota ? ` · read ${liveDiagnostics.quota.read}% · write ${liveDiagnostics.quota.write}% · req ${liveDiagnostics.quota.req}%` : ''}
        </div>
        {trustState === 'blocked' ? (
          <div className="text-warning">{lang === 'fa' ? 'مسیر مسدود — تشخیص بار در دسترس نیست' : 'Route blocked — load diagnostics unavailable'}</div>
        ) : null}
        {diagnostics?.nodeId ? <div>node: {diagnostics.nodeId}</div> : null}
        {diagnostics?.failoverUrl ? <div className="break-all">failover: {diagnostics.failoverUrl}</div> : null}
      </div>
    </div>
  );

  return (
    <AppShell
      appName="Lemonz Chain"
      tagline={route === 'dex' ? (lang === 'fa' ? 'مبدل محرمانه' : 'Shielded Swap') : 'Official Portal · LEC'}
      wide
      lang={lang}
      sidebar={sidebar}
      bottomNav={bottomNav}
      contextPanel={toc}
      contextTitle={lang === 'fa' ? 'فهرست و تشخیص' : 'Contents & diagnostics'}
      appSwitcher={appSwitcher}
      topbarExtra={<LoadBadge info={liveDiagnostics} lang={lang} compact testId="topbar-load-badge" />}
      headerRight={
        <>
          <TrustBadge state={trustState} compact lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
          <Button variant="ghost" onClick={() => setShowRoute((s) => !s)} data-testid="toggle-portal-route">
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
              <select
                className={inputClass}
                value={draft.mode}
                onChange={(e) => setDraft({ ...draft, mode: e.target.value as TransportConfig['mode'] })}
                data-testid="portal-mode"
              >
                <option value="live">{lang === 'fa' ? 'تست‌نت زنده (/v1 هم‌مبدأ)' : 'Live Testnet (/v1 same-origin)'}</option>
                <option value="local">{lang === 'fa' ? 'نود محلی (127.0.0.1)' : 'Local node (127.0.0.1)'}</option>
                <option value="ohttp">OHTTP</option>
                <option value="tor">Tor</option>
                <option value="byoc">{lang === 'fa' ? 'نود BYOC (https)' : 'BYOC node (https)'}</option>
              </select>
            </Field>
            {draft.mode === 'live' ? (
              <Field
                label={lang === 'fa' ? 'پروکسی هم‌مبدأ (تست‌نت زنده)' : 'Same-origin proxy (Live Testnet)'}
                hint={lang === 'fa' ? 'فقط خواندنی /v1/* → لبهٔ تست‌نت؛ برای حریم کامل OHTTP/BYOC را انتخاب کن' : 'Read-only /v1/* → testnet edge; switch to OHTTP/BYOC anytime for full privacy'}
              >
                <input className={inputClass} dir="ltr" value="/v1/* → lec-edge (Live Testnet)" readOnly data-testid="portal-live-endpoint" />
              </Field>
            ) : null}
            {draft.mode === 'local' ? (
              <Field label="Local node URL">
                <input className={inputClass} dir="ltr" placeholder="http://127.0.0.1:17101" value={draft.localUrl ?? ''} onChange={(e) => setDraft({ ...draft, localUrl: e.target.value })} data-testid="portal-local-url" />
              </Field>
            ) : null}
            {draft.mode === 'byoc' ? (
              <Field label="BYOC node URL (https)">
                <input className={inputClass} dir="ltr" placeholder="https://lec-node.example.workers.dev" value={draft.byocNodeUrl ?? ''} onChange={(e) => setDraft({ ...draft, byocNodeUrl: e.target.value })} data-testid="portal-byoc-url" />
              </Field>
            ) : null}
            {draft.mode === 'ohttp' ? (
              <>
                <Field label="Gateway URL (https)">
                  <input className={inputClass} dir="ltr" value={draft.ohttpGateway ?? ''} onChange={(e) => setDraft({ ...draft, ohttpGateway: e.target.value })} data-testid="portal-ohttp-gateway" />
                </Field>
                <Field label="Relay URL (https, distinct origin)">
                  <input className={inputClass} dir="ltr" value={draft.ohttpRelay ?? ''} onChange={(e) => setDraft({ ...draft, ohttpRelay: e.target.value })} data-testid="portal-ohttp-relay" />
                </Field>
                <Field label="OHTTP config list (hex)">
                  <input className={inputClass} dir="ltr" value={draft.ohttpConfigListHex ?? ''} onChange={(e) => setDraft({ ...draft, ohttpConfigListHex: e.target.value })} data-testid="portal-ohttp-config" />
                </Field>
              </>
            ) : null}
            {draft.mode === 'tor' ? (
              <Field label="Tor proxy URL (loopback)">
                <input className={inputClass} dir="ltr" placeholder="http://127.0.0.1:8118" value={draft.torUrl ?? ''} onChange={(e) => setDraft({ ...draft, torUrl: e.target.value })} data-testid="portal-tor-url" />
              </Field>
            ) : null}
          </div>
          <div className="mt-3 flex items-center gap-2">
            <Button
              onClick={() => {
                if (draft.mode === 'byoc') {
                  const v = validateByocNodeUrl(draft.byocNodeUrl ?? '');
                  if (!v.ok) return;
                  setTransportConfig(v.kind === 'loopback' ? { mode: 'local', localUrl: v.normalized } : { mode: 'byoc', byocNodeUrl: v.normalized });
                } else {
                  setTransportConfig(draft);
                }
                setTrustTick((t) => t + 1);
              }}
              data-testid="portal-apply"
            >
              {lang === 'fa' ? 'اعمال' : 'Apply route'}
            </Button>
            <TrustBadge state={trustState} lang={lang} />
          </div>
        </section>
      ) : null}

      {route === 'home' ? (
        <div className="space-y-4" id="top">
          <HeroSection lang={lang} onOpenDex={() => navigate('dex')} />
          <div id="status">
            <PortalStatusCard
              lang={lang}
              trustState={trustState}
              tip={tip}
              status={status}
              errorCode={statusError}
              onRetry={() => void refreshStatus()}
              diagnostics={liveDiagnostics}
              cloudStatus={cloudStatus}
            />
          </div>
          <div id="downloads">
            <DownloadsSection lang={lang} />
          </div>
          <div id="parameters">
            <ParametersSection lang={lang} />
          </div>
          <div id="byoc" className="space-y-4">
            <ByocNodePanel
              lang={lang}
              url={byocUrl}
              onUrl={(v) => {
                setByocUrl(v);
                setByocResult(null);
              }}
              onVerify={() => void handleVerifyByoc()}
              validating={byocValidating}
              validation={byocValidation}
              result={byocResult}
            />
            <ByocChecklistSection lang={lang} />
            <MinerControlCard lang={lang} nodeUrl={byocValidation?.ok ? byocValidation.normalized : undefined} />
          </div>
          <section id="disclosures" className="rounded-card border border-borderSubtle bg-surface1 p-4 text-xs leading-5 text-fg2" data-testid="disclosures-section">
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
                  ? 'پرداخت‌های محرمانه فقط به آدرس zu21… یا آدرس یک‌بارمصرف zuot1… می‌روند — روی زنجیرهٔ Shielded-Only هیچ آدرس یا مبلغ شفافی وجود ندارد.'
                  : 'Shielded payments only go to zu21… or one-time zuot1… addresses — on the Shielded-Only chain there is no transparent address or amount at all.'}
              </li>
              <li>
                {lang === 'fa'
                  ? 'کلید مشاهده (FVK/IVK/ZIP-311) هرگز قابل لغو نیست؛ قبل از افشا هشدار صریح داده می‌شود.'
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
          <section
            className="rounded-card border border-borderSubtle bg-surface1 p-4 text-xs text-fg2 shadow-e2"
            data-testid="portal-shielded-only-amm-notice"
          >
            <div className="text-sm font-semibold text-fg">
              {lang === 'fa' ? 'زنجیرهٔ Shielded-Only — مبدل شفاف عمومی حذف شد' : 'Shielded-Only chain — the transparent public AMM is removed'}
            </div>
            <p className="mt-2 leading-5 text-fg3">
              {lang === 'fa'
                ? 'یک سکهٔ خصوصی LEC و توکن‌های خصوصی MASP v3 — هیچ موجودی، نشانی شفاف یا استخر شفافی روی زنجیره نیست. ساخت توکن خصوصی و انتقال‌های محرمانه در کیف‌پول (MASP v3) انجام می‌شود؛ جفت‌های AMM شفاف قدیمی دیگر نیستند.'
                : 'One private LEC coin and private MASP v3 tokens — no transparent balance, address or pool exists on chain. Creating private tokens and shielded transfers happen in the wallet (MASP v3); the old transparent AMM pairs are gone.'}
            </p>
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
          {statusError && !tip ? <ErrorCard code={statusError} lang={lang} /> : null}
        </div>
      ) : null}
    </AppShell>
  );
}

void cx;
