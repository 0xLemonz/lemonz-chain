import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppShell,
  Banner,
  Button,
  ErrorCard,
  Field,
  IndexerClient,
  LangToggle,
  TransportController,
  TrustBadge,
  cx,
  decodeCompactTxLocal,
  decodeMemoHexLocal,
  explorerPath,
  inputClass,
  loadWasm,
  parseJson,
  sanitizeExplorerLocation,
  setLocalDecode,
  viewingKeyFingerprintHex,
  type CompactPageResponse,
  type ExplorerRoute,
  type FeeScheduleResponse,
  type Lang,
  type OhttpSealer,
  type TipResponse,
  type TransportConfig,
  type ValuePools,
} from '@lec/core';
import {
  BlockFeed,
  DisclosureVerifyPanel,
  EpochFeeScheduleCard,
  LocalDecodePanel,
  ValuePoolsCard,
  type DecodeKind,
  type DecodeResult,
  type LoadStatus,
} from './screens';
import { EXPLORER_NAV, parseExplorerRoute } from './routing';

export const DEFAULT_TRANSPORT: TransportConfig = { mode: 'live' };

export default function App() {
  const [lang, setLang] = useState<Lang>('en');
  const [route, setRoute] = useState<ExplorerRoute>(() => {
    try {
      sanitizeExplorerLocation(window.location, window.history);
      return parseExplorerRoute(window.location.pathname);
    } catch {
      return { name: 'home' };
    }
  });
  const [transportConfig, setTransportConfig] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [draft, setDraft] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [showSettings, setShowSettings] = useState(false);
  const [trustTick, setTrustTick] = useState(0);

  const [pools, setPools] = useState<ValuePools | null>(null);
  const [poolsStatus, setPoolsStatus] = useState<LoadStatus>('idle');
  const [poolsError, setPoolsError] = useState<string | null>(null);
  const [provenance, setProvenance] = useState<'state' | 'fetch' | null>(null);

  const [tip, setTip] = useState<TipResponse | null>(null);
  const [page, setPage] = useState<CompactPageResponse | null>(null);
  const [fee, setFee] = useState<FeeScheduleResponse | null>(null);
  const [feeError, setFeeError] = useState<string | null>(null);
  const [genesisHash, setGenesisHash] = useState<string | null>(null);
  const [feedStatus, setFeedStatus] = useState<LoadStatus>('idle');
  const [feedError, setFeedError] = useState<string | null>(null);

  const [decodeKind, setDecodeKind] = useState<DecodeKind>('compact-tx');
  const [decodeInput, setDecodeInput] = useState('');
  const [decodeResult, setDecodeResult] = useState<DecodeResult | null>(null);

  const [disclosureInput, setDisclosureInput] = useState('');
  const [disclosureFingerprint, setDisclosureFingerprint] = useState<string | null>(null);
  const [disclosureError, setDisclosureError] = useState<string | null>(null);
  const [wasmReady, setWasmReady] = useState(false);

  useEffect(() => {
    document.documentElement.lang = lang === 'fa' ? 'fa' : 'en';
    document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  }, [lang]);

  useEffect(() => {
    loadWasm()
      .then(() => setWasmReady(true))
      .catch(() => undefined);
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

  const navigate = useCallback((next: ExplorerRoute) => {
    setRoute(next);
    try {
      window.history.pushState(null, '', explorerPath(next));
    } catch {
      /* ignore */
    }
  }, []);

  const fetchAll = useCallback(async () => {
    if (!wasmReady) return;
    if (transport.trustState === 'blocked') {
      setPools(null);
      setTip(null);
      setPage(null);
      setFee(null);
      setFeeError(null);
      setGenesisHash(null);
      setProvenance(null);
      setPoolsStatus('error');
      setPoolsError('E-0501');
      setFeedStatus('error');
      setFeedError('E-0501');
      return;
    }
    const client = new IndexerClient(transport);
    setPoolsStatus('loading');
    setFeedStatus('loading');
    try {
      const tp = await client.tip();
      setTip(tp);
      const start = Math.max(0, tp.height - 19);
      const cp = await client.compact(start, 20);
      setPage(cp);
      const genesisFromPage = cp.blocks.find((b) => b.height === 0)?.hash;
      if (tp.height === 0) {
        setGenesisHash(tp.hash);
      } else if (genesisFromPage) {
        setGenesisHash(genesisFromPage);
      } else {
        try {
          setGenesisHash((await client.header(0)).hash);
        } catch {
          setGenesisHash(null);
        }
      }
      setFeedStatus('ok');
      setFeedError(null);
    } catch (e) {
      const code = codeOf(e, 'E-0404');
      setTip(null);
      setPage(null);
      setGenesisHash(null);
      setFeedStatus('error');
      setFeedError(code);
    }
    try {
      const vp = await client.valuePools();
      setPools(vp);
      setPoolsStatus('ok');
      setPoolsError(null);
      const n = (vp as unknown as { snapshot?: { provenance?: string } }).snapshot;
      setProvenance(n?.provenance?.toLowerCase() === 'state' ? 'state' : 'fetch');
    } catch (e) {
      setPoolsStatus('error');
      setPoolsError(codeOf(e, 'E-0404'));
      setPools(null);
      setProvenance(null);
    }
    try {
      setFee(await client.feeSchedule());
      setFeeError(null);
    } catch (e) {
      setFee(null);
      setFeeError(codeOf(e, 'E-0404'));
    }
  }, [transport, wasmReady]);

  useEffect(() => {
    if (trustState !== 'blocked' && wasmReady) {
      void fetchAll();
    } else if (trustState === 'blocked' && wasmReady) {
      setPools(null);
      setTip(null);
      setPage(null);
      setFee(null);
      setFeeError(null);
      setGenesisHash(null);
      setProvenance(null);
      setPoolsStatus('error');
      setPoolsError('E-0501');
      setFeedStatus('error');
      setFeedError('E-0501');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trustState, wasmReady, fetchAll]);

  const handleDecode = () => {
    setDecodeResult(null);
    if (decodeKind === 'memo') {
      const r = decodeMemoHexLocal(decodeInput.trim());
      if (r.ok) setDecodeResult({ kind: 'memo', ok: true, memoText: r.text, memoBytes: r.bytes });
      else setDecodeResult({ kind: 'memo', ok: false, errorCode: r.code });
      setLocalDecode({ kind: 'memo', rawInput: decodeInput.trim() });
      return;
    }
    try {
      const parsed: unknown = JSON.parse(decodeInput);
      const r = decodeCompactTxLocal(parsed);
      if (r.ok) setDecodeResult({ kind: 'compact-tx', ok: true, tx: r.tx });
      else setDecodeResult({ kind: 'compact-tx', ok: false, errorCode: r.code });
      setLocalDecode({ kind: 'compact-tx', rawInput: decodeInput });
    } catch {
      setDecodeResult({ kind: 'compact-tx', ok: false, errorCode: 'E-0611' });
    }
  };

  const handleVerifyDisclosure = () => {
    const value = disclosureInput.trim();
    setDisclosureFingerprint(null);
    setDisclosureError(null);
    const fp = viewingKeyFingerprintHex(value);
    if (!fp) {
      setDisclosureError('E-0302');
      return;
    }
    setDisclosureFingerprint(fp);
  };

  const nav = EXPLORER_NAV.map((n) => ({
    key: n.key,
    label: lang === 'fa' ? n.labelFa : n.labelEn,
    href: n.href,
    active: route.name === n.key || (n.key === 'home' && route.name === 'block'),
  }));

  return (
    <AppShell
      appName="LEC Explorer"
      tagline="Lemonz Chain · PoW + Trailing BFT · local decode"
      lang={lang}
      nav={nav}
      headerRight={
        <>
          <TrustBadge state={trustState} compact lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
          <Button variant="ghost" onClick={() => setShowSettings((s) => !s)} data-testid="toggle-explorer-settings">
            {lang === 'fa' ? 'مسیر' : 'Route'}
          </Button>
          <LangToggle lang={lang} onChange={setLang} />
        </>
      }
      footer={
        <p>
          LEC Explorer · no analytics on decode/verify routes · no txid/viewkey in URLs ·{' '}
          {lang === 'fa' ? 'رمزگشایی فقط در مرورگر شما' : 'decoding stays in your browser'}
        </p>
      }
    >
      <div className="mb-4 hidden gap-1" aria-hidden="true">
        {nav.map((n) => (
          <a key={n.key} href={n.href} onClick={(e) => { e.preventDefault(); navigate(parseExplorerRoute(n.href)); }}>
            {n.label}
          </a>
        ))}
      </div>

      {showSettings ? (
        <section className="mb-4 rounded-card border border-borderSubtle bg-surface1 p-4 shadow-e2" data-testid="explorer-settings">
          <h2 className="mb-2 text-sm font-semibold text-fg">
            {lang === 'fa' ? 'مسیر محافظت‌شده (Fail-Closed)' : 'Protected route (Fail-Closed)'}
          </h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label={lang === 'fa' ? 'حالت' : 'Mode'}>
              <select
                className={inputClass}
                value={draft.mode}
                onChange={(e) => setDraft({ ...draft, mode: e.target.value as TransportConfig['mode'] })}
                data-testid="explorer-mode"
              >
                <option value="live">{lang === 'fa' ? 'تست‌نت زنده (/v1 هم‌مبدأ)' : 'Live Testnet (/v1 same-origin)'}</option>
                <option value="local">{lang === 'fa' ? 'نود محلی (127.0.0.1)' : 'Local node (127.0.0.1)'}</option>
                <option value="ohttp">OHTTP</option>
                <option value="tor">Tor</option>
              </select>
            </Field>
            {draft.mode === 'live' ? (
              <Field label={lang === 'fa' ? 'پروکسی هم‌مبدأ' : 'Same-origin proxy'}>
                <input className={inputClass} dir="ltr" value="/v1/* → live testnet indexer" readOnly data-testid="explorer-live-endpoint" />
              </Field>
            ) : null}
            {draft.mode === 'local' ? (
              <Field label={lang === 'fa' ? 'آدرس نود محلی' : 'Local node URL'}>
                <input
                  className={inputClass}
                  dir="ltr"
                  placeholder="http://127.0.0.1:17101"
                  value={draft.localUrl ?? ''}
                  onChange={(e) => setDraft({ ...draft, localUrl: e.target.value })}
                />
              </Field>
            ) : null}
            {draft.mode === 'ohttp' ? (
              <>
                <Field label="Gateway URL (https)">
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="https://gw.lemonz.example"
                    value={draft.ohttpGateway ?? ''}
                    onChange={(e) => setDraft({ ...draft, ohttpGateway: e.target.value })}
                  />
                </Field>
                <Field label="Relay URL (https)">
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="https://relay.lemonz.example"
                    value={draft.ohttpRelay ?? ''}
                    onChange={(e) => setDraft({ ...draft, ohttpRelay: e.target.value })}
                  />
                </Field>
                <Field label="OHTTP config list (hex)">
                  <input
                    className={inputClass}
                    dir="ltr"
                    value={draft.ohttpConfigListHex ?? ''}
                    onChange={(e) => setDraft({ ...draft, ohttpConfigListHex: e.target.value })}
                  />
                </Field>
              </>
            ) : null}
            {draft.mode === 'tor' ? (
              <>
                <Field label="Tor proxy URL">
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="http://127.0.0.1:8118"
                    value={draft.torUrl ?? ''}
                    onChange={(e) => setDraft({ ...draft, torUrl: e.target.value })}
                  />
                </Field>
                <label className="flex min-h-[44px] items-center gap-2 text-xs text-fg2">
                  <input
                    type="checkbox"
                    checked={draft.torAvailable ?? false}
                    onChange={(e) => setDraft({ ...draft, torAvailable: e.target.checked })}
                    className="h-5 w-5 accent-[#F69C0A]"
                  />
                  {lang === 'fa' ? 'Tor در دسترس است' : 'Tor reachable'}
                </label>
              </>
            ) : null}
          </div>
          <div className="mt-3 flex items-center gap-2">
            <Button
              onClick={() => {
                setTransportConfig(draft);
                setTrustTick((t) => t + 1);
              }}
              data-testid="explorer-apply"
            >
              {lang === 'fa' ? 'اعمال' : 'Apply route'}
            </Button>
            <TrustBadge state={trustState} lang={lang} />
          </div>
        </section>
      ) : null}

      {trustState === 'blocked' ? (
        <Banner tone="danger" className="mb-4">
          {lang === 'fa'
            ? 'هیچ مسیری تنظیم نشده (تست‌نت زنده / نود محلی / OHTTP / Tor). اکسپلورر Fail-Closed است: بدون اتصال، «—» و کد E-0501 را نشان می‌دهد و هیچ دادهٔ ساختگی نمی‌سازد.'
            : 'No route is configured (Live Testnet / local node / OHTTP / Tor). Fail-Closed: without a connection the explorer shows “—” and E-0501, never invented data.'}
        </Banner>
      ) : null}

      {trustState === 'live' && wasmReady && (feedError !== null || poolsError !== null || feeError !== null) ? (
        <div data-testid="live-fail-closed">
          <Banner tone="danger" className="mb-4">
            {lang === 'fa'
              ? 'نقطهٔ پایانی تست‌نت زنده خطا داد — Fail-Closed: هیچ داده‌ای ساخته نمی‌شود و کد خطای واقعی نمایش داده می‌شود.'
              : 'The Live Testnet endpoint failed — Fail-Closed: no invented data is shown; the real error code is displayed.'}
          </Banner>
        </div>
      ) : null}

      {route.name === 'home' || route.name === 'block' ? (
        <div className="space-y-4">
          <ValuePoolsCard
            pools={pools}
            status={poolsStatus}
            errorCode={poolsError}
            provenance={provenance}
            lang={lang}
            onRetry={() => void fetchAll()}
          />
          <BlockFeed
            page={page}
            tip={tip}
            genesisHash={genesisHash}
            status={feedStatus}
            errorCode={feedError}
            lang={lang}
            onSelect={(h) => navigate({ name: 'block', height: h })}
            onRetry={() => void fetchAll()}
          />
          {route.name === 'block' && route.height !== undefined ? (
            <section className="rounded-card border border-borderSubtle bg-surface1 p-4 text-xs text-fg2" data-testid="block-detail">
              <div className="text-sm font-semibold text-fg">
                {lang === 'fa' ? `بلاک #${route.height}` : `Block #${route.height}`}
              </div>
              {page?.blocks.find((b) => b.height === route.height) ? (
                <div className="mt-2 space-y-1">
                  {(() => {
                    const b = page.blocks.find((x) => x.height === route.height)!;
                    return (
                      <>
                        <div>
                          hash <bdi dir="ltr" className="font-mono">{b.hash}</bdi>
                        </div>
                        <div>
                          prev <bdi dir="ltr" className="font-mono">{b.prev_hash}</bdi>
                        </div>
                        <div>
                          note_root <bdi dir="ltr" className="font-mono">{b.note_root ?? '—'}</bdi>
                        </div>
                        <div>
                          note_tree_size{' '}
                          <bdi dir="ltr" className="font-mono tabular-nums">{b.note_tree_size ?? '—'}</bdi> · txs{' '}
                          <bdi dir="ltr" className="font-mono tabular-nums">{b.txs.length}</bdi>
                        </div>
                      </>
                    );
                  })()}
                </div>
              ) : (
                <p className="mt-1 text-fg3">
                  {lang === 'fa' ? 'این بلاک در صفحهٔ فعلی فشرده نیست.' : 'This block is not in the current compact page.'}{' '}
                  <button
                    type="button"
                    className="text-accent underline"
                    onClick={() => {
                      void (async () => {
                        try {
                          const h = await new IndexerClient(transport).header(route.height!);
                          setPage((p) =>
                            p
                              ? {
                                  ...p,
                                  blocks: [
                                    ...p.blocks,
                                    {
                                      height: h.height,
                                      hash: h.hash,
                                      prev_hash: h.prev_hash ?? '',
                                      timestamp: h.timestamp,
                                      note_tree_size: h.note_tree_size,
                                      note_root: h.note_root,
                                      nullifier_tree_size: h.nullifier_tree_size,
                                      nullifier_root: h.nullifier_root,
                                      finality: h.finality_state ?? 'UNKNOWN',
                                      txs: [],
                                    },
                                  ],
                                }
                              : p,
                          );
                        } catch {
                          setFeedError('E-0404');
                        }
                      })();
                    }}
                  >
                    {lang === 'fa' ? 'خواندن هدر بلاک' : 'Fetch header'}
                  </button>
                </p>
              )}
            </section>
          ) : null}
        </div>
      ) : null}

      {route.name === 'tx' ? (
        <LocalDecodePanel
          kind={decodeKind}
          onKind={setDecodeKind}
          input={decodeInput}
          onInput={setDecodeInput}
          onDecode={handleDecode}
          result={decodeResult}
          lang={lang}
        />
      ) : null}

      {route.name === 'epoch' ? (
        <EpochFeeScheduleCard
          tip={tip}
          fee={fee}
          status={feeError ? 'error' : poolsStatus}
          errorCode={poolsError ?? feeError ?? feedError}
          lang={lang}
          onRetry={() => void fetchAll()}
        />
      ) : null}

      {route.name === 'verify' ? (
        <DisclosureVerifyPanel
          input={disclosureInput}
          onInput={setDisclosureInput}
          onVerify={handleVerifyDisclosure}
          fingerprint={disclosureFingerprint}
          errorCode={disclosureError}
          lang={lang}
        />
      ) : null}

      <div className={cx('mt-6 text-center text-[11px] text-fg3')}>
        {lang === 'fa'
          ? 'هیچ تحلیلی روی مسیرهای decode و verify بارگذاری نمی‌شود.'
          : 'No analytics loads on the decode or verify routes.'}
      </div>
    </AppShell>
  );
}

function codeOf(e: unknown, fallback: string): string {
  const err = e as Error & { code?: string };
  if (err?.code && /^E-\d{4}$/.test(err.code)) return err.code;
  const m = /E-\d{4}/.exec(err?.message ?? '');
  return m ? m[0] : fallback;
}

void ErrorCard;
