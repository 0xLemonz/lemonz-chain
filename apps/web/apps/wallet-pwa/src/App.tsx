import { useEffect, useMemo, useReducer, useRef, useState, type MouseEvent } from 'react';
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
  allConsentGiven,
  buildUri,
  cx,
  detectPrfSupport,
  detectWasmCapabilities,
  evaluateSend,
  inputClass,
  loadWasm,
  observedFrom,
  parseJson,
  parseProgress,
  parseVaultInfo,
  requiresConsent,
  sanitizeExplorerLocation,
  type Lang,
  type LecWasm,
  type NetworkId,
  type OhttpSealer,
  type OnboardingAction,
  type OnboardingState,
  type TransportConfig,
  type VaultInfo,
  type ViewingKeyExportAck,
  initialOnboarding,
  onboardingReducer,
  VIEWING_KEY_TYPED_WORD,
} from '@lec/core';
import {
  HomeScreen,
  OnboardingScreen,
  ReceiveScreen,
  SendScreen,
  VaultScreen,
  type BalanceView,
  type GraftingInfo,
} from './screens';

type Tab = 'home' | 'receive' | 'send' | 'vault' | 'settings';
type WasmLecWallet = InstanceType<LecWasm['LecWallet']>;
type WasmLecVault = Awaited<ReturnType<LecWasm['LecVault']['create']>>;

const UNKNOWN_BALANCE: BalanceView = {
  spendable: { unknown: 'E-0404' },
  pending: { unknown: 'E-0404' },
  incomplete: { unknown: 'E-0404' },
  restricted: { unknown: 'E-0404' },
  scanComplete: false,
  noteCount: 0,
};

const EMPTY_GRAFTING: GraftingInfo = { size: 0, completeSubtrees: 0, grafted: 0, verified: 0 };

const DEFAULT_TRANSPORT: TransportConfig = { mode: 'ohttp' };

export default function App() {
  const [lang, setLang] = useState<Lang>('en');
  const [tab, setTab] = useState<Tab>('home');
  const [networkId, setNetworkId] = useState<NetworkId>(0x4c);
  const [wasm, setWasm] = useState<LecWasm | null>(null);
  const [initError, setInitError] = useState<string | null>(null);
  const [caps, setCaps] = useState(() => detectWasmCapabilities());

  const [onboarding, dispatchOnboarding] = useReducer(onboardingReducer, initialOnboarding);
  const walletRef = useRef<WasmLecWallet | null>(null);
  const wasmVaultRef = useRef<WasmLecVault | null>(null);

  const [addresses, setAddresses] = useState<string[]>([]);
  const [activeIndex, setActiveIndex] = useState(0);
  const [balance, setBalance] = useState<BalanceView>(UNKNOWN_BALANCE);
  const [progress, setProgress] = useState<ReturnType<typeof parseProgress>>(null);
  const [grafting, setGrafting] = useState<GraftingInfo>(EMPTY_GRAFTING);
  const [lastHeight, setLastHeight] = useState<number | null>(null);
  const [anchorNote, setAnchorNote] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncErrorCode, setSyncErrorCode] = useState<string | null>(null);

  const [transportConfig, setTransportConfig] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [draftTransport, setDraftTransport] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [trustTick, setTrustTick] = useState(0);

  const [uriAmount, setUriAmount] = useState('');
  const [uriMemo, setUriMemo] = useState('');
  const [uriMessage, setUriMessage] = useState('');
  const [builtUri, setBuiltUri] = useState<string | null>(null);
  const [uriError, setUriError] = useState<string | null>(null);

  const [sendAddress, setSendAddress] = useState('');
  const [sendAmount, setSendAmount] = useState('');
  const [sendMemo, setSendMemo] = useState('');
  const [history, setHistory] = useState<string[]>([]);
  const [privacyOpen, setPrivacyOpen] = useState(false);
  const [accepted, setAccepted] = useState<string[]>([]);
  const [sendErrorCode, setSendErrorCode] = useState<string | null>(null);
  const [sendResult, setSendResult] = useState<{ txid: string; feeLem: string; changeLem: string; proofBytes: number } | null>(null);

  const [vaultInfo, setVaultInfo] = useState<VaultInfo>(parseVaultInfo(''));
  const [unlocked, setUnlocked] = useState(false);
  const [password, setPassword] = useState('');
  const [recoveryInput, setRecoveryInput] = useState('');
  const [vaultErrorCode, setVaultErrorCode] = useState<string | null>(null);
  const [newPassword, setNewPassword] = useState('');
  const [newRecoveryPhrase, setNewRecoveryPhrase] = useState('');
  const [backupRevealed, setBackupRevealed] = useState(false);
  const [prfCredentialId, setPrfCredentialId] = useState<string | null>(null);
  const [viewKeyAck, setViewKeyAck] = useState<ViewingKeyExportAck>({ warningRead: false, confirmChecked: false, typedWord: '' });
  const [viewKeyDialogOpen, setViewKeyDialogOpen] = useState(false);
  const [viewKeyRevealed, setViewKeyRevealed] = useState(false);

  // Strip any sensitive query/hash from the address bar (defense in depth).
  useEffect(() => {
    try {
      sanitizeExplorerLocation(window.location, window.history);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang === 'fa' ? 'fa' : 'en';
    document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  }, [lang]);

  useEffect(() => {
    let cancelled = false;
    loadWasm()
      .then((w) => {
        if (cancelled) return;
        setWasm(w);
        setCaps(detectWasmCapabilities());
      })
      .catch(() => {
        if (!cancelled) setInitError('E-0611');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const ohttpSealer: OhttpSealer | null = useMemo(() => {
    if (!wasm) return null;
    return {
      async seal(configListHex, bucket, method, authority, path, contentType, payloadHex) {
        return parseJson(wasm.ohttp_seal_request_json(configListHex, bucket, method, authority, path, contentType, payloadHex));
      },
      async open(requestId, encResponseHex) {
        return parseJson(wasm.ohttp_open_response_json(requestId, encResponseHex));
      },
      async abort(requestId) {
        wasm.ohttp_abort_request(requestId);
      },
    };
  }, [wasm]);

  const transport = useMemo(() => {
    return new TransportController(transportConfig, (input, init) => fetch(input, init), ohttpSealer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [transportConfig, ohttpSealer, trustTick]);

  const trustState = transport.trustState;

  const evaluation = useMemo(
    () =>
      evaluateSend({
        input: { address: sendAddress, amountText: sendAmount, memoText: sendMemo, addressReused: false },
        networkId,
        history,
        transport: trustState,
      }),
    [sendAddress, sendAmount, sendMemo, networkId, history, trustState],
  );

  const refreshVaultInfo = () => {
    const hv = wasmVaultRef.current;
    if (hv) {
      setVaultInfo(parseVaultInfo(hv.info_json()));
      setUnlocked(hv.is_unlocked());
    }
  };

  const handleCreate = async () => {
    if (!wasm) return;
    dispatchOnboarding({ type: 'create-start' } as OnboardingAction);
    try {
      const phrase = wasm.generate_recovery_phrase();
      const account = wasm.LecWallet.fromPhrase(phrase, 0, networkId, 0);
      walletRef.current = account;
      const zu0 = account.zu_address(0);
      const vaultHandle = wasm.LecVault.create(
        BigInt(Math.floor(Date.now() / 1000)),
        '',
        '',
        '',
        '',
        Array.from(new TextEncoder().encode(JSON.stringify({ v: 1, network: networkId, history: [] })))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join(''),
      );
      wasmVaultRef.current = vaultHandle;
      setAddresses([zu0]);
      setActiveIndex(0);
      setNewRecoveryPhrase(phrase);
      setBalance(UNKNOWN_BALANCE);
      setProgress(null);
      setGrafting(EMPTY_GRAFTING);
      setLastHeight(null);
      refreshVaultInfo();
      dispatchOnboarding({ type: 'create-ready', recoveryPhrase: phrase, accountPath: account.account_path() });
    } catch (e) {
      dispatchOnboarding({ type: 'create-failed', code: extractCode(e) });
    }
  };

  const handleSync = async () => {
    if (!wasm || !walletRef.current) return;
    if (transport.trustState === 'blocked') {
      setSyncErrorCode('E-0501');
      return;
    }
    setSyncing(true);
    setSyncErrorCode(null);
    try {
      const wallet = walletRef.current;
      const client = new IndexerClient(transport);
      let start = lastHeight !== null ? lastHeight + 1 : 0;
      let page: Awaited<ReturnType<IndexerClient['compact']>>;
      try {
        page = await client.compact(start, 20);
      } catch (e) {
        setSyncErrorCode(extractCode(e, 'E-0404'));
        setSyncing(false);
        return;
      }
      const maxBlock = page.blocks.length ? page.blocks[page.blocks.length - 1]!.height : start;
      const targetHeight = page.snapshot?.height ?? maxBlock;
      const rep = parseJson<Record<string, unknown>>(wallet.scan_compact_page(JSON.stringify(page), BigInt(targetHeight)));
      if (rep.ok !== true) {
        setSyncErrorCode(typeof rep.code === 'string' ? rep.code : 'E-0404');
        setSyncing(false);
        return;
      }
      // Subtree grafting page (VERIFY_EVERY = 16; verified roots require local leaves).
      try {
        const fs0 = parseJson<Record<string, unknown>>(wallet.frontier_status_json());
        const nextSub = typeof fs0.next_subtree_index === 'number' ? fs0.next_subtree_index : 0;
        const subtrees = await client.subtrees(1, nextSub, 4);
        if (subtrees.entries.length > 0) {
          wallet.apply_subtrees_json(JSON.stringify(subtrees), '[]', '{}');
        }
      } catch (e) {
        setSyncErrorCode(extractCode(e, 'E-0402'));
      }
      const fs = parseJson<Record<string, unknown>>(wallet.frontier_status_json());
      setGrafting({
        size: typeof fs.size === 'number' ? fs.size : 0,
        completeSubtrees: typeof fs.complete_subtrees === 'number' ? fs.complete_subtrees : 0,
        grafted: typeof fs.grafted === 'number' ? fs.grafted : 0,
        verified: typeof fs.verified === 'number' ? fs.verified : 0,
      });
      const newLast = typeof rep.last_height === 'number' ? rep.last_height : start;
      setLastHeight(newLast);
      setProgress(parseProgress(JSON.stringify(rep.progress ?? {})));
      const nowSec = Math.floor(Date.now() / 1000);
      const bal = parseJson<Record<string, unknown>>(wallet.balance_json(BigInt(targetHeight), BigInt(nowSec)));
      if (bal.ok === true) {
        setBalance({
          spendable: observedFrom(bal.spendable),
          pending: observedFrom(bal.pending),
          incomplete: observedFrom(bal.incomplete),
          restricted: observedFrom(bal.restricted),
          scanComplete: rep.scan_complete === true,
          noteCount: typeof bal.note_count === 'number' ? bal.note_count : 0,
        });
      }
      const anchor = parseJson<Record<string, unknown>>(wallet.anchor_before_sync_json(BigInt(targetHeight), BigInt(nowSec)));
      setAnchorNote(
        anchor.ok === true
          ? lang === 'fa'
            ? `لنگر Spend-before-Sync: بلاک ${String(anchor.height)} · ${String(anchor.remaining_seconds)} ثانیه اعتبار`
            : `Spend-before-Sync anchor: block ${String(anchor.height)} · valid for ${String(anchor.remaining_seconds)} s`
          : lang === 'fa'
            ? 'لنگر معتبر در دسترس نیست (E-0604) — پیش از خرج‌کردن همگام‌سازی کن.'
            : 'No valid anchor (E-0604) — sync before spending.',
      );
    } catch (e) {
      setSyncErrorCode(extractCode(e, 'E-0404'));
    }
    setSyncing(false);
  };

  const handleNewAddress = () => {
    if (!wasm || !walletRef.current) return;
    try {
      const next = addresses.length;
      const addr = walletRef.current.zu_address(next);
      setAddresses((prev) => [...prev, addr]);
      setActiveIndex(next);
    } catch {
      /* limit reached */
    }
  };

  const handleBuildUri = () => {
    const current = addresses[activeIndex];
    if (!current) return;
    setUriError(null);
    let amountLem: bigint | null = null;
    if (uriAmount.trim()) {
      try {
        const parsed = parseAmountStrict(uriAmount.trim());
        if (parsed === null) {
          setUriError('E-0106');
          setBuiltUri(null);
          return;
        }
        amountLem = parsed;
      } catch {
        setUriError('E-0106');
        return;
      }
    }
    const memo = uriMemo.trim() ? new TextEncoder().encode(uriMemo.trim()) : null;
    const res = buildUri({
      address: current,
      networkId,
      amountLem,
      memo,
      message: uriMessage.trim() || null,
    });
    if (!res.ok) {
      setUriError(res.code);
      setBuiltUri(null);
    } else {
      setBuiltUri(res.uri);
    }
  };

  const handleReview = () => {
    setSendErrorCode(null);
    setAccepted([]);
    setPrivacyOpen(true);
  };

  const handleProceed = async () => {
    if (!wasm || !walletRef.current) return;
    if (requiresConsent(evaluation.implications) && !allConsentGiven(evaluation.implications, accepted)) return;
    setPrivacyOpen(false);
    if (transport.trustState === 'blocked') {
      setSendErrorCode('E-0501');
      return;
    }
    if (evaluation.amountLem === null || !evaluation.destination.ok) return;
    const tipHeight = lastHeight ?? 0;
    const nowSec = Math.floor(Date.now() / 1000);
    const params = {
      recipient: evaluation.destination.canonical,
      amount_lem: evaluation.amountLem.toString(),
      tip_height: tipHeight,
      tip_time: nowSec,
      expiry_height: tipHeight + 20,
      change_index: addresses.length,
      memo: evaluation.memoAllowed ? sendMemo.trim() : '',
    };
    const res = parseJson<Record<string, unknown>>(
      walletRef.current.build_transfer_2_json(JSON.stringify(params)),
    );
    if (res.ok !== true) {
      setSendErrorCode(typeof res.code === 'string' ? res.code : 'E-0201');
      return;
    }
    setSendResult({
      txid: String(res.txid ?? ''),
      feeLem: String(res.fee_lem ?? '0'),
      changeLem: String(res.change_lem ?? '0'),
      proofBytes: typeof res.proof_bytes === 'number' ? res.proof_bytes : 0,
    });
    setSendErrorCode(null);
    const dest = evaluation.destination.canonical;
    const nextHistory = Array.from(new Set([...history, dest]));
    setHistory(nextHistory);
    try {
      const hv = wasmVaultRef.current;
      if (hv && hv.is_unlocked()) {
        hv.seal_body(hexOfUtf8(JSON.stringify({ v: 1, network: networkId, history: nextHistory })));
      }
    } catch {
      /* body seal failure is non-fatal for the preview */
    }
    setSendAddress('');
    setSendAmount('');
    setSendMemo('');
  };

  // ---- Vault actions --------------------------------------------------------

  const unlockWith = (fn: (hv: WasmLecVault) => string) => {
    const hv = wasmVaultRef.current;
    if (!hv) return;
    setVaultErrorCode(null);
    try {
      const err = fn(hv);
      if (err) {
        setVaultErrorCode(err);
      }
    } catch (e) {
      setVaultErrorCode(extractCode(e, 'E-0701'));
    }
    refreshVaultInfo();
  };

  const handleUnlockPassword = () =>
    unlockWith((hv) => {
      try {
        hv.open_password(password);
        setPassword('');
        return '';
      } catch (e) {
        return extractCode(e, 'E-0701');
      }
    });

  const handleUnlockRecovery = () =>
    unlockWith((hv) => {
      try {
        hv.open_recovery(recoveryInput.trim());
        setRecoveryInput('');
        return '';
      } catch (e) {
        return extractCode(e, 'E-0701');
      }
    });

  const handleUnlockPrf = async () => {
    if (!prfCredentialId) {
      setVaultErrorCode('E-0703');
      return;
    }
    try {
      const salt = new TextEncoder().encode('LEC-vault-v1-prf-salt');
      const prf = await evalPrfForCredential(prfCredentialId, salt);
      if (!prf) {
        setVaultErrorCode('E-0703');
        return;
      }
      unlockWith((hv) => {
        try {
          hv.openPrf(prf, prfCredentialId);
          return '';
        } catch (e) {
          return extractCode(e, 'E-0703');
        }
      });
    } catch {
      setVaultErrorCode('E-0703');
    }
  };

  const handleSetPassword = () => {
    const hv = wasmVaultRef.current;
    if (!hv) return;
    try {
      hv.add_password_wrap(newPassword);
      setNewPassword('');
      setVaultErrorCode(null);
    } catch (e) {
      setVaultErrorCode(extractCode(e, 'E-0702'));
    }
    refreshVaultInfo();
  };

  const handleGenerateRecovery = () => {
    const hv = wasmVaultRef.current;
    if (!hv || !wasm) return;
    try {
      const phrase = onboarding.recoveryPhrase || wasm.generate_recovery_phrase();
      hv.add_recovery_wrap(phrase);
      setNewRecoveryPhrase(phrase);
      setBackupRevealed(false);
      setVaultErrorCode(null);
    } catch (e) {
      setVaultErrorCode(extractCode(e, 'E-0702'));
    }
    refreshVaultInfo();
  };

  const handleMarkBackupSaved = () => {
    setBackupRevealed(false);
    dispatchOnboarding({ type: 'backup-saved' });
    setVaultErrorCode(null);
    refreshVaultInfo();
  };

  const handleEnablePrf = async () => {
    const hv = wasmVaultRef.current;
    if (!hv || typeof navigator === 'undefined' || !navigator.credentials) {
      setVaultErrorCode('E-0703');
      return;
    }
    try {
      const rpId = window.location.hostname || 'localhost';
      const cred = await createPrfForVault(rpId);
      if (!cred) {
        setVaultErrorCode('E-0703');
        return;
      }
      hv.addPrfWrap(cred.prfHex, cred.credentialId);
      setPrfCredentialId(cred.credentialId);
      setVaultErrorCode(null);
    } catch (e) {
      setVaultErrorCode(extractCode(e, 'E-0703'));
    }
    refreshVaultInfo();
  };

  const handleLock = () => {
    const hv = wasmVaultRef.current;
    if (!hv) return;
    hv.lock();
    setPassword('');
    setRecoveryInput('');
    setVaultErrorCode(null);
    refreshVaultInfo();
  };

  const handleConfirmViewKey = () => {
    if (viewKeyAck.typedWord.trim().toUpperCase() !== VIEWING_KEY_TYPED_WORD) return;
    setViewKeyDialogOpen(false);
    setViewKeyRevealed(true);
    setViewKeyAck({ warningRead: false, confirmChecked: false, typedWord: '' });
  };

  // ---- Layout ---------------------------------------------------------------

  const nav = [
    { key: 'home', label: lang === 'fa' ? 'خانه' : 'Home', href: '#home', active: tab === 'home' },
    { key: 'receive', label: lang === 'fa' ? 'دریافت' : 'Receive', href: '#receive', active: tab === 'receive' },
    { key: 'send', label: lang === 'fa' ? 'ارسال' : 'Send', href: '#send', active: tab === 'send' },
    { key: 'vault', label: lang === 'fa' ? 'قفل و پشتیبان' : 'Vault', href: '#vault', active: tab === 'vault' },
    { key: 'settings', label: lang === 'fa' ? 'شبکه و مسیر' : 'Network', href: '#settings', active: tab === 'settings' },
  ];

  const handleNav = (key: string) => (e: MouseEvent) => {
    e.preventDefault();
    setTab(key as Tab);
  };

  return (
    <AppShell
      appName="Lemonz Wallet"
      tagline="LEC · shielded-first · v0.1.0"
      lang={lang}
      nav={nav.map((n) => ({ ...n, href: `#${n.key}` }))}
      headerRight={
        <>
          <TrustBadge state={trustState} compact lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
          <LangToggle lang={lang} onChange={setLang} />
        </>
      }
      footer={
        <p>
          Lemonz Wallet (LEC) · WASM core {wasm ? `v${wasm.lec_wasm_version()}` : 'loading…'} ·{' '}
          {caps.threads === 'multi-thread' ? 'multi-thread' : 'single-thread fallback'} · memory cap{' '}
          {Math.round(caps.memoryCapBytes / (1024 * 1024))} MB · no analytics
        </p>
      }
    >
      <div className="mb-4 flex flex-wrap gap-2 border-b border-borderSubtle pb-2" role="tablist" aria-label="Wallet sections">
        {nav.map((n) => (
          <button
            key={n.key}
            type="button"
            role="tab"
            aria-selected={tab === n.key}
            onClick={handleNav(n.key)}
            className={cx(
              'inline-flex min-h-[44px] items-center rounded-field px-3 text-xs font-semibold',
              tab === n.key ? 'bg-surface2 text-fg' : 'text-fg3 hover:bg-surface2 hover:text-fg',
            )}
          >
            {n.label}
          </button>
        ))}
      </div>

      {initError ? <ErrorCard code={initError} lang={lang} /> : null}

      {!walletReady(onboarding) ? (
        <OnboardingScreen
          lang={lang}
          state={onboarding}
          onStart={handleCreate}
          onDeferBackup={() => dispatchOnboarding({ type: 'defer-backup' })}
          onGoToBackup={() => setTab('vault')}
          onPhraseSaved={() => dispatchOnboarding({ type: 'backup-saved' })}
          onReset={() => {
            walletRef.current = null;
            wasmVaultRef.current = null;
            setAddresses([]);
            setBalance(UNKNOWN_BALANCE);
            setProgress(null);
            setLastHeight(null);
            dispatchOnboarding({ type: 'reset' });
          }}
        />
      ) : null}

      {onboarding.step === 'ready' && onboarding.backupDeferred && tab !== 'vault' ? (
        <Banner tone="warn" className="mb-4">
          {lang === 'fa'
            ? 'پشتیبان‌گیری به تعویق افتاد — در بخش «قفل و پشتیبان» عبارت بازیابی و رمز را تنظیم کن.'
            : 'Backup deferred — add a recovery phrase and password in the Vault tab.'}{' '}
          <button type="button" className="font-semibold underline" onClick={() => setTab('vault')}>
            {lang === 'fa' ? 'رفتن به Vault' : 'Open Vault'}
          </button>
        </Banner>
      ) : null}

      {walletReady(onboarding) && tab === 'home' ? (
        <HomeScreen
          lang={lang}
          balance={balance}
          progress={progress}
          grafting={grafting}
          trustState={trustState}
          syncing={syncing}
          syncErrorCode={syncErrorCode}
          lastHeight={lastHeight}
          anchorNote={anchorNote}
          onSync={handleSync}
          onRetryTransport={() => {
            transport.retry();
            setTrustTick((t) => t + 1);
          }}
        />
      ) : null}

      {walletReady(onboarding) && tab === 'receive' ? (
        <ReceiveScreen
          lang={lang}
          addresses={addresses}
          activeIndex={activeIndex}
          onActiveIndex={setActiveIndex}
          onNewAddress={handleNewAddress}
          amountText={uriAmount}
          onAmountText={setUriAmount}
          memoText={uriMemo}
          onMemoText={setUriMemo}
          messageText={uriMessage}
          onMessageText={setUriMessage}
          builtUri={builtUri}
          onBuildUri={handleBuildUri}
          uriError={uriError}
        />
      ) : null}

      {walletReady(onboarding) && tab === 'send' ? (
        <SendScreen
          lang={lang}
          address={sendAddress}
          onAddress={setSendAddress}
          amountText={sendAmount}
          onAmountText={setSendAmount}
          memoText={sendMemo}
          onMemoText={setSendMemo}
          evaluation={evaluation}
          history={history}
          onReview={handleReview}
          privacyOpen={privacyOpen}
          accepted={accepted}
          onToggleConsent={(id, checked) =>
            setAccepted((prev) => (checked ? [...new Set([...prev, id])] : prev.filter((x) => x !== id)))
          }
          onClosePrivacy={() => setPrivacyOpen(false)}
          onProceed={handleProceed}
          sendErrorCode={sendErrorCode}
          sendResult={sendResult}
          transportState={trustState}
          onClearResult={() => setSendResult(null)}
        />
      ) : null}

      {walletReady(onboarding) && tab === 'vault' ? (
        <VaultScreen
          lang={lang}
          info={vaultInfo}
          password={password}
          onPassword={setPassword}
          onUnlockPassword={handleUnlockPassword}
          recovery={recoveryInput}
          onRecovery={setRecoveryInput}
          onUnlockRecovery={handleUnlockRecovery}
          prfSupported={caps.webAuthnPrfAvailable}
          onUnlockPrf={handleUnlockPrf}
          newPassword={newPassword}
          onNewPassword={setNewPassword}
          onSetPassword={handleSetPassword}
          newRecoveryPhrase={newRecoveryPhrase}
          onGenerateRecovery={handleGenerateRecovery}
          backupRevealed={backupRevealed}
          onRevealBackup={() => setBackupRevealed(true)}
          onMarkBackupSaved={handleMarkBackupSaved}
          onEnablePrf={handleEnablePrf}
          onLock={handleLock}
          vaultErrorCode={vaultErrorCode}
          viewKeyAck={viewKeyAck}
          onViewKeyAck={setViewKeyAck}
          viewKeyDialogOpen={viewKeyDialogOpen}
          onOpenViewKeyDialog={() => {
            setViewKeyAck({ warningRead: false, confirmChecked: false, typedWord: '' });
            setViewKeyDialogOpen(true);
          }}
          onCloseViewKeyDialog={() => setViewKeyDialogOpen(false)}
          onConfirmViewKey={handleConfirmViewKey}
          viewKeyRevealed={viewKeyRevealed}
        />
      ) : null}

      {walletReady(onboarding) && tab === 'settings' ? (
        <div className="space-y-4" data-testid="settings-screen">
          <section className="rounded-card border border-borderSubtle bg-surface1 p-4 shadow-e2">
            <h2 className="mb-3 text-sm font-semibold text-fg">
              {lang === 'fa' ? 'شبکه' : 'Network'}
            </h2>
            <Field label={lang === 'fa' ? 'شبکه' : 'Network'}>
              <select
                className={inputClass}
                value={networkId}
                onChange={(e) => setNetworkId(Number(e.target.value) as NetworkId)}
                data-testid="network-select"
              >
                <option value={0x4c}>mainnet (zu / tu)</option>
                <option value={0x54}>testnet (zut / tut)</option>
                <option value={0x44}>devnet (zud / tud)</option>
                <option value={0x52}>regtest (zur / tur)</option>
              </select>
            </Field>
          </section>

          <section className="rounded-card border border-borderSubtle bg-surface1 p-4 shadow-e2">
            <h2 className="mb-1 text-sm font-semibold text-fg">
              {lang === 'fa' ? 'مسیر محافظت‌شده (Fail-Closed)' : 'Protected route (Fail-Closed)'}
            </h2>
            <p className="mb-3 text-xs text-fg3">
              {lang === 'fa'
                ? 'هیچ fallback به clearnet وجود ندارد. اگر مسیر در دسترس نباشد، ارسال و همگام‌سازی متوقف می‌ماند.'
                : 'There is no clearnet fallback. If the route is unavailable, sending and syncing stay stopped.'}
            </p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={lang === 'fa' ? 'حالت' : 'Mode'}>
                <select
                  className={inputClass}
                  value={draftTransport.mode}
                  onChange={(e) =>
                    setDraftTransport({ ...draftTransport, mode: e.target.value as TransportConfig['mode'] })
                  }
                  data-testid="transport-mode"
                >
                  <option value="local">{lang === 'fa' ? 'نود محلی (127.0.0.1)' : 'Local node (127.0.0.1)'}</option>
                  <option value="ohttp">{lang === 'fa' ? 'OHTTP (سرور ریموت محافظت‌شده)' : 'OHTTP (remote protected server)'}</option>
                  <option value="tor">Tor</option>
                </select>
              </Field>
              {draftTransport.mode === 'local' ? (
                <Field label={lang === 'fa' ? 'آدرس نود محلی' : 'Local node URL'} hint="http://127.0.0.1:17101">
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="http://127.0.0.1:17101"
                    value={draftTransport.localUrl ?? ''}
                    onChange={(e) => setDraftTransport({ ...draftTransport, localUrl: e.target.value })}
                    data-testid="local-url"
                  />
                </Field>
              ) : null}
              {draftTransport.mode === 'ohttp' ? (
                <>
                  <Field label={lang === 'fa' ? 'نشانی Gateway (https)' : 'Gateway URL (https)'}>
                    <input
                      className={inputClass}
                      dir="ltr"
                      placeholder="https://gw.lemonz.example"
                      value={draftTransport.ohttpGateway ?? ''}
                      onChange={(e) => setDraftTransport({ ...draftTransport, ohttpGateway: e.target.value })}
                      data-testid="ohttp-gateway"
                    />
                  </Field>
                  <Field label={lang === 'fa' ? 'نشانی Relay (اختیاری، https)' : 'Relay URL (optional, https)'}>
                    <input
                      className={inputClass}
                      dir="ltr"
                      placeholder="https://relay.lemonz.example"
                      value={draftTransport.ohttpRelay ?? ''}
                      onChange={(e) => setDraftTransport({ ...draftTransport, ohttpRelay: e.target.value })}
                      data-testid="ohttp-relay"
                    />
                  </Field>
                  <Field
                    label={lang === 'fa' ? 'لیست کلید OHTTP (hex)' : 'OHTTP config list (hex)'}
                    hint={lang === 'fa' ? 'از /ohttp-config یا مانیفست امضاشده' : 'From /ohttp-config or the signed manifest'}
                  >
                    <input
                      className={inputClass}
                      dir="ltr"
                      value={draftTransport.ohttpConfigListHex ?? ''}
                      onChange={(e) => setDraftTransport({ ...draftTransport, ohttpConfigListHex: e.target.value })}
                      data-testid="ohttp-config"
                    />
                  </Field>
                </>
              ) : null}
              {draftTransport.mode === 'tor' ? (
                <>
                  <Field label={lang === 'fa' ? 'نشانی پروکسی Tor' : 'Tor proxy/sidecar URL'}>
                    <input
                      className={inputClass}
                      dir="ltr"
                      placeholder="http://127.0.0.1:8118"
                      value={draftTransport.torUrl ?? ''}
                      onChange={(e) => setDraftTransport({ ...draftTransport, torUrl: e.target.value })}
                    />
                  </Field>
                  <Field label={lang === 'fa' ? 'Tor در دسترس است؟' : 'Tor reachable?'}>
                    <input
                      type="checkbox"
                      className="mt-3 h-5 w-5 accent-[#F69C0A]"
                      checked={draftTransport.torAvailable ?? false}
                      onChange={(e) => setDraftTransport({ ...draftTransport, torAvailable: e.target.checked })}
                    />
                  </Field>
                </>
              ) : null}
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Button
                onClick={() => {
                  setTransportConfig(draftTransport);
                  setTrustTick((t) => t + 1);
                }}
                data-testid="apply-transport"
              >
                {lang === 'fa' ? 'اعمال' : 'Apply route'}
              </Button>
              <TrustBadge state={trustState} lang={lang} />
            </div>
          </section>
        </div>
      ) : null}

    </AppShell>
  );
}

function walletReady(state: OnboardingState): boolean {
  return state.step === 'ready';
}

function extractCode(e: unknown, fallback = 'E-0611'): string {
  const err = e as Error & { code?: string };
  if (err?.code && /^E-\d{4}$/.test(err.code)) return err.code;
  const m = /E-\d{4}/.exec(err?.message ?? '');
  return m ? m[0] : fallback;
}

function hexOfUtf8(text: string): string {
  return Array.from(new TextEncoder().encode(text))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function parseAmountStrict(text: string): bigint | null {
  if (!/^\d+(\.\d{1,8})?$/.test(text)) return null;
  const [w = '', f = ''] = text.split('.');
  const whole = BigInt(w);
  const frac = f ? BigInt(f.padEnd(8, '0')) : 0n;
  const v = whole * 100_000_000n + frac;
  return v > 0n ? v : null;
}

async function createPrfForVault(rpId: string): Promise<{ credentialId: string; prfHex: string } | null> {
  try {
    if (!detectPrfSupport().supported) return null;
    const cred = (await navigator.credentials.create({
      publicKey: {
        rp: { id: rpId, name: 'Lemonz Wallet' },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: `mahdi@${rpId}`, displayName: 'Lemonz Wallet' },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
        extensions: { prf: { eval: { first: new TextEncoder().encode('LEC-vault-v1-prf-salt') } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!cred) return null;
    const ext = cred.getClientExtensionResults() as { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } } };
    const first = ext.prf?.results?.first;
    if (!first) return null;
    const idBytes = new Uint8Array(cred.rawId);
    const credentialId = Array.from(idBytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const prfHex = Array.from(new Uint8Array(first))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    return { credentialId, prfHex };
  } catch {
    return null;
  }
}

async function evalPrfForCredential(credentialIdHex: string, salt: Uint8Array): Promise<string | null> {
  try {
    const id = new Uint8Array(credentialIdHex.length / 2);
    for (let i = 0; i < id.length; i++) id[i] = parseInt(credentialIdHex.slice(i * 2, i * 2 + 2), 16);
    const cred = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ type: 'public-key', id }],
        userVerification: 'required',
        extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!cred) return null;
    const ext = cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } };
    const first = ext.prf?.results?.first;
    if (!first) return null;
    return Array.from(new Uint8Array(first))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

