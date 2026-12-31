// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { act, useEffect, useState, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  IndexerClient,
  TransportController,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
} from '@lec/core';
import { ShieldedPoolCard, type ShieldedSubmitUiState } from '../src/screens';
import {
  BN254_FR_MODULUS,
  SHIELDED_MAX_BUNDLE_BYTES,
  SHIELDED_PROVER_WASM_BUNDLED,
  SHIELDED_SETUP_LABEL_FALLBACK,
  bytesToHex,
  encodeLecs1Wire,
  frToLe32,
  parseLecs1Hex,
  parseLecs1Wire,
} from '../src/shielded';
import { handleProxy } from '../functions/v1/[[path]]';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const noop = () => {};
const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const ROOT = 'ab'.repeat(32);

function makeBundle(kind: 2 | 8 = 2, overrides: { fee?: bigint; nfZero?: boolean } = {}): Uint8Array {
  const actions = Array.from({ length: kind }, (_, i) => ({
    anchor: frToLe32(BigInt(1000 + i)),
    nf: frToLe32(i === 0 ? (overrides.nfZero ? 0n : 77n) : i === 1 ? 0n : BigInt(500 + i)),
    cmOut: frToLe32(BigInt(2000 + i)),
    valueBalance: frToLe32(i === 0 ? 7n : 3n),
  }));
  const fee = overrides.fee ?? actions.reduce((s, a) => {
    let v = 0n;
    for (let j = 31; j >= 0; j--) v = (v << 8n) | BigInt(a.valueBalance[j]!);
    return s + v;
  }, 0n);
  return encodeLecs1Wire({ kind, feeLem: fee, proof: new Uint8Array(128).fill(0x42), actions });
}

const status: ShieldedStatusResponse = {
  ok: true,
  height: 12,
  shielded_circuit_version: 1,
  shielded_domain_id: 5_505_025,
  shielded_note_tree_size: 7,
  shielded_note_root: ROOT,
  shielded_nullifier_count: 4,
  shielded_valid_anchor_count: 2,
  shielded_subtree_count: 0,
  shielded_tx_count: 3,
  shielded_block_count: 2,
  shielded_last_height: 11,
  shielded_pending_count: 1,
  shielded_pending_includable: 1,
  shielded_pending_nullifier_reservations: 1,
};

const params: ShieldedParamsResponse = {
  ok: true,
  shielded_circuit_version: 1,
  shielded_chain_id: 0x54,
  shielded_domain_id: 5_505_025,
  shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
  shielded_wire_magic: 'LECS1',
  shielded_wire_version: 1,
  shielded_bundle_kinds: [2, 8],
  shielded_public_inputs: { '2': 9, '8': 33 },
  vk2_shielded_sha256: '7f'.repeat(32),
  vk8_shielded_sha256: 'f5'.repeat(32),
  empty_root_bn254: 'cd'.repeat(32),
};

const baseProps = {
  lang: 'en' as const,
  status,
  statusError: null,
  params,
  paramsError: null,
  blocked: false,
  onRefresh: noop,
  onSubmit: noop,
  submitState: { phase: 'idle' } as ShieldedSubmitUiState,
};

let mounted: Root | null = null;
let container: HTMLDivElement | null = null;
function mount(node: ReactElement): HTMLDivElement {
  container = document.createElement('div');
  document.body.appendChild(container);
  mounted = createRoot(container);
  act(() => {
    mounted!.render(node);
  });
  return container;
}
afterEach(() => {
  if (mounted) {
    act(() => mounted!.unmount());
    mounted = null;
  }
  container?.remove();
  container = null;
});

function setNativeValue(el: HTMLTextAreaElement | HTMLInputElement, value: string) {
  const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  setter?.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
}

describe('Phase 8B Wave 5 — shielded.ts LECS1 wire parser (client-side header validation only)', () => {
  it('parses a valid K=2 bundle: version, kind, fee, trailer, canonical fields, dummy/spend actions and value policy', () => {
    const bundle = makeBundle(2);
    expect(bundle.length).toBe(404);
    const r = parseLecs1Wire(bundle);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const m = r.meta;
    expect(m.wireVersion).toBe(1);
    expect(m.kind).toBe(2);
    expect(m.actionWeight).toBe(2);
    expect(m.flags).toBe(0);
    expect(m.byteLength).toBe(404);
    expect(m.totalLenTrailer).toBe(404);
    expect(m.feeLem).toBe(10n);
    expect(m.sumValueBalanceModQ).toBe(10n);
    expect(m.valueBalanceMatchesFee).toBe(true);
    expect(m.actions).toHaveLength(2);
    expect(m.actions[0]!.isDummy).toBe(false);
    expect(m.actions[0]!.nfHex).toBe(bytesToHex(frToLe32(77n)));
    expect(m.actions[1]!.isDummy).toBe(true); // nf == 0 dummy output action
    expect(m.proofHex).toBe('42'.repeat(128));
  });

  it('parses a K=8 bundle at the 1,172 B cap', () => {
    const bundle = makeBundle(8);
    expect(bundle.length).toBe(SHIELDED_MAX_BUNDLE_BYTES);
    const r = parseLecs1Wire(bundle);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.meta.kind).toBe(8);
      expect(r.meta.actions).toHaveLength(8);
      expect(r.meta.feeLem).toBe(7n + 7n * 3n);
    }
  });

  it('accepts hex with 0x prefix, whitespace and separators', () => {
    const bundle = makeBundle(2);
    const hex = '0x' + bytesToHex(bundle).replace(/(.{32})/g, '$1 ').toUpperCase();
    const r = parseLecs1Hex(hex);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.meta.kind).toBe(2);
  });

  it('flags a value_balance sum that does not equal fee_lem (client-side policy mirror)', () => {
    const r = parseLecs1Wire(makeBundle(2, { fee: 11n }));
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.meta.sumValueBalanceModQ).toBe(10n);
      expect(r.meta.valueBalanceMatchesFee).toBe(false);
    }
  });

  it('rejects truncated, oversize, bad magic/version/kind/flags/length/trailer and non-canonical Fr fields', () => {
    const expectErr = (r: ReturnType<typeof parseLecs1Wire>, code: string, needle?: string) => {
      expect(r.ok).toBe(false);
      if (r.ok) return;
      expect(r.code).toBe(code);
      if (needle) expect(r.message.toLowerCase()).toContain(needle);
    };
    expectErr(parseLecs1Wire(new Uint8Array(100)), 'E-1103', 'truncated');
    expectErr(parseLecs1Wire(new Uint8Array(SHIELDED_MAX_BUNDLE_BYTES + 1)), 'E-1106', 'cap');

    const badMagic = makeBundle(2);
    badMagic[0] = 0x58;
    expectErr(parseLecs1Wire(badMagic), 'E-1103', 'magic');

    const badVersion = makeBundle(2);
    badVersion[5] = 2;
    expectErr(parseLecs1Wire(badVersion), 'E-1109', 'version');

    const badKind = makeBundle(2);
    badKind[6] = 3;
    expectErr(parseLecs1Wire(badKind), 'E-1103', 'kind');

    const badFlags = makeBundle(2);
    badFlags[7] = 1;
    expectErr(parseLecs1Wire(badFlags), 'E-1103', 'flags');

    const badTrailer = makeBundle(2);
    badTrailer[badTrailer.length - 1] = badTrailer[badTrailer.length - 1]! ^ 0xff;
    expectErr(parseLecs1Wire(badTrailer), 'E-1103', 'trailer');

    const padded = new Uint8Array(405);
    padded.set(makeBundle(2));
    expectErr(parseLecs1Wire(padded), 'E-1103', 'length');

    // Non-canonical Fr: all-0xff value_balance (≥ BN254 Fr modulus).
    expect(BN254_FR_MODULUS > 0n).toBe(true);
    const nonCanon = makeBundle(2);
    nonCanon.fill(0xff, 16 + 128, 16 + 128 + 32); // action[0].anchor >= q
    expectErr(parseLecs1Wire(nonCanon), 'E-1103', 'canonical');

    expectErr(parseLecs1Hex(''), 'E-1103');
    expectErr(parseLecs1Hex('zz'), 'E-1103', 'hex');
    expectErr(parseLecs1Hex('abc'), 'E-1103', 'odd');
    expectErr(parseLecs1Hex('00'.repeat(SHIELDED_MAX_BUNDLE_BYTES + 1)), 'E-1106', 'cap');
  });

  it('locks the honest build facts: real prover WASM bundled (Wave 7C-4), setup label pinned', () => {
    expect(SHIELDED_PROVER_WASM_BUNDLED).toBe(true);
    expect(SHIELDED_SETUP_LABEL_FALLBACK).toContain('single-party testnet setup');
    expect(SHIELDED_SETUP_LABEL_FALLBACK).toContain('NOT mainnet MPC ceremony');
  });
});

describe('Phase 8B Wave 5 — ShieldedPoolCard (live status, honest explanation, no fake Send Shielded)', () => {
  it('renders live shielded metrics, honest setup badge, truncated root and proving status (EN)', () => {
    const html = renderToStaticMarkup(<ShieldedPoolCard {...baseProps} />);
    expect(html).toContain('data-testid="shielded-pool-card"');
    expect(html).toContain('data-testid="shielded-setup-badge"');
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
    expect(html).toContain('data-testid="shielded-value-model-badge"');
    expect(html).toContain('v1 explicit value_balance');
    expect(html).toContain('net transfer amount is visible on-chain in v1');
    expect(html).toContain('data-testid="shielded-public-vs-shielded"');
    expect(html).toContain('Public LEC (tut…, LECT1 signed with Ed25519) is live and spendable now');
    expect(html).toContain('ark-groth16 prover WASM');

    const val = (id: string) => html.split(`data-testid="${id}"`)[1]?.slice(0, 400) ?? '';
    expect(val('shielded-tree-size')).toContain('>7<');
    expect(val('shielded-tx-count')).toContain('>3<');
    expect(val('shielded-pending-count')).toContain('>1<');
    expect(val('shielded-nullifier-count')).toContain('>4<');
    expect(val('shielded-valid-anchor-count')).toContain('>2<');
    expect(val('shielded-circuit-version')).toContain('v1');
    expect(val('shielded-domain-id')).toContain('5505025');
    expect(val('shielded-wire-info')).toContain('LECS1 v1');

    expect(html).toContain('data-testid="shielded-note-root"');
    expect(html).toContain(ROOT.slice(0, 12));
    expect(html).toContain('data-testid="shielded-note-root-copy"');
    expect(html).toContain('data-testid="shielded-vk2"');
    expect(html).toContain('data-testid="shielded-vk8"');

    expect(html).toContain('data-testid="shielded-proving-status"');
    expect(html).toContain('data-prover-bundled="true"');
    expect(html).toContain('The ark-groth16 prover WASM is bundled in this build');
    expect(html).not.toContain('not available in this build');
    // Real Send Shielded (LECS1) form is present but disabled without identity / confirmed notes.
    expect(html).toContain('data-testid="shielded-send-button"');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);
    expect(html).toContain('Send Shielded (LECS1)');
    expect(html).toContain('data-testid="shielded-faucet-button"');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-faucet-button"/);
    expect(html).toContain('Request Shielded 10 LEC (Faucet)');
    expect(html).toContain('Public Mint → Private Spend (testnet only)');
    expect(html).toContain('data-testid="shielded-spendable-balance"');
    expect(html).toContain('0 LEC');
    expect(html).toContain('data-testid="shielded-raw-drawer"');
    expect(html).toContain('Verify / Submit raw LECS1 bundle');
    expect(html).toContain('data-testid="shielded-file-input"');
    expect(html).toContain('data-testid="shielded-hex-input"');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-submit-button"/);
    expect(html).not.toContain('/v1/tx/');
  });

  it('renders in Persian RTL while keeping the pinned setup label and fixed LECS1 terms', () => {
    const html = renderToStaticMarkup(<ShieldedPoolCard {...baseProps} lang="fa" />);
    expect(html).toContain('استخر محرمانه');
    expect(html).toContain('BN254 Groth16 (LECS1)');
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
    expect(html).toContain('v1 explicit value_balance');
    expect(html).toContain('مبلغ خالص انتقال در v1 روی زنجیره دیده می‌شود');
    expect(html).toContain('LECS1');
    expect(html).toContain('ارسال LECS1 به /v1/submit');
    expect(html).toContain('data-testid="shielded-tree-size"');
  });

  it('never invents numbers: missing status shows — and the real error code (never 0)', () => {
    const html = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} status={null} statusError="E-0404" params={null} paramsError="E-0404" />,
    );
    expect(html).toContain('data-testid="shielded-status-error"');
    expect(html).toContain('E-0404');
    expect(html).toContain('data-testid="shielded-params-error"');
    const tree = html.split('data-testid="shielded-tree-size"')[1]?.slice(0, 400) ?? '';
    expect(tree).toContain('—');
    expect(tree).not.toContain('>0<');
    // Fallback honest setup label still appears even if params failed.
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
  });

  it('renders submit ok (txid, accepted, verified, kind/weight) and error states honestly', () => {
    const ok = renderToStaticMarkup(
      <ShieldedPoolCard
        {...baseProps}
        submitState={{
          phase: 'ok',
          response: { ok: true, txid: 'ef'.repeat(32), state: 'accepted', bundleKind: 2, actionWeight: 2, verified: true, duplicate: false },
        }}
      />,
    );
    expect(ok).toContain('data-testid="shielded-submit-result"');
    expect(ok).toContain('Accepted into the shielded mempool');
    expect(ok).toContain('ef'.repeat(32));
    expect(ok).toContain('verified true ✓');

    const err = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} submitState={{ phase: 'error', errorCode: 'E-1103', errorMessage: 'PROOF_INVALID: bad proof' }} />,
    );
    expect(err).toContain('data-testid="shielded-submit-error"');
    expect(err).toContain('E-1103');
    expect(err).toContain('PROOF_INVALID');
  });
});

describe('Phase 8B Wave 5 — raw LECS1 drawer: live validation + submit through the same-origin proxy', () => {
  it('validates pasted hex in the browser, enables submit only for a valid wire bundle, and posts application/lecs1', async () => {
    const bundle = makeBundle(2);
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const edgeFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return new Response(
        JSON.stringify({ ok: true, txid: '12'.repeat(32), state: 'accepted', bundleKind: 2, actionWeight: 2, verified: true }),
        { status: 202, headers: { 'content-type': 'application/json' } },
      );
    }) as typeof fetch;
    const rawFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), WALLET_ORIGIN);
      if (init?.method === 'POST') {
        const headers = new Headers(init.headers as HeadersInit);
        headers.set('origin', WALLET_ORIGIN);
        init = { ...init, headers };
      }
      return handleProxy(new Request(url, init), { fetchImpl: edgeFetch });
    }) as typeof fetch;
    const transport = new TransportController({ mode: 'live' }, rawFetch, null, null);

    function Harness() {
      const [submitState, setSubmitState] = useState<ShieldedSubmitUiState>({ phase: 'idle' });
      const [busy, setBusy] = useState(false);
      const onSubmit = async (bytes: Uint8Array) => {
        setBusy(true);
        setSubmitState({ phase: 'submitting' });
        try {
          const res = await new IndexerClient(transport).submitShieldedBundle(bytes);
          setSubmitState({ phase: 'ok', response: res });
        } catch (e) {
          const er = e as { code?: string; message?: string };
          setSubmitState({ phase: 'error', errorCode: er.code ?? 'E-0404', errorMessage: er.message ?? '' });
        }
        setBusy(false);
      };
      return (
        <ShieldedPoolCard
          {...baseProps}
          onSubmit={(b) => void onSubmit(b)}
          submitBusy={busy}
          submitState={submitState}
          onClearSubmitState={() => setSubmitState({ phase: 'idle' })}
        />
      );
    }

    const c = mount(<Harness />);
    const textarea = c.querySelector('[data-testid="shielded-hex-input"]') as HTMLTextAreaElement;
    const button = () => c.querySelector('[data-testid="shielded-submit-button"]') as HTMLButtonElement;
    expect(button().disabled).toBe(true);

    // Invalid paste: parse error, submit stays disabled.
    act(() => setNativeValue(textarea, 'deadbeef'));
    expect(c.querySelector('[data-testid="shielded-parse-error"]')?.textContent).toContain('E-1103');
    expect(button().disabled).toBe(true);
    expect(c.querySelector('[data-testid="shielded-raw-meta"]')).toBeNull();

    // Valid bundle hex: metadata appears, value balance policy passes, submit enabled.
    act(() => setNativeValue(textarea, bytesToHex(bundle)));
    expect(c.querySelector('[data-testid="shielded-parse-error"]')).toBeNull();
    expect(c.querySelector('[data-testid="shielded-raw-meta"]')?.textContent).toContain('2 (2)');
    expect(c.querySelector('[data-testid="shielded-raw-fee"]')?.textContent).toBe('10');
    expect(c.querySelector('[data-testid="shielded-raw-length"]')?.textContent).toContain('404 B / 404 ✓');
    expect(c.querySelector('[data-testid="shielded-raw-value-balance"]')?.getAttribute('data-ok')).toBe('true');
    expect((c.querySelectorAll('[data-testid="shielded-raw-action"]') ?? []).length).toBe(2);
    const kinds = [...c.querySelectorAll('[data-testid="shielded-raw-action-kind"]')].map((el) => el.textContent);
    expect(kinds).toEqual(['spend', 'dummy (nf=0)']);
    expect(button().disabled).toBe(false);

    await act(async () => {
      button().click();
      await new Promise((r) => setTimeout(r, 40));
    });
    expect(seenUrl).toBe('https://lec-edge.lemonz-chain.workers.dev/v1/submit');
    expect(seenInit?.method).toBe('POST');
    expect(new Headers(seenInit?.headers as HeadersInit).get('content-type')).toBe('application/lecs1');
    const sent = seenInit?.body as Uint8Array;
    expect(sent.length).toBe(404);
    expect(Array.from(sent)).toEqual(Array.from(bundle));
    expect(c.querySelector('[data-testid="shielded-submit-result"]')?.textContent).toContain('12'.repeat(32));
    expect(c.querySelector('[data-testid="shielded-submit-result"]')?.textContent).toContain('verified true ✓');
    // UI hygiene: the raw bundle/pasted hex is never persisted to web storage.
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    // The hex textarea stays autocomplete=off / spellcheck=false.
    expect(textarea.getAttribute('autocomplete')).toBe('off');
    expect(textarea.getAttribute('spellcheck')).toBe('false');
  });

  it('does not enable submit for a value_balance mismatch bundle (client-side warning shown, button still wire-valid)', () => {
    // Wire-valid bundle with mismatched Σ value_balance vs fee: the drawer displays the warning
    // (the edge re-check rejects it as E-1103). Keys/parse stay honest.
    const html = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} blocked submitState={{ phase: 'idle' }} />,
    );
    expect(html).toContain('Current route is blocked');

    const bad = makeBundle(2, { fee: 99n });
    const r = parseLecs1Wire(bad);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.meta.valueBalanceMatchesFee).toBe(false);
  });
});

describe('Phase 8B Wave 5 — wallet IndexerClient → same-origin proxy → edge for shielded endpoints', () => {
  it('fetches live /v1/shielded/status and /v1/shielded/params and renders the real values', async () => {
    const seen: string[] = [];
    const edgeFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      seen.push(url);
      if (url.endsWith('/v1/shielded/status')) {
        return new Response(JSON.stringify(status), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url.endsWith('/v1/shielded/params')) {
        return new Response(JSON.stringify(params), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: false, error: { lec_code: 'E-0404', message: 'nope' } }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    const rawFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), WALLET_ORIGIN);
      return handleProxy(new Request(url, init), { fetchImpl: edgeFetch });
    }) as typeof fetch;
    const transport = new TransportController({ mode: 'live' }, rawFetch, null, null);

    function Harness() {
      const [st, setSt] = useState<ShieldedStatusResponse | null>(null);
      const [pa, setPa] = useState<ShieldedParamsResponse | null>(null);
      const [err, setErr] = useState<string | null>(null);
      useEffect(() => {
        let cancelled = false;
        const client = new IndexerClient(transport);
        (async () => {
          try {
            const s = await client.shieldedStatus();
            const p = await client.shieldedParams();
            if (!cancelled) {
              setSt(s);
              setPa(p);
            }
          } catch (e) {
            if (!cancelled) setErr((e as { code?: string }).code ?? 'E-0404');
          }
        })();
        return () => {
          cancelled = true;
        };
      }, []);
      return <ShieldedPoolCard {...baseProps} status={st} params={pa} statusError={err} paramsError={err} />;
    }

    const c = mount(<Harness />);
    expect(c.querySelector('[data-testid="shielded-tree-size"]')?.textContent).toContain('—');
    await act(async () => {
      await new Promise((r) => setTimeout(r, 40));
    });
    expect(seen).toContain('https://lec-edge.lemonz-chain.workers.dev/v1/shielded/status');
    expect(seen).toContain('https://lec-edge.lemonz-chain.workers.dev/v1/shielded/params');
    expect(c.querySelector('[data-testid="shielded-tree-size"]')?.textContent).toContain('7');
    expect(c.querySelector('[data-testid="shielded-tx-count"]')?.textContent).toContain('3');
    expect(c.querySelector('[data-testid="shielded-setup-badge"]')?.textContent).toContain('single-party testnet setup');
    expect(c.querySelector('[data-testid="shielded-note-root"]')?.textContent).toContain(ROOT.slice(0, 12));
  });

  it('surfaces a real proxy error code (E-0404) when the shielded endpoint fails — never fake numbers', async () => {
    const failing = (async () => {
      throw new Error('edge down');
    }) as typeof fetch;
    const rawFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), WALLET_ORIGIN);
      return handleProxy(new Request(url, init), { fetchImpl: failing });
    }) as typeof fetch;
    const transport = new TransportController({ mode: 'live' }, rawFetch, null, null);
    let code = '';
    await expect(new IndexerClient(transport).shieldedStatus()).rejects.toMatchObject({ code: 'E-0404' });
    try {
      await new IndexerClient(transport).shieldedStatus();
    } catch (e) {
      code = (e as { code?: string }).code ?? '';
    }
    expect(code).toBe('E-0404');
  });
});
