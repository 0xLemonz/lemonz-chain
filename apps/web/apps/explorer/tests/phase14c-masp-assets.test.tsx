// @vitest-environment jsdom
/**
 * Phase 14C live-fix — Explorer `/tokens` route:
 *  - keeps the `explorer-shielded-only-notice` privacy explanation;
 *  - below it, renders the live public MASP v3 asset list (`GET /v1/masp/assets`) via
 *    `MaspAssetsCard` with honest loading / error / empty / populated states
 *    (TokenIdenticon, symbol, name, asset_id with copy, total/max supply turnstile,
 *    created height) — never owner keys or note data;
 *  - the same-origin Pages proxy explicitly allows `/v1/masp/assets`.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { MaspAssetView } from '@lec/core';
import ExplorerApp from '../src/App';
import { MaspAssetsCard } from '../src/tokens';
import { ALLOWED_MASP_GET_PATHS, handleProxy } from '../functions/v1/[[path]]';

const noop = () => {};
const ASSET_ID = '71bea1f0940915280b1e445392b793b8ac15bfc4eae4c4a33de1d85883bb7c04';
const ASSET: MaspAssetView = {
  asset_id: ASSET_ID,
  symbol: 'YY',
  name: 'Yes Yes',
  decimals: 0,
  total_supply: '0',
  max_supply: '1000000',
  mint_enabled: true,
  created_height: 32,
  txid: 'c141b68606191de9413a593c380774785c647d19c714a1db606e7c3763215f8d',
};

function card(over: Partial<Parameters<typeof MaspAssetsCard>[0]> = {}): string {
  return renderToStaticMarkup(
    <MaspAssetsCard
      lang={over.lang ?? 'en'}
      assets={over.assets ?? []}
      status={over.status ?? 'ok'}
      errorCode={over.errorCode ?? null}
      pendingCount={over.pendingCount ?? null}
      onRetry={noop}
    />,
  );
}

function chunk(html: string, testId: string): string {
  return html.split('data-testid="').find((part) => part.startsWith(`${testId}"`)) ?? '';
}

afterEach(() => {
  try {
    window.history.replaceState(null, '', '/');
  } catch {
    /* ignore */
  }
});

describe('Phase 14C — Explorer /tokens renders the live MASP v3 asset list honestly', () => {
  it('loading: shows the loading state, no empty/list/error', () => {
    const html = card({ status: 'loading' });
    expect(html).toContain('data-testid="explorer-masp-assets-card"');
    expect(html).toContain('data-testid="explorer-masp-assets-loading"');
    expect(html).not.toContain('data-testid="explorer-masp-assets-empty"');
    expect(html).not.toContain('data-testid="explorer-masp-assets-list"');
    expect(html).not.toContain('data-testid="explorer-masp-assets-error"');
    // idle initial state is treated as loading too (never a false "empty" flash).
    expect(card({ status: 'idle' })).toContain('data-testid="explorer-masp-assets-loading"');
  });

  it('error: shows the error card code and no empty/list', () => {
    const html = card({ status: 'error', errorCode: 'E-0404' });
    expect(html).toContain('data-testid="explorer-masp-assets-error"');
    expect(html).toContain('E-0404');
    expect(html).not.toContain('data-testid="explorer-masp-assets-empty"');
    expect(html).not.toContain('data-testid="explorer-masp-assets-list"');
  });

  it('empty: honest "no private MASP v3 asset registered yet" state', () => {
    const html = card({ status: 'ok', assets: [], pendingCount: 0 });
    expect(html).toContain('data-testid="explorer-masp-assets-empty"');
    expect(html).not.toContain('data-testid="explorer-masp-assets-list"');
    expect(html).not.toContain('data-testid="explorer-masp-assets-error"');
    expect(html).toContain('No private MASP v3 asset has been registered on-chain yet.');
  });

  it('populated: identicon, symbol, name, truncated asset_id + copy, total/max turnstile, created height, pending count', () => {
    const html = card({ status: 'ok', assets: [ASSET], pendingCount: 1 });
    expect(html).toContain('data-testid="explorer-masp-assets-list"');
    expect(html).toContain(`data-testid="explorer-masp-asset-${ASSET_ID}"`);
    expect(html).toContain('data-testid="explorer-token-identicon"');
    expect(chunk(html, 'explorer-masp-asset-symbol')).toContain('YY');
    expect(chunk(html, 'explorer-masp-asset-name')).toContain('Yes Yes');
    // Truncated id with copy button + full id preserved in the title/sr-only text.
    expect(chunk(html, 'explorer-masp-asset-id')).toContain(`${ASSET_ID.slice(0, 10)}…${ASSET_ID.slice(-6)}`);
    expect(html).toContain('data-testid="explorer-masp-asset-id-copy"');
    expect(html).toContain(`title="${ASSET_ID}"`);
    // Turnstile total/max supply + created height.
    expect(chunk(html, 'explorer-masp-asset-turnstile')).toContain('0 / 1000000');
    expect(chunk(html, 'explorer-masp-asset-created-height')).toContain('created #32');
    expect(chunk(html, 'explorer-masp-asset-mint')).toContain('mint authority present');
    expect(chunk(html, 'explorer-masp-pending-count')).toContain('1 pending MASP item');
    expect(html).not.toContain('data-testid="explorer-masp-assets-empty"');
    expect(html).not.toContain('data-testid="explorer-masp-assets-error"');
  });

  it('FA (RTL): Persian copy + renounced badge when mint is disabled', () => {
    const html = card({ lang: 'fa', status: 'ok', assets: [{ ...ASSET, mint_enabled: false }], pendingCount: 2 });
    expect(html).toContain('دارایی‌های خصوصی ثبت‌شده (MASP v3)');
    expect(chunk(html, 'explorer-masp-asset-mint')).toContain('ضرب دائماً لغو شده');
    expect(chunk(html, 'explorer-masp-pending-count')).toContain('2 مورد MASP در صف');
  });

  it('/tokens route keeps explorer-shielded-only-notice AND renders the MaspAssetsCard below it', () => {
    window.history.replaceState(null, '', '/tokens');
    const html = renderToStaticMarkup(<ExplorerApp />);
    expect(html).toContain('data-testid="explorer-shielded-only-notice"');
    expect(html).toContain('Private MASP v3 tokens');
    expect(html).toContain('data-testid="explorer-masp-assets-card"');
    expect(html).toContain('data-testid="explorer-masp-assets-loading"');
    // The legacy public token/AMM gallery is NOT rendered on /tokens.
    expect(html).not.toContain('data-testid="explorer-tokens-card"');
    expect(html).not.toContain('data-testid="explorer-pools-card"');
    // Notice comes before the live asset list.
    expect(html.indexOf('explorer-shielded-only-notice')).toBeLessThan(html.indexOf('explorer-masp-assets-card'));
  });

  it('Pages proxy allowlist explicitly allows GET /v1/masp/assets (no query) and refuses unknown /v1/masp/*', async () => {
    expect(ALLOWED_MASP_GET_PATHS).toContain('/v1/masp/assets');
    let seen = '';
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seen = String(input);
      return new Response(JSON.stringify({ ok: true, assets: [], count: 0, pending_count: 0 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    const res = await handleProxy(new Request('https://lemonz-explorer-6zt.pages.dev/v1/masp/assets'), {
      fetchImpl,
      upstreamBase: 'https://lec-edge.lemonz-chain.workers.dev',
    });
    expect(res.status).toBe(200);
    expect(seen).toBe('https://lec-edge.lemonz-chain.workers.dev/v1/masp/assets');
    expect(res.headers.get('cache-control')).toBe('no-store');
    const withQuery = await handleProxy(
      new Request('https://lemonz-explorer-6zt.pages.dev/v1/masp/assets?owner=abc'),
      { fetchImpl },
    );
    expect(withQuery.status).toBe(400);
    const unknown = await handleProxy(
      new Request('https://lemonz-explorer-6zt.pages.dev/v1/masp/private'),
      { fetchImpl },
    );
    expect(unknown.status).toBe(404);
    expect(seen).not.toContain('/v1/masp/private');
  });
});
