/**
 * Phase 16D — CI Contract Test: Farme Proxy Allowlist ↔ App Source Usage
 * (suggested by @bob #816 after the live P0 #814 `404 route /v1/masp/assets is not proxied`).
 *
 * For every `/v1/...` route that `wallet-pwa/src`, `explorer/src` or `portal/src` actually
 * uses (direct route strings or `@lec/core` IndexerClient methods), this test probes that
 * app's own `functions/v1/[[path]].ts` proxy and asserts the route is NEVER answered with
 * `404 ... is not proxied` / a generic `405` from the wrong method:
 *   - GET routes must be on the proxy allowlist (forwarded upstream) or explicitly
 *     deprecated Shielded-Only `410 E-1116` (honest retirement, never 404);
 *   - POST routes must be recognized by the proxy's POST handler (not the generic 405).
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import {
  handleProxy as walletProxy,
  isAllowedGetPath as walletIsAllowedGetPath,
} from '../apps/wallet-pwa/functions/v1/[[path]]';
import { handleProxy as explorerProxy } from '../apps/explorer/functions/v1/[[path]]';
import { handleProxy as portalProxy } from '../apps/portal/functions/v1/[[path]]';

const WEB_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const API_FILE = path.join(WEB_ROOT, 'packages/core/src/api.ts');
const ROUTE_PATH_RE = /^\/v1\/[A-Za-z0-9_\-/]*$/;

type HttpMethod = 'GET' | 'POST';

interface ApiMethodInfo {
  method: HttpMethod;
  routes: string[];
}

interface UsedRoute {
  route: string;
  method: HttpMethod;
  evidence: Set<string>;
}

function parseFile(file: string): ts.SourceFile {
  const isTsx = file.endsWith('.tsx');
  return ts.createSourceFile(
    file,
    fs.readFileSync(file, 'utf8'),
    ts.ScriptTarget.Latest,
    true,
    isTsx ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
}

/** Extract a literal/template route path (query/hash stripped) or null. */
function literalRoute(node: ts.Node): string | null {
  let text: string;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) text = node.text;
  else if (ts.isTemplateExpression(node)) text = node.head.text;
  else return null;
  if (!text.startsWith('/v1/')) return null;
  // Skip UI copy / doc-like strings (`/v1/*`, `/v1/tx/{txid}`, `…`, arrows, spaces).
  if (/[\s*{}…→]/.test(text)) return null;
  const clean = text.split('?')[0]!.split('#')[0]!;
  if (!ROUTE_PATH_RE.test(clean) || clean.length <= 4) return null;
  return clean;
}

/** Parse `packages/core/src/api.ts` → client method name ⇒ {method, routes}. */
function extractApiMethods(): Map<string, ApiMethodInfo> {
  const sf = parseFile(API_FILE);
  const out = new Map<string, ApiMethodInfo>();
  const visit = (node: ts.Node): void => {
    if (ts.isMethodDeclaration(node) && node.body && node.name && ts.isIdentifier(node.name)) {
      const name = node.name.text;
      const bodyText = node.body.getText(sf);
      const method: HttpMethod = /\bpost(?:Json|Binary)\b/.test(bodyText) ? 'POST' : 'GET';
      const routes = new Set<string>();
      const walkBody = (n: ts.Node): void => {
        const r = literalRoute(n);
        if (r) routes.add(r);
        ts.forEachChild(n, walkBody);
      };
      walkBody(node.body);
      if (routes.size > 0) {
        const prev = out.get(name);
        if (prev) for (const r of routes) prev.routes.push(r);
        else out.set(name, { method, routes: [...routes] });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

/** Find the HTTP method of a direct route literal by inspecting its call/function context. */
function inferLiteralMethod(node: ts.Node, sf: ts.SourceFile): HttpMethod {
  let cur: ts.Node | undefined = node;
  while (cur) {
    if (ts.isCallExpression(cur)) {
      for (const arg of cur.arguments) {
        if (ts.isObjectLiteralExpression(arg)) {
          for (const prop of arg.properties) {
            if (
              ts.isPropertyAssignment(prop) &&
              ((ts.isIdentifier(prop.name) && prop.name.text === 'method') ||
                (ts.isStringLiteral(prop.name) && prop.name.text === 'method')) &&
              ts.isStringLiteral(prop.initializer)
            ) {
              return prop.initializer.text.toUpperCase() === 'POST' ? 'POST' : 'GET';
            }
          }
        }
      }
    }
    if (ts.isFunctionDeclaration(cur) || ts.isFunctionExpression(cur) || ts.isArrowFunction(cur) || ts.isMethodDeclaration(cur)) {
      const text = cur.getText(sf);
      if (/method\s*:\s*['"]POST['"]/.test(text)) return 'POST';
      break;
    }
    cur = cur.parent;
  }
  return 'GET';
}

/** Collect every `/v1/...` route (+ HTTP method) a web app's `src/` actually uses. */
function collectUsedRoutes(appDir: string, apiMethods: Map<string, ApiMethodInfo>): Map<string, UsedRoute> {
  const used = new Map<string, UsedRoute>();
  const add = (route: string, method: HttpMethod, evidence: string): void => {
    const key = `${method} ${route}`;
    const cur = used.get(key);
    if (cur) cur.evidence.add(evidence);
    else used.set(key, { route, method, evidence: new Set([evidence]) });
  };

  const scanFile = (file: string): void => {
    const sf = parseFile(file);
    const rel = path.relative(appDir, file);
    const visit = (node: ts.Node): void => {
      // 1) Direct string/template route literals in code (never imports/types/JSX text).
      if (
        ts.isStringLiteral(node) ||
        ts.isNoSubstitutionTemplateLiteral(node) ||
        ts.isTemplateExpression(node)
      ) {
        const parent = node.parent;
        const skip =
          parent &&
          (ts.isImportDeclaration(parent) ||
            ts.isExportDeclaration(parent) ||
            ts.isLiteralTypeNode(parent) ||
            ts.isImportSpecifier(parent) ||
            ts.isExportSpecifier(parent));
        if (!skip) {
          const route = literalRoute(node);
          if (route) add(route, inferLiteralMethod(node, sf), rel);
        }
      }
      // 2) `@lec/core` IndexerClient method calls → map method name to its route(s).
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const methodName = node.expression.name.text;
        const info = apiMethods.get(methodName);
        const receiver = node.expression.expression.getText(sf);
        if (info && (/client/i.test(receiver) || /IndexerClient/.test(receiver))) {
          for (const route of info.routes) add(route, info.method, `${rel}:${methodName}()`);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  };

  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(ts|tsx)$/.test(entry.name)) scanFile(full);
    }
  };
  walk(path.join(appDir, 'src'));
  return used;
}

/** Concrete sample path for probing a route pattern ending in `/`. */
function concretePath(route: string): string {
  if (!route.endsWith('/')) return route;
  if (route === '/v1/headers/') return '/v1/headers/0';
  if (route === '/v1/bundles/') return '/v1/bundles/0';
  if (route === '/v1/balances/') return `/v1/balances/${'aa'.repeat(20)}`;
  if (route === '/v1/tokens/') return `/v1/tokens/${'bb'.repeat(32)}`;
  if (route === '/v1/pools/') return `/v1/pools/${'cc'.repeat(32)}`;
  return route;
}

type ProxyFn = typeof walletProxy;

const APP_ORIGIN = 'https://app.test';
const UPSTREAM_BASE = 'https://upstream.test';

function mockJsonFetch(): { fetchImpl: typeof fetch; wasCalled: () => boolean } {
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }) as unknown as typeof fetch;
  return { fetchImpl, wasCalled: () => called };
}

/** Minimal valid `LECBLK1` empty-block wire: magic(7) | header(316) | count(1)=0 | total_len(u32 LE). */
function makeLecblk1Wire(): Uint8Array {
  const total = 7 + 316 + 1 + 4;
  const out = new Uint8Array(total);
  'LECBLK1'.split('').forEach((ch, i) => (out[i] = ch.charCodeAt(0)));
  new DataView(out.buffer).setUint32(total - 4, total, true);
  return out;
}

async function probeRoute(
  proxy: ProxyFn,
  appName: string,
  used: UsedRoute,
): Promise<{ ok: true; kind: 'forwarded' | 'deprecated-410' } | { ok: false; detail: string }> {
  const routePath = concretePath(used.route);
  const url = `${APP_ORIGIN}${routePath}`;
  const probe = mockJsonFetch();

  if (used.method === 'GET') {
    const res = await proxy(new Request(url, { method: 'GET' }), {
      fetchImpl: probe.fetchImpl,
      upstreamBase: UPSTREAM_BASE,
    });
    if (res.status === 200 && probe.wasCalled()) return { ok: true, kind: 'forwarded' };
    const text = await res.text().catch(() => '');
    if (res.status === 410 && text.includes('E-1116')) return { ok: true, kind: 'deprecated-410' };
    return {
      ok: false,
      detail: `${appName}: GET ${used.route} → HTTP ${res.status} ${text.slice(0, 160)} (used by ${[...used.evidence].slice(0, 3).join(', ')})`,
    };
  }

  // POST — the route must be recognized by the proxy's POST handler (never the generic 405).
  const headers: Record<string, string> = { origin: APP_ORIGIN };
  let body: BodyInit | undefined;
  if (used.route === '/v1/block') {
    headers['content-type'] = 'application/lec-block';
    headers['x-lec-miner-id'] = '0123456789abcdef';
    body = makeLecblk1Wire() as unknown as BodyInit;
  } else if (used.route === '/v1/submit') {
    headers['content-type'] = 'application/lecs3';
    body = new Uint8Array(4) as unknown as BodyInit;
  } else if (used.route === '/v1/tokens/icon') {
    headers['content-type'] = 'image/png';
    body = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) as unknown as BodyInit;
  } else {
    headers['content-type'] = 'application/json';
    body = '{}';
  }
  const res = await proxy(new Request(url, { method: 'POST', headers, body }), {
    fetchImpl: probe.fetchImpl,
    upstreamBase: UPSTREAM_BASE,
  });
  const text = await res.text().catch(() => '');
  if (res.status === 405 && text.includes('POST is only allowed')) {
    return {
      ok: false,
      detail: `${appName}: POST ${used.route} → HTTP 405 ${text.slice(0, 160)} (used by ${[...used.evidence].slice(0, 3).join(', ')})`,
    };
  }
  if (res.status === 404) {
    return {
      ok: false,
      detail: `${appName}: POST ${used.route} → HTTP 404 ${text.slice(0, 160)} (used by ${[...used.evidence].slice(0, 3).join(', ')})`,
    };
  }
  return { ok: true, kind: res.status === 410 ? 'deprecated-410' : 'forwarded' };
}

const apiMethods = extractApiMethods();
const APPS: Array<{ name: string; dir: string; proxy: ProxyFn }> = [
  { name: 'wallet-pwa', dir: path.join(WEB_ROOT, 'apps/wallet-pwa'), proxy: walletProxy },
  { name: 'explorer', dir: path.join(WEB_ROOT, 'apps/explorer'), proxy: explorerProxy },
  { name: 'portal', dir: path.join(WEB_ROOT, 'apps/portal'), proxy: portalProxy },
];

describe('Phase 16D — proxy allowlist contract (router usage ↔ functions/v1/[[path]].ts)', () => {
  it('extracts the @lec/core client method → route map (sanity: #814 maspAssets → /v1/masp/assets)', () => {
    expect(apiMethods.get('maspAssets')).toEqual({ method: 'GET', routes: ['/v1/masp/assets'] });
    expect(apiMethods.get('faucetVoucher')).toEqual({ method: 'POST', routes: ['/v1/faucet/voucher'] });
    expect(apiMethods.get('shieldedStatus')).toEqual({ method: 'GET', routes: ['/v1/shielded/status'] });
    expect(apiMethods.get('submitLecs3')).toEqual({ method: 'POST', routes: ['/v1/submit'] });
    expect(apiMethods.get('submitLecma1')).toEqual({ method: 'POST', routes: ['/v1/submit'] });
  });

  it('wallet proxy explicitly allowlists GET /v1/masp/assets (regression for #814)', async () => {
    expect(walletIsAllowedGetPath('/v1/masp/assets')).toBe(true);
    const res = await walletProxy(new Request(`${APP_ORIGIN}/v1/masp/assets`, { method: 'GET' }), {
      fetchImpl: mockJsonFetch().fetchImpl,
      upstreamBase: UPSTREAM_BASE,
    });
    expect(res.status).toBe(200);
  });

  for (const app of APPS) {
    it(`${app.name}: every /v1 route used by src is proxied (or honestly 410-deprecated) — zero 404 "not proxied"`, async () => {
      const used = collectUsedRoutes(app.dir, apiMethods);
      expect(used.size, `no routes extracted for ${app.name}`).toBeGreaterThan(0);
      const failures: string[] = [];
      for (const item of used.values()) {
        const result = await probeRoute(app.proxy, app.name, item);
        if (!result.ok) failures.push(result.detail);
      }
      expect(failures, failures.join('\n')).toEqual([]);
    });
  }
});

describe('Phase 24C — HSTS on Functions proxy responses (Pages Functions bypass `_headers`)', () => {
  const HSTS = 'max-age=31536000; includeSubDomains';
  for (const app of APPS) {
    it(`${app.name}: forwarded 200 and local error responses carry Strict-Transport-Security`, async () => {
      const ok = await app.proxy(new Request(`${APP_ORIGIN}/v1/tip`, { method: 'GET' }), {
        fetchImpl: mockJsonFetch().fetchImpl,
        upstreamBase: UPSTREAM_BASE,
      });
      expect(ok.status).toBe(200);
      expect(ok.headers.get('strict-transport-security')).toBe(HSTS);

      const bad = await app.proxy(new Request(`${APP_ORIGIN}/not-v1`, { method: 'GET' }), {
        fetchImpl: mockJsonFetch().fetchImpl,
        upstreamBase: UPSTREAM_BASE,
      });
      expect(bad.status).toBe(400);
      expect(bad.headers.get('strict-transport-security')).toBe(HSTS);
    });
  }
});
