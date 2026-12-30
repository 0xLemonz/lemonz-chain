/**
 * Phase 4 — live browser E2E: built explorer (`apps/web/apps/explorer/dist`) pointed at a
 * REAL Cloud-LEC node (`scripts/live-node-server.ts` → real worker.ts + real ChainDO on
 * node:sqlite + real Light-PoW blocks + real BN254 bundle23), driven by real headless
 * Chromium (Playwright from /workspace/.browser-tools).
 *
 *   node scripts/live-explorer-e2e.mjs
 *
 * Verifies: zero console errors / page errors / failed requests / external requests /
 * CSP violations / >=400 responses; live tip + 4 blocks + value pools rendered from the
 * real node; in-page ETag/304 round-trip + readable X-LEC-* headers; cross-origin fetch
 * fails closed (no ACAO). Writes screenshot research/phase4-e2e/explorer-live-workerd.png
 * and merges `browser_live` into research/phase4-e2e/multinode-results.json.
 */
import { spawn, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLOUD_ROOT = path.resolve(HERE, '..');
const REPO = path.resolve(CLOUD_ROOT, '../..');
const OUT = path.join(REPO, 'research/phase4-e2e');
const RESULTS = path.join(OUT, 'multinode-results.json');
const SHOT = path.join(OUT, 'explorer-live-workerd.png');
const SHOT_FULL = path.join(OUT, 'explorer-live-workerd-full.png');
const SHOT_MOBILE = path.join(OUT, 'explorer-live-workerd-mobile.png');
const BUNDLE = path.join(OUT, '.live-node-server.mjs');
const INFO = path.join(OUT, '.live-info.json');

// Real browser environment (same libs as the Phase 3 visual harness).
process.env.LD_LIBRARY_PATH = `/workspace/.browser-tools/sysroot/usr/lib/x86_64-linux-gnu${process.env.LD_LIBRARY_PATH ? `:${process.env.LD_LIBRARY_PATH}` : ''}`;
process.env.PLAYWRIGHT_BROWSERS_PATH = '/workspace/.browser-tools/ms-playwright';
process.env.TMPDIR = '/workspace/.browser-tools/tmp';

const require = createRequire('/workspace/.browser-tools/package.json');
const { chromium } = require('playwright');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function attachCollectors(page, origin) {
  const c = { consoleErrors: [], consoleWarnings: [], pageErrors: [], failedRequests: [], badResponses: [], externalRequests: [], cspViolations: [] };
  page.on('console', (m) => {
    if (m.type() === 'error') {
      const text = m.text();
      c.consoleErrors.push({ text, url: m.location()?.url || '' });
      if (/content security policy/i.test(text)) c.cspViolations.push(text);
    } else if (m.type() === 'warning') c.consoleWarnings.push(m.text());
  });
  page.on('pageerror', (e) => c.pageErrors.push(String(e?.stack || e)));
  page.on('requestfailed', (r) => c.failedRequests.push({ url: r.url(), failure: r.failure()?.errorText || '' }));
  page.on('response', (r) => {
    if (r.status() >= 400) c.badResponses.push({ url: r.url(), status: r.status() });
  });
  page.on('request', (r) => {
    const u = r.url();
    if (u.startsWith('data:') || u.startsWith('blob:')) return;
    try {
      if (new URL(u).origin !== origin) c.externalRequests.push(u);
    } catch {
      /* ignore */
    }
  });
  return c;
}

function fail(msg) {
  throw new Error(`LIVE E2E FAILED: ${msg}`);
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  // 1) Bundle the real node server (esbuild) and start it.
  execFileSync(
    path.join(CLOUD_ROOT, 'node_modules/.bin/esbuild'),
    ['scripts/live-node-server.ts', '--bundle', '--platform=node', '--format=esm', '--target=node22', `--outfile=${BUNDLE}`],
    { cwd: CLOUD_ROOT, stdio: 'pipe' },
  );
  fs.rmSync(INFO, { force: true });
  const server = spawn(process.execPath, [BUNDLE, '--info', INFO], { cwd: CLOUD_ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  let serverLog = '';
  server.stdout.on('data', (d) => (serverLog += String(d)));
  server.stderr.on('data', (d) => (serverLog += String(d)));
  const deadline = Date.now() + 30000;
  while (!/READY \d+/.test(serverLog)) {
    if (Date.now() > deadline) fail(`node server did not become READY:\n${serverLog}`);
    await sleep(100);
  }
  const port = Number(/READY (\d+)/.exec(serverLog)[1]);
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 50 && !fs.existsSync(INFO); i++) await sleep(50);
  const info = JSON.parse(fs.readFileSync(INFO, 'utf8'));
  console.log(`live node ready on ${base} tip=${info.tip.height} ${info.tip.hash}`);

  const browser = await chromium.launch({ headless: true });
  const result = { base_url: base, info, generated_at: new Date().toISOString(), scenarios: {} };

  try {
    // ── Main desktop scenario: 1280×800 ────────────────────────────────────────
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1, locale: 'en-US', timezoneId: 'UTC' });
    const page = await ctx.newPage();
    const col = attachCollectors(page, base);
    const t0 = Date.now();
    await page.goto(base + '/', { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(
      (tipHash) => {
        const strip = document.querySelector('[data-testid="tip-strip"]');
        const rows = document.querySelectorAll('[data-testid="feed-row"]');
        return Boolean(strip && rows.length >= 4 && (strip.textContent || '').length > 20 && document.body.innerText.includes(tipHash.slice(0, 6)));
      },
      info.tip.hash,
      { timeout: 30000 },
    );
    await page.evaluate(() => document.fonts.ready);
    await page.waitForLoadState('networkidle').catch(() => {});
    await sleep(600);

    const dom = await page.evaluate((info) => {
      const txt = (sel) => document.querySelector(sel)?.textContent?.replace(/\s+/g, ' ').trim() ?? null;
      const rows = [...document.querySelectorAll('[data-testid="feed-row"]')].map((r) => r.textContent.replace(/\s+/g, ' ').trim());
      const cards = [...document.querySelectorAll('[data-testid="feed-card"]')].length;
      return {
        title: document.title,
        htmlDir: document.documentElement.dir,
        lang: document.documentElement.lang,
        tipStrip: txt('[data-testid="tip-strip"]'),
        tipHash: txt('[data-testid="tip-hash"]'),
        tipHashMatches: (txt('[data-testid="tip-hash"]') ?? '').includes(info.tip.hash.slice(0, 6)),
        feedRows: rows.length,
        feedCards: cards,
        feedRowsText: rows,
        pools: {
          transparent: txt('[data-testid="pool-transparent"]'),
          shielded: txt('[data-testid="pool-shielded"]'),
          lockbox: txt('[data-testid="pool-lockbox"]'),
          total: txt('[data-testid="pool-total"]'),
          issued: txt('[data-testid="pool-issued"]'),
          fees: txt('[data-testid="pool-fees"]'),
          turnstileRoot: txt('[data-testid="turnstile-root"]'),
          valuePoolsRoot: txt('[data-testid="value-pools-root"]'),
        },
        provenance: txt('[data-testid="provenance"]'),
        nodeStatus: txt('[data-testid="node-quota"]'),
        powChart: Boolean(document.querySelector('[data-testid="pow-chart"]')),
        peersEmpty: Boolean(document.querySelector('[data-testid="peers-empty"]')),
        feedError: txt('[data-testid="block-feed"] [data-code]'),
        pinMismatch: Boolean(document.querySelector('[data-testid="pin-mismatch"]')),
        crossOriginIsolated: window.crossOriginIsolated,
        docScrollWidth: document.documentElement.scrollWidth,
        docClientWidth: document.documentElement.clientWidth,
        horizontalOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
      };
    }, info);

    // Real same-origin fetch round-trip from inside the browser: ETag/304 + X-LEC-* headers.
    const roundTrip = await page.evaluate(async () => {
      const r1 = await fetch('/v1/tip');
      const etag = r1.headers.get('etag');
      const j1 = await r1.json();
      const headers = {
        etag,
        load: r1.headers.get('x-lec-load'),
        quota: r1.headers.get('x-lec-quota'),
        node: r1.headers.get('x-lec-node'),
        genesis: r1.headers.get('x-lec-genesis'),
      };
      const r2 = await fetch('/v1/tip', { headers: { 'If-None-Match': etag } });
      const ct2 = r2.headers.get('content-length');
      const body2 = await r2.text();
      return { firstStatus: r1.status, secondStatus: r2.status, secondBodyLength: body2.length, contentLength2: ct2, headers, height: j1.height, hash: j1.hash };
    });

    await page.screenshot({ path: SHOT, fullPage: false });
    await page.screenshot({ path: SHOT_FULL, fullPage: true });

    const main = { dom, events: col, roundTrip, loadMs: Date.now() - t0 };
    result.scenarios.desktop_1280x800 = main;
    console.log('desktop:', JSON.stringify({ rows: dom.feedRows, tipOk: dom.tipHashMatches, errs: col.consoleErrors.length, roundTrip: roundTrip.secondStatus }));

    if (col.consoleErrors.length) fail(`console errors: ${JSON.stringify(col.consoleErrors)}`);
    if (col.pageErrors.length) fail(`page errors: ${JSON.stringify(col.pageErrors)}`);
    if (col.failedRequests.length) fail(`failed requests: ${JSON.stringify(col.failedRequests)}`);
    if (col.externalRequests.length) fail(`external requests: ${JSON.stringify(col.externalRequests)}`);
    if (col.cspViolations.length) fail(`CSP violations: ${JSON.stringify(col.cspViolations)}`);
    if (col.badResponses.length) fail(`bad responses: ${JSON.stringify(col.badResponses)}`);
    if (!dom.tipHashMatches) fail('tip hash not rendered from the live node');
    if (dom.feedRows < 4) fail(`expected ≥4 live blocks in feed, got ${dom.feedRows}`);
    if (dom.pinMismatch) fail('genesis/pvk pin mismatch banner present');
    if (roundTrip.firstStatus !== 200 || !roundTrip.headers.etag) fail('in-page GET /v1/tip did not return 200 + ETag');
    if (roundTrip.secondStatus !== 304) fail(`in-page If-None-Match did not return 304 (got ${roundTrip.secondStatus})`);
    if (roundTrip.headers.load !== 'ok') fail(`X-LEC-Load header not readable (${roundTrip.headers.load})`);
    if (roundTrip.headers.genesis !== info.genesis_hash) fail('X-LEC-Genesis header does not match the live node genesis');
    await ctx.close();

    // ── Mobile scenario 390×844 (same live node) ──────────────────────────────
    const mctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, locale: 'en-US', timezoneId: 'UTC' });
    const mpage = await mctx.newPage();
    const mcol = attachCollectors(mpage, base);
    await mpage.goto(base + '/', { waitUntil: 'domcontentloaded' });
    await mpage.waitForFunction(
      (tipHash) => Boolean(document.querySelector('[data-testid="tip-strip"]')?.textContent?.includes(String(tipHash).slice(0, 6))),
      info.tip.hash,
      { timeout: 30000 },
    );
    await mpage.evaluate(() => document.fonts.ready);
    await sleep(500);
    const mdom = await mpage.evaluate(() => ({
      feedCards: document.querySelectorAll('[data-testid="feed-card"]').length,
      tipStrip: document.querySelector('[data-testid="tip-strip"]')?.textContent?.replace(/\s+/g, ' ').trim() ?? null,
      horizontalOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
      sw: document.documentElement.scrollWidth,
      cw: document.documentElement.clientWidth,
    }));
    await mpage.screenshot({ path: SHOT_MOBILE, fullPage: false });
    result.scenarios.mobile_390x844 = { dom: mdom, events: mcol };
    if (mcol.consoleErrors.length || mcol.pageErrors.length || mcol.failedRequests.length || mcol.externalRequests.length || mcol.badResponses.length) {
      fail(`mobile scenario events: ${JSON.stringify(mcol)}`);
    }
    if (mdom.feedCards < 4) fail(`expected ≥4 live block cards on mobile, got ${mdom.feedCards}`);
    await mctx.close();

    // ── Cross-origin fail-closed probe (Agent #572 matrix #2): a different origin cannot read the node ──
    const probe = http.createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><p>cross-origin probe page</p></body></html>');
    });
    await new Promise((r) => probe.listen(0, '127.0.0.1', r));
    const probePort = probe.address().port;
    const pctx = await browser.newContext({ viewport: { width: 800, height: 600 } });
    const ppage = await pctx.newPage();
    const probeResponses = [];
    ppage.on('response', (r) => {
      if (r.url().includes('/v1/tip')) {
        probeResponses.push({ status: r.status(), acao: r.headers()['access-control-allow-origin'] ?? null, load: r.headers()['x-lec-load'] ?? null });
      }
    });
    await ppage.goto(`http://127.0.0.1:${probePort}/`, { waitUntil: 'domcontentloaded' });
    const cross = await ppage.evaluate(async (target) => {
      try {
        const r = await fetch(target, { mode: 'cors' });
        return { blocked: false, status: r.status, type: r.type };
      } catch (e) {
        return { blocked: true, error: String(e) };
      }
    }, `${base}/v1/tip`);
    await sleep(300);
    result.crossOriginProbe = { origin: `http://127.0.0.1:${probePort}`, target: `${base}/v1/tip`, fetch: cross, responses: probeResponses };
    if (!cross.blocked) fail(`cross-origin fetch was NOT blocked: ${JSON.stringify(cross)}`);
    if (probeResponses.some((r) => r.acao !== null)) fail('node answered cross-origin with Access-Control-Allow-Origin');
    await pctx.close();
    probe.close();

    result.summary = {
      zeroConsoleErrors: true,
      zeroPageErrors: true,
      zeroFailedRequests: true,
      zeroExternalRequests: true,
      zeroCspViolations: true,
      zeroBadResponses: true,
      liveTipHeight: info.tip.height,
      liveTipHash: info.tip.hash,
      feedRows: dom.feedRows,
      etag304: { first: roundTrip.firstStatus, second: roundTrip.secondStatus, etag: roundTrip.headers.etag },
      exposedHeadersReadable: ['x-lec-load', 'x-lec-quota', 'x-lec-node', 'x-lec-genesis', 'etag'],
      crossOriginBlocked: true,
      screenshots: [SHOT, SHOT_FULL, SHOT_MOBILE],
    };
  } finally {
    await browser.close().catch(() => {});
    server.kill('SIGTERM');
  }

  // Merge into the shared Phase 4 results JSON (written by e2e-multinode.test.ts).
  let existing = {};
  try {
    existing = JSON.parse(fs.readFileSync(RESULTS, 'utf8'));
  } catch {
    existing = {};
  }
  existing.browser_live = result;
  fs.writeFileSync(RESULTS, JSON.stringify(existing, null, 2));
  fs.rmSync(INFO, { force: true });
  console.log('\nLIVE EXPLORER E2E: ALL GREEN');
  console.log(JSON.stringify(result.summary, null, 2));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
