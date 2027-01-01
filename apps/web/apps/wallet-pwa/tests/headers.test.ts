/**
 * Phase 17B — regression for @sucuk #842 (P1): Cloudflare Pages comma-merges every
 * matching `_headers` rule, so a `Cache-Control: no-store` on `/*` turned live hashed
 * bundles into `no-store, public, max-age=31536000, immutable` (no browser/CDN cache).
 * `no-store` must only sit on `/` and `/index.html`; `/assets/*` stays immutable.
 *
 * Phase 23B (G-5) — `/*` also sends Strict-Transport-Security (1 year, includeSubDomains).
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const HEADERS = resolve(__dirname, '../public/_headers');

export function parseHeaderRules(text: string): Array<{ pattern: string; lines: string[] }> {
  const rules: Array<{ pattern: string; lines: string[] }> = [];
  let cur: { pattern: string; lines: string[] } | null = null;
  for (const raw of text.split('\n')) {
    if (raw.trim() === '' || raw.trim().startsWith('#')) continue;
    if (!/^\s/.test(raw)) {
      cur = { pattern: raw.trim(), lines: [] };
      rules.push(cur);
    } else if (cur) {
      cur.lines.push(raw.trim());
    }
  }
  return rules;
}

describe('wallet-pwa public/_headers — no conflicting Cache-Control merge (#842) + HSTS (G-5)', () => {
  const rules = parseHeaderRules(readFileSync(HEADERS, 'utf8'));
  const rule = (p: string) => rules.find((r) => r.pattern === p);

  it('`/*` carries security headers but NO Cache-Control', () => {
    const wildcard = rule('/*');
    expect(wildcard).toBeDefined();
    expect(wildcard!.lines.some((l) => /^Cache-Control:/i.test(l))).toBe(false);
    expect(wildcard!.lines.some((l) => /^Content-Security-Policy:/i.test(l))).toBe(true);
  });

  it('G-5: `/*` sends HSTS (1 year + includeSubDomains)', () => {
    const wildcard = rule('/*');
    expect(wildcard).toBeDefined();
    expect(wildcard!.lines).toContain('Strict-Transport-Security: max-age=31536000; includeSubDomains');
  });

  it('`/` and `/index.html` are no-store; `/assets/*` is immutable', () => {
    expect(rule('/')!.lines).toContain('Cache-Control: no-store');
    expect(rule('/index.html')!.lines).toContain('Cache-Control: no-store');
    expect(rule('/assets/*')!.lines).toContain('Cache-Control: public, max-age=31536000, immutable');
  });
});
