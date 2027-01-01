/**
 * Phase 17B — regression for @sucuk #842 (P1): Cloudflare Pages comma-merges every
 * matching `_headers` rule, so a `Cache-Control: no-store` on `/*` turned live hashed
 * bundles into `no-store, public, max-age=31536000, immutable` (no browser/CDN cache).
 * `no-store` must only sit on `/` and `/index.html`; `/assets/*` stays immutable.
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

describe('explorer public/_headers — no conflicting Cache-Control merge (#842)', () => {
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

  it('F-03: `/assets/*.wasm` gets exactly ONE Cache-Control (wasm rule only sets Content-Type)', () => {
    const wasm = rule('/*.wasm');
    expect(wasm).toBeDefined();
    expect(wasm!.lines).toContain('Content-Type: application/wasm');
    expect(wasm!.lines.some((l) => /^Cache-Control:/i.test(l))).toBe(false);
    // Cloudflare Pages comma-merges every matching rule: simulate /assets/x.wasm.
    const glob = (pattern: string, p: string): boolean => {
      const parts = pattern.split('*');
      if (!p.startsWith(parts[0]!)) return false;
      let idx = parts[0]!.length;
      for (let k = 1; k < parts.length; k++) {
        const part = parts[k]!;
        if (k === parts.length - 1) return p.endsWith(part) && p.length - part.length >= idx;
        const at = p.indexOf(part, idx);
        if (at < 0) return false;
        idx = at + part.length;
      }
      return idx === p.length;
    };
    const matched = rules.filter((r) => glob(r.pattern, '/assets/lec_wasm_bg-1234.wasm'));
    const cacheValues = matched.flatMap((r) => r.lines.filter((l) => /^Cache-Control:/i.test(l)));
    expect(cacheValues).toEqual(['Cache-Control: public, max-age=31536000, immutable']);
  });
});
