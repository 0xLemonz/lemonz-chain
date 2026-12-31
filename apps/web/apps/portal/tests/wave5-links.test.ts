import { describe, expect, it } from 'vitest';
import { PORTAL_EXPLORER_URL, PORTAL_WALLET_URL } from '../src/App';

describe('Wave 5 (Agent #662) — portal cross-site links point at real Pages origins', () => {
  it('uses the live wallet/explorer Pages origins, never dead *.lemonz.example', () => {
    expect(PORTAL_WALLET_URL).toBe('https://lemonz-wallet-3kz.pages.dev');
    expect(PORTAL_EXPLORER_URL).toBe('https://lemonz-explorer-6zt.pages.dev');
    expect(PORTAL_WALLET_URL).not.toContain('lemonz.example');
    expect(PORTAL_EXPLORER_URL).not.toContain('lemonz.example');
  });
});
