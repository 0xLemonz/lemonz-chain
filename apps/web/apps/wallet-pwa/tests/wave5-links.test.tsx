import { describe, expect, it } from 'vitest';
import { WALLET_EXPLORER_URL, WALLET_PORTAL_URL } from '../src/App';

describe('Wave 5 (Agent #662) — wallet cross-site links point at real Pages origins', () => {
  it('uses the live explorer/portal Pages origins, never dead *.lemonz.example', () => {
    expect(WALLET_EXPLORER_URL).toBe('https://lemonz-explorer-6zt.pages.dev');
    expect(WALLET_PORTAL_URL).toBe('https://lemonz-portal-quu.pages.dev');
    expect(WALLET_EXPLORER_URL).not.toContain('lemonz.example');
    expect(WALLET_PORTAL_URL).not.toContain('lemonz.example');
  });
});
