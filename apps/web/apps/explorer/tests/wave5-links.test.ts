import { describe, expect, it } from 'vitest';
import { PORTAL_URL, WALLET_URL } from '../src/App';

describe('Wave 5 (Agent #662) — explorer cross-site links point at real Pages origins', () => {
  it('uses the live wallet/portal Pages origins, never dead *.lemonz.example', () => {
    expect(WALLET_URL).toBe('https://lemonz-wallet-3kz.pages.dev');
    expect(PORTAL_URL).toBe('https://lemonz-portal-quu.pages.dev');
    expect(WALLET_URL).not.toContain('lemonz.example');
    expect(PORTAL_URL).not.toContain('lemonz.example');
  });
});
