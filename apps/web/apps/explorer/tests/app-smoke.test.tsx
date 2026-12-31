// @vitest-environment jsdom
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import ExplorerApp from '../src/App';
import WalletApp from '../../wallet-pwa/src/App';
import PortalApp from '../../portal/src/App';

describe('App smoke render (initial SSR state under jsdom) — new shell + brand', () => {
  it('Explorer renders the Discord-style shell with ZK Eclipse rail logo, bottom nav, context and fail-closed tip strip', () => {
    const html = renderToStaticMarkup(<ExplorerApp />);
    expect(html).toContain('dir="ltr"');
    expect(html).toContain('data-testid="zk-eclipse-logo"');
    expect(html).toContain('data-testid="rail-app"');
    expect(html).toContain('data-testid="menu-button"');
    expect(html).toContain('data-testid="bottom-nav-item"');
    expect(html).toContain('data-testid="tip-strip"');
    expect(html).toContain('data-testid="node-status-card"');
    expect(html).toContain('data-testid="bundle-inspector"');
    expect(html).toContain('focus:start-2');
    expect(html).not.toContain('focus:left-2');
  });

  it('Wallet renders the shell, ZK Eclipse mark, LoadBadge and onboarding fail-closed state', () => {
    const html = renderToStaticMarkup(<WalletApp />);
    expect(html).toContain('data-testid="zk-eclipse-logo"');
    expect(html).toContain('data-testid="account-card"');
    expect(html).toContain('data-testid="wallet-load-badge"');
    expect(html).toContain('data-testid="onboarding-welcome"');
    expect(html).toContain('data-testid="sidebar-nav-item"');
  });

  it('Portal renders the ZK Eclipse lockup hero, BYOC checklist, miner control (off) and the Live Testnet same-origin status card', () => {
    const html = renderToStaticMarkup(<PortalApp />);
    expect(html).toContain('data-testid="zk-eclipse-lockup"');
    expect(html).toContain('data-testid="hero"');
    expect(html).toContain('data-testid="status-card"');
    expect(html).toContain('data-testid="byoc-checklist"');
    expect(html).toContain('data-testid="byoc-node-panel"');
    expect(html).toContain('data-testid="miner-control-card"');
    expect(html).toContain('data-testid="miner-mode-off"');
    // Wave 3: default portal route is the same-origin Live Testnet proxy (no longer stuck
    // on Fail-Closed E-0501); the trust badge reports the live testnet route.
    expect(html).toContain('data-trust="live"');
    expect(html).toContain('Live Testnet');
    expect(html).not.toContain('data-trust="blocked"');
    expect(html).toContain('data-testid="xlec-diagnostics"');
  });
});
