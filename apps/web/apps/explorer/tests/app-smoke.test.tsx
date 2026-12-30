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

  it('Portal renders the ZK Eclipse lockup hero, BYOC checklist, miner control (off) and fail-closed status card', () => {
    const html = renderToStaticMarkup(<PortalApp />);
    expect(html).toContain('data-testid="zk-eclipse-lockup"');
    expect(html).toContain('data-testid="hero"');
    expect(html).toContain('data-testid="status-card"');
    expect(html).toContain('data-testid="byoc-checklist"');
    expect(html).toContain('data-testid="byoc-node-panel"');
    expect(html).toContain('data-testid="miner-control-card"');
    expect(html).toContain('data-testid="miner-mode-off"');
    // Default portal route is OHTTP without gateway/relay → TrustBadge is blocked (fail-closed).
    expect(html).toContain('data-trust="blocked"');
    expect(html).toContain('Fail-Closed');
    expect(html).toContain('data-testid="xlec-diagnostics"');
  });
});
