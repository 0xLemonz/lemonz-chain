import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  AppShell,
  CopyHash,
  EmptyFailClosedState,
  GlassCard,
  ICON_NAMES,
  Icon,
  LoadBadge,
  SidebarNav,
  StatTile,
  StatusCard,
  StatusPill,
  ZkEclipseGlyph,
  ZkEclipseLockup,
  ZkEclipseLogo,
  tokenColors,
  LAYOUT,
  BRAND,
  stripDangerousBidi,
  sanitizeLabel,
} from '../src/index';

const uiRoot = fileURLToPath(new URL('../', import.meta.url));

function contrast(a: string, b: string): number {
  const lum = (hex: string) => {
    const h = hex.replace('#', '');
    const rgb = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255);
    const lin = rgb.map((c) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)));
    return 0.2126 * lin[0]! + 0.7152 * lin[1]! + 0.0722 * lin[2]!;
  };
  const la = lum(a);
  const lb = lum(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

describe('@lec/ui design tokens v2 (Lemon Grove on Obsidian)', () => {
  it('locks the palette: #D8FF3E accent + #0D0E10 rail + Discord-style surfaces', () => {
    expect(tokenColors.accent).toBe('#D8FF3E');
    expect(tokenColors.bg.rail).toBe('#0D0E10');
    expect(tokenColors.bg.sidebar).toBe('#141619');
    expect(tokenColors.bg.canvas).toBe('#17191D');
    expect(tokenColors.bg.surface1).toBe('#1E2126');
    expect(tokenColors.bg.surface2).toBe('#262A30');
    expect(tokenColors.ember).toBe('#F69C0A');
    // TrustBadge live dot is GREEN (not amber warning) and AA-contrast on dark surfaces.
    expect(tokenColors.trust.live).toBe('#3DDC97');
    expect(contrast(tokenColors.trust.live, tokenColors.bg.surface2)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(tokenColors.trust.live, tokenColors.bg.canvas)).toBeGreaterThanOrEqual(4.5);
    expect(tokenColors.text.onAccent).toBe('#101204');
    expect(BRAND.logoLock).toBe('ZK Eclipse');
    expect(LAYOUT.railW).toBe(72);
    expect(LAYOUT.sidebarW).toBe(256);
    expect(LAYOUT.topbarH).toBe(48);
    expect(LAYOUT.contextW).toBe(300);
    expect(LAYOUT.mobileTopbarH).toBe(56);
    expect(LAYOUT.bottomNavH).toBe(64);
  });

  it('all text/status tokens meet WCAG AA (≥4.5) on rail/sidebar/canvas/surface1/surface2', () => {
    const fgs = [
      tokenColors.text.primary,
      tokenColors.text.secondary,
      tokenColors.text.tertiary,
      tokenColors.accent,
      tokenColors.success,
      tokenColors.warning,
      tokenColors.danger,
      tokenColors.info,
      tokenColors.violet,
    ];
    const bgs = [
      tokenColors.bg.rail,
      tokenColors.bg.sidebar,
      tokenColors.bg.canvas,
      tokenColors.bg.surface1,
      tokenColors.bg.surface2,
    ];
    for (const bg of bgs) for (const fg of fgs) expect(contrast(fg, bg), `${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
    expect(contrast(tokenColors.text.onAccent, tokenColors.accent)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(tokenColors.border.strong, tokenColors.bg.canvas)).toBeGreaterThanOrEqual(3);
  });

  it('tokens.css carries the locked CSS variables + self-hosted OFL @font-face (zero external URL)', () => {
    const css = readFileSync(`${uiRoot}src/tokens.css`, 'utf8');
    expect(css).toContain('--bg-rail: #0d0e10');
    expect(css).toContain('--accent: #d8ff3e');
    expect(css).toContain('--trust-byoc');
    expect(css).toContain("font-family: 'Inter Variable'");
    expect(css).toContain("url('./fonts/inter-latin-wght-normal.woff2')");
    expect(css).toContain("url('./fonts/vazirmatn-arabic-wght-normal.woff2')");
    expect(css).toContain("url('./fonts/jetbrains-mono-latin-wght-normal.woff2')");
    expect(css).toContain('prefers-reduced-motion');
    expect(css).toContain('prefers-reduced-transparency');
    expect(css).toContain('--safe-max-bottom: env(safe-area-max-inset-bottom');
    expect(css).not.toMatch(/https?:\/\//);
    expect(css).not.toMatch(/padding-bottom:\s*env\(safe-area-inset-bottom/);
  });

  it('tailwind preset exposes the semantic tokens', () => {
    const preset = require('../tailwind-preset.cjs');
    expect(preset.theme.extend.colors.accent).toBe('#D8FF3E');
    expect(preset.theme.extend.colors.rail).toBe('#0D0E10');
    expect(preset.theme.extend.colors.trustByoc).toBe('#6AC8FF');
    expect(preset.theme.extend.borderRadius.card).toBe('16px');
  });
});

describe('LOCKED ZK Eclipse logo (inline SVG, exact Bezier paths, zero external requests)', () => {
  it('ZkEclipseLogo renders the locked mark paths (512 tile + two leaves)', () => {
    const html = renderToStaticMarkup(<ZkEclipseLogo size={40} />);
    expect(html).toContain('data-testid="zk-eclipse-logo"');
    expect(html).toContain('viewBox="0 0 512 512"');
    expect(html).toContain('M116 0 L396 0 C460.07 0 512 51.93 512 116');
    expect(html).toContain('M35.83 5.02 C12.28 10.15 2.83 34.26 10.84 54.98');
    expect(html).toContain('M28.17 58.98 C51.72 53.85 61.17 29.74 53.16 9.02');
    expect(html).toContain('fill="#D8FF3E"');
    expect(html).toContain('fill="#F5F7F1"');
    expect(html).toContain('transform="translate(64 64) scale(6)"');
    expect(html).not.toContain('<image');
    expect(html).not.toMatch(/href="http/);
  });

  it('ZkEclipseLockup renders the locked wordmark + subline; glyph uses the 64 viewBox', () => {
    const lockup = renderToStaticMarkup(<ZkEclipseLockup height={44} />);
    expect(lockup).toContain('data-testid="zk-eclipse-lockup"');
    expect(lockup).toContain('viewBox="0 0 320 64"');
    expect(lockup).toContain('transform="translate(50.38 3.2) scale(0.9)"');
    expect(lockup).toContain('M114.79 41 L114.79 21.36'); // "L" of Lemonz wordmark
    expect(lockup).toContain('opacity="0.55"');
    const glyph = renderToStaticMarkup(<ZkEclipseGlyph />);
    expect(glyph).toContain('viewBox="0 0 64 64"');
    expect(glyph).toContain('aria-hidden="true"');
  });
});

describe('AppShell v2 (Rail 72 + Sidebar 256 + Topbar 48 + Context 300 / Mobile Topbar 56 + BottomNav 64 + Drawer)', () => {
  const nav = [
    { key: 'home', label: 'Home', href: '/', active: true, icon: 'home' as const },
    { key: 'blocks', label: 'Blocks', href: '/blocks', icon: 'layers' as const },
  ];

  it('renders rail app switcher, sidebar, bottom nav, context panel, load badge slot and brand logo (LTR)', () => {
    const html = renderToStaticMarkup(
      <AppShell
        appName="LEC Explorer"
        tagline="Blocks & pools"
        lang="en"
        nav={nav}
        appSwitcher={[
          { key: 'wallet', label: 'Wallet', href: 'https://wallet.lemonz.example', icon: 'wallet' },
          { key: 'explorer', label: 'Explorer', href: '/', icon: 'explorer', active: true },
        ]}
        bottomNav={nav}
        contextPanel={<div>context-body</div>}
        contextTitle="Context"
        headerRight={<span>right-slot</span>}
        topbarExtra={<span>load-slot</span>}
      >
        <div>main-body</div>
      </AppShell>,
    );
    expect(html).toContain('dir="ltr"');
    expect(html).toContain('data-testid="zk-eclipse-logo"');
    expect(html).toContain('data-testid="rail-app"');
    expect((html.match(/data-testid="rail-app"/g) ?? []).length).toBe(2);
    expect(html).toContain('data-testid="menu-button"');
    expect(html).toContain('data-testid="sidebar-nav-item"');
    expect(html).toContain('data-testid="bottom-nav-item"');
    expect((html.match(/data-testid="bottom-nav-item"/g) ?? []).length).toBe(2);
    expect(html).toContain('context-body');
    expect(html).toContain('Context');
    expect(html).toContain('right-slot');
    expect(html).toContain('load-slot');
    expect(html).toContain('hidden items-center md:inline-flex'); // topbar load badge stays off narrow mobile bars
    expect(html).toContain('id="main"');
    expect(html).toContain('w-[72px]');
    expect(html).toContain('w-[256px]');
    expect(html).toContain('w-[300px]');
    expect(html).toContain('safe-bottom');
    // Drawer closed by default.
    expect(html).not.toContain('data-testid="app-drawer"');
    // Glass topbar.
    expect(html).toContain('glass sticky top-0');
  });

  it('RTL: dir=rtl + skip link uses logical focus:start-2 (no focus:left-2 leak)', () => {
    const html = renderToStaticMarkup(
      <AppShell appName="Lemonz Wallet" lang="fa" nav={nav}>
        <div>سلام</div>
      </AppShell>,
    );
    expect(html).toContain('dir="rtl"');
    expect(html).toContain('پرش به محتوا');
    expect(html).toContain('focus:start-2');
    expect(html).not.toContain('focus:left-2');
    expect(html).not.toMatch(/\bleft-\d|\bright-\d|text-left|text-right/);
  });

  it('SidebarNav renders active aria-current and badges', () => {
    const html = renderToStaticMarkup(
      <SidebarNav items={[{ key: 'a', label: 'Alpha', href: '/a', active: true, icon: 'home', badge: '3' }, { key: 'b', label: 'Beta', href: '/b' }]} />,
    );
    expect(html).toContain('aria-current="page"');
    expect(html).toContain('Alpha');
    expect(html).toContain('>3<');
    expect(html).toContain('bg-accent');
  });
});

describe('LoadBadge — X-LEC-Load: ok | warn | limit | shed', () => {
  it('renders every level with data-load and honest unknown for missing headers', () => {
    for (const level of ['ok', 'warn', 'limit', 'shed'] as const) {
      const html = renderToStaticMarkup(<LoadBadge info={{ level }} lang="en" />);
      expect(html).toContain(`data-load="${level}"`);
      expect(html).toContain(`load: ${level}`);
    }
    const unknown = renderToStaticMarkup(<LoadBadge info={null} lang="en" />);
    expect(unknown).toContain('data-load="unknown"');
    expect(unknown).toContain('load: —');
    const withQuota = renderToStaticMarkup(
      <LoadBadge
        info={{ level: 'warn', quota: { read: 5, write: 0, req: 72, reset: 9 }, failoverUrl: 'https://node2.example', nodeId: 'abcd1234' }}
        lang="en"
      />,
    );
    expect(withQuota).toContain('72%');
    expect(withQuota).toContain('failover');
    expect(withQuota).toContain('read=5% write=0% req=72%');
    const compact = renderToStaticMarkup(<LoadBadge info={{ level: 'warn', quota: { read: 5, write: 0, req: 72, reset: 9 } }} compact />);
    expect(compact).not.toContain('· 72%');
    expect(compact).not.toContain('failover');
    expect(renderToStaticMarkup(<LoadBadge info={{ level: 'limit' }} lang="fa" />)).toContain('بار: limit');
  });
});

describe('shared UI components (SSR)', () => {
  it('StatusCard renders tone bar, icon, title, subtitle, actions, footer', () => {
    const html = renderToStaticMarkup(
      <StatusCard title="Node" subtitle="status" tone="warn" icon="server" actions={<span>act</span>} footer={<span>foot</span>} testId="sc">
        <div>body</div>
      </StatusCard>,
    );
    expect(html).toContain('data-testid="sc"');
    expect(html).toContain('border-s-warning');
    expect(html).toContain('Node');
    expect(html).toContain('act');
    expect(html).toContain('foot');
    expect(html).toContain('body');
  });

  it('CopyHash strips bidi controls, renders bdi dir=ltr + mono tabular, truncates and offers copy', () => {
    const html = renderToStaticMarkup(
      <CopyHash value={'\u202Eab' + 'cd'.repeat(20)} lang="en" truncate={{ head: 4, tail: 4 }} testId="ch" buttonTestId="ch-btn" />,
    );
    expect(html).toContain('data-testid="ch"');
    expect(html).toContain('data-testid="ch-btn"');
    expect(html).toContain('<bdi dir="ltr"');
    expect(html).toContain('font-mono');
    expect(html).toContain('tabular-nums');
    expect(html).toContain('abcd…cdcd');
    expect(html).not.toContain('\u202E');
  });

  it('EmptyFailClosedState shows the real code and never invents data', () => {
    const html = renderToStaticMarkup(<EmptyFailClosedState code="E-0501" lang="en" onRetry={() => {}} testId="efc" />);
    expect(html).toContain('data-testid="efc"');
    expect(html).toContain('data-code="E-0501"');
    expect(html).toContain('Fail-Closed');
    expect(html).toContain('Nothing was invented');
    expect(html).toContain('data-testid="efc-retry"');
    const noRetry = renderToStaticMarkup(<EmptyFailClosedState code="E-0404" lang="fa" />);
    expect(noRetry).not.toContain('-retry');
    expect(noRetry).toContain('E-0404');
  });

  it('StatusPill / StatTile / GlassCard / Icon render', () => {
    expect(renderToStaticMarkup(<StatusPill tone="ok" dot>ok</StatusPill>)).toContain('text-success');
    expect(renderToStaticMarkup(<StatTile label="height" value={<span>12</span>} hint="h" />)).toContain('height');
    expect(renderToStaticMarkup(<GlassCard><span>g</span></GlassCard>)).toContain('glass rounded-card');
    expect(ICON_NAMES.length).toBeGreaterThanOrEqual(30);
    const icon = renderToStaticMarkup(<Icon name="wallet" label="Wallet" />);
    expect(icon).toContain('role="img"');
    expect(icon).toContain('aria-label="Wallet"');
  });

  it('StatTile labels wrap instead of clipping long identifiers (break-words + overflow-wrap:anywhere)', () => {
    const html = renderToStaticMarkup(<StatTile label="SHIELDED_VALID_ANCHOR_COUNT" value={<span>2</span>} testId="tile" />);
    const labelTag = html.match(/<div class="([^"]*)">SHIELDED_VALID_ANCHOR_COUNT<\/div>/)?.[1] ?? '';
    expect(labelTag).toContain('break-words');
    expect(labelTag).toContain('[overflow-wrap:anywhere]');
  });

  it('bidi helpers exported from @lec/ui', () => {
    expect(stripDangerousBidi('x\u202Ey\u200Bz')).toBe('xyz');
    expect(sanitizeLabel('a\nb', 10)).toBe('a b');
  });

  it('_headers drop obsolete Permissions-Policy directives and keep the CSP gate', () => {
    for (const app of ['explorer', 'portal', 'wallet-pwa']) {
      const h = readFileSync(new URL(`../../../apps/${app}/public/_headers`, import.meta.url), 'utf8');
      expect(h).not.toContain('interest-cohort');
      expect(h).not.toContain('attribution-reporting');
      expect(h).toContain('Permissions-Policy: camera=(), microphone=(), geolocation=()');
      expect(h).toContain("default-src 'self'");
      expect(h).toContain('Cross-Origin-Embedder-Policy: require-corp');
      // Phase 6 (Suçuk #580/#588): production style-src is 'self' only — the inline <style>
      // block was moved to src/index.css and index.html carries no inline styles.
      expect(h).toContain("style-src 'self';");
      expect(h).not.toContain("'unsafe-inline'");
      const html = readFileSync(new URL(`../../../apps/${app}/index.html`, import.meta.url), 'utf8');
      expect(html).not.toMatch(/<style[\s>]/i);
      expect(html).not.toMatch(/\sstyle\s*=\s*["']/i);
      expect(html).not.toMatch(/<script(?![^>]*\bsrc\s*=)[^>]*>/i);
      const css = readFileSync(new URL(`../../../apps/${app}/src/index.css`, import.meta.url), 'utf8');
      expect(css).toContain('html, body { background: #17191D;');
    }
  });
});
