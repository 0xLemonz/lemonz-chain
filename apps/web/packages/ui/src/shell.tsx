/**
 * AppShell v2 — Discord-style desktop shell (Rail 72 + Sidebar 256 + Topbar 48 +
 * Context 300) and mobile shell (Topbar 56 + BottomNav 64 + Drawer), RTL-safe
 * logical properties throughout, `focus:start-2` skip link, glass topbar.
 *
 * Backward-compatible: `nav` alone still renders a usable shell (sidebar on lg+,
 * horizontal tab strip on mobile when no `bottomNav` is given).
 */
import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react';
import { Icon, type IconName } from './icons';
import { ZkEclipseGlyph, ZkEclipseLogo } from './logo';
import { cx, type UiLang } from './components';

export interface NavItem {
  key: string;
  label: string;
  href: string;
  active?: boolean;
  icon?: IconName;
  badge?: string;
  description?: string;
  /** Locked/unavailable item (e.g. before a wallet exists): not clickable, no aria-current. */
  disabled?: boolean;
  /** Tooltip/hint explaining why the item is unavailable. */
  title?: string;
  /** When provided the item renders as a <button> and calls this instead of following href. */
  onSelect?: () => void;
}

export interface AppSwitcherItem {
  key: string;
  label: string;
  href: string;
  icon: IconName;
  active?: boolean;
}

function useDrawerBehavior(open: boolean, onClose: () => void) {
  const panelRef = useRef<HTMLDivElement | null>(null);
  const restoreRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;
    restoreRef.current = (typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null);
    const prevOverflow = typeof document !== 'undefined' ? document.body.style.overflow : '';
    if (typeof document !== 'undefined') document.body.style.overflow = 'hidden';
    const timer = typeof setTimeout === 'function' ? setTimeout(() => panelRef.current?.focus(), 0) : null;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        onClose();
        return;
      }
      if (ev.key !== 'Tab' || !panelRef.current) return;
      const focusables = panelRef.current.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      if (focusables.length === 0) return;
      const first = focusables[0]!;
      const last = focusables[focusables.length - 1]!;
      if (ev.shiftKey && (document.activeElement === first || document.activeElement === panelRef.current)) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && document.activeElement === last) {
        ev.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      if (timer !== null) clearTimeout(timer);
      if (typeof document !== 'undefined') document.body.style.overflow = prevOverflow;
      restoreRef.current?.focus?.();
    };
  }, [open, onClose]);

  return panelRef;
}

export function Drawer({
  open,
  onClose,
  title,
  lang = 'en',
  children,
  testId = 'app-drawer',
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  lang?: UiLang;
  children: ReactNode;
  testId?: string;
}) {
  const panelRef = useDrawerBehavior(open, onClose);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true" aria-label={title}>
      <button
        type="button"
        aria-label={lang === 'fa' ? 'بستن کشو' : 'Close menu'}
        onClick={onClose}
        className="absolute inset-0 h-full w-full cursor-default bg-black/60"
        tabIndex={-1}
      />
      <div
        ref={panelRef}
        tabIndex={-1}
        data-testid={testId}
        className="glass glass-strong absolute inset-y-0 start-0 flex w-[min(320px,84vw)] flex-col overflow-y-auto rounded-e-sheet border-e border-borderSubtle shadow-e3 outline-none"
      >
        <div className="flex items-center justify-between gap-2 border-b border-borderSubtle/70 px-4 py-3">
          <div className="flex min-w-0 items-center gap-2">
            <ZkEclipseGlyph size={26} className="shrink-0" />
            <span className="truncate text-sm font-bold text-fg">{title}</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={lang === 'fa' ? 'بستن' : 'Close'}
            className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-field border border-borderSubtle text-fg2 hover:text-fg"
          >
            <Icon name="close" size={18} />
          </button>
        </div>
        <div className="flex-1 p-3">{children}</div>
      </div>
    </div>
  );
}

export function SidebarNav({
  items,
  ariaLabel = 'Sections',
  onNavigate,
}: {
  items: NavItem[];
  ariaLabel?: string;
  onNavigate?: (item: NavItem, event: MouseEvent) => void;
}) {
  return (
    <nav aria-label={ariaLabel} className="flex flex-col gap-0.5">
      {items.map((item) => {
        const cls = cx(
          'relative flex min-h-[44px] w-full items-center gap-2.5 rounded-field px-3 text-start text-[13px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent',
          item.disabled
            ? 'cursor-not-allowed text-fg3/60 opacity-60'
            : item.active
              ? 'bg-surface2 text-fg'
              : 'text-fg2 hover:bg-surface2/70 hover:text-fg',
        );
        const inner = (
          <>
            {item.active ? (
              <span aria-hidden="true" className="absolute start-0 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-e-pill bg-accent" />
            ) : null}
            {item.icon ? (
              <Icon name={item.icon} size={19} className={item.active ? 'shrink-0 text-accent' : 'shrink-0 text-fg3'} />
            ) : null}
            <span className="min-w-0 flex-1 truncate">{item.label}</span>
            {item.badge ? (
              <span className="rounded-chip border border-borderSubtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-fg3">
                {item.badge}
              </span>
            ) : null}
          </>
        );
        if (item.onSelect) {
          return (
            <button
              key={item.key}
              type="button"
              data-testid="sidebar-nav-item"
              data-key={item.key}
              disabled={item.disabled}
              aria-disabled={item.disabled ? 'true' : undefined}
              title={item.title}
              aria-current={item.active && !item.disabled ? 'page' : undefined}
              onClick={(e) => {
                e.preventDefault();
                if (item.disabled) return;
                item.onSelect?.();
                onNavigate?.(item, e);
              }}
              className={cls}
            >
              {inner}
            </button>
          );
        }
        return (
          <a
            key={item.key}
            href={item.href}
            data-testid="sidebar-nav-item"
            data-key={item.key}
            aria-disabled={item.disabled ? 'true' : undefined}
            title={item.title}
            aria-current={item.active && !item.disabled ? 'page' : undefined}
            onClick={(e) => {
              if (item.disabled) {
                e.preventDefault();
                return;
              }
              if (onNavigate) {
                e.preventDefault();
                onNavigate(item, e);
              }
            }}
            className={cls}
          >
            {inner}
          </a>
        );
      })}
    </nav>
  );
}

export interface AppShellProps {
  appName: string;
  tagline?: string;
  /** Backward-compatible nav (desktop sidebar fallback + mobile tab strip when no bottomNav). */
  nav?: NavItem[];
  headerRight?: ReactNode;
  lang?: UiLang;
  children: ReactNode;
  footer?: ReactNode;
  dir?: 'ltr' | 'rtl';
  activeKey?: string;
  rail?: ReactNode;
  sidebar?: ReactNode;
  bottomNav?: NavItem[];
  contextPanel?: ReactNode;
  contextTitle?: string;
  appSwitcher?: AppSwitcherItem[];
  onNavigate?: (item: NavItem, event: MouseEvent) => void;
  /** Portal uses the wider 1280px content column. */
  wide?: boolean;
  brandHref?: string;
  /** Optional element rendered inside the topbar before headerRight (e.g. LoadBadge). */
  topbarExtra?: ReactNode;
}

export function AppShell({
  appName,
  tagline,
  nav,
  headerRight,
  lang = 'en',
  children,
  footer,
  dir,
  activeKey,
  rail,
  sidebar,
  bottomNav,
  contextPanel,
  contextTitle,
  appSwitcher,
  onNavigate,
  wide = false,
  brandHref = '/',
  topbarExtra,
}: AppShellProps) {
  const direction = dir ?? (lang === 'fa' ? 'rtl' : 'ltr');
  const [drawerOpen, setDrawerOpen] = useState(false);

  const withActive = (items: NavItem[] | undefined): NavItem[] =>
    (items ?? []).map((it) => ({ ...it, active: it.active ?? (activeKey ? it.key === activeKey : undefined) }));

  const navItems = withActive(nav);
  const bottomItems = withActive(bottomNav);
  const hasSidebarContent = Boolean(sidebar) || navItems.length > 0;
  const mobileMenuLabel = lang === 'fa' ? 'باز کردن منو' : 'Open menu';

  // Disable blur on sticky glass while scrolling (mobile perf), class removed after idle.
  useEffect(() => {
    if (typeof document === 'undefined') return;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const root = document.documentElement;
    const onScroll = () => {
      root.classList.add('is-scrolling');
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => root.classList.remove('is-scrolling'), 160);
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      if (timer) clearTimeout(timer);
      root.classList.remove('is-scrolling');
    };
  }, []);

  const closeDrawer = () => setDrawerOpen(false);

  const handleNavClick = (item: NavItem) => (e: MouseEvent) => {
    if (item.onSelect) {
      e.preventDefault();
      item.onSelect();
    } else if (onNavigate) {
      e.preventDefault();
      onNavigate(item, e);
    }
    closeDrawer();
  };

  const sidebarBody = sidebar ?? (
    <div className="p-3">
      <SidebarNav items={navItems} onNavigate={onNavigate} ariaLabel="Sections" />
    </div>
  );

  return (
    <div dir={direction} lang={lang} className="lec-backdrop min-h-[100dvh] bg-canvas text-fg">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:start-2 focus:top-2 focus:z-[70] focus:rounded-field focus:bg-accent focus:px-3 focus:py-2 focus:text-sm focus:font-semibold focus:text-onAccent"
      >
        {lang === 'fa' ? 'پرش به محتوا' : 'Skip to content'}
      </a>

      <div className="flex min-h-[100dvh] w-full">
        {/* ---------------- Rail (desktop ≥ lg) ---------------- */}
        <aside
          aria-label="Apps"
          className="hidden w-[72px] shrink-0 flex-col items-center gap-1.5 border-e border-borderSubtle/60 bg-rail py-3 lg:flex"
        >
          <a
            href={brandHref}
            aria-label={appName}
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-panel shadow-glow focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            <ZkEclipseLogo size={44} decorative />
          </a>
          <div aria-hidden="true" className="my-1.5 h-px w-8 bg-borderSubtle/70" />
          {appSwitcher && appSwitcher.length > 0 ? (
            <div className="flex flex-col items-center gap-1.5">
              {appSwitcher.map((app) => (
                <a
                  key={app.key}
                  href={app.href}
                  title={app.label}
                  aria-label={app.label}
                  aria-current={app.active ? 'page' : undefined}
                  data-testid="rail-app"
                  data-key={app.key}
                  className={cx(
                    'relative inline-flex h-12 w-12 items-center justify-center rounded-panel border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent',
                    app.active
                      ? 'border-accent/40 bg-surface2 text-accent'
                      : 'border-transparent text-fg3 hover:bg-surface2/70 hover:text-fg',
                  )}
                >
                  {app.active ? (
                    <span aria-hidden="true" className="absolute -start-3 top-1/2 h-6 w-1 -translate-y-1/2 rounded-e-pill bg-accent" />
                  ) : null}
                  <Icon name={app.icon} size={22} />
                </a>
              ))}
            </div>
          ) : null}
          <div className="mt-auto flex flex-col items-center gap-1.5">{rail}</div>
        </aside>

        {/* ---------------- Sidebar (desktop ≥ lg) ---------------- */}
        {hasSidebarContent ? (
          <aside
            aria-label="Sidebar"
            className="hidden w-[256px] shrink-0 flex-col border-e border-borderSubtle/60 bg-sidebar lg:flex"
          >
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto">{sidebarBody}</div>
          </aside>
        ) : null}

        {/* ---------------- Main column ---------------- */}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="glass sticky top-0 z-40 shrink-0 border-b border-borderSubtle/70">
            <div className="flex h-14 items-center gap-2 px-3 sm:px-4 lg:h-12 lg:px-6">
              {hasSidebarContent ? (
                <button
                  type="button"
                  onClick={() => setDrawerOpen(true)}
                  aria-label={mobileMenuLabel}
                  aria-expanded={drawerOpen}
                  data-testid="menu-button"
                  className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-field text-fg2 hover:bg-surface2 hover:text-fg lg:hidden"
                >
                  <Icon name="menu" size={22} />
                </button>
              ) : null}
              <a href={brandHref} className="flex min-w-0 shrink items-center gap-2 lg:hidden" aria-label={appName}>
                <ZkEclipseGlyph size={24} className="shrink-0" />
                <span className="truncate text-sm font-bold tracking-tight text-fg">{appName}</span>
              </a>
              <div className="hidden min-w-0 items-center gap-2 lg:flex">
                <span className="truncate text-[13px] font-semibold text-fg">{appName}</span>
                {tagline ? (
                  <>
                    <span aria-hidden="true" className="shrink-0 text-fg3">
                      ·
                    </span>
                    <span className="truncate text-xs text-fg3">{tagline}</span>
                  </>
                ) : null}
              </div>
              <div className="ms-auto flex shrink-0 items-center gap-1.5 md:gap-2">
                {topbarExtra ? <span className="hidden items-center md:inline-flex">{topbarExtra}</span> : null}
                {headerRight}
              </div>
            </div>
            {navItems.length > 0 && bottomItems.length === 0 ? (
              <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-3 pb-2 lg:hidden">
                {navItems.map((item) => (
                  <a
                    key={item.key}
                    href={item.href}
                    aria-current={item.active ? 'page' : undefined}
                    onClick={handleNavClick(item)}
                    className={cx(
                      'inline-flex min-h-[40px] shrink-0 items-center rounded-field px-3 text-xs font-semibold',
                      item.active ? 'bg-surface2 text-fg' : 'text-fg3 hover:bg-surface2 hover:text-fg',
                    )}
                  >
                    {item.label}
                  </a>
                ))}
              </nav>
            ) : null}
          </header>

          <main
            id="main"
            className={cx(
              'mx-auto w-full flex-1 px-3 pt-4 sm:px-5 lg:px-6 lg:pt-5',
              wide ? 'max-w-[1280px]' : 'max-w-[1120px]',
              bottomItems.length > 0 ? 'pb-28 lg:pb-12' : 'pb-10',
            )}
          >
            {children}
          </main>

          <footer className="px-4 py-5 text-[11px] leading-5 text-fg3 lg:px-6">
            <div className="mx-auto flex max-w-[1120px] flex-col gap-1">
              {footer ?? (
                <p>
                  Lemonz Chain (LEC) · v0.1.0 testnet · {lang === 'fa' ? 'بدون کوکی و بدون ردیابی' : 'No cookies, no tracking'}
                </p>
              )}
            </div>
          </footer>
        </div>

        {/* ---------------- Context panel (desktop ≥ xl) ---------------- */}
        {contextPanel ? (
          <aside
            aria-label={contextTitle ?? 'Context'}
            className="sticky top-0 hidden h-[100dvh] w-[300px] shrink-0 flex-col overflow-y-auto border-s border-borderSubtle/60 bg-sidebar/70 p-4 xl:flex"
          >
            {contextTitle ? (
              <h2 className="mb-3 text-[11px] font-semibold uppercase tracking-wide text-fg3">{contextTitle}</h2>
            ) : null}
            {contextPanel}
          </aside>
        ) : null}
      </div>

      {/* ---------------- Mobile bottom navigation ---------------- */}
      {bottomItems.length > 0 ? (
        <nav
          aria-label="Primary"
          className="glass glass-strong safe-bottom fixed inset-x-0 bottom-0 z-40 border-t border-borderSubtle/70 lg:hidden"
        >
          <div className="flex h-16 w-full">
            {bottomItems.map((item) => {
              const inner = (
                <>
                  <span
                    className={cx(
                      'inline-flex h-7 min-w-[44px] items-center justify-center rounded-pill px-2',
                      item.active ? 'bg-accent/15 text-accent' : 'text-fg3',
                    )}
                  >
                    {item.icon ? <Icon name={item.icon} size={21} /> : null}
                  </span>
                  <span className={cx('max-w-full truncate text-[11px] font-semibold', item.active ? 'text-accent' : 'text-fg3')}>
                    {item.label}
                  </span>
                </>
              );
              const cls =
                'press-scale flex min-h-[64px] min-w-0 flex-1 flex-col items-center justify-center gap-0.5 px-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent';
              if (item.onSelect) {
                return (
                  <button
                    key={item.key}
                    type="button"
                    data-testid="bottom-nav-item"
                    data-key={item.key}
                    disabled={item.disabled}
                    aria-disabled={item.disabled ? 'true' : undefined}
                    title={item.title}
                    aria-current={item.active && !item.disabled ? 'page' : undefined}
                    onClick={handleNavClick(item)}
                    className={cx(cls, item.disabled ? 'pointer-events-none opacity-50' : '')}
                  >
                    {inner}
                  </button>
                );
              }
              return (
                <a
                  key={item.key}
                  href={item.href}
                  data-testid="bottom-nav-item"
                  data-key={item.key}
                  aria-disabled={item.disabled ? 'true' : undefined}
                  title={item.title}
                  aria-current={item.active && !item.disabled ? 'page' : undefined}
                  onClick={handleNavClick(item)}
                  className={cx(cls, item.disabled ? 'pointer-events-none opacity-50' : '')}
                >
                  {inner}
                </a>
              );
            })}
          </div>
        </nav>
      ) : null}

      {/* ---------------- Mobile drawer ---------------- */}
      <Drawer open={drawerOpen} onClose={closeDrawer} title={appName} lang={lang}>
        {sidebarBody}
      </Drawer>
    </div>
  );
}
