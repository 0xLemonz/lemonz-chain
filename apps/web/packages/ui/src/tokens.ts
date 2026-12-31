/**
 * Lemonz Chain design tokens v2 — "Lemon Grove on Obsidian" (locked palette).
 *
 * Mirrors `tailwind-preset.cjs` and `tokens.css`; consumed by `@lec/core` (contrast tests)
 * and every app. Dark-only, WCAG AA verified on canvas / surface1 / surface2.
 */
export const tokenColors = {
  bg: {
    rail: '#0D0E10',
    sidebar: '#141619',
    canvas: '#17191D',
    surface1: '#1E2126',
    surface2: '#262A30',
    surface3: '#2E333A',
    inset: '#0A0B0D',
    glass: '#1B1F25',
  },
  border: {
    subtle: '#343941',
    strong: '#7C8477',
  },
  text: {
    primary: '#F5F7F1',
    secondary: '#CED4C7',
    tertiary: '#A4AC9D',
    disabled: '#8F978A',
    onAccent: '#101204',
  },
  accent: '#D8FF3E',
  accentHover: '#E4FF66',
  accentPress: '#C2EA1C',
  ember: '#F69C0A',
  success: '#3DDC97',
  warning: '#FFB84D',
  danger: '#FF7A6E',
  info: '#6AC8FF',
  violet: '#B9A2FF',
  trust: {
    live: '#3DDC97',
    local: '#3DDC97',
    ohttp: '#6AC8FF',
    tor: '#B9A2FF',
    blocked: '#FF7A6E',
    byoc: '#6AC8FF',
  },
  chart: ['#D8FF3E', '#6AC8FF', '#B9A2FF', '#FFB84D', '#3DDC97', '#FF7A6E'],
} as const;

/** Locked layout dimensions (Design Spec §3.1–3.2). */
export const LAYOUT = {
  railW: 72,
  railCompactW: 60,
  sidebarW: 256,
  sidebarWideW: 280,
  topbarH: 48,
  mobileTopbarH: 56,
  bottomNavH: 64,
  contextW: 300,
  contentMax: 1120,
  contentMaxWide: 1280,
  touchMin: 44,
} as const;

/** Brand constants. */
export const BRAND = {
  name: 'Lemonz Chain',
  ticker: 'LEC',
  logoLock: 'ZK Eclipse',
  accent: '#D8FF3E',
} as const;
