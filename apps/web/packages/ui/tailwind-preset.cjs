/**
 * Lemonz Chain design system v2 — "Lemon Grove on Obsidian" (semantic tokens only;
 * raw hex is forbidden in components). Tailwind 3.4.17 (Wave 1 stays on v3).
 */
/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        rail: '#0D0E10',
        sidebar: '#141619',
        canvas: '#17191D',
        surface1: '#1E2126',
        surface2: '#262A30',
        surface3: '#2E333A',
        inset: '#0A0B0D',
        glass: '#1B1F25',

        borderSubtle: '#343941',
        borderStrong: '#7C8477',

        fg: '#F5F7F1',
        fg2: '#CED4C7',
        fg3: '#A4AC9D',
        fgDisabled: '#8F978A',
        onAccent: '#101204',

        accent: '#D8FF3E',
        accentHover: '#E4FF66',
        accentPress: '#C2EA1C',
        ember: '#F69C0A',

        success: '#3DDC97',
        warning: '#FFB84D',
        danger: '#FF7A6E',
        info: '#6AC8FF',
        violet: '#B9A2FF',

        trustLive: '#F69C0A',
        trustLocal: '#3DDC97',
        trustOhttp: '#6AC8FF',
        trustTor: '#B9A2FF',
        trustBlocked: '#FF7A6E',
        trustByoc: '#6AC8FF',

        chart1: '#D8FF3E',
        chart2: '#6AC8FF',
        chart3: '#B9A2FF',
        chart4: '#FFB84D',
        chart5: '#3DDC97',
        chart6: '#FF7A6E',
      },
      fontFamily: {
        sans: ['"Inter Variable"', 'Inter', 'Vazirmatn', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', '"Roboto Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      fontSize: {
        '2xs': ['0.6875rem', { lineHeight: '1rem' }],
        caption: ['0.6875rem', { lineHeight: '1rem', letterSpacing: '0.02em' }],
      },
      borderRadius: {
        chip: '6px',
        field: '10px',
        panel: '14px',
        card: '16px',
        sheet: '20px',
        pill: '999px',
      },
      spacing: {
        11: '2.75rem',
        18: '4.5rem',
        22: '5.5rem',
      },
      boxShadow: {
        e1: 'inset 0 1px 0 rgba(255,255,255,0.04), 0 1px 2px rgba(0,0,0,0.35)',
        e2: '0 8px 24px rgba(0,0,0,0.38)',
        e3: 'inset 0 1px 0 rgba(255,255,255,0.06), 0 18px 48px -20px rgba(0,0,0,0.65)',
        glow: '0 0 0 1px rgba(216,255,62,0.28), 0 0 28px -8px rgba(216,255,62,0.45)',
      },
      backdropBlur: { glass: '16px' },
      backdropSaturate: { glass: '1.4' },
      transitionTimingFunction: {
        'lec-out': 'cubic-bezier(.22,1,.36,1)',
        'lec-inout': 'cubic-bezier(.2,.7,.2,1)',
        'lec-spring': 'cubic-bezier(.34,1.56,.64,1)',
      },
      transitionDuration: { fast: '120ms', base: '200ms', slow: '320ms', page: '400ms' },
      screens: { xs: '360px', sm: '480px', md: '768px', lg: '1024px', xl: '1280px', '2xl': '1440px' },
      keyframes: {
        'lec-fade-in': { from: { opacity: '0' }, to: { opacity: '1' } },
        'lec-scale-in': { from: { opacity: '0', transform: 'scale(.97)' }, to: { opacity: '1', transform: 'scale(1)' } },
        'lec-slide-up': { from: { transform: 'translateY(12px)', opacity: '0' }, to: { transform: 'translateY(0)', opacity: '1' } },
        'lec-pulse': { '0%,100%': { opacity: '0.45' }, '50%': { opacity: '1' } },
        'lec-shimmer': { from: { backgroundPosition: '-200% 0' }, to: { backgroundPosition: '200% 0' } },
        'lec-row-flash': { '0%': { backgroundColor: 'rgba(216,255,62,.16)' }, '100%': { backgroundColor: 'transparent' } },
      },
      animation: {
        'lec-fade-in': 'lec-fade-in 200ms cubic-bezier(.22,1,.36,1) both',
        'lec-scale-in': 'lec-scale-in 200ms cubic-bezier(.22,1,.36,1) both',
        'lec-slide-up': 'lec-slide-up 320ms cubic-bezier(.22,1,.36,1) both',
        'lec-pulse': 'lec-pulse 1.6s cubic-bezier(.4,0,.6,1) infinite',
        'lec-shimmer': 'lec-shimmer 1.4s linear infinite',
        'lec-row-flash': 'lec-row-flash 1.2s ease-out both',
      },
    },
  },
};
