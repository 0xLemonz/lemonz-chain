/**
 * Lemonz Chain design tokens (Blueprint §8.1, privacy-chain-phase8-9-pudding §6.2).
 * Components consume semantic tokens only; raw hex is forbidden in component code.
 */
/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        canvas: '#171516',
        surface1: '#211E1F',
        surface2: '#2B2728',
        inset: '#0F0E0E',
        borderSubtle: '#454243',
        borderStrong: '#7A7475',
        fg: '#F5F4F4',
        fg2: '#CFCBCC',
        fg3: '#A9A4A5',
        fgDisabled: '#8C8788',
        accent: '#F69C0A',
        success: '#32D583',
        warning: '#FDB022',
        danger: '#F97066',
        info: '#53B1FD',
        violet: '#B692F6',
        trustLocal: '#32D583',
        trustOhttp: '#53B1FD',
        trustTor: '#B692F6',
        trustBlocked: '#F97066',
      },
      fontFamily: {
        sans: ['Inter', 'Vazirmatn', 'system-ui', 'sans-serif'],
        mono: ['"Roboto Mono"', '"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      borderRadius: {
        chip: '4px',
        field: '8px',
        card: '12px',
        sheet: '16px',
      },
      spacing: {
        11: '2.75rem',
        18: '4.5rem',
      },
      boxShadow: {
        e2: '0 8px 24px rgba(0,0,0,0.35)',
      },
      transitionTimingFunction: {
        'lec-out': 'cubic-bezier(.2,.8,.2,1)',
      },
      screens: {
        xs: '360px',
        sm: '480px',
        md: '768px',
        lg: '1024px',
        xl: '1280px',
      },
    },
  },
};
