/** @type {import('tailwindcss').Config} */
module.exports = {
  presets: [require('../../packages/core/tailwind-preset.cjs')],
  content: [
    './index.html',
    './src/**/*.{ts,tsx}',
    '../../packages/core/src/**/*.{ts,tsx}',
  ],
};
