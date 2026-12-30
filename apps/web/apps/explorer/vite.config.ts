import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

const LIVE_INDEXER_ORIGIN = 'https://q76fzl76-rust-lemonz-testnet.apps-6.websson.cloud';

// Same-origin `/v1/*` development/preview proxy — mirrors the Cloudflare Pages Function
// in functions/v1/[[path]].ts so the browser CSP stays `connect-src 'self'` for live data.
const LIVE_PROXY = {
  '/v1': {
    target: LIVE_INDEXER_ORIGIN,
    changeOrigin: true,
    rewrite: (path: string) => `/app${path}`,
  },
};

const HEADERS_BASE = {
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

// Dev server needs `'unsafe-inline'` styles for Vite HMR style injection; the production
// preview serves the same strict CSP as `public/_headers` (style-src 'self', Phase 6).
const DEV_HEADERS = {
  ...HEADERS_BASE,
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
};
const PROD_HEADERS = {
  ...HEADERS_BASE,
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
};


export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@lec/core': path.resolve(__dirname, '../../packages/core/src/index.ts'),
      '@lec/ui': path.resolve(__dirname, '../../packages/ui/src/index.ts'),
    },
  },
  server: { host: '127.0.0.1', port: 5174, headers: DEV_HEADERS, proxy: LIVE_PROXY },
  preview: { host: '127.0.0.1', port: 4174, headers: PROD_HEADERS, proxy: LIVE_PROXY },
  build: { target: 'es2022', sourcemap: false, assetsInlineLimit: 0 },
});
