import { defineConfig } from 'vitest/config';

export default defineConfig({
  // Bind explicitly to 127.0.0.1: some sandboxed environments have no
  // /etc/hosts entry for `localhost`, and Vite would otherwise DNS-resolve it.
  server: { host: '127.0.0.1' },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 30000,
    pool: 'forks',
  },
});
