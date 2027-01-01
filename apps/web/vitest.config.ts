import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import path from 'node:path';

export default defineConfig({
  plugins: [react()],
  server: { host: '127.0.0.1', strictPort: false },
  preview: { host: '127.0.0.1' },
  resolve: {
    alias: {
      '@lec/core': path.resolve(__dirname, 'packages/core/src/index.ts'),
      '@lec/ui': path.resolve(__dirname, 'packages/ui/src/index.ts'),
    },
  },
  test: {
    environment: 'node',
    include: [
      'packages/*/tests/**/*.test.{ts,tsx}',
      'apps/*/tests/**/*.test.{ts,tsx}',
      'tests/**/*.test.{ts,tsx}',
    ],
    testTimeout: 30000,
  },
});
