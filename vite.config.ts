import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'dilithium-reject-python-kit.zip',
      prefix: 'dilithium-reject-python-kit',
    }),
  ],
  base: '/crypto-lab-dilithium-reject/',
  build: { target: 'es2022' },
  // Unit tests live in src/; keep the Playwright e2e/ specs out of vitest.
  test: {
    include: ['src/**/*.test.ts'],
  },
});
