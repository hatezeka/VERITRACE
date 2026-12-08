/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

/**
 * Two strictly separated entries (F03):
 *   index.html   LIVE product console (src/live/main.tsx) — product API only, never fixture data
 *   fixture.html CONTROLLED_FIXTURE A01–A04 reference console (src/main.tsx) — synthetic data only
 * The dev/preview servers proxy /api and /health to the loopback product API (VERITRACE_API_ORIGIN,
 * default http://127.0.0.1:8780). changeOrigin rewrites Host to the API's loopback host, which the
 * product requires (DNS-rebinding defence). No other upstream is ever proxied.
 */
const API = process.env.VERITRACE_API_ORIGIN ?? 'http://127.0.0.1:8780';
if (!/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(API)) throw new Error('VERITRACE_API_ORIGIN must be a loopback http origin');
const proxy = { '/api': { target: API, changeOrigin: true }, '/health': { target: API, changeOrigin: true } };

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { host: '127.0.0.1', port: 5173, strictPort: true, proxy },
  preview: { host: '127.0.0.1', port: 4173, strictPort: true, proxy },
  build: {
    sourcemap: false,
    rollupOptions: {
      input: { index: 'index.html', fixture: 'fixture.html' },
      output: {
        manualChunks(id: string) {
          if (id.includes('node_modules/recharts') || id.includes('node_modules/d3-') || id.includes('node_modules/victory-vendor')) return 'charts';
          if (id.includes('node_modules/react')) return 'react';
          return undefined;
        },
      },
    },
  },
  test: {
    environment: 'jsdom',
    globals: false,
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    css: false,
  },
});
