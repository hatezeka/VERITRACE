import { defineConfig, devices } from '@playwright/test';






export default defineConfig({
  testDir: './e2e',
  testIgnore: /live-console|live-perf|live-a11y|live-incidents|live-soc|live-cti|mec05-console/,
  fullyParallel: true,
  workers: 2,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:4173',
    trace: 'off',
    launchOptions: { executablePath: process.env.F03_CHROME },
  },
  // F03: "/" is now the live console; the A01–A04 reference suite runs against fixture.html served at "/"
  // by the dependency-free preview server (same headers as the product, including the strict CSP).
  webServer: {
    command: 'node tools/preview-server.mjs --port 4173 --root fixture',
    url: 'http://127.0.0.1:4173/fixture.html',
    reuseExistingServer: false,
    timeout: 60_000,
  },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } } },
    { name: 'tablet', use: { browserName: 'chromium', viewport: { width: 834, height: 1112 }, hasTouch: true }, testMatch: /responsive|a11y|screenshots/ },
    { name: 'mobile', use: { browserName: 'chromium', viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }, testMatch: /responsive|a11y|screenshots/ },
  ],
});
