import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  testMatch: /live-(incidents|soc|cti)\.spec\.ts$/,
  workers: 1,
  outputDir: 'test-results/live-incidents',
  webServer: {
    command: 'node tools/preview-server.mjs --port 4179 --dist dist --root live',
    url: 'http://127.0.0.1:4179/',
    reuseExistingServer: false,
  },
  use: { ...devices['Desktop Chrome'], baseURL: 'http://127.0.0.1:4179/',
    launchOptions: { executablePath: process.env.F03_CHROME } },
});
