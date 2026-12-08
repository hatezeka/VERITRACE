// F03 session variant of playwright.live.config.ts: identical suite, host Google Chrome binary.
import { defineConfig, devices } from 'playwright/test';
export default defineConfig({
  testDir: '../../e2e',
  testMatch: /(live-(console|perf)|mec05-console)\.spec\.ts$/,
  fullyParallel: false,
  workers: 1,
  timeout: 90_000,
  reporter: [['list'], ['json', { outputFile: '../../test-results/live-e2e.json' }]],
  outputDir: '../../test-results/live-e2e',
  use: { baseURL: 'http://127.0.0.1:4175', trace: 'off', acceptDownloads: true },
  webServer: { command: 'node tools/preview-server.mjs --port 4175 --root live', cwd: '../..', url: 'http://127.0.0.1:4175/', reuseExistingServer: false, timeout: 60_000 },
  projects: [{ name: 'desktop', use: { ...devices['Desktop Chrome'], launchOptions: { executablePath: process.env.F03_CHROME ?? '/usr/bin/google-chrome' }, viewport: { width: 1440, height: 900 } } }],
});
