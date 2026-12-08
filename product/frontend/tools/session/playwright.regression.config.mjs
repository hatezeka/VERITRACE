// F03 session config: runs the UNCHANGED A01–A04 e2e suite (e2e/) against the session fixture build.
// Differences from playwright.config.ts (canonical): the preview server is tools/preview-server.mjs with
// "/" -> fixture.html, Chromium is the host Google Chrome binary, and specs importing
// @axe-core/playwright are ignored because that package is not installable in this session (NOT_RUN).
import { defineConfig, devices } from 'playwright/test';

const chrome = { launchOptions: { executablePath: process.env.F03_CHROME ?? '/usr/bin/google-chrome' } };
export default defineConfig({
  testDir: '../../e2e',
  testIgnore: [/(^|\/)(a11y|a02-a11y|a03-a11y|a04-a11y)\.spec\.ts$/, /live-(console|perf)\.spec\.ts$/, /mec05-console\.spec\.ts$/],
  fullyParallel: true,
  workers: 2,
  reporter: [['list'], ['json', { outputFile: '../../test-results/regression-e2e.json' }]],
  outputDir: '../../test-results/regression-e2e',
  use: { baseURL: 'http://127.0.0.1:4173', trace: 'off' },
  webServer: { command: 'node tools/preview-server.mjs --port 4173 --root fixture', cwd: '../..', url: 'http://127.0.0.1:4173/fixture.html', reuseExistingServer: false, timeout: 60_000 },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'], ...chrome, viewport: { width: 1440, height: 900 } } },
    { name: 'tablet', use: { browserName: 'chromium', ...chrome, viewport: { width: 834, height: 1112 }, hasTouch: true }, testMatch: /responsive|a11y|screenshots/ },
    { name: 'mobile', use: { browserName: 'chromium', ...chrome, viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }, testMatch: /responsive|a11y|screenshots/ },
  ],
});
