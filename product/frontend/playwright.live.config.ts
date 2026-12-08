import { defineConfig, devices } from '@playwright/test';

/**
 * F03 live-console browser suite. Requires the isolated laboratory API on 127.0.0.1:8780 with the labelled
 * TEST DOUBLE (`product/scripts/lab-up.sh fresh --double`) and lab credentials at
 * VERITRACE_LAB_CREDENTIALS (default /var/tmp/veritrace-lab/credentials.json). The suite refuses to run when
 * the backend declares a genuine upstream. Serial: tests change laboratory state (evidence, packages).
 */
export default defineConfig({
  testDir: './e2e',
  testMatch: /(live-(console|perf)|mec05-console)\.spec\.ts$/,
  fullyParallel: false,
  workers: 1,
  timeout: 90_000,
  reporter: [['list'], ['json', { outputFile: 'test-results/live-e2e.json' }]],
  outputDir: 'test-results/live-e2e',
  use: { baseURL: 'http://127.0.0.1:4175', trace: 'off', acceptDownloads: true },
  webServer: { command: 'node tools/preview-server.mjs --port 4175 --root live', url: 'http://127.0.0.1:4175/', reuseExistingServer: false, timeout: 60_000 },
  projects: [{ name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } } }],
});
