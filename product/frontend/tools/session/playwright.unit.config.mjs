// F03 session config: DOM-free unit tests (Vitest API via the session adapter) on the Playwright runner.
// Run `node tools/session/build-unit.mjs` first: it compiles src/**/*.test.ts into test-results/unit-build.
// Two projects keep results attributable: "f03-live" (src/live/**) and "a01-a04-reference" (the 13 DOM-free
// reference test files). The 6 reference .test.tsx files need jsdom/@testing-library and are NOT run here.
import { defineConfig } from 'playwright/test';
export default defineConfig({
  testDir: '../../test-results/unit-build',
  fullyParallel: true,
  workers: 4,
  reporter: [['list'], ['json', { outputFile: '../../test-results/unit.json' }]],
  outputDir: '../../test-results/unit',
  projects: [
    { name: 'f03-live', testMatch: /(^|\/)live\/.*\.test\.js$/ },
    { name: 'a01-a04-reference', testMatch: /\.test\.js$/, testIgnore: /(^|\/)live\// },
  ],
});
