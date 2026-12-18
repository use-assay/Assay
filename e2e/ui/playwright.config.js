// Browser end-to-end tests for the embedded UI (#612).
//
// The server is the real binary, `assay serve -replay`, over the recording in
// internal/api/testdata/e2e/replay: every upstream answer is recorded, and an
// unrecorded request fails instead of reaching the network, so the suite runs
// offline once dependencies are installed. `make e2e-ui` builds ./assay first.
//
// Assertions are on visible text and roles, not CSS. Screenshots and traces
// are kept on failure (test-results/), which CI uploads as an artifact.
const { defineConfig, devices } = require('@playwright/test');
const path = require('path');

const root = path.resolve(__dirname, '..', '..');
const port = process.env.E2E_PORT || '18765';
const bin = process.env.ASSAY_BIN || path.join(root, 'assay');
const replay = path.join(root, 'internal', 'api', 'testdata', 'e2e', 'replay');

module.exports = defineConfig({
  testDir: './tests',
  // One worker: the tests share one server, whose observation history and
  // per-client exposure rate limit are state the tests deliberately observe.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 15_000 },
  reporter: process.env.CI ? [['list'], ['github']] : 'list',
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: `"${bin}" serve -addr 127.0.0.1:${port} -replay "${replay}"`,
    url: `http://127.0.0.1:${port}/healthz`,
    reuseExistingServer: false,
    timeout: 30_000,
    stdout: 'pipe',
    stderr: 'pipe',
  },
});
