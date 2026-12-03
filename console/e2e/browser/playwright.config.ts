import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from '@playwright/test';

const CURRENT_DIR = path.dirname(fileURLToPath(import.meta.url));

function resolveChromiumExecutablePath(): string | undefined {
  const explicitPath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (explicitPath) {
    return explicitPath;
  }

  const browsersRoot =
    process.env.PLAYWRIGHT_BROWSERS_PATH ||
    path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright');

  const candidates = [
    path.join(
      browsersRoot,
      'chromium_headless_shell-1255',
      'chrome-headless-shell-mac-arm64',
      'chrome-headless-shell',
    ),
    path.join(
      browsersRoot,
      'chromium-1255',
      'chrome-mac-arm64',
      'Google Chrome for Testing.app',
      'Contents',
      'MacOS',
      'Google Chrome for Testing',
    ),
  ];

  // If Playwright's browsers root exists, prefer its normal lookup when PLAYWRIGHT_BROWSERS_PATH
  // is set, or fall back directly to the cached Chromium 1255 binary if needed.
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return undefined;
}

const executablePath = resolveChromiumExecutablePath();

export default defineConfig({
  testDir: path.join(CURRENT_DIR, 'specs'),
  workers: 1,
  timeout: 90_000,
  expect: {
    timeout: 15_000,
  },
  fullyParallel: false,
  retries: 0,
  reporter: [
    ['list'],
    ['html', { open: 'never', outputFolder: path.join(CURRENT_DIR, 'playwright-report') }],
  ],
  outputDir: path.join(CURRENT_DIR, 'test-results'),
  use: {
    headless: true,
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    launchOptions: executablePath ? { executablePath } : {},
  },
});
