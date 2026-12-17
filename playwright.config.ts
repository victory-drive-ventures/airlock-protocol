// SPDX-License-Identifier: Apache-2.0
import { defineConfig, devices } from '@playwright/test'

export default defineConfig({
  testDir: 'tests/e2e',
  retries: 0,
  reporter: [['list']],
  timeout: 45_000,
  use: { baseURL: 'http://localhost:4318', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: 'npm run build && npx vite preview --port 4318 --strictPort',
    url: 'http://localhost:4318',
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
  },
})
