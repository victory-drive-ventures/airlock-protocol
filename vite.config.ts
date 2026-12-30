// SPDX-License-Identifier: Apache-2.0
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { searchForWorkspaceRoot } from 'vite'
import { configDefaults, defineConfig } from 'vitest/config'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],
  // VITE_PUBLIC_DEMO builds also switch on @airlock/tarmac's IS_PUBLIC_DEMO, so every
  // privileged hook wrapped with privilegedHook() refuses in the public static sandbox.
  // (Same value publicDemoDefine() returns; inlined because this config runs under node16 resolution.)
  define: { __TARMAC_PUBLIC_DEMO__: process.env.VITE_PUBLIC_DEMO === 'true' ? 'true' : 'false' },
  // @airlock/tarmac is linked from ../tarmac-core as TS source; let the dev server read it.
  server: { fs: { allow: [searchForWorkspaceRoot(process.cwd()), '../tarmac-core'] } },
  build: {
    // No .map files ship in any build: a source map would let anyone
    // reconstruct original source (including comments) from the minified
    // bundle regardless of which build variant produced it.
    sourcemap: false,
    minify: 'esbuild',
  },
  // tests/e2e holds Playwright specs (run by `npm run test:e2e`), not vitest suites.
  test: { exclude: [...configDefaults.exclude, 'tests/e2e/**'], setupFiles: ['packages/cli/tests/no-agent.ts'] },
})
