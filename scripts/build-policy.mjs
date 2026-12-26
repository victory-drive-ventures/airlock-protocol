// SPDX-License-Identifier: Apache-2.0
// Rebuilds public/policy.wasm from policies/airlock.rego. Requires `opa` on PATH. public/policy.wasm stays committed, so
// deploy builds (Netlify) never need opa. Staleness is checked by decision
// parity, not bytes (bytes vary by opa version): src/lib/policyParity.test.ts.

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gunzipSync } from 'node:zlib'
import { extractFromTar } from '@airlock/tarmac/build'

const root = fileURLToPath(new URL('..', import.meta.url))
const work = mkdtempSync(join(tmpdir(), 'airlock-policy-'))
try {
  // The same command as compileRegoToWasm, but with a relative folder: opa writes the path it is given into the module.
  const bundle = join(work, 'bundle.tar.gz')
  execFileSync(process.env.OPA_BINARY ?? 'opa', ['build', '-t', 'wasm', '-e', 'airlock/authz/decision', '--ignore', '*_test.rego', '-o', bundle, 'policies'], { cwd: root, stdio: ['ignore', 'inherit', 'inherit'] })
  const wasm = extractFromTar(gunzipSync(readFileSync(bundle)), 'policy.wasm')
  if (!wasm) throw new Error('opa build produced no policy.wasm')
  writeFileSync(join(root, 'public/policy.wasm'), wasm)
  console.log(`wrote public/policy.wasm (${wasm.byteLength} bytes, sha256 ${createHash('sha256').update(wasm).digest('hex').slice(0, 12)})`)
} finally {
  rmSync(work, { recursive: true, force: true })
}
