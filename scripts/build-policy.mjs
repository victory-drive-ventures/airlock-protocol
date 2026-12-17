// SPDX-License-Identifier: Apache-2.0
// Rebuilds public/policy.wasm from policies/airlock.rego with the
// @airlock/tarmac Rego->Wasm compiler (replaces the manual opa build + tar
// steps). Requires `opa` on PATH. public/policy.wasm stays committed, so
// deploy builds (Netlify) never need opa. Staleness is checked by decision
// parity, not bytes (bytes vary by opa version): src/lib/policyParity.test.ts.

import { writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { compileRegoToWasm } from '@airlock/tarmac/build'

const root = fileURLToPath(new URL('..', import.meta.url))
const compiled = await compileRegoToWasm({
  name: 'airlock',
  entrypoint: 'airlock/authz/decision',
  roots: [`${root}policies`],
})
await writeFile(`${root}public/policy.wasm`, compiled.wasm)
console.log(`wrote public/policy.wasm (${compiled.wasm.byteLength} bytes, sha256 ${compiled.sha256.slice(0, 12)})`)