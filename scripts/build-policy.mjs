// SPDX-License-Identifier: Apache-2.0
// Rebuilds public/policy.wasm from policies/airlock.rego, or checks it with --check. Needs the OPA version named in
// compile-policy.mjs. public/policy.wasm stays committed, so deploy builds (Netlify) never need opa.
// src/lib/policyParity.test.ts also compares its decisions with a fresh compile, by any OPA version.
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { compilePolicy } from './compile-policy.mjs'

const root = fileURLToPath(new URL('..', import.meta.url))
const file = join(root, 'public/policy.wasm')
const wasm = compilePolicy(root)
const about = `public/policy.wasm (${wasm.byteLength} bytes, sha256 ${createHash('sha256').update(wasm).digest('hex').slice(0, 12)})`
if (process.argv.includes('--check')) {
  if (!readFileSync(file).equals(wasm)) {
    console.error('public/policy.wasm is not what policies/airlock.rego compiles to: run npm run build:policy')
    process.exit(1)
  }
  console.log(`checked ${about}`)
} else {
  writeFileSync(file, wasm)
  console.log(`wrote ${about}`)
}
