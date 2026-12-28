#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Does the compiled policy decide what it should? Asks the WebAssembly file itself, with Node's own WebAssembly: no packages, no network,
// none of AirLock's code. The expected answers in fixtures/policy.json came from another program, `opa eval`, reading the Rego source.
//   node verification/policy.mjs                        the policy in fixtures/
//   node verification/policy.mjs --policy <file.wasm>   another copy, such as dist/policy.wasm of the npm package
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = join(dirname(fileURLToPath(import.meta.url)), 'fixtures')
const canonical = (v) => JSON.stringify(v, (_, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x))

/** OPA's documented WebAssembly interface: https://www.openpolicyagent.org/docs/wasm */
export function load(bytes) {
  const memory = new WebAssembly.Memory({ initial: 5 })
  const text = (at) => { const b = new Uint8Array(memory.buffer); let end = at; while (b[end]) end++; return Buffer.from(b.slice(at, end)).toString('utf8') }
  const put = (s) => { const b = Buffer.from(s), at = wasm.opa_malloc(b.length); new Uint8Array(memory.buffer).set(b, at); return [at, b.length] }
  const value = (at) => JSON.parse(text(wasm.opa_json_dump(at)))
  let names = {}
  const call = (id, ...given) => {
    // The policy needs one function from outside, to put a number into a sentence.
    if (names[id] !== 'sprintf') throw new Error(`the policy asks for a function this check does not have: ${names[id]}`)
    const [format, list] = given.map(value)
    const [at, size] = put(JSON.stringify(format.replace(/%v/g, () => String(list.shift()))))
    return wasm.opa_json_parse(at, size)
  }
  const env = { memory, opa_abort: (at) => { throw new Error(text(at)) }, opa_println: () => undefined }
  for (let n = 0; n <= 4; n++) env[`opa_builtin${n}`] = (id, _context, ...given) => call(id, ...given)
  const wasm = new WebAssembly.Instance(new WebAssembly.Module(bytes), { env }).exports
  names = Object.fromEntries(Object.entries(value(wasm.builtins())).map(([name, id]) => [id, name]))
  if (value(wasm.entrypoints())['airlock/authz/decision'] !== 0) throw new Error('this is not AirLock\'s policy')
  const [data] = [wasm.opa_json_parse(...put('{}'))]
  const start = wasm.opa_heap_ptr_get()
  return (input) => {
    wasm.opa_heap_ptr_set(start)
    const [at, size] = put(JSON.stringify(input))
    return JSON.parse(text(wasm.opa_eval(0, 0, data, at, size, wasm.opa_heap_ptr_get(), 0)))[0]?.result
  }
}

/** The names of the cases that come out differently. */
export function wrong(bytes, cases) {
  const ask = load(bytes)
  return cases.filter((c) => { try { return canonical(ask(c.input)) !== canonical(c.decision) } catch { return true } }).map((c) => c.name)
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const at = process.argv.indexOf('--policy')
  if (process.argv.length > 2 && !(at > 0 && process.argv[at + 1])) throw new Error('usage: node verification/policy.mjs [--policy <file.wasm>]')
  const { policy_sha256, cases } = JSON.parse(readFileSync(join(here, 'policy.json'), 'utf8'))
  const bytes = readFileSync(at > 0 ? process.argv[at + 1] : join(here, 'policy.wasm'))
  const hash = createHash('sha256').update(bytes).digest('hex')
  console.log(`${hash === policy_sha256 ? 'same     ' : 'ANOTHER  '}${hash}  the policy file\n`)
  const bad = new Set(wrong(bytes, cases))
  for (const c of cases) console.log(`${bad.has(c.name) ? 'WRONG' : 'ok   '}    ${c.decision.status.padEnd(18)} ${c.name}`)

  // Would this notice a policy that someone changed? One letter of one label is enough to stop a rule from matching.
  const text = bytes.toString('latin1'), changed = Buffer.from(text.replaceAll('UNTRUSTED_EXTERNAL', 'UNTRUSTED_EXTERNAX'), 'latin1')
  const noticed = wrong(changed, cases).length
  console.log(`\n${noticed ? 'ok   ' : 'WRONG'}    a changed copy of the policy gives ${noticed} other answers`)
  const failed = bad.size + (noticed ? 0 : 1)
  console.log(failed ? `\n${failed} WRONG` : `\nAll ${cases.length} as expected.`)
  process.exitCode = failed ? 1 : 0
}
