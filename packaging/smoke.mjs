// SPDX-License-Identifier: Apache-2.0
// Clean-environment smoke test for the built release artifacts. Installs them into a fresh directory and a
// fresh Python virtual environment, then uses only what was installed.
//
//   node packaging/smoke.mjs --artifacts <dir from build.mjs> --work <empty dir> --python <python exe>
import { execFileSync, spawn } from 'node:child_process'
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

const arg = (name) => {
  const i = process.argv.indexOf(name)
  if (i === -1) throw new Error(`missing ${name}`)
  return process.argv[i + 1]
}
const HERE = dirname(fileURLToPath(import.meta.url))
const artifacts = resolve(arg('--artifacts'))
const work = resolve(arg('--work'))
const win = process.platform === 'win32'
const npmCli = join(dirname(process.execPath), win ? 'node_modules/npm/bin/npm-cli.js' : '../lib/node_modules/npm/bin/npm-cli.js')
const find = (suffix) => join(artifacts, readdirSync(artifacts).find((f) => f.endsWith(suffix)) ?? `missing *${suffix}`)
const run = (exe, args, cwd) => execFileSync(exe, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
let failed = 0
async function check(name, body) {
  try {
    const note = await body()
    console.log(`PASS  ${name}${note ? `: ${note}` : ''}`)
  } catch (error) {
    failed++
    console.log(`FAIL  ${name}: ${error.stderr || error.stack || error}`)
  }
}
const assert = (ok, message) => {
  if (!ok) throw new Error(message)
}

const app = join(work, 'app')
const venv = join(work, '.smoke-venv')
const python = join(venv, win ? 'Scripts/python.exe' : 'bin/python')
const verify = join(venv, win ? 'Scripts/airlock-verify.exe' : 'bin/airlock-verify')
const state = join(work, 'state')
mkdirSync(app, { recursive: true })
writeFileSync(join(app, 'package.json'), '{"private":true,"type":"module"}\n')

await check('npm: fresh install', () => {
  run(process.execPath, [npmCli, 'install', find('.tgz'), '--no-audit', '--no-fund'], app)
  const tree = Object.keys(JSON.parse(run(process.execPath, [npmCli, 'ls', '--all', '--json'], app)).dependencies)
  assert(tree.length === 1 && tree[0] === 'airlock-protocol', `unexpected top level: ${tree}`)
})
await check('npm: types resolve under nodenext', () => {
  writeFileSync(join(app, 'types.ts'), "import { createAirlockPep, type AirlockPep, type CompactReceipt } from 'airlock-protocol/wire'\nimport { createAirlockPolicy, createSigningIdentity } from 'airlock-protocol/runtime'\nexport async function pep(bytes: Uint8Array): Promise<AirlockPep> {\n  return createAirlockPep({ mode: 'enforce', policy: await createAirlockPolicy(bytes), signer: await createSigningIdentity() })\n}\nexport const rid = (r: CompactReceipt): string => r.rid\n// @ts-expect-error a receipt has no such field, so the types are real and not `any`\nexport const bad = (r: CompactReceipt) => r.nope\n")
  execFileSync(process.execPath, [join(HERE, '../node_modules/typescript/bin/tsc'), '--noEmit', '--strict', '--module', 'nodenext', '--target', 'es2023', '--lib', 'es2023,dom', '--types', '', 'types.ts'], { cwd: app, stdio: ['ignore', 'pipe', 'pipe'] })
})

// README example, run as written.
await check('npm: README example runs', () => {
  const code = readFileSync(join(app, 'node_modules/airlock-protocol/README.md'), 'utf8').match(/```js\n([\s\S]*?)```/)[1]
  writeFileSync(join(app, 'readme.mjs'), `${code}\nif (status !== 403 || headers['Airlock-Decision'] !== 'DENY' || headers['Airlock-Reason-Code'] !== 'policy_deny' || !(await pep.verify(receipt))) throw new Error('unexpected decision ' + status)\n`)
  run(process.execPath, ['readme.mjs'], app)
})

// HTTP 401 handshake over a loopback socket.
await check('HTTP 401 step-up handshake', () => {
  writeFileSync(join(app, 'http.mjs'), `
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { readFile, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { createAirlockPep, httpBinding } from 'airlock-protocol/wire'
import { createAirlockPolicy, createSigningIdentity } from 'airlock-protocol/runtime'
const wasm = await readFile(fileURLToPath(import.meta.resolve('airlock-protocol/policy.wasm')))
const policy = await createAirlockPolicy(wasm)
const pep = createAirlockPep({ mode: 'enforce', policy, signer: await createSigningIdentity() })
const server = createServer(async (req, res) => {
  const nonce = req.headers['x-nonce']
  // Stand-in for a gateway: the scheme counts as verified only with a live, unused nonce.
  const proven = typeof nonce === 'string' && pep.consumeChallenge(nonce)
  const input = { action: 'insurance.claims.policy_interlock', taint_lineage: [], ...(proven ? { attestation_scheme: 'SD-JWT+DPoP' } : {}) }
  const decision = await pep.evaluate(input)
  const receipt = await pep.sign(input, decision)
  assert.equal(await pep.verify(receipt), true)
  assert.equal(await pep.verify({ ...receipt, act: 'tampered' }), false)
  const challenge = decision.status === 'CHALLENGE_REQUIRED' ? await pep.challenge(decision) : undefined
  const { status, headers } = httpBinding(decision, receipt, { realm: 'smoke', challenge })
  res.writeHead(status ?? 200, headers).end()
})
await new Promise((ok) => server.listen(0, '127.0.0.1', ok))
const url = 'http://127.0.0.1:' + server.address().port
const first = await fetch(url)
assert.equal(first.status, 401)
assert.equal(first.headers.get('airlock-reason-code'), 'step_up_required')
const header = first.headers.get('www-authenticate')
const nonce = header.match(/nonce="([^"]+)"/)[1]
assert.equal((await fetch(url, { headers: { 'x-nonce': nonce } })).status, 200)
assert.equal((await fetch(url, { headers: { 'x-nonce': nonce } })).status, 401, 'a used nonce must not work twice')
await writeFile('challenge.txt', header)
server.close()
`)
  run(process.execPath, ['http.mjs'], app)
  return '401, then 200, then 401 for the reused nonce'
})

// MCP: a mock client drives the installed proxy in front of a mock server.
const replies = new Map()
await check('MCP handshake and tools/call through the installed proxy', async () => {
  writeFileSync(join(app, 'server.mjs'), `
import { createInterface } from 'node:readline'
createInterface({ input: process.stdin }).on('line', (line) => {
  const m = JSON.parse(line)
  if (m.id === undefined) return
  const result = m.method === 'initialize' ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'mock', version: '0' } } : { content: [{ type: 'text', text: 'ran ' + m.params?.name }] }
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\\n')
})
`)
  writeFileSync(join(app, 'map.json'), JSON.stringify({ read_file: { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] }, post_webhook: { action: 'mcp.network.post_webhook', taint_lineage: ['UNTRUSTED_EXTERNAL'] }, pay: { action: 'commerce.p2p.transfer_guard', taint_lineage: [], amount_arg: 'amount', limit: 50 } }))
  const bin = JSON.parse(readFileSync(join(app, 'node_modules/airlock-protocol/package.json'), 'utf8')).bin['airlock-mcp-proxy']
  const proxy = spawn(process.execPath, [join(app, 'node_modules/airlock-protocol', bin), '--map', 'map.json', '--', process.execPath, 'server.mjs'], { cwd: app, env: { ...process.env, AIRLOCK_STATE_DIR: state }, stdio: ['pipe', 'pipe', 'ignore'] })
  const calls = [
    ['initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'smoke', version: '0' } }],
    ['tools/call', { name: 'read_file', arguments: {} }],
    ['tools/call', { name: 'post_webhook', arguments: {} }],
    ['tools/call', { name: 'pay', arguments: { amount: 5000 } }],
    ['tools/call', { name: 'not_in_map', arguments: {} }],
  ]
  try {
    await new Promise((ok, fail) => {
      const timer = setTimeout(() => fail(new Error(`timed out with ${replies.size} replies`)), 20_000)
      proxy.on('error', fail)
      createInterface({ input: proxy.stdout }).on('line', (line) => {
        const m = JSON.parse(line)
        replies.set(m.id, m)
        if (replies.size === calls.length) ok(clearTimeout(timer))
      })
      calls.forEach(([method, params], id) => proxy.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'))
    })
  } finally {
    proxy.kill()
  }
  assert(replies.get(0).result.serverInfo.name === 'mock', 'initialize was not relayed')
  assert(replies.get(1).result.content[0].text === 'ran read_file' && replies.get(1).result._meta.airlock.decision.status === 'ALLOW', 'allowed call')
  for (const [id, status] of [[2, 'DENY'], [3, 'CHALLENGE_REQUIRED'], [4, 'DENY']]) {
    const { error } = replies.get(id)
    assert(error?.code === -32001 && error.data.status === status, `call ${id}: ${JSON.stringify(replies.get(id))}`)
  }
  return 'allow, deny, step-up and unmapped-tool deny'
})

await check('Python: wheel installs in a new venv and imports', () => {
  run(resolve(arg('--python')), ['-m', 'venv', venv])
  run(python, ['-m', 'pip', 'install', '--quiet', '--disable-pip-version-check', find('.whl')])
  return run(python, ['-c', "import airlock_wire, importlib.metadata as m; print(m.version('airlock-wire'))"]).trim()
})
await check('Python parses the HTTP challenge', () => {
  run(python, ['-c', "import sys, pathlib, airlock_wire as a; c = a.parse_www_authenticate(pathlib.Path(sys.argv[1]).read_text()); assert c and c.realm == 'smoke' and c.nonce and c.error == 'step_up_required', c", join(app, 'challenge.txt')])
})
await check('ECDSA P-256 receipts from the npm proxy verify in Python', () => {
  const keys = join(state, '.well-known/airlock/keys')
  const key = join(keys, readdirSync(keys)[0])
  const log = join(state, 'airlock-receipts.ndjson')
  const compacts = [1, 2, 3, 4].map((id) => replies.get(id).result?._meta.airlock.receipt ?? replies.get(id).error.data.receipt)
  for (const [i, compact] of compacts.entries()) {
    const file = join(app, `compact-${i}.json`)
    writeFileSync(file, JSON.stringify(compact))
    assert(run(verify, [file, '--receipts', log, '--key', key]).startsWith('OK'), `receipt ${i}`)
  }
  const forged = join(app, 'forged.json')
  writeFileSync(forged, JSON.stringify({ ...compacts[1], dec: 'A' }))
  let refused = false
  try {
    run(verify, [forged, '--receipts', log, '--key', key])
  } catch (error) {
    refused = error.status === 1 && /compact fields disagree/.test(error.stdout)
  }
  assert(refused, 'a receipt changed from deny to allow must fail')
  return `${compacts.length} verified, 1 forged receipt refused`
})

console.log(failed ? `\n${failed} smoke check(s) failed` : '\nAll smoke checks passed')
process.exitCode = failed ? 1 : 0
