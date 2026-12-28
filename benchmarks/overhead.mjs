#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// What AirLock costs in time, CPU and memory, with a real MCP server behind it.
//   node benchmarks/overhead.mjs <airlock-mcp/dist/index.js> <the MCP server's .js file> [--calls 2000] [--rounds 5]
// We used @modelcontextprotocol/server-everything, the reference server of the MCP project. Each round starts every setup once, in
// another order, and sends the same calls one after the other, so there is no gain from calls that overlap.
// The approval that a person gives in a terminal is written straight into a temporary folder. Nothing of yours is read or changed.
import { spawn } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { cpus, release, tmpdir, totalmem, type } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const args = process.argv.slice(2)
const option = (name, otherwise) => (args.includes(name) ? Number(args.splice(args.indexOf(name), 2)[1]) : otherwise)
const CALLS = option('--calls', 2000), ROUNDS = option('--rounds', 5), HOOKS = option('--hooks', 60), PILE = option('--pile', 500)
const [entry, server] = args.map((a) => resolve(a))
if (!server || !existsSync(entry) || !existsSync(server) || ![CALLS, ROUNDS, HOOKS, PILE].every((n) => Number.isInteger(n) && n > 0)) throw new Error('usage: node benchmarks/overhead.mjs <airlock-mcp/dist/index.js> <mcp-server.js> [--calls <n>] [--rounds <n>] [--hooks <n>] [--pile <n>]')

const repo = join(dirname(fileURLToPath(import.meta.url)), '..')
const temp = mkdtempSync(join(tmpdir(), 'airlock-overhead-'))
const state = join(temp, 'state')
// Each process writes down its own CPU time and largest memory when it ends. It works the same on every system.
const meter = join(temp, 'meter.mjs')
writeFileSync(meter, `import { writeFileSync } from 'node:fs'
if (process.env.METER) process.on('exit', () => {
  const c = process.cpuUsage()
  writeFileSync(process.env.METER + '/' + process.pid + '.json', JSON.stringify({ server: process.argv[1] === ${JSON.stringify(server)}, cpu: (c.user + c.system) / 1000, memory: process.resourceUsage().maxRSS / 1024 }))
})`)
const env = { ...process.env, AIRLOCK_STATE_DIR: state, AIRLOCK_FAIL_CLOSED: 'true', AIRLOCK_TOOL_MAP: '', AIRLOCK_POLICY_WASM: '', NODE_OPTIONS: `--import=${pathToFileURL(meter)}` }

const at = (sorted, p) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))]
const sort = (list) => [...list].sort((a, b) => a - b)
const median = (list) => at(sort(list), 0.5)
const f = (n, digits = 2) => n.toFixed(digits)

/** Of 20 calls: 18 small ones of three kinds, and 2 with 16 KB each way. */
const MIX = Array.from({ length: 20 }, (_, i) =>
  i % 7 === 6 ? ['echo', { message: 'x'.repeat(16_384) }] : i % 3 === 0 ? ['get-sum', { a: i, b: 2 }] : i % 3 === 1 ? ['get-structured-content', { location: 'Chicago' }] : ['echo', { message: `message ${i}` }])

/** One session: start, list the tools, make the calls, end. */
function session(command, calls) {
  const meters = mkdtempSync(join(temp, 'm-'))
  return new Promise((done, fail) => {
    const began = performance.now(), times = []
    const p = spawn(process.execPath, command, { env: { ...env, METER: meters }, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true })
    let ready = 0, sent = 0, id = 0, parts = []
    const say = (m) => p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`)
    const next = () => {
      if (times.length === calls) return p.stdin.end()
      const [name, a] = MIX[times.length % MIX.length]
      sent = performance.now()
      say({ id: ++id, method: 'tools/call', params: { name, arguments: a } })
    }
    p.on('error', fail)
    p.stdout.on('data', (chunk) => {
      let rest = chunk
      for (let i = rest.indexOf(10); i !== -1; i = rest.indexOf(10)) {
        const now = performance.now()
        const m = JSON.parse(Buffer.concat([...parts, rest.subarray(0, i)]).toString('utf8'))
        parts = []
        rest = rest.subarray(i + 1)
        if (m.id === 'start') { say({ method: 'notifications/initialized' }); say({ id: 'list', method: 'tools/list' }) }
        else if (m.id === 'list') { ready = now - began; if (calls && !m.result.tools.length) return fail(new Error('no tools were offered')); next() }
        else if (m.id === id) {
          if (m.error || m.result.isError) return fail(new Error(`a call was refused: ${JSON.stringify(m).slice(0, 300)}`))
          times.push(now - sent)
          next()
        }
      }
      parts.push(rest)
    })
    p.on('close', () => {
      if (times.length < calls) return fail(new Error(`ended after ${times.length} calls`))
      const all = readdirSync(meters).map((n) => JSON.parse(readFileSync(join(meters, n), 'utf8')))
      const mine = all.filter((x) => !x.server)
      if (all.length - mine.length !== 1) return fail(new Error('the server did not report its own use'))
      done({ ready, times, cpu: mine.reduce((s, x) => s + x.cpu, 0), memory: mine.reduce((s, x) => s + x.memory, 0) })
    })
    say({ id: 'start', method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'overhead', version: '1' } } })
  })
}

/** Starts a program once and waits. This is how an agent runs a hook. */
function once(command, input) {
  const meters = mkdtempSync(join(temp, 'm-'))
  return new Promise((done, fail) => {
    const began = performance.now()
    const p = spawn(process.execPath, command, { env: { ...env, METER: meters }, stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true })
    p.on('error', fail)
    p.stdin.on('error', () => undefined)
    p.on('close', (code) => {
      const time = performance.now() - began
      const [m] = readdirSync(meters).map((n) => JSON.parse(readFileSync(join(meters, n), 'utf8')))
      done({ time, code, ...m })
    })
    p.stdin.end(input)
  })
}

const table = (head, rows) => [head, head.map(() => '---'), ...rows].map((r) => `| ${r.join(' | ')} |`).join('\n')

// The policy proxy is one file that a person copies beside the policy. It needs opa-wasm, which this repository installs.
const own = mkdtempSync(join(repo, 'node_modules', '.overhead-'))
try {
  const relay = [entry, 'pin', 'run', 'bench', '--', process.execPath, server]
  await session(relay, 0)
  copyFileSync(join(state, 'pins', 'bench.seen.json'), join(state, 'pins', 'bench.approved.json'))
  copyFileSync(join(repo, 'scripts/airlock-mcp-proxy.mjs'), join(own, 'proxy.mjs'))
  copyFileSync(join(repo, 'public/policy.wasm'), join(own, 'policy.wasm'))
  writeFileSync(join(own, 'map.json'), JSON.stringify(Object.fromEntries(MIX.map(([name]) => [name, { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] }]))))
  const setups = [
    ['No AirLock', [server]],
    ['`pin run`: compares definitions', relay],
    ['Policy proxy: decides and signs each call', [join(own, 'proxy.mjs'), '--map', join(own, 'map.json'), '--', process.execPath, server]],
  ]

  const got = setups.map(() => [])
  await session([server], CALLS) // Warms the disk cache. Not counted.
  for (let r = 0; r < ROUNDS; r++) {
    for (let k = 0; k < setups.length; k++) {
      const i = (k + r) % setups.length
      const idle = await session(setups[i][1], 0)
      const full = await session(setups[i][1], CALLS)
      const times = sort(full.times)
      got[i].push({ ready: full.ready, p50: at(times, 0.5), p95: at(times, 0.95), p99: at(times, 0.99), cpu: (full.cpu - idle.cpu) / CALLS, memory: full.memory })
    }
  }
  const mid = got.map((rounds) => Object.fromEntries(Object.keys(rounds[0]).map((key) => [key, median(rounds.map((r) => r[key]))])))
  const span = (i, key) => { const v = sort(got[i].map((r) => r[key])); return `${f(v[0])} to ${f(v.at(-1))}` }

  const version = JSON.parse(readFileSync(join(dirname(server), '..', 'package.json'), 'utf8'))
  console.log(`${type()} ${release()}, ${cpus()[0].model.trim()}, ${cpus().length} threads, ${Math.round(totalmem() / 2 ** 30)} GB, Node ${process.version}`)
  console.log(`${version.name} ${version.version}. ${ROUNDS} rounds of ${CALLS} calls, one at a time. Each number is the median of the rounds.\n`)
  console.log(table(['Between agent and server', 'Median call', 'Range of the medians', '95th percentile', '99th percentile', 'Added to the median', 'AirLock\'s CPU per call', 'AirLock\'s memory, at most', 'Ready after'],
    mid.map((m, i) => [setups[i][0], `${f(m.p50)} ms`, `${span(i, 'p50')} ms`, `${f(m.p95)} ms`, `${f(m.p99)} ms`, i ? `${f(m.p50 - mid[0].p50)} ms` : '-', i ? `${f(m.cpu)} ms` : '-', i ? `${f(m.memory, 0)} MB` : '-', `${f(m.ready, 0)} ms`])))

  // The hooks: a new process before and after every call of the agent.
  const cwd = join(temp, 'project')
  mkdirSync(cwd)
  const hook = (n, when, more) => once([entry, 'gate', '--hook', when, '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 'bench', cwd, hook_event_name: when === 'pre-tool-use' ? 'PreToolUse' : 'PostToolUse', tool_name: 'Read', tool_use_id: `t${n}`, tool_input: { file_path: join(cwd, 'a.txt') }, ...more }))
  let n = 0
  const pair = async () => {
    const id = n++
    const before = await hook(id, 'pre-tool-use'), after = await hook(id, 'post-tool-use', { tool_response: { type: 'text' } })
    if (before.code !== 0) throw new Error(`the hook refused an ordinary read (${before.code})`)
    return [before, after]
  }
  writeFileSync(join(cwd, 'a.txt'), 'a')
  const empty = join(temp, 'empty.mjs')
  writeFileSync(empty, '')
  const measure = async () => { const all = []; for (let i = 0; i < HOOKS; i++) all.push([await once([empty], ''), ...(await pair())]); return all }
  await pair()
  const early = await measure()
  for (let i = 0; i < PILE; i += 4) await Promise.all([pair(), pair(), pair(), pair()])
  const late = await measure()
  const row = (name, list) => { const t = sort(list.map((x) => x.time)); return [name, `${f(at(t, 0.5), 0)} ms`, `${f(at(t, 0.95), 0)} ms`, `${f(median(list.map((x) => x.cpu)), 0)} ms`, `${f(median(list.map((x) => x.memory)), 0)} MB`] }
  console.log(`\n${HOOKS} runs each. "Later" means after about ${n - HOOKS} calls in the same session.\n`)
  console.log(table(['One run of', 'Median', '95th percentile', 'CPU', 'Memory while it runs'], [
    row('Node.js with an empty program, to compare', [...early, ...late].map((x) => x[0])),
    row('Hook before a call', early.map((x) => x[1])),
    row('Hook after a call', early.map((x) => x[2])),
    row('Hook before a call, later', late.map((x) => x[1])),
    row('Hook after a call, later', late.map((x) => x[2])),
  ]))
} finally {
  for (const folder of [own, temp]) rmSync(folder, { recursive: true, force: true, maxRetries: 5 })
}
