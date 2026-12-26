#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// How often would AirLock have stopped work that a person really did? Replays the tool calls in your own past Claude Code
// sessions through AirLock's gate and counts what it refuses.
//   npm install @victorydriveventures/airlock-mcp@<version>
//   node benchmarks/history.mjs node_modules/@victorydriveventures/airlock-mcp/dist/index.js [--services] [--carry-on] [--sessions 40] [--jobs 4] [--from <folder>]
// --services first runs `service add` for every connected service that AirLock knows, as a person who uses them would.
// Without --carry-on, one web page counts against every later command in that session, which is the worst case. With it, the
// person starts a new session at each such stop and repeats the call, so the result is how often they would be interrupted.
// Nothing in the sessions is run again, nothing is sent anywhere, and only totals are printed: no commands, names or paths.
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const args = process.argv.slice(2)
const option = (name, fallback) => (args.includes(name) ? args.splice(args.indexOf(name), 2)[1] : fallback)
const wanted = Number(option('--sessions', 0))
const services = args.includes('--services') && Boolean(args.splice(args.indexOf('--services'), 1))
const carryOn = args.includes('--carry-on') && Boolean(args.splice(args.indexOf('--carry-on'), 1))
const jobs = Number(option('--jobs', 4))
const from = resolve(option('--from', join(homedir(), '.claude/projects')))
const entry = resolve(args[0] ?? '')
if (!args[0] || !existsSync(entry)) throw new Error('usage: node benchmarks/history.mjs <path to airlock-mcp/dist/index.js> [--sessions n] [--jobs n] [--from folder]')

// A call that never ran says nothing about work that was stopped.
const NEVER_RAN = /hook error|doesn't want to (?:proceed|take this action)|user rejected|permission (?:to use|denied by)|has been denied|InputValidationError|No such tool|Tool permission/i
const textOf = (c) => (typeof c === 'string' ? c : Array.isArray(c) ? c.map((x) => x?.text ?? '').join(' ') : '')

/** The calls of one session that ran, in order, each with what the app got back. */
function callsIn(file) {
  const calls = new Map()
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (!line.includes('"tool_use')) continue
    let j
    try {
      j = JSON.parse(line)
    } catch {
      continue
    }
    for (const b of Array.isArray(j.message?.content) ? j.message.content : []) {
      if (b.type === 'tool_use') calls.set(b.id, { tool: b.name, input: b.input, cwd: j.cwd })
      const call = b.type === 'tool_result' && calls.get(b.tool_use_id)
      if (call) Object.assign(call, { ran: !(b.is_error && NEVER_RAN.test(textOf(b.content).slice(0, 600))), response: j.toolUseResult })
    }
  }
  return [...calls.values()].filter((c) => c.ran)
}

const airlock = (state, argv, input) =>
  new Promise((done, fail) => {
    const p = spawn(process.execPath, [entry, ...argv], { env: { ...process.env, AIRLOCK_STATE_DIR: state, AIRLOCK_TOOL_MAP: '' } })
    let text = ''
    p.stderr.on('data', (d) => (text += d))
    p.stdout.on('data', (d) => (text += d))
    p.stdin.on('error', () => undefined)
    p.on('error', fail)
    p.on('close', (code) => done({ code, text }))
    p.stdin.end(input)
  })

const total = { sessions: 0, calls: 0, stopped: 0, sessionsStopped: 0, readWeb: 0, missingFolder: 0 }
const why = {}
const kinds = {}
const KIND = [[/^(?:Bash|PowerShell)$/, 'shell commands'], [/^(?:Write|Edit|MultiEdit|NotebookEdit)$/, 'file edits'], [/^(?:Read|Grep|Glob|LS)$/, 'file reads'], [/^(?:WebFetch|WebSearch)$/, 'web'], [/^mcp__/, 'connected services and MCP servers']]
const count = (o, k) => (o[k] = (o[k] ?? 0) + 1)

async function replay(file) {
  const calls = callsIn(file)
  if (!calls.length) return
  const state = mkdtempSync(join(tmpdir(), 'airlock-bench-'))
  let stopped = 0
  let web = false
  let session = 0
  try {
    if (services) for (const s of new Set(calls.flatMap((c) => /^mcp__(.+?)__/.exec(c.tool)?.[1] ?? []))) await airlock(state, ['service', 'add', s], '')
    for (const { tool, input, cwd, response } of calls) {
      const call = { session_id: `bench-${session}`, hook_event_name: 'PreToolUse', tool_name: tool, tool_input: input, cwd }
      const ask = () => airlock(state, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify(call))
      const r = await ask()
      const kind = KIND.find(([k]) => k.test(tool))?.[1] ?? 'the app\'s own tools'
      kinds[kind] ??= { calls: 0, stopped: 0 }
      kinds[kind].calls++
      total.calls++
      if (cwd && !existsSync(cwd)) total.missingFolder++
      if (r.code === 0) {
        if (/^(?:WebFetch|WebSearch)$|^mcp__.*(?:search|fetch|scrape|navigate|docs)/i.test(tool)) web = true
        // AirLock remembers which addresses a search returned, because those may be opened later.
        if (/search/i.test(tool) && response !== undefined) await airlock(state, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], JSON.stringify({ ...call, hook_event_name: 'PostToolUse', tool_response: response }))
        continue
      }
      stopped++
      // Outside content was the reason when the same call would run in a new session.
      if (carryOn && r.code === 2 && /\.deny\b/i.test(r.text)) {
        call.session_id = `bench-${++session}`
        await ask()
      }
      kinds[kind].stopped++
      count(why, r.code !== 2 ? `error (exit ${r.code})` : /default_deny_unmatched_action/.test(r.text) ? 'no rule for this tool' : /challenge_required/.test(r.text) ? 'can destroy work: a person has to approve it' : /airlock\.control/.test(r.text) ? 'would change AirLock itself' : /post_webhook/.test(r.text) ? 'web address or search after outside content' : /\.deny\b/i.test(r.text) ? 'command or edit after outside content' : 'other')
    }
  } finally {
    rmSync(state, { recursive: true, force: true, maxRetries: 5 })
  }
  total.sessions++
  total.stopped += stopped
  if (stopped) total.sessionsStopped++
  if (web) total.readWeb++
}

let files = readdirSync(from, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? readdirSync(join(from, d.name)).filter((f) => f.endsWith('.jsonl')).map((f) => join(from, d.name, f)) : []))
// A spread over all sessions that is the same every time, whatever their order on disk.
files.sort()
if (wanted && wanted < files.length) files = files.filter((_, i) => Math.floor((i * wanted) / files.length) !== Math.floor(((i - 1) * wanted) / files.length))
const queue = [...files]
const started = Date.now()
await Promise.all(Array.from({ length: jobs }, async () => {
  for (let f; (f = queue.shift()); ) await replay(f)
}))
const share = (n, of) => `${n} of ${of} (${of ? ((100 * n) / of).toFixed(1) : 0}%)`
console.log(`${carryOn ? 'Interruptions:                     ' : 'Calls stopped:                     '} ${share(total.stopped, total.calls)}`)
console.log(`Sessions with at least one stop:    ${share(total.sessionsStopped, total.sessions)}`)
console.log(`Sessions that read outside content: ${share(total.readWeb, total.sessions)}`)
console.log('\nWhy:')
for (const [k, n] of Object.entries(why).sort((a, b) => b[1] - a[1])) console.log(`  ${String(n).padStart(5)}  ${k}`)
console.log('\nKind of call:')
for (const [k, n] of Object.entries(kinds).sort((a, b) => b[1].calls - a[1].calls)) console.log(`  ${k}: ${share(n.stopped, n.calls)}`)
console.log(`\n${total.missingFolder} calls ran in a folder that is gone now, so AirLock could not look at its files. Took ${Math.round((Date.now() - started) / 1000)} s.`)
