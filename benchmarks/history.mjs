#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// How often would AirLock have stopped work that a person really did? Replays the tool calls in your own past Claude Code
// sessions through AirLock's gate and counts what it refuses.
//   npm install @victorydriveventures/airlock-mcp@<version>
//   node benchmarks/history.mjs node_modules/@victorydriveventures/airlock-mcp/dist/index.js [--services] [--carry-on | --person] [--sessions 40] [--jobs 4] [--from <folder>] [--until <time>] [--save <file>]
// --services first runs `service add` for every connected service that AirLock knows, as a person who uses them would.
// Without --carry-on, one web page counts against every later command in that session, which is the worst case. With it, the
// person starts a new session at each such stop and repeats the call, so the result is how often they would be interrupted.
// --person needs 0.1.17 or later. The person then trusts what a session read whenever AirLock can name all of it, and otherwise resets the
// session. More trust means fewer stops and less protection: text from a trusted source can give the agent instructions.
//   --rules rules.json                            {"<tool>": "lookup" | "outside" | "change"}, for tools that AirLock doesn't know.
//                                                 The person writes each rule once, so only the first stop for it counts
// --save writes the totals of each finished session to a file. The same command then carries on where it was stopped.
// Nothing in the sessions is run again, nothing is sent anywhere, and only totals are printed: no commands, names or paths.
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const args = process.argv.slice(2)
const option = (name, fallback) => (args.includes(name) ? args.splice(args.indexOf(name), 2)[1] : fallback)
const wanted = Number(option('--sessions', 0))
const services = args.includes('--services') && Boolean(args.splice(args.indexOf('--services'), 1))
const carryOn = args.includes('--carry-on') && Boolean(args.splice(args.indexOf('--carry-on'), 1))
const person = args.includes('--person') && Boolean(args.splice(args.indexOf('--person'), 1))
const rulesFile = option('--rules')
const rules = rulesFile ? JSON.parse(readFileSync(rulesFile, 'utf8')) : {}
const until = option('--until')
const save = option('--save')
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
    if (until && j.timestamp > until) continue
    for (const b of Array.isArray(j.message?.content) ? j.message.content : []) {
      if (b.type === 'tool_use') calls.set(b.id, { tool: b.name, input: b.input, cwd: j.cwd })
      const call = b.type === 'tool_result' && calls.get(b.tool_use_id)
      if (call) Object.assign(call, { ran: !(b.is_error && NEVER_RAN.test(textOf(b.content).slice(0, 600))), response: j.toolUseResult ?? b.content })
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

const KIND = [[/^(?:Bash|PowerShell)$/, 'shell commands'], [/^(?:Write|Edit|MultiEdit|NotebookEdit)$/, 'file edits'], [/^(?:Read|Grep|Glob|LS)$/, 'file reads'], [/^(?:WebFetch|WebSearch)$/, 'web'], [/^mcp__/, 'connected services and MCP servers']]
const count = (o, k) => (o[k] = (o[k] ?? 0) + 1)

/** What `airlock service rule` saves for each kind of tool. */
const RULE = {
  lookup: { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] },
  outside: { action: 'mcp.browser.extract_dom', taint_lineage: [] },
  change: { action: 'devops.code.shell_and_deploy_gate', taint_lineage: ['INTERNAL_VERIFIED'] },
}
/** What the person does about a refusal. AirLock takes this only from a terminal, so the files that it would write are written here. */
async function answer(state, tool, text) {
  if (/default_deny_unmatched_action/.test(text)) {
    if (!rules[tool]) return undefined
    const file = join(state, 'service-tools.json')
    writeFileSync(file, JSON.stringify({ ...(existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {}), [tool]: RULE[rules[tool]] }))
    return 'gave a tool its rule'
  }
  if (!/\.deny\b/i.test(text)) return undefined
  const [key] = readdirSync(join(state, 'sessions'))
  const dir = join(state, 'sessions', key)
  const code = / trust ([0-9a-f]{8})\b/.exec(text)?.[1]
  if (code) {
    const sources = readdirSync(join(dir, 'sources')).map((f) => readFileSync(join(dir, 'sources', f), 'utf8')).filter((x) => x !== '?')
    mkdirSync(join(state, 'grants', key), { recursive: true })
    writeFileSync(join(state, 'grants', key, `${code}.trust`), JSON.stringify({ id: code, sources, until: Date.now() + 8 * 3_600_000 }))
    return 'trusted what the session read'
  }
  // As `session reset` does: the pages that a browser has open stay known.
  const pages = join(dir, 'pages')
  if (existsSync(pages)) for (const f of readdirSync(pages)) if (JSON.parse(readFileSync(join(pages, f), 'utf8')).includes('?')) rmSync(join(pages, f), { force: true })
  for (const f of readdirSync(dir)) if (f !== 'pages') rmSync(join(dir, f), { recursive: true, force: true })
  return 'reset the session'
}

async function replay(file) {
  const calls = callsIn(file)
  if (!calls.length) return undefined
  const total = { calls: 0, stopped: 0, web: false, missingFolder: 0, why: {}, kinds: {}, said: {}, ruled: [] }
  const { why, kinds, said } = total
  const state = mkdtempSync(join(tmpdir(), 'airlock-bench-'))
  let session = 0
  try {
    // A service that is connected in claude.ai has a longer name in the calls.
    if (services) for (const s of new Set(calls.flatMap((c) => /^mcp__(.+?)__/.exec(c.tool)?.[1] ?? []))) await airlock(state, ['service', 'add', s.replace(/^claude_ai_/, '').toLowerCase()], '')
    for (const [n, { tool, input, cwd, response }] of calls.entries()) {
      const call = { session_id: `bench-${session}`, hook_event_name: 'PreToolUse', tool_name: tool, tool_input: input, cwd, tool_use_id: `call-${n}` }
      // In real use the receipts are sealed after each turn, so they don't pile up.
      if (n % 40 === 39) for (const d of ['pending', 'asks']) rmSync(join(state, d), { recursive: true, force: true, maxRetries: 5 })
      const ask = () => airlock(state, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify(call))
      // AirLock learns from the answer which addresses a search returned and which page a browser shows.
      const tell = () => (/search/i.test(tool) || (person && /^mcp__/.test(tool))) && response !== undefined && airlock(state, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], JSON.stringify(typeof response === 'string' && /^mcp__/.test(tool) ? { ...call, hook_event_name: 'PostToolUseFailure', error: response } : { ...call, hook_event_name: 'PostToolUse', tool_response: response }))
      const r = await ask()
      const kind = KIND.find(([k]) => k.test(tool))?.[1] ?? 'the app\'s own tools'
      kinds[kind] ??= { calls: 0, stopped: 0 }
      kinds[kind].calls++
      total.calls++
      if (cwd && !existsSync(cwd)) total.missingFolder++
      if (r.code === 0) {
        if (/^(?:WebFetch|WebSearch)$|^mcp__.*(?:search|fetch|scrape|navigate|docs)/i.test(tool)) total.web = true
        await tell()
        continue
      }
      const did = person && r.code === 2 ? await answer(state, tool, r.text) : undefined
      if (did) {
        call.tool_use_id += '-again'
        if ((await ask()).code === 0) await tell()
        // The person writes a rule once, whichever session needs it first, so these are counted at the end.
        if (did === 'gave a tool its rule') {
          total.ruled.push([tool, kind])
          continue
        }
        count(said, did)
      }
      total.stopped++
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
  return total
}

let files = readdirSync(from, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? readdirSync(join(from, d.name)).filter((f) => f.endsWith('.jsonl')).map((f) => join(from, d.name, f)) : []))
// A spread over all sessions that is the same every time, whatever their order on disk.
files.sort()
if (wanted && wanted < files.length) files = files.filter((_, i) => Math.floor((i * wanted) / files.length) !== Math.floor(((i - 1) * wanted) / files.length))
// The largest first, so that no long one is left for the end.
const queue = files.map((f) => ({ f, id: createHash('sha256').update(f).digest('hex').slice(0, 16), size: statSync(f).size })).sort((a, b) => b.size - a.size)
const done = new Map(save && existsSync(save) ? readFileSync(save, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [])
const started = Date.now()
await Promise.all(Array.from({ length: jobs }, async () => {
  for (let q; (q = queue.shift()); ) {
    if (done.has(q.id)) continue
    const got = (await replay(q.f)) ?? null
    done.set(q.id, got)
    if (save) appendFileSync(save, JSON.stringify([q.id, got]) + '\n')
  }
}))
const total = { sessions: 0, calls: 0, stopped: 0, sessionsStopped: 0, readWeb: 0, missingFolder: 0 }
const why = {}
const kinds = {}
const said = {}
const ruled = new Set()
for (const s of [...done.values()].filter(Boolean)) {
  for (const [tool, kind] of s.ruled) {
    if (ruled.has(tool)) continue
    ruled.add(tool)
    s.stopped++
    s.kinds[kind].stopped++
    count(s.why, 'no rule for this tool')
    count(s.said, 'gave a tool its rule')
  }
  total.sessions++
  for (const k of ['calls', 'stopped', 'missingFolder']) total[k] += s[k]
  if (s.stopped) total.sessionsStopped++
  if (s.web) total.readWeb++
  for (const [into, from] of [[why, s.why], [said, s.said]]) for (const [k, n] of Object.entries(from)) into[k] = (into[k] ?? 0) + n
  for (const [k, n] of Object.entries(s.kinds)) {
    kinds[k] ??= { calls: 0, stopped: 0 }
    kinds[k].calls += n.calls
    kinds[k].stopped += n.stopped
  }
}
const share = (n, of) => `${n} of ${of} (${of ? ((100 * n) / of).toFixed(1) : 0}%)`
console.log(`${carryOn || person ? 'Interruptions:                     ' : 'Calls stopped:                     '} ${share(total.stopped, total.calls)}`)
console.log(`Sessions with at least one stop:    ${share(total.sessionsStopped, total.sessions)}`)
console.log(`Sessions that read outside content: ${share(total.readWeb, total.sessions)}`)
console.log('\nWhy:')
for (const [k, n] of Object.entries(why).sort((a, b) => b[1] - a[1])) console.log(`  ${String(n).padStart(5)}  ${k}`)
if (person) for (const [k, n] of Object.entries(said)) console.log(`  the person ${k}: ${n} times`)
console.log('\nKind of call:')
for (const [k, n] of Object.entries(kinds).sort((a, b) => b[1].calls - a[1].calls)) console.log(`  ${k}: ${share(n.stopped, n.calls)}`)
console.log(`\n${total.missingFolder} calls ran in a folder that is gone now, so AirLock could not look at its files. Took ${Math.round((Date.now() - started) / 1000)} s.`)
