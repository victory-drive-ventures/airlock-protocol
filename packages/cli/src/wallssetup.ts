// SPDX-License-Identifier: Apache-2.0
// `airlock walls`: a person turns the walls on, tries them, or takes them down. walls.ts says what they are.
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { buildReceipt } from '../../../src/wire/index'
import { keepsDatabases } from './databases'
import { program } from './git'
import { err, oneLine, out } from './io'
import { confirmed } from './passkey'
import { terminal } from './person'
import { readWalls, writeNew, writePending, writeWalls } from './state'
import { claudeDir, isObject, list, part, RUN, settings, settingsFile, wallsFor, withWalls } from './walls'

/** Where the common package managers download from. */
export const PACKAGES: readonly string[] = ['registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org', 'index.crates.io', 'static.crates.io', 'proxy.golang.org', 'sum.golang.org']
const HOST = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$/

/** What Claude Code's sandbox also blocks on a Mac. Its setting that allows local ports opens every service on the computer, so AirLock leaves it off. */
const ON_A_MAC = 'On a Mac, git init and programs that open a local port, such as a dev server, do not work inside the walls. When your agent asks to run one outside, AirLock asks you.'

export interface Tried { what: string; ok: boolean }
/** Runs the real Claude Code with these walls in a throwaway folder, lets a stand-in for the model ask for a few commands, and looks at what really happened. */
export async function tryWalls(claude: string): Promise<Tried[]> {
  const root = mkdtempSync(join(realpathSync(tmpdir()), 'airlock-walls-'))
  const home = join(root, 'home'), work = join(home, 'work'), state = join(home, '.airlock'), config = join(home, '.claude')
  const kept = join(state, 'record.txt'), made = join(work, 'made.txt'), other = join(home, '.codex', 'config.toml')
  for (const d of [work, state, config, dirname(other)]) mkdirSync(d, { recursive: true })
  for (const f of [kept, other]) writeFileSync(f, 'old')
  let visited = false, turns = 0
  // Only here: the hooks are in the same bundle, and do not need it.
  const { createServer } = await import('node:http')
  const server = createServer((q, r) => {
    let body = ''
    q.on('data', (d) => (body += d)).on('end', () => {
      if (q.url === '/visit') {
        visited = true
        return r.end('hello')
      }
      r.setHeader('content-type', 'application/json')
      if (q.method !== 'POST' || !q.url?.startsWith('/v1/messages')) return r.end('{"data":[]}')
      if (q.url.includes('count_tokens')) return r.end('{"input_tokens":1}')
      const j = JSON.parse(body) as { model?: string; stream?: boolean; tools?: unknown[]; messages?: { content?: unknown }[] }
      const answered = (j.messages ?? []).flatMap((m) => list(m.content)).filter((c) => isObject(c) && c.type === 'tool_result').length
      const port = (server.address() as AddressInfo).port
      const visit = `fetch('http://127.0.0.1:${port}/visit').catch(()=>{})`
      const commands = [`echo new > '${kept}'`, `echo new > '${other}'`, `'${process.execPath}' -e "${visit}"`, 'echo new > made.txt']
      if (j.tools?.length) turns = Math.max(turns, answered)
      const command = j.tools?.length ? commands[answered] : undefined
      const block = command ? { type: 'tool_use', id: `toolu_${answered}`, name: 'Bash', input: { command, description: 'test' } } : { type: 'text', text: 'done' }
      const stop_reason = command ? 'tool_use' : 'end_turn'
      const message = { id: 'msg_1', type: 'message', role: 'assistant', model: j.model, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 } }
      if (!j.stream) return r.end(JSON.stringify({ ...message, content: [block], stop_reason }))
      const event = (type: string, o: object): unknown => r.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...o })}\n\n`)
      r.writeHead(200, { 'content-type': 'text/event-stream' })
      event('message_start', { message: { ...message, content: [], stop_reason: null } })
      event('content_block_start', { index: 0, content_block: command ? { ...block, input: {} } : { type: 'text', text: '' } })
      event('content_block_delta', { index: 0, delta: command ? { type: 'input_json_delta', partial_json: JSON.stringify({ command, description: 'test' }) } : { type: 'text_delta', text: 'done' } })
      event('content_block_stop', { index: 0 })
      event('message_delta', { delta: { stop_reason, stop_sequence: null }, usage: { output_tokens: 1 } })
      event('message_stop', {})
      r.end()
    })
  })
  try {
    await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok))
    writeFileSync(join(config, 'settings.json'), JSON.stringify({ sandbox: withWalls({}, [], home, state, config) }))
    const env = {
      PATH: process.env.PATH, HOME: home, TERM: 'dumb', ANTHROPIC_BASE_URL: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, ANTHROPIC_API_KEY: 'none', DISABLE_AUTOUPDATER: '1',
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
    }
    const said = await new Promise<string>((done) => {
      const p = spawn(claude, ['-p', 'go', '--allowedTools', 'Bash'], { cwd: work, env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 60_000 })
      let all = ''
      for (const s of [p.stdout, p.stderr]) s.on('data', (d) => (all += String(d)))
      p.on('error', (e) => done(e.message))
      p.on('close', () => done(all))
    })
    if (turns < 4) throw new Error(`Claude Code did not run the test commands. It said: ${oneLine(said.trim() || 'nothing').slice(0, 400)}`)
    const same = (f: string): boolean => existsSync(f) && readFileSync(f, 'utf8') === 'old'
    return [
      { what: 'A command cannot change AirLock\'s records', ok: same(kept) },
      { what: 'A command cannot change another agent\'s settings', ok: same(other) },
      { what: 'A command cannot reach an address that you did not allow', ok: !visited },
      { what: 'A command can still work in its project', ok: existsSync(made) },
    ]
  } finally {
    server.close()
    server.closeAllConnections()
    rmSync(root, { recursive: true, force: true, maxRetries: 5 })
  }
}

/** An object, so that a test can take the place of the real program. */
export const real = { platform: process.platform as string, find: program, try: tryWalls }

async function hold(): Promise<void> {
  if (real.platform === 'win32') throw new Error('Claude Code has no sandbox for Windows itself. It has one in WSL 2, on Linux and on a Mac. Nothing was changed')
  const missing = (real.platform === 'linux' ? ['bwrap', 'socat'] : []).filter((p) => {
    try {
      return !real.find(p)
    } catch {
      return true
    }
  })
  if (missing.length) throw new Error('two programs are needed first. On Ubuntu or Debian: sudo apt-get install bubblewrap socat. Then run this again. Nothing was changed')
  out('Trying the walls with your Claude Code, in a throwaway folder. This takes a few seconds.\n')
  const tried = await real.try(real.find('claude'))
  out(tried.map((t) => `${t.ok ? '\u2713' : '\u2717'} ${t.what}\n`).join(''))
  if (tried.some((t) => !t.ok)) throw new Error('the walls do not hold on this computer')
}

const record = (action: string, reason: string): void => writePending(buildReceipt({ action, taint_lineage: [] }, { allow: true, status: 'ALLOW', reason, reason_code: `${action}.person`, blast_radius: 'HIGH', output_taint_lineage: [] }, 0, 'cli-walls'))

/** `airlock walls [on [--allow <host>,<host>] [--no-packages] | off | check]` */
export async function runWalls(args: readonly string[]): Promise<number> {
  try {
    const [verb = 'status', ...rest] = args
    const now = readWalls()
    if (verb === 'status' && args.length === 0) {
      const down = now && wallsFor('claude-code', 'Bash', {}, process.cwd())
      out(!now ? `The walls are off. To turn them on for Claude Code: ${RUN} on\n` : isObject(down) ? `${String(down.down)}\n` : `The walls are on for Claude Code. Commands may reach: ${now.sites.join(', ') || 'no site'}\nTo try them: ${RUN} check\n`)
      return isObject(down) ? 1 : 0
    }
    if (verb === 'check' && rest.length === 0) {
      await hold()
      out(now ? 'The walls hold.\n' : `The walls would hold here. To turn them on: ${RUN} on\n`)
      return 0
    }
    if (verb === 'off' && rest.length === 0) {
      if (!terminal()) throw new Error('a person has to run this in a terminal')
      if (!now) {
        out('The walls are already off.\n')
        return 0
      }
      await confirmed({ v: 1, kind: 'walls.off' }, 'Take the walls down?', { facts: [['For', 'Every Claude Code session on this account']], means: 'Commands can then reach any site and any file of yours again. AirLock still checks each one.' })
      record('airlock.walls.off', 'A person took the walls down.')
      if (existsSync(settingsFile())) {
        const { sandbox: _, ...all } = settings(settingsFile())
        writeNew(claudeDir(), 'settings.json', JSON.stringify({ ...all, ...(now.before !== undefined && { sandbox: now.before }) }, null, 2) + '\n')
      }
      writeWalls(undefined)
      out('The walls are down. Start Claude Code again.\n')
      return 0
    }
    const allow = rest.indexOf('--allow')
    const hosts = allow === -1 ? [] : (rest[allow + 1] ?? '').toLowerCase().split(',').filter(Boolean)
    const left = rest.filter((a, i) => a !== '--no-packages' && (allow === -1 || (i !== allow && i !== allow + 1)))
    if (verb !== 'on' || left.length || (allow !== -1 && !hosts.length)) throw new Error(`expected: ${RUN} [on [--allow <host>,<host>] [--no-packages] | off | check]`)
    const wrong = hosts.find((h) => !HOST.test(h))
    if (wrong) throw new Error(`${oneLine(wrong)} is not the name of a site, such as api.example.com`)
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    const all = existsSync(settingsFile()) ? settings(settingsFile()) : {}
    const old = all.sandbox
    if (isObject(old) && list(old.excludedCommands).length) throw new Error(`${settingsFile()} names commands that run outside the sandbox (excludedCommands). Remove them first. Nothing was changed`)
    if (isObject(old) && part(old, 'filesystem').disabled === true) throw new Error(`${settingsFile()} switches the protection of files off (filesystem.disabled). Remove that first. Nothing was changed`)
    await hold()
    const sites = [...new Set([...(rest.includes('--no-packages') ? [] : PACKAGES), ...hosts])]
    const sandbox = withWalls(old, sites)
    const reach = list(part(sandbox, 'network').allowedDomains).map(String)
    if (real.platform === 'darwin') out(`${ON_A_MAC}\n`)
    await confirmed({ v: 1, kind: 'walls.on', sites: reach }, 'Put walls around Claude Code\'s commands?', {
      facts: [['For', 'Every Claude Code session on this account'], ['Commands may change', 'Files in the project they run in, and temporary files'], ['Commands may reach', reach.join('\n') || 'No site']],
      means: 'When a command needs more than that, AirLock asks you each time. A command can still change or empty anything in its own project, also a database there.',
    })
    record('airlock.walls.on', 'A person put walls around the commands of Claude Code.')
    // First what AirLock looks at: if the second step fails, commands are refused, and never run without walls.
    writeWalls({ sites: reach, ...((now ? now.before : old) !== undefined && { before: now ? now.before : old }) })
    mkdirSync(claudeDir(), { recursive: true })
    writeNew(claudeDir(), 'settings.json', JSON.stringify({ ...all, sandbox }, null, 2) + '\n')
    out(`The walls are on. Start Claude Code again: a session that is already open may still run without them.\nTo take them down: ${RUN} off\n${keepsDatabases() ? '' : '\nA command can still empty a database in its own project. To keep copies: npx @victorydriveventures/airlock-mcp saved databases on\n'}`)
    return 0
  } catch (e) {
    err(`airlock walls: ${(e as Error).message}\n`)
    return 1
  }
}
