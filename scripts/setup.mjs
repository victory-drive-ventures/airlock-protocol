#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// The one command for someone who does not want to know the details:
//   npx -y @victorydriveventures/airlock-mcp@latest setup            finds the agents here, asks once, connects them
//   ... setup --check      says whether AirLock is on, agent by agent. Changes nothing.
//   ... setup --remove     disconnects them again. Receipts stay.
// The work itself is done by connect.mjs, once per agent, so that one failure does not stop the others.
import { spawn, spawnSync } from 'node:child_process'
import { accessSync, constants, existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { fileURLToPath } from 'node:url'

const COMMAND = 'npx -y @victorydriveventures/airlock-mcp@latest'
const ID = 'airlock@airlock-local'
const app = join(homedir(), '.airlock', 'app')
const connect = join(dirname(fileURLToPath(import.meta.url)), 'connect.mjs')

const read = (file) => {
  try {
    return readFileSync(file, 'utf8')
  } catch {
    return ''
  }
}
const parse = (text) => {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}
/** Runs an agent's own command. A shell, because several are .cmd files on Windows. Every word is fixed, below. */
const ask = (line) =>
  new Promise((done) => {
    const child = spawn(line, { shell: true, stdio: ['ignore', 'pipe', 'pipe'] })
    let said = ''
    for (const s of [child.stdout, child.stderr]) s.on('data', (d) => (said += d))
    const timer = setTimeout(() => {
      child.stdout.destroy()
      child.stderr.destroy()
      child.kill()
      done({ ok: false, said: 'it did not answer within 30 seconds' })
    }, 30_000)
    child.on('error', (e) => done({ ok: false, said: e.message }))
    child.on('close', (code) => {
      clearTimeout(timer)
      done({ ok: code === 0, said: said.trim() })
    })
  })

const ON = { on: true }
const off = (why) => ({ on: false, why })
const unknown = (why) => ({ on: undefined, why })
const old = (version) => {
  const now = read(join(app, 'VERSION')).trim()
  return version && now && version !== now ? { on: true, why: `but it uses AirLock ${version}, and ${now} is here. Run setup again to update it` } : ON
}

// `status` reads settings where it can: Codex's own list command can take minutes.
const AGENTS = [
  {
    id: 'claude-code', name: 'Claude Code', bin: 'claude', args: ['--everywhere'], next: 'Start Claude Code in any project.',
    status() {
      const settings = parse(read(join(process.env.CLAUDE_CONFIG_DIR?.trim() || join(homedir(), '.claude'), 'settings.json')) || '{}')
      if (!settings) return unknown('its settings.json could not be read')
      if (settings.enabledPlugins?.[ID] !== true) return off('not connected for every project. Projects you connected one by one are not listed here')
      return settings.disableAllHooks ? off('its settings switch off all hooks ("disableAllHooks")') : ON
    },
    remove: [`claude plugin uninstall ${ID} --scope user`],
  },
  {
    id: 'codex', name: 'Codex', bin: 'codex', next: 'One step is left, and nothing is blocked before it: start Codex, type /hooks, and approve the three AirLock hooks.',
    status() {
      const at = {}
      let section = ''
      for (const line of read(join(process.env.CODEX_HOME?.trim() || join(homedir(), '.codex'), 'config.toml')).split(/\r?\n/)) {
        if (/^\s*\[/.test(line)) at[(section = line.trim())] = {}
        const value = line.match(/^\s*(enabled|trusted_hash)\s*=\s*(.+?)\s*$/)
        if (value && section) at[section][value[1]] = value[2]
      }
      const plugin = at[`[plugins."${ID}"]`]
      if (!plugin || plugin.enabled === 'false') return off('not connected')
      const missing = Object.entries({ PreToolUse: 'pre_tool_use', PostToolUse: 'post_tool_use', Stop: 'stop' }).filter(([, key]) => {
        const [, state] = Object.entries(at).find(([s]) => s.startsWith(`[hooks.state."${ID}:`) && s.includes(`:${key}:`)) ?? []
        return !state?.trusted_hash || state.enabled === 'false'
      }).map(([hook]) => hook)
      if (missing.length) return off(`start Codex, type /hooks, and approve and enable: ${missing.join(', ')}`)
      return { on: true, why: 'if you approved its hooks since the last update. To be sure, type /hooks in Codex' }
    },
    remove: [`codex plugin remove ${ID}`],
    after: 'Codex still cannot type into running programs. To allow that again: codex features enable unified_exec_tty',
  },
  {
    id: 'copilot', name: 'Copilot CLI', bin: 'copilot', next: 'Start Copilot CLI in any project.',
    async status() {
      const { ok, said } = await ask('copilot plugin list')
      const line = said.split(/\r?\n/).find((l) => l.includes(ID))
      return !ok ? unknown(said.slice(0, 200)) : !line ? off('not connected') : /disabled/.test(line) ? off('the plugin is disabled in Copilot CLI') : old(line.match(/\(v([\d.]+)\)/)?.[1])
    },
    remove: [`copilot plugin uninstall ${ID}`],
  },
  {
    id: 'antigravity', name: 'Antigravity CLI', bin: 'agy', next: 'Start Antigravity CLI in any project.',
    async status() {
      const { ok, said } = await ask('agy plugin list --json')
      const list = parse(said)
      if (!ok || !Array.isArray(list)) return unknown(said.slice(0, 200))
      const plugin = list.find((p) => p?.name === 'airlock')
      return !plugin ? off('not connected') : plugin.enabled === false ? off('the plugin is disabled in Antigravity CLI') : old(plugin.version)
    },
    remove: ['agy plugin uninstall airlock'],
  },
  { id: 'devin', name: 'Devin CLI', bin: 'devin', perProject: true },
  { id: 'grok-build', name: 'Grok Build CLI', bin: 'grok', perProject: true },
]

/** Whether a terminal here would find this command. */
function installed(bin) {
  const path = process.env[Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH'] ?? ''
  const names = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', '.com'].map((e) => bin + e) : [bin]
  return path.split(delimiter).filter(Boolean).some((dir) => names.some((name) => {
    try {
      const file = join(dir.replace(/^"|"$/g, ''), name)
      accessSync(file, constants.X_OK)
      return statSync(file).isFile()
    } catch {
      return false
    }
  }))
}
const list = (names) => (names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`)
const perProject = (agents) => {
  if (!agents.length) return
  console.log(`\n${list(agents.map((a) => a.name))} can only be connected one project at a time. In a terminal in that project's folder, run:`)
  for (const a of agents) console.log(`  ${COMMAND} connect ${a.id}`)
}

async function agreed(question, yes) {
  if (yes) return true
  if (!process.stdin.isTTY) {
    console.error('\nNothing was changed. To run this without a question, add --yes.')
    process.exit(1)
  }
  const terminal = createInterface({ input: process.stdin, output: process.stdout })
  // Closing the input (Ctrl+D) is not a yes.
  const answer = await Promise.race([terminal.question(`\n${question} Press Enter for yes, or type no: `), new Promise((r) => terminal.once('close', () => r('no')))])
  terminal.close()
  return /^(y|yes)?$/i.test(answer.trim())
}

const wallsUp = () => existsSync(join(process.env.AIRLOCK_STATE_DIR?.trim() || dirname(app), 'walls.json'))
/** Claude Code has a sandbox of its own on Linux and on a Mac. `walls on` tries it first and asks for a passkey, so a plain --yes only names it. */
async function offerWalls(yes) {
  if (process.platform === 'win32' || wallsUp()) return
  console.log('\nAirLock can also put walls around Claude Code\'s commands. They then change files only in their project, and reach only the sites you allow.\nWhen a command needs more, AirLock asks you.')
  const now = !yes && (await agreed('Try the walls here, and turn them on with your passkey?', false))
  const r = now && spawnSync(process.execPath, [join(app, 'claude/scripts/airlock.mjs'), 'walls', 'on'], { stdio: 'inherit' })
  if (!r || r.status !== 0) console.log(`  ${now ? 'The walls are not on. Everything else is connected. To try again' : 'To turn them on later'}: ${COMMAND} walls on`)
}

/** Asks the installed gate about a shell command in a session that has read the web. It must refuse. */
function gateRefuses() {
  const gate = join(app, 'claude/scripts/airlock.mjs')
  if (!existsSync(gate)) return false
  const state = mkdtempSync(join(tmpdir(), 'airlock-check-'))
  const r = spawnSync(process.execPath, [gate, 'gate', '--hook', 'pre-tool-use', '--fail-closed'], {
    input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'echo selftest' }, session_id: 'check', _meta: { airlock: { taint_lineage: ['UNTRUSTED_EXTERNAL'] } } }),
    env: { ...process.env, AIRLOCK_STATE_DIR: state },
    encoding: 'utf8',
    timeout: 20_000,
  })
  rmSync(state, { recursive: true, force: true })
  return r.status === 2 && r.stderr.includes('shell_and_deploy_gate.deny')
}

async function check(agents) {
  if (!existsSync(join(app, 'VERSION'))) {
    console.log(`AirLock is not set up on this computer yet. To set it up, run:\n  ${COMMAND} setup`)
    return 1
  }
  const works = gateRefuses()
  console.log(works ? `AirLock ${read(join(app, 'VERSION')).trim()} is here, and it just refused a test command.` : `AirLock is here, but its self-test did not pass. Run setup again:\n  ${COMMAND} setup`)
  const states = await Promise.all(agents.map((a) => a.status()))
  console.log('')
  agents.forEach((a, i) => console.log(`  ${a.name}: ${states[i].on ? 'on' : states[i].on === false ? 'OFF' : 'could not tell'}${states[i].why ? `${states[i].on ? ', ' : ': '}${states[i].why}` : ''}`))
  if (process.platform !== 'win32' && agents.some((a) => a.id === 'claude-code')) console.log(`  Walls around Claude Code's commands: ${wallsUp() ? `on. To try them: ${COMMAND} walls check` : `off. To turn them on: ${COMMAND} walls on`}`)
  console.log('\nTo see it work, ask your agent to search the web and then run a shell command. The command should be refused.')
  return works && states.every((s) => s.on) ? 0 : 1
}

async function remove(agents, yes) {
  const states = await Promise.all(agents.map((a) => a.status()))
  // Only a clear "not connected" is skipped.
  const there = agents.filter((_, i) => !/^not connected/.test(states[i].why ?? ''))
  if (!there.length) {
    console.log('AirLock is not connected to any agent here for every project.')
    return 0
  }
  if (!(await agreed(`Disconnect AirLock from ${list(there.map((a) => a.name))}? Nothing will check their tool calls after that.`, yes))) {
    console.log('Nothing was changed.')
    return 0
  }
  let failed = 0
  for (const a of there) {
    let problem
    for (const line of a.remove) {
      const r = await ask(line)
      if (!r.ok) problem ??= r.said
    }
    if (problem !== undefined) failed = 1
    console.log(problem === undefined ? `  ${a.name}: disconnected` : `  ${a.name}: still connected. ${problem}`)
    if (problem === undefined && a.after) console.log(`    ${a.after}`)
  }
  if (wallsUp()) console.log(`\nThe walls around Claude Code's commands are still up. To take them down: ${COMMAND} walls off`)
  console.log(`\nYour receipts are still in ${dirname(app)}. Projects that you connected one by one stay connected.`)
  return failed
}

async function setUp(agents, single, yes) {
  if (!agents.length) {
    console.log(single.length ? 'No agent was found here that can be connected for every project.' : `No agent was found on this computer. AirLock works with these command-line agents:\n  ${AGENTS.map((a) => a.name).join(', ')}\nInstall one, open a new terminal, and run this again. Desktop apps are not supported.`)
    perProject(single)
    return single.length ? 0 : 1
  }
  console.log(`AirLock checks what your AI agent is about to do, and refuses what is not safe.\nIt runs on this computer only. No account is needed.\n\nFound here: ${list(agents.map((a) => a.name))}`)
  if (agents.some((a) => a.id === 'codex')) console.log('In Codex, this also stops Codex from typing into programs that are already running, because AirLock cannot check that.')
  if (!(await agreed(`Connect AirLock to ${agents.length > 1 ? 'them' : 'it'}, for every project?`, yes))) {
    console.log(`Nothing was changed. To connect only one: ${COMMAND} connect <${agents.map((a) => a.id).join(' | ')}>`)
    return 0
  }
  console.log('')
  const done = []
  for (const a of agents) {
    const r = spawnSync(process.execPath, [connect, a.id, ...(a.args ?? [])], { encoding: 'utf8', timeout: 300_000 })
    if (r.status === 0) done.push(a)
    const said = (r.stderr ?? '').trim()
    console.log(r.status === 0 ? `  ${a.name}: connected` : `  ${a.name}: not connected. ${said.replace(/^Not connected: /, '') || 'It did not finish in time.'}`)
    if (r.status === 0 && said) console.log(`    ${said}`)
  }
  if (done.length) {
    console.log('\nWhat to do now:')
    for (const a of done) console.log(`  ${a.name}: ${a.next}`)
    const service = (...args) => spawnSync(process.execPath, [join(app, 'claude/scripts/airlock.mjs'), 'service', ...args], { encoding: 'utf8', timeout: 20_000 })
    const there = service('found').stdout ?? ''
    if (/service add --found/.test(there)) {
      console.log(`\nYour agents have these MCP servers. AirLock refuses their tools until it has rules for them:\n${there.split('\nTo add')[0].trimEnd()}`)
      if (await agreed('Add the rules AirLock has for these? They hold in every project.', yes)) console.log(service('add', '--found').status === 0 ? '  Rules added.' : `  Not added. Try: ${COMMAND} service add --found`)
    } else console.log(`\nWhen you connect a service later, such as Notion or Slack, add its rules:\n  ${COMMAND} service add --found`)
    if (done.some((a) => a.id === 'claude-code')) await offerWalls(yes)
    console.log(`\nTo be asked less often, tick the sites and projects you trust, once:\n  ${COMMAND} trust`)
    console.log(`\nTo answer your agents from your phone when you step away, run this in a terminal. It sets up your phone the first time:\n  ${COMMAND} phone`)
    console.log(`\nIs it on?            ${COMMAND} setup --check\nSee what it did:     ${COMMAND} receipts\nTake it off again:   ${COMMAND} setup --remove`)
  }
  perProject(single)
  return done.length === agents.length ? 0 : 1
}

const options = process.argv.slice(2).filter((a, i) => i > 0 || a !== 'setup')
const has = (option) => options.includes(option)
if (options.some((o) => !['--yes', '--check', '--remove'].includes(o)) || (has('--check') && has('--remove'))) {
  console.error(`usage: ${COMMAND} setup [--check | --remove] [--yes]`)
  process.exit(1)
}
const here = AGENTS.filter((a) => installed(a.bin))
const [everywhere, single] = [here.filter((a) => !a.perProject), here.filter((a) => a.perProject)]
process.exitCode = has('--check') ? await check(everywhere) : has('--remove') ? await remove(everywhere, has('--yes')) : await setUp(everywhere, single, has('--yes'))
