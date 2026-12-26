#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Connects AirLock to one agent. It needs only Node, and runs in two places:
//   npx @victorydriveventures/airlock-mcp connect <agent>     from the npm package
//   node connect.mjs <agent> [--project <folder>]             in an AirLock folder (build-plugins.mjs)
// npx runs from a cache that can be cleared, and a hook whose file is gone may let calls through. So from npm it
// first keeps a copy in ~/.airlock/app, and connects the agent to that copy.
// It first proves that the gate blocks, then runs the agent's own installer or adds project files.
// It never overwrites a file that holds anything else.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const source = dirname(fileURLToPath(import.meta.url))
const packaged = existsSync(join(source, 'plugins/VERSION'))
const here = packaged ? join(homedir(), '.airlock', 'app') : source
const stop = (message) => {
  console.error(`\nNot connected: ${message}`)
  process.exit(1)
}

/** Keeps the package's plugins in a folder that stays. Each file is replaced in one step, so a running agent never reads half of one. */
function keepCopy() {
  const parts = (v) => v.trim().split(/[.-]/).slice(0, 3).map(Number)
  const version = readFileSync(join(source, 'plugins/VERSION'), 'utf8')
  const marker = join(here, 'VERSION')
  const [now, had] = [parts(version), existsSync(marker) ? parts(readFileSync(marker, 'utf8')) : [0, 0, 0]]
  const differs = now.findIndex((n, i) => n !== had[i])
  if (differs >= 0 && now[differs] < had[differs]) stop(`AirLock ${had.join('.')} is already installed, and this is the older ${now.join('.')}. Run: npx @victorydriveventures/airlock-mcp@latest connect ${name}`)
  const put = (to, data) => {
    mkdirSync(dirname(to), { recursive: true })
    writeFileSync(`${to}.new`, data)
    renameSync(`${to}.new`, to)
  }
  const plugins = join(source, 'plugins')
  try {
    for (const e of readdirSync(plugins, { withFileTypes: true })) {
      if (!e.isDirectory() || e.name.startsWith('.')) continue
      put(join(here, e.name, 'scripts/airlock.mjs'), readFileSync(join(source, 'index.js')))
      put(join(here, e.name, 'scripts/policy.wasm'), readFileSync(join(source, 'policy.wasm')))
      for (const f of ['LICENSE', 'NOTICE', 'THIRD_PARTY_LICENSES']) put(join(here, e.name, f), readFileSync(join(plugins, f)))
    }
    for (const e of readdirSync(plugins, { recursive: true, withFileTypes: true })) {
      const from = join(e.parentPath, e.name)
      if (e.isFile() && e.name !== 'VERSION') put(join(here, relative(plugins, from)), readFileSync(from))
    }
    put(marker, version)
  } catch (e) {
    stop(`could not write ${here} (${e.message}). Close your agents and try again.`)
  }
  console.log(`AirLock ${version.trim()} is in ${here}. Keep that folder: the agent uses it.`)
}

/** Runs one installer command. When the client already has AirLock from elsewhere, `replace` removes that first. */
function run(command, args, { cwd, replace } = {}) {
  const line = [command, ...args.map((a) => (/^[\w.:@=/-]+$/.test(a) ? a : `"${a}"`))].join(' ')
  console.log(`  ${line}`)
  // A shell, because several of these tools are .cmd files on Windows. Input is closed: some of them wait for it.
  const r = spawnSync(line, { cwd, shell: true, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 60_000 })
  const said = `${r.stdout ?? ''}${r.stderr ?? ''}`.trim()
  if (r.status === 0) return
  if (replace && /already/i.test(said)) {
    run(command, replace, { cwd })
    return run(command, args, { cwd })
  }
  if (r.error?.code === 'ETIMEDOUT') stop(`"${line}" did not finish within 60 seconds.`)
  stop(/not recognized|not found/i.test(said) && said.length < 400 ? `the "${command}" command was not found. Install it, or open a new terminal, and try again.` : `"${line}" failed.\n${said}`)
}

// The files name the entrypoint by a placeholder, or by the folder they were built in. Use this folder.
const plugin = (name, file) => JSON.parse(readFileSync(join(here, name, file), 'utf8').replace(/\{\{AIRLOCK_ENTRY\}\}|(?<=")[^"\\]+\/scripts\/airlock\.mjs/g, () => entry(name)))
const entry = (name) => join(here, name, 'scripts/airlock.mjs').replace(/\\/g, '/')
const text = (value) => JSON.stringify(value, null, 2) + '\n'
const readJson = (file) => {
  try {
    return JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return stop(`${file} is not valid JSON, so it was left alone.`)
  }
}

/** Checks every file before writing any, so a refusal leaves the project untouched. */
function addFiles(project, hookFile, hooks, mcpFile, server) {
  const [hookPath, mcpPath] = [join(project, hookFile), join(project, mcpFile)]
  // The same hooks from an AirLock folder that has since moved, or from before 0.1.4 (no --agent), are ours to update.
  // So are Devin's from before 0.1.6, which did not refuse when node was missing.
  const anywhere = (v) => JSON.stringify(v).replace(/node \\"[^"]*airlock\.mjs\\"/g, 'node airlock').replace(/ --agent [a-z0-9-]+/g, '').replaceAll(' || exit 2', '')
  if (existsSync(hookPath) && anywhere(readJson(hookPath)) !== anywhere(hooks)) stop(`${hookPath} already has other hooks, so it was left alone. Add AirLock's hooks to it by hand.`)
  const config = existsSync(mcpPath) ? readJson(mcpPath) : {}
  if (config === null || typeof config !== 'object' || Array.isArray(config)) stop(`${mcpPath} is not a JSON object, so it was left alone.`)
  for (const [path, value] of [[hookPath, hooks], [mcpPath, { ...config, mcpServers: { ...config.mcpServers, airlock: server } }]]) {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text(value))
    console.log(`  wrote ${path}`)
  }
}

/** The AirLock hooks that Codex's own settings switch off. Only reads: enabling and approving a hook is the person's decision. */
function codexHooksOff() {
  let config
  try {
    config = readFileSync(join(process.env.CODEX_HOME?.trim() || join(homedir(), '.codex'), 'config.toml'), 'utf8')
  } catch {
    return [] // No settings yet, so nothing is switched off.
  }
  const off = new Set()
  let hook
  for (const line of config.split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) hook = { pre_tool_use: 'PreToolUse', stop: 'Stop' }[line.match(/^\s*\[hooks\.state\."airlock@airlock-local:[^"]*:(pre_tool_use|stop):\d+:\d+"\]/)?.[1]]
    else if (hook && /^\s*enabled\s*=\s*false\b/.test(line)) off.add(hook)
  }
  return [...off].sort()
}

const AGENTS = {
  'claude-code': { folder: 'claude', project: true, next: 'Start Claude Code in that project.', connect(cwd) {
    run('claude', ['plugin', 'marketplace', 'add', here, '--scope', 'local'], { cwd })
    run('claude', ['plugin', 'install', 'airlock@airlock-local', '--scope', 'local'], { cwd })
  } },
  codex: { folder: 'codex', next: 'Start Codex, type /hooks, approve both AirLock hooks (PreToolUse and Stop), and check that both are enabled. Do this again after every update: until then nothing is blocked.', connect() {
    run('codex', ['plugin', 'marketplace', 'add', here], { replace: ['plugin', 'marketplace', 'remove', 'airlock-local'] })
    run('codex', ['plugin', 'add', 'airlock@airlock-local'])
  }, warn() {
    const off = codexHooksOff()
    if (off.length) return `switched off in Codex: ${off.join(' and ')}. ${off.includes('PreToolUse') ? 'AirLock blocks nothing' : 'Receipts are not sealed'} until you enable ${off.length > 1 ? 'them' : 'it'} in /hooks. A hook can be trusted and still be off.`
  } },
  copilot: { folder: 'copilot', next: 'Start Copilot CLI in any project.', connect() {
    run('copilot', ['plugin', 'marketplace', 'add', here], { replace: ['plugin', 'marketplace', 'remove', 'airlock-local', '--force'] })
    run('copilot', ['plugin', 'install', 'airlock@airlock-local'])
  } },
  antigravity: { folder: 'antigravity', next: 'Start Antigravity CLI in any project.', connect: () => run('agy', ['plugin', 'install', join(here, 'antigravity')]) },
  devin: { folder: 'devin', project: true, next: 'Start Devin CLI in that project.', connect: (cwd) => addFiles(cwd, '.devin/hooks.v1.json', plugin('devin', 'hooks.devin.json'), '.devin/mcp_config.json', { command: 'node', args: [entry('devin'), '--stdio'], env: { AIRLOCK_FAIL_CLOSED: 'true' }, transport: 'stdio' }) },
  'grok-build': { folder: 'cursor', project: true, next: 'In that project, run: grok --trust', connect: (cwd) => addFiles(cwd, '.grok/hooks/airlock.json', plugin('cursor', 'hooks.grok.json'), '.cursor/mcp.json', plugin('cursor', 'mcp.json').mcpServers.airlock) },
}

const argv = process.argv.slice(2)
if (argv[0] === 'connect') argv.shift()
const [name, flag, folder, ...extra] = argv
const agent = Object.hasOwn(AGENTS, name ?? '') ? AGENTS[name] : undefined
if (!agent || extra.length || (flag !== undefined && (flag !== '--project' || !folder))) stop(`usage: ${packaged ? 'npx @victorydriveventures/airlock-mcp connect' : 'node connect.mjs'} <${Object.keys(AGENTS).join(' | ')}> [--project <folder>]`)
// npx starts in the folder the person is in. A home folder or a drive is not a project.
const cwd = process.cwd()
// Without its own Node, WSL runs the Windows npx. That would connect the Windows side, in C:\Windows, not the agent in Linux.
if (process.platform === 'win32' && [cwd, process.env.INIT_CWD ?? ''].some((d) => /^\\\\wsl(\.localhost|\$)\\/i.test(d))) stop('this is the Windows version of Node, started from a Linux (WSL) folder. Install Node.js inside Linux, check that "which node" does not start with /mnt/, and run it again there.')
if (agent.project && !folder && (!packaged || cwd === homedir() || cwd === dirname(cwd))) stop(`${name} is connected one project at a time. ${packaged ? 'Open a terminal in your project folder and run it again, or add' : 'Add'}: --project <your project folder>`)
if (!agent.project && folder) stop(`${name} is connected for every project, so leave out --project.`)
const project = agent.project && resolve(folder ?? cwd)
if (project && !(existsSync(project) && statSync(project).isDirectory())) stop(`there is no folder ${project}`)
if (packaged) keepCopy()
if (!existsSync(entry(agent.folder))) stop('the plugins are missing. Run this from the AirLock folder.')

// Prove the gate before installing it: a shell command in a session that has read the web must be refused.
const state = mkdtempSync(join(tmpdir(), 'airlock-connect-'))
const probe = spawnSync(process.execPath, [entry(agent.folder), 'gate', '--hook', 'pre-tool-use', '--fail-closed'], {
  input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'echo selftest' }, session_id: 'connect-selftest', _meta: { airlock: { taint_lineage: ['UNTRUSTED_EXTERNAL'] } } }),
  env: { ...process.env, AIRLOCK_STATE_DIR: state },
  encoding: 'utf8',
  timeout: 20_000,
})
rmSync(state, { recursive: true, force: true })
if (probe.status !== 2 || !probe.stderr.includes('shell_and_deploy_gate.deny')) stop(`the self-test did not block.\n${probe.stderr ?? ''}`)
console.log('Self-test passed: AirLock refused an unsafe command.')

if (project) console.log(`Project: ${project}`)
agent.connect(project)
console.log(`\nConnected. Next: ${agent.next}`)
const warning = agent.warn?.()
if (warning) console.error(`\nWarning: ${warning}`)
