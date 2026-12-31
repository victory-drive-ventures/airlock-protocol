#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Connects AirLock to one agent. It needs only Node, and runs in two places:
//   npx @victorydriveventures/airlock-mcp connect <agent>     from the npm package
//   node connect.mjs <agent> [--project <folder>]             in an AirLock folder (build-plugins.mjs)
// `claude-code --cloud` puts AirLock in a repository instead, because a cloud session gets nothing but its clone.
// `claude-code --everywhere` covers every project of this person. setup.mjs uses it.
// `claude-code --managed` is for an administrator: Claude Code's managed settings run the hooks for everyone on the computer.
// npx runs from a cache that can be cleared, and a hook whose file is gone may let calls through. So from npm it
// first keeps a copy in ~/.airlock/app, and connects the agent to that copy.
// It first proves that the gate blocks, then runs the agent's own installer or adds project files.
// It never overwrites a file that holds anything else.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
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

/** Replaces a file in one step, so a running agent never reads half of one. */
function put(to, data) {
  mkdirSync(dirname(to), { recursive: true })
  writeFileSync(`${to}.new`, data)
  renameSync(`${to}.new`, to)
}

const parts = (v) => v.trim().split(/[.-]/).slice(0, 3).map(Number)
/** Whether version `a` comes before version `b`. */
function before(a, b) {
  const differs = a.findIndex((n, i) => n !== b[i])
  return differs >= 0 && a[differs] < b[differs]
}

/** The version npm gives for @latest, or undefined when npm does not answer. The home folder, so that no project's .npmrc decides. */
function onNpm() {
  const r = spawnSync('npm view @victorydriveventures/airlock-mcp@latest version --prefer-online --fetch-retries=0 --fetch-timeout=5000', { cwd: homedir(), shell: true, stdio: ['ignore', 'pipe', 'ignore'], encoding: 'utf8', timeout: 15_000 })
  return r.status === 0 ? /^\d+\.\d+\.\d+/.exec(r.stdout.trim())?.[0] : undefined
}

/** Never puts an older AirLock over a newer one. */
function notOlder(version, marker) {
  const [now, had] = [parts(version), existsSync(marker) ? parts(readFileSync(marker, 'utf8')) : [0, 0, 0]]
  if (!before(now, had)) return
  const again = `connect ${name}${cloud ? ' --cloud' : managed ? ' --managed' : ''}`
  const older = `AirLock ${had.join('.')} is already installed, and this is the older ${now.join('.')}.`
  // @latest helps only when npm has caught up. For someone on a build that is not on npm, it would end here again.
  const latest = onNpm()
  if (latest && !before(parts(latest), had)) stop(`${older} Run: npx @victorydriveventures/airlock-mcp@latest ${again}`)
  stop(`${older} ${latest ? `The newest on npm is ${latest}, so @latest does not help yet.` : 'npm did not say which version is its newest.'} Run "${again}" from the build that installed ${had.join('.')}, or wait until npm has that version.`)
}

/** Keeps the package's plugins in a folder that stays. */
function keepCopy() {
  const version = readFileSync(join(source, 'plugins/VERSION'), 'utf8')
  const marker = join(here, 'VERSION')
  notOlder(version, marker)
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
    // The morning schedule runs its own copy. Keep that current too, when there is one.
    if (existsSync(join(here, 'receipts/receipts.mjs'))) for (const f of ['receipts.mjs', 'morning.mjs', 'receipts.html']) put(join(here, 'receipts', f), readFileSync(join(source, f)))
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
  // Codex keeps running in the background after its window closes, with AirLock's MCP server inside the plugin folder,
  // and Windows does not replace a folder in use. Stopping it could interrupt someone's work, so that is theirs to do.
  if (command === 'codex' && /plugin cache/i.test(said) && /denied|os error (5|32)\b/i.test(said)) stop(`Codex is still using the AirLock you have now, so it was not updated.\nClose Codex everywhere, also in VS Code and IntelliJ (quit IntelliJ itself), run this, and then run connect again:\n  codex app-server daemon stop\nThat also stops any Codex work still running in the background.`)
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
  // And those from before 0.1.13, which had no hook after a web search.
  const { PostToolUse: _later, ...earlier } = hooks.hooks ?? hooks
  const known = [hooks, hooks.hooks ? { ...hooks, hooks: earlier } : earlier].map(anywhere)
  if (existsSync(hookPath) && !known.includes(anywhere(readJson(hookPath)))) stop(`${hookPath} already has other hooks, so it was left alone. Add AirLock's hooks to it by hand.`)
  const config = existsSync(mcpPath) ? readJson(mcpPath) : {}
  if (config === null || typeof config !== 'object' || Array.isArray(config)) stop(`${mcpPath} is not a JSON object, so it was left alone.`)
  for (const [path, value] of [[hookPath, hooks], [mcpPath, { ...config, mcpServers: { ...config.mcpServers, airlock: server } }]]) {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text(value))
    console.log(`  wrote ${path}`)
  }
}

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v)
const CLOUD = '.claude/airlock'
const gateFile = () => (packaged ? join(source, 'index.js') : join(source, 'claude/scripts/airlock.mjs'))

/** Puts AirLock and its hooks in a repository. Checks everything before writing anything. */
function addToRepository(repo) {
  const from = packaged ? join(source, 'plugins') : source
  const [settingsPath, folder] = [join(repo, '.claude/settings.json'), join(repo, CLOUD)]
  if (!existsSync(join(repo, '.git'))) stop(`${repo} is not the top folder of a git repository. A cloud session starts there and reads the hooks from there.`)
  const ignored = spawnSync('git', ['check-ignore', '.claude/settings.json', `${CLOUD}/airlock.mjs`, `${CLOUD}/policy.wasm`], { cwd: repo, encoding: 'utf8' })
  if (ignored.status === 0) stop(`git ignores ${ignored.stdout.trim().split(/\r?\n/).join(' and ')}, so a cloud session would run without AirLock. Change your ignore rules first.`)
  const settings = existsSync(settingsPath) ? readJson(settingsPath) : {}
  if (!isObject(settings) || !(settings.hooks === undefined || isObject(settings.hooks))) stop(`${settingsPath} does not hold settings in the usual form, so it was left alone.`)
  if (settings.disableAllHooks) stop(`${settingsPath} has "disableAllHooks", so no hook would run. Remove it first.`)
  const version = readJson(join(from, 'claude/.claude-plugin/plugin.json')).version
  notOlder(version, join(folder, 'VERSION'))
  // Everyone else's hooks stay as they are. Only the ones that run this folder's file are replaced.
  const ours = (group) => JSON.stringify(group).includes(`/${CLOUD}/airlock.mjs`)
  const hooks = { ...settings.hooks }
  const wanted = JSON.parse(readFileSync(join(from, 'claude/hooks/hooks.json'), 'utf8').replaceAll('${CLAUDE_PLUGIN_ROOT}/scripts/', `\${CLAUDE_PROJECT_DIR}/${CLOUD}/`)).hooks
  for (const [event, groups] of Object.entries(wanted)) {
    const had = hooks[event] ?? []
    if (!Array.isArray(had)) stop(`the ${event} hooks in ${settingsPath} are not a list, so it was left alone.`)
    if (had.some((g) => ours(g) && g.hooks?.length > 1)) stop(`${settingsPath} has AirLock's ${event} hook in a group with another hook. Move the other one to its own group first.`)
    hooks[event] = [...had.filter((g) => !ours(g)), ...groups]
  }
  try {
    put(join(folder, 'airlock.mjs'), readFileSync(gateFile()))
    put(join(folder, 'policy.wasm'), readFileSync(join(dirname(gateFile()), 'policy.wasm')))
    for (const f of ['LICENSE', 'NOTICE', 'THIRD_PARTY_LICENSES']) put(join(folder, f), readFileSync(join(from, f)))
    // Git must not change line endings in here.
    put(join(folder, '.gitattributes'), '* -text\n')
    put(join(folder, 'VERSION'), `${version}\n`)
    put(settingsPath, text({ ...settings, hooks }))
  } catch (e) {
    stop(`could not write to ${repo} (${e.message}).`)
  }
  console.log(`  wrote ${folder}\n  wrote ${settingsPath}`)
}

const MANAGED = {
  win32: () => ({ app: join(process.env.ProgramFiles ?? 'C:\\Program Files', 'AirLock'), claude: join(process.env.ProgramFiles ?? 'C:\\Program Files', 'ClaudeCode') }),
  darwin: () => ({ app: '/Library/Application Support/AirLock', claude: '/Library/Application Support/ClaudeCode' }),
  linux: () => ({ app: '/opt/airlock', claude: '/etc/claude-code' }),
}
const DROP_IN = 'managed-settings.d/50-airlock.json'

/** Only an administrator may be able to change the Node that runs the hooks. Otherwise a user could put another program there. */
function adminNode() {
  const node = realpathSync(process.execPath)
  const advice = 'Install Node.js for the whole computer (nodejs.org) and run this again with that one.'
  if (process.platform === 'win32') {
    const root = `${process.env.ProgramFiles ?? 'C:\\Program Files'}\\`.toLowerCase()
    if (!node.toLowerCase().startsWith(root)) stop(`${node} is not in Program Files, so a user may be able to replace it. ${advice}`)
    return node
  }
  for (let path = node; ; path = dirname(path)) {
    const { uid, gid, mode } = statSync(path)
    const adminGroup = gid === 0 || (process.platform === 'darwin' && gid === 80)
    if (uid !== 0 || mode & 0o002 || (mode & 0o020 && !adminGroup)) stop(`a user can change ${path}, so the Node.js there cannot be trusted. ${advice}`)
    if (path === dirname(path)) return node
  }
}

/**
 * Runs AirLock for everyone on this computer, from folders that only an administrator can change. The hooks name their
 * policy and tool rules, which win over a user's AIRLOCK_POLICY_WASM, AIRLOCK_TOOL_MAP and `service add`.
 * `stage` writes below another folder instead. Only the tests use it.
 */
function addManaged({ remove, services, stage }) {
  const paths = MANAGED[process.platform]?.() ?? stop(`--managed does not support ${process.platform}.`)
  const at = (path) => (stage ? join(stage, path.replace(/^[A-Za-z]:/, '')) : path)
  const [app, dropIn, base] = [at(paths.app), at(join(paths.claude, DROP_IN)), at(join(paths.claude, 'managed-settings.json'))]
  const from = packaged ? join(source, 'plugins') : source
  const denied = (e) => stop(['EACCES', 'EPERM', 'EROFS'].includes(e.code) ? `this needs an administrator. ${process.platform === 'win32' ? 'Open PowerShell with "Run as administrator"' : 'Run it as root'} and try again.\n${e.message}` : e.message)
  if (remove) {
    if (existsSync(app) && !existsSync(join(app, 'VERSION'))) stop(`${app} was not made by AirLock, so it was left alone.`)
    try {
      // The hooks first: with their files gone they would refuse every call.
      rmSync(dropIn, { force: true })
      rmSync(app, { recursive: true, force: true })
    } catch (e) {
      denied(e)
    }
    console.log(`Removed ${dropIn}\nRemoved ${app}\nEach person's receipts stay in their own .airlock folder.`)
    return
  }
  const node = stage ? process.execPath : adminNode()
  for (const file of [base, ...(existsSync(dirname(dropIn)) ? readdirSync(dirname(dropIn)).filter((f) => f.endsWith('.json')).map((f) => join(dirname(dropIn), f)) : [])]) {
    if (existsSync(file) && readJson(file)?.disableAllHooks) stop(`${file} has "disableAllHooks", so no hook would run. Remove it first.`)
  }
  const version = readJson(join(from, 'claude/.claude-plugin/plugin.json')).version
  if (existsSync(app) && !existsSync(join(app, 'VERSION')) && readdirSync(app).length) stop(`${app} already holds something else, so it was left alone.`)
  notOlder(version, join(app, 'VERSION'))
  // The rules come from AirLock itself, made in a folder of their own so that nobody's own rules get in.
  let rules
  if (services) {
    const own = mkdtempSync(join(tmpdir(), 'airlock-managed-'))
    try {
      for (const id of services) {
        const r = spawnSync(process.execPath, [gateFile(), 'service', 'add', id], { env: { ...process.env, AIRLOCK_STATE_DIR: own, AIRLOCK_TOOL_MAP: '' }, encoding: 'utf8', timeout: 20_000 })
        if (r.status !== 0) stop(`could not add the rules for "${id}".\n${r.stderr ?? ''}`)
      }
      rules = readFileSync(join(own, 'service-tools.json'))
    } finally {
      rmSync(own, { recursive: true, force: true })
    }
  }
  const files = Object.fromEntries(['airlock.mjs', 'policy.wasm', 'tools.json'].map((f) => [f, join(paths.app, f).replace(/\\/g, '/')]))
  // Node loads any file that NODE_OPTIONS names, and code from NODE_COMPILE_CACHE, before it runs AirLock. So both are
  // cleared first: by `env`, or on Windows by a small .cmd file. That file names the policy and rules itself, because
  // cmd.exe keeps the quotes around its own path only when no other argument needs any.
  const windows = process.platform === 'win32'
  const run = windows ? [join(process.env.SystemRoot ?? 'C:\\Windows', 'System32\\cmd.exe'), '/d', '/c', join(paths.app, 'run.cmd')] : ['/usr/bin/env', '-u', 'NODE_OPTIONS', '-u', 'NODE_COMPILE_CACHE', node, files['airlock.mjs']]
  const start = `"${node}" "%~dp0airlock.mjs" %*`
  const runCmd = ['@echo off', 'set "NODE_OPTIONS="', 'set "NODE_COMPILE_CACHE="', 'if "%~1"=="gate" goto gate', start, 'exit /b %errorlevel%', ':gate', `${start} --policy "%~dp0policy.wasm" --map "%~dp0tools.json"`, 'exit /b %errorlevel%', ''].join('\r\n')
  const { hooks } = readJson(join(from, 'claude/hooks/hooks.json'))
  for (const hook of Object.values(hooks).flat().flatMap((group) => group.hooks)) {
    const [, ...args] = hook.args
    if (args[0] === 'gate' && !windows) args.push('--policy', files['policy.wasm'], '--map', files['tools.json'])
    hook.command = run[0]
    hook.args = [...run.slice(1), ...args]
  }
  const umask = process.umask(0o022)
  try {
    put(join(app, 'airlock.mjs'), readFileSync(gateFile()))
    put(join(app, 'policy.wasm'), readFileSync(join(dirname(gateFile()), 'policy.wasm')))
    if (windows) put(join(app, 'run.cmd'), runCmd)
    // Without --services, an update keeps the rules that are there.
    if (rules || !existsSync(join(app, 'tools.json'))) put(join(app, 'tools.json'), rules ?? '{}\n')
    for (const f of ['LICENSE', 'NOTICE', 'THIRD_PARTY_LICENSES']) put(join(app, f), readFileSync(join(from, f)))
    put(join(app, 'VERSION'), `${version}\n`)
    // Last, so that the hooks never name a file that is not there yet.
    put(dropIn, text({ hooks }))
  } catch (e) {
    denied(e)
  } finally {
    process.umask(umask)
  }
  console.log(`  wrote ${app}\n  wrote ${dropIn}`)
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
    if (/^\s*\[/.test(line)) hook = { pre_tool_use: 'PreToolUse', post_tool_use: 'PostToolUse', stop: 'Stop' }[line.match(/^\s*\[hooks\.state\."airlock@airlock-local:[^"]*:(pre_tool_use|post_tool_use|stop):\d+:\d+"\]/)?.[1]]
    else if (hook && /^\s*enabled\s*=\s*false\b/.test(line)) off.add(hook)
  }
  return [...off].sort()
}

/**
 * Codex runs no hook when it types into a program that is already running (`write_stdin`), so a shell opened before a web
 * read would take commands after it. Without a terminal, Codex closes every program's input. Tells whether that worked:
 * a Codex too old to know the setting must not stop the rest.
 */
function closeCodexInput() {
  const line = 'codex features disable unified_exec_tty'
  console.log(`  ${line}`)
  return spawnSync(line, { shell: true, stdio: 'ignore', timeout: 60_000 }).status === 0
}
let codexInputClosed = false

/** Codex keeps the copy it has when the version number is the same, also when that copy is another build. */
function codexKeptOld() {
  const { version } = readJson(join(here, 'codex/.codex-plugin/plugin.json'))
  const copy = join(process.env.CODEX_HOME?.trim() || join(homedir(), '.codex'), 'plugins/cache/airlock-local/airlock', String(version), 'scripts/airlock.mjs')
  return existsSync(copy) && !readFileSync(copy).equals(readFileSync(entry('codex')))
}

const AGENTS = {
  'claude-code': { folder: 'claude', project: true, next: 'Start Claude Code in that project.', connect(cwd) {
    const scope = everywhere ? 'user' : 'local'
    run('claude', ['plugin', 'marketplace', 'add', here, '--scope', scope], { cwd })
    run('claude', ['plugin', 'install', 'airlock@airlock-local', '--scope', scope], { cwd })
  } },
  codex: { folder: 'codex', next: 'Start Codex, type /hooks, approve all three AirLock hooks (PreToolUse, PostToolUse and Stop), and check that they are enabled. If /hooks lists fewer than three, close Codex and start it again. Do this again after every update: until then nothing is blocked.', connect() {
    run('codex', ['plugin', 'marketplace', 'add', here], { replace: ['plugin', 'marketplace', 'remove', 'airlock-local'] })
    run('codex', ['plugin', 'add', 'airlock@airlock-local'])
    if (codexKeptOld()) {
      run('codex', ['plugin', 'remove', 'airlock@airlock-local'])
      run('codex', ['plugin', 'add', 'airlock@airlock-local'])
      if (codexKeptOld()) stop('Codex still has another build of AirLock. Close Codex and run connect again.')
    }
    codexInputClosed = closeCodexInput()
    if (codexInputClosed) console.log('  Codex can no longer type into a running program: AirLock cannot check what it types there.')
  }, warn() {
    const off = codexHooksOff()
    const said = []
    if (!codexInputClosed) said.push('Codex can still type into a running program, and AirLock cannot check that. A shell opened before a web read would take commands after it. Update Codex and run connect again.')
    if (off.length) said.push(`switched off in Codex: ${off.join(' and ')}. ${off.includes('PreToolUse') ? 'AirLock blocks nothing' : off.includes('Stop') ? 'Receipts are not sealed' : 'AirLock cannot report tools that ran unchecked'} until you enable ${off.length > 1 ? 'them' : 'it'} in /hooks. A hook can be trusted and still be off.`)
    return said.join('\nWarning: ')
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
const cloud = argv.includes('--cloud')
if (cloud) argv.splice(argv.indexOf('--cloud'), 1)
const everywhere = argv.includes('--everywhere')
if (everywhere) argv.splice(argv.indexOf('--everywhere'), 1)
const take = (option) => {
  const at = argv.indexOf(option)
  if (at === -1) return undefined
  const [, value] = argv.splice(at, 2)
  if (!value || value.startsWith('--')) stop(`${option} needs a value.`)
  return value
}
const managed = argv.includes('--managed')
if (managed) argv.splice(argv.indexOf('--managed'), 1)
const remove = managed && argv.includes('--remove')
if (remove) argv.splice(argv.indexOf('--remove'), 1)
const services = managed ? take('--services')?.split(',').map((s) => s.trim()).filter(Boolean) : undefined
const stage = managed ? take('--stage') : undefined
const [name, flag, folder, ...extra] = argv
const agent = Object.hasOwn(AGENTS, name ?? '') ? AGENTS[name] : undefined
if (!agent || extra.length || (flag !== undefined && (flag !== '--project' || !folder))) stop(`usage: ${packaged ? 'npx @victorydriveventures/airlock-mcp connect' : 'node connect.mjs'} <${Object.keys(AGENTS).join(' | ')}> [--project <folder>]\n       connect claude-code --everywhere
       connect claude-code --cloud [--project <folder>]
       connect claude-code --managed [--services <name,name>] [--remove]`)
if ((cloud || managed) && name !== 'claude-code') stop(`${cloud ? '--cloud' : '--managed'} is only for claude-code.`)
if (everywhere && (name !== 'claude-code' || cloud || managed || flag)) stop('--everywhere is only for claude-code, and covers every project, so leave out --cloud, --managed and --project.')
if (managed && (cloud || flag)) stop('--managed covers every project on this computer, so leave out --cloud and --project.')
// npx starts in the folder the person is in. A home folder or a drive is not a project.
const cwd = process.cwd()
// Without its own Node, WSL runs the Windows npx. That would connect the Windows side, in C:\Windows, not the agent in Linux.
if (process.platform === 'win32' && [cwd, process.env.INIT_CWD ?? ''].some((d) => /^\\\\wsl(\.localhost|\$)\\/i.test(d))) stop('this is the Windows version of Node, started from a Linux (WSL) folder. Install Node.js inside Linux, check that "which node" does not start with /mnt/, and run it again there.')
if (agent.project && !managed && !everywhere && !folder && (!packaged || cwd === homedir() || cwd === dirname(cwd))) stop(`${name} is connected one project at a time. ${packaged ? 'Open a terminal in your project folder and run it again, or add' : 'Add'}: --project <your project folder>`)
if (!agent.project && folder) stop(`${name} is connected for every project, so leave out --project.`)
const project = agent.project && !managed && !everywhere && resolve(folder ?? cwd)
if (project && !(existsSync(project) && statSync(project).isDirectory())) stop(`there is no folder ${project}`)
if (remove) {
  addManaged({ remove, stage })
  process.exit(0)
}
if (packaged && !cloud && !managed) keepCopy()
const gate = cloud || managed ? gateFile() : entry(agent.folder)
if (!existsSync(gate)) stop('the plugins are missing. Run this from the AirLock folder.')

// Prove the gate before installing it: a shell command in a session that has read the web must be refused.
const state = mkdtempSync(join(tmpdir(), 'airlock-connect-'))
const probe = spawnSync(process.execPath, [gate, 'gate', '--hook', 'pre-tool-use', '--fail-closed'], {
  input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'echo selftest' }, session_id: 'connect-selftest', _meta: { airlock: { taint_lineage: ['UNTRUSTED_EXTERNAL'] } } }),
  env: { ...process.env, AIRLOCK_STATE_DIR: state },
  encoding: 'utf8',
  timeout: 20_000,
})
rmSync(state, { recursive: true, force: true })
if (probe.status !== 2 || !probe.stderr.includes('shell_and_deploy_gate.deny')) stop(`the self-test did not block.\n${probe.stderr ?? ''}`)
console.log('Self-test passed: AirLock refused an unsafe command.')

if (project) console.log(`Project: ${project}`)
if (managed) {
  addManaged({ services, stage })
  console.log(`
AirLock now runs in Claude Code for everyone on this computer. Next: start Claude Code, type /status, and check that
"Setting sources" lists Enterprise managed settings.

Good to know:
- It needs Claude Code 2.1.295 or later. Older versions let a call through when a hook fails.
- If Claude Code gets its managed settings another way (your Claude admin console, an MDM profile or the Windows registry), it may
  skip this file. Then add the hooks from this file there.
- Connected services are refused, except those you name here: --services github,slack
- It covers Claude Code only. An administrator of this computer can still change or remove it.
- To update, run the same command again. To remove it, add --remove.`)
  process.exit(0)
}
if (cloud) {
  addToRepository(project)
  console.log(`
AirLock is in the repository. Next: commit it, push it, and start a cloud session with only this repository.
  git add .claude/settings.json ${CLOUD}
  git commit -m "Add AirLock"

Good to know:
- In a cloud session AirLock runs on Anthropic's computer, not on your device. To protect this device's agents, leave out --cloud.
- It covers cloud sessions that start with this one repository. Slack, cloud threads in Projects, and sessions with
  several repositories do not run a repository's hooks.
- It also applies to everyone who opens this repository in Claude Code. Without Node.js 20.19 or later, every tool call is refused.
- Receipts stay on the cloud computer and are lost when it is discarded.
- To update, run the same command again and commit.`)
  process.exit(0)
}
agent.connect(project || undefined)
console.log(`\nConnected. Next: ${everywhere ? 'Start Claude Code in any project.' : agent.next}`)
if (packaged) console.log(`\nOptional: see each morning what your agents did. Nothing is scheduled until you run this:\n  npx @victorydriveventures/airlock-mcp receipts --every-morning`)
const warning = agent.warn?.()
if (warning) console.error(`\nWarning: ${warning}`)
