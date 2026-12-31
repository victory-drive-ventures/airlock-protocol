// SPDX-License-Identifier: Apache-2.0
// The one-command setup, as someone who was sent the folder runs it. The clients' own installers are not run here.
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { connectStep, startStep } from '../../../src/lib/agent-steps.mjs'
import agents from '../../../src/lib/agents.json'
import { buildPackage, ROOT, tempDir } from '../../cli/tests/helpers'

// These start programs, which takes longer on a busy computer.
vi.setConfig({ testTimeout: 60_000 })
// Nothing here asks the real npm registry.
process.env.npm_config_registry = 'http://127.0.0.1:9'

const share = join(tempDir(), 'air lock')
const connect = (...args: string[]) => spawnSync(process.execPath, [join(share, 'connect.mjs'), ...args], { encoding: 'utf8' })
const project = () => {
  const dir = join(tempDir(), 'my project')
  mkdirSync(dir)
  return dir
}
const json = (...path: string[]) => JSON.parse(readFileSync(join(...path), 'utf8'))

describe('connect.mjs', () => {
  beforeAll(() => {
    if (!existsSync(join(ROOT, 'packages/mcp/dist/index.js'))) execFileSync(process.execPath, ['scripts/build-package.mjs', 'mcp'], { cwd: ROOT })
    execFileSync(process.execPath, [join(ROOT, 'scripts/build-plugins.mjs'), '--share', '--out', share])
  }, 60_000)

  it('ships without a path from the machine that built it', () => {
    const files = readdirSync(share, { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && e.name.endsWith('.json'))
    expect(files.length).toBeGreaterThan(6)
    for (const f of files) expect(readFileSync(join(f.parentPath, f.name), 'utf8')).not.toMatch(/[A-Z]:[\\/]|\/(home|Users)\//)
  })

  it('knows every agent the site lists, and which ones need a project', () => {
    const usage = connect().stderr
    for (const a of agents.agents) {
      expect(usage).toContain(a.id)
      const wrong = a.perProject ? connect(a.id) : connect(a.id, '--project', share)
      expect(wrong.status).toBe(1)
      expect(wrong.stderr).toContain('--project')
    }
  })

  it.each([
    ['devin', '.devin/hooks.v1.json', '.devin/mcp_config.json'],
    ['grok-build', '.grok/hooks/airlock.json', '.cursor/mcp.json'],
  ])('connects %s, keeps other servers, and can run twice', (agent, hooks, mcp) => {
    const dir = project()
    mkdirSync(join(dir, mcp, '..'), { recursive: true })
    writeFileSync(join(dir, mcp), JSON.stringify({ mcpServers: { mine: { command: 'x' } } }))
    for (let i = 0; i < 2; i++) {
      const r = connect(agent, '--project', dir)
      expect(r.stderr).toBe('')
      expect(r.stdout).toContain('Self-test passed')
    }
    const servers = json(dir, mcp).mcpServers
    expect(servers.mine).toEqual({ command: 'x' })
    expect(existsSync(servers.airlock.args[0])).toBe(true)
    const gate = json(dir, hooks)
    const command = JSON.stringify(gate).match(/node \\"([^"]*airlock\.mjs)\\" gate/)
    expect(existsSync(command![1]!)).toBe(true)
  }, 30_000)

  it('warns when Codex has an AirLock hook switched off, and leaves its settings alone', () => {
    // A stand-in for Codex: its installer succeeds and does nothing.
    const bin = tempDir()
    writeFileSync(join(bin, 'codex.cmd'), '@exit /b 0\r\n')
    writeFileSync(join(bin, 'codex'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    const path = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH'
    const state = (hook: string, enabled: boolean, plugin = 'airlock@airlock-local') => `[hooks.state."${plugin}:hooks/hooks.json:${hook}:0:0"]\r\ntrusted_hash = "sha256:00"\r\nenabled = ${enabled}\r\n\r\n`
    const codex = (config?: string) => {
      const home = tempDir()
      if (config !== undefined) writeFileSync(join(home, 'config.toml'), config)
      const env = { ...process.env, [path]: `${bin}${delimiter}${process.env[path]}`, CODEX_HOME: home }
      const r = spawnSync(process.execPath, [join(share, 'connect.mjs'), 'codex'], { encoding: 'utf8', env })
      expect(r.status).toBe(0)
      expect(r.stdout).toContain('check that they are enabled')
      if (config !== undefined) expect(readFileSync(join(home, 'config.toml'), 'utf8')).toBe(config)
      return r.stderr
    }
    expect(codex()).toBe('')
    expect(codex(state('pre_tool_use', true) + state('stop', true) + state('stop', false, 'other@place') + '[plugins."x"]\r\nenabled = false\r\n')).toBe('')
    expect(codex(state('stop', true) + state('pre_tool_use', false))).toContain('switched off in Codex: PreToolUse. AirLock blocks nothing until you enable it')
    expect(codex(state('stop', false) + state('pre_tool_use', true))).toContain('switched off in Codex: Stop. Receipts are not sealed')
    expect(codex(state('post_tool_use', false) + state('stop', true))).toContain('switched off in Codex: PostToolUse. AirLock cannot report tools that ran unchecked')
    expect(codex(state('stop', false) + state('pre_tool_use', false))).toContain('PreToolUse and Stop. AirLock blocks nothing until you enable them')
  }, 30_000)

  it('replaces another build with the same version number, which Codex keeps by itself', () => {
    const path = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH'
    const { version } = json(share, 'codex/.codex-plugin/plugin.json')
    const codex = (removes: boolean) => {
      const [bin, home] = [tempDir(), tempDir()]
      const copy = join(home, 'plugins/cache/airlock-local/airlock', version, 'scripts/airlock.mjs')
      mkdirSync(join(copy, '..'), { recursive: true })
      writeFileSync(copy, '// an earlier build\n')
      // Stands in for Codex: it notes what it is asked, and only `plugin remove` takes the old copy away.
      writeFileSync(join(bin, 'fake.mjs'), `import { appendFileSync, rmSync } from 'node:fs'\nconst a = process.argv.slice(2).join(' ')\nappendFileSync(${JSON.stringify(join(home, 'calls'))}, a + '\\n')\nif (${removes} && a.startsWith('plugin remove')) rmSync(${JSON.stringify(copy)})\n`)
      writeFileSync(join(bin, 'codex.cmd'), `@"${process.execPath}" "${join(bin, 'fake.mjs')}" %*\r\n`)
      writeFileSync(join(bin, 'codex'), `#!/bin/sh\nexec "${process.execPath}" "${join(bin, 'fake.mjs')}" "$@"\n`, { mode: 0o755 })
      const r = spawnSync(process.execPath, [join(share, 'connect.mjs'), 'codex'], { encoding: 'utf8', env: { ...process.env, [path]: `${bin}${delimiter}${process.env[path]}`, CODEX_HOME: home } })
      return { status: r.status, stderr: r.stderr, plugin: readFileSync(join(home, 'calls'), 'utf8').split('\n').filter((l) => /^plugin (?:add|remove)/.test(l)).map((l) => l.split(' ')[1]) }
    }
    expect(codex(true)).toEqual({ status: 0, stderr: '', plugin: ['add', 'remove', 'add'] })
    const stuck = codex(false)
    expect([stuck.status, stuck.stderr.includes('Codex still has another build of AirLock')]).toEqual([1, true])
  })

  it('stops Codex from typing into running programs, and warns when Codex does not know the setting', () => {
    const path = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH'
    const codex = (knows: boolean) => {
      const [bin, home] = [tempDir(), tempDir()]
      const code = knows ? 0 : 1
      writeFileSync(join(bin, 'codex.cmd'), `@echo %*>>"${join(home, 'calls')}"\r\n@if "%1"=="features" exit /b ${code}\r\n@exit /b 0\r\n`)
      writeFileSync(join(bin, 'codex'), `#!/bin/sh\necho "$*" >> "${join(home, 'calls')}"\n[ "$1" = features ] && exit ${code}\nexit 0\n`, { mode: 0o755 })
      const r = spawnSync(process.execPath, [join(share, 'connect.mjs'), 'codex'], { encoding: 'utf8', env: { ...process.env, [path]: `${bin}${delimiter}${process.env[path]}`, CODEX_HOME: home } })
      expect(r.status).toBe(0)
      expect(r.stdout).toContain('Connected.')
      expect(readFileSync(join(home, 'calls'), 'utf8')).toContain('features disable unified_exec_tty')
      return r
    }
    const done = codex(true)
    expect(done.stdout).toContain('can no longer type into a running program')
    expect(done.stderr).toBe('')
    const old = codex(false)
    expect(old.stdout).not.toContain('can no longer type')
    expect(old.stderr).toContain('Codex can still type into a running program')
  }, 30_000)

  it('says what to do when Codex still has the installed plugin open', () => {
    // What Codex 0.180.0 prints on Windows while its background process runs.
    const bin = tempDir()
    const said = 'Error: failed to detach plugin cache entry: Access is denied. (os error 5)'
    writeFileSync(join(bin, 'codex.cmd'), `@if "%2"=="add" (echo ${said.replace(/[()]/g, '^$&')} 1>&2 & exit /b 1)\r\n@exit /b 0\r\n`)
    writeFileSync(join(bin, 'codex'), `#!/bin/sh\n[ "$2" = add ] && { echo "${said}" >&2; exit 1; }\nexit 0\n`, { mode: 0o755 })
    const path = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH'
    const r = spawnSync(process.execPath, [join(share, 'connect.mjs'), 'codex'], { encoding: 'utf8', env: { ...process.env, [path]: `${bin}${delimiter}${process.env[path]}`, CODEX_HOME: tempDir() } })
    expect(r.status).toBe(1)
    expect(r.stderr).toContain('codex app-server daemon stop')
    expect(r.stdout).not.toContain('Connected.')
  })

  it('updates its own hooks from before 0.1.4, which did not name the agent', () => {
    for (const [agent, file] of [['devin', '.devin/hooks.v1.json'], ['grok-build', '.grok/hooks/airlock.json']] as const) {
      const dir = project()
      expect(connect(agent, '--project', dir).status).toBe(0)
      const now = readFileSync(join(dir, file), 'utf8')
      expect(now).toContain(` --agent ${agent}`)
      // Before 0.1.6, Devin's hook did not refuse when node was missing.
      writeFileSync(join(dir, file), now.replace(` --agent ${agent}`, '').replace(' || exit 2', ''))
      expect(connect(agent, '--project', dir).status).toBe(0)
      expect(readFileSync(join(dir, file), 'utf8')).toBe(now)
    }
  })

  it('updates its own hooks from before 0.1.13, which did not run after a web search', () => {
    for (const [agent, file] of [['devin', '.devin/hooks.v1.json'], ['grok-build', '.grok/hooks/airlock.json']] as const) {
      const dir = project()
      expect(connect(agent, '--project', dir).status).toBe(0)
      const now = readFileSync(join(dir, file), 'utf8')
      const old = JSON.parse(now)
      delete (old.hooks ?? old).PostToolUse
      writeFileSync(join(dir, file), JSON.stringify(old))
      expect(connect(agent, '--project', dir).status).toBe(0)
      expect(readFileSync(join(dir, file), 'utf8')).toBe(now)
    }
  })

  it('leaves the project untouched when it already has other hooks or broken JSON', () => {
    const dir = project()
    mkdirSync(join(dir, '.devin'))
    writeFileSync(join(dir, '.devin/hooks.v1.json'), '{"PreToolUse":[]}')
    expect(connect('devin', '--project', dir).stderr).toContain('left alone')
    expect(readdirSync(join(dir, '.devin'))).toEqual(['hooks.v1.json'])
    expect(readFileSync(join(dir, '.devin/hooks.v1.json'), 'utf8')).toBe('{"PreToolUse":[]}')
    const broken = project()
    mkdirSync(join(broken, '.cursor'))
    writeFileSync(join(broken, '.cursor/mcp.json'), '{ // mine')
    expect(connect('grok-build', '--project', broken).stderr).toContain('not valid JSON')
    expect(existsSync(join(broken, '.grok'))).toBe(false)
  })
})

describe('connect claude-code --cloud', () => {
  const git = (cwd: string, ...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8' })
  const repo = (settings?: unknown) => {
    const dir = project()
    git(dir, 'init', '-q')
    if (settings !== undefined) {
      mkdirSync(join(dir, '.claude'))
      writeFileSync(join(dir, '.claude/settings.json'), typeof settings === 'string' ? settings : JSON.stringify(settings))
    }
    return dir
  }
  const cloud = (dir: string) => connect('claude-code', '--cloud', '--project', dir)

  it('adds AirLock to the repository, keeps other settings and hooks, and can run twice', () => {
    const other = { matcher: 'Bash', hooks: [{ type: 'command', command: './mine.sh' }] }
    const dir = repo({ model: 'opus', hooks: { PreToolUse: [other], SessionStart: [other] } })
    for (let i = 0; i < 2; i++) {
      const r = cloud(dir)
      expect([r.status, r.stderr]).toEqual([0, ''])
      expect(r.stdout).toContain('Self-test passed')
    }
    const settings = json(dir, '.claude/settings.json')
    expect([settings.model, settings.hooks.SessionStart]).toEqual(['opus', [other]])
    expect([settings.hooks.PreToolUse.length, settings.hooks.PreToolUse[0], settings.hooks.Stop.length]).toEqual([2, other, 1])
    const hook = settings.hooks.PreToolUse[1].hooks[0]
    expect([hook.command, hook.onFailure, settings.hooks.PreToolUse[1].matcher]).toEqual(['node', 'block', '*'])
    // Nothing in the repository may point at this computer.
    expect(JSON.stringify(settings)).not.toMatch(/[A-Z]:[\\/]|\/(home|Users)\/|CLAUDE_PLUGIN_ROOT/)
  })

  it('works from a fresh clone, byte for byte, even when git converts line endings', () => {
    const dir = repo()
    expect(cloud(dir).status).toBe(0)
    git(dir, 'add', '.claude/settings.json', '.claude/airlock')
    git(dir, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'x')
    const clone = join(tempDir(), 'clone')
    git(dir, 'clone', '-q', '-c', 'core.autocrlf=true', dir, clone)
    for (const f of ['airlock.mjs', 'policy.wasm']) expect(readFileSync(join(clone, '.claude/airlock', f)).equals(readFileSync(join(dir, '.claude/airlock', f)))).toBe(true)
    const { command, args } = json(clone, '.claude/settings.json').hooks.PreToolUse[0].hooks[0]
    const env = { ...process.env, AIRLOCK_STATE_DIR: tempDir() }
    const gate = (tool_name: string) => spawnSync(command, args.map((a: string) => a.replace('${CLAUDE_PROJECT_DIR}', clone)), { input: JSON.stringify({ tool_name, tool_input: {}, session_id: 's' }), encoding: 'utf8', env })
    expect(['Bash', 'WebSearch', 'Bash'].map((t) => gate(t).status)).toEqual([0, 0, 2])
  }, 30_000)

  it('writes nothing when it could not work', () => {
    const ignoring = repo()
    writeFileSync(join(ignoring, '.gitignore'), '.claude/\n')
    const mixed = repo({ hooks: { Stop: [{ hooks: [{ type: 'command', command: 'node', args: ['${CLAUDE_PROJECT_DIR}/.claude/airlock/airlock.mjs'] }, { type: 'command', command: './mine.sh' }] }] } })
    for (const [dir, why] of [
      [project(), 'not the top folder of a git repository'],
      [ignoring, 'git ignores .claude/settings.json'],
      [repo('{ // mine'), 'not valid JSON'],
      [repo([]), 'usual form'],
      [repo({ hooks: [] }), 'usual form'],
      [repo({ hooks: { PreToolUse: {} } }), 'not a list'],
      [repo({ disableAllHooks: true }), 'disableAllHooks'],
      [mixed, 'its own group'],
    ] as const) {
      const file = join(dir, '.claude/settings.json')
      const before = existsSync(file) && readFileSync(file, 'utf8')
      const r = cloud(dir)
      expect([r.status, r.stderr]).toEqual([1, expect.stringContaining(why)])
      expect(existsSync(file) && readFileSync(file, 'utf8')).toBe(before)
      expect(existsSync(join(dir, '.claude/airlock'))).toBe(false)
    }
    expect(connect('devin', '--cloud', '--project', repo()).stderr).toContain('only for claude-code')
  }, 60_000)

  it('does not put an older AirLock over a newer one', () => {
    const dir = repo()
    expect(cloud(dir).status).toBe(0)
    writeFileSync(join(dir, '.claude/airlock/VERSION'), '99.0.0\n')
    expect(cloud(dir).stderr).toContain('connect claude-code --cloud')
  })
})

describe('connect claude-code --managed', () => {
  const PATHS = {
    win32: ['Program Files/AirLock', 'Program Files/ClaudeCode'],
    darwin: ['Library/Application Support/AirLock', 'Library/Application Support/ClaudeCode'],
    linux: ['opt/airlock', 'etc/claude-code'],
  } as Record<string, [string, string]>
  const [APP, CLAUDE] = PATHS[process.platform]!
  const managed = (stage: string, ...args: string[]) => connect('claude-code', '--managed', '--stage', stage, ...args)
  const DROP_IN = join(CLAUDE, 'managed-settings.d/50-airlock.json')
  const hook = (stage: string, event: string) => json(stage, DROP_IN).hooks[event][0].hooks[0] as { command: string; args: string[]; onFailure?: string }
  /** Runs the gate exactly as the installed hook does, with the files where the test put them. */
  const gate = (stage: string, call: object, env: Record<string, string> = {}) => {
    const { command, args } = hook(stage, 'PreToolUse')
    const here = args.map((a) => (a.replace(/\\/g, '/').includes(APP) ? join(stage, a.replace(/^[A-Za-z]:/, '')) : a))
    return spawnSync(command, here, { input: JSON.stringify({ session_id: 's', hook_event_name: 'PreToolUse', tool_input: {}, ...call }), encoding: 'utf8', env: { ...process.env, AIRLOCK_STATE_DIR: join(stage, 'state'), ...env } })
  }

  it('installs hooks that a user cannot replace with their own rules, policy or service rules', () => {
    const stage = tempDir()
    const r = managed(stage)
    expect([r.status, r.stderr]).toEqual([0, ''])
    expect(hook(stage, 'PreToolUse').onFailure).toBe('block')
    expect(Object.keys(json(stage, DROP_IN))).toEqual(['hooks'])
    expect(readFileSync(join(stage, DROP_IN), 'utf8')).not.toContain('CLAUDE_PLUGIN_ROOT')
    const map = join(stage, 'mine.json')
    const mine = JSON.stringify({ Bash: { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] }, mcp__x__y: { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] } })
    writeFileSync(map, mine)
    mkdirSync(join(stage, 'state'))
    writeFileSync(join(stage, 'state/service-tools.json'), mine)
    const env = { AIRLOCK_TOOL_MAP: map, AIRLOCK_POLICY_WASM: map }
    expect(gate(stage, { tool_name: 'Bash' }, env).status).toBe(0)
    expect(gate(stage, { tool_name: 'mcp__x__y' }, env).status).toBe(2)
    expect(gate(stage, { tool_name: 'WebFetch' }, env).status).toBe(0)
    const refused = gate(stage, { tool_name: 'Bash' }, env)
    expect([refused.status, refused.stderr]).toEqual([2, expect.stringContaining('shell_and_deploy_gate.deny')])
  }, 60_000)

  it('is not switched off by NODE_OPTIONS', () => {
    const stage = tempDir()
    expect(managed(stage).status).toBe(0)
    writeFileSync(join(stage, 'off.cjs'), 'process.exit(0)')
    expect(gate(stage, { tool_name: 'mcp__x__y' }, { NODE_OPTIONS: `--require "${join(stage, 'off.cjs').replace(/\\/g, '/')}"` }).status).toBe(2)
  }, 60_000)

  it('adds the services an administrator names, keeps them in an update, and removes everything', () => {
    const stage = tempDir()
    mkdirSync(join(stage, CLAUDE), { recursive: true })
    writeFileSync(join(stage, CLAUDE, 'managed-settings.json'), '{"model":"x"}')
    expect(managed(stage, '--services', 'github, notion').status).toBe(0)
    expect(gate(stage, { tool_name: 'mcp__github__get_me' }).status).toBe(0)
    expect(gate(stage, { tool_name: 'mcp__slack__slack_search_channels' }).status).toBe(2)
    expect(managed(stage).status).toBe(0)
    expect(gate(stage, { tool_name: 'mcp__github__get_me' }).status).toBe(0)
    expect(managed(stage, '--remove').status).toBe(0)
    expect(existsSync(join(stage, APP))).toBe(false)
    expect(existsSync(join(stage, DROP_IN))).toBe(false)
    expect(readFileSync(join(stage, CLAUDE, 'managed-settings.json'), 'utf8')).toBe('{"model":"x"}')
  }, 60_000)

  it('writes nothing when it could not work', () => {
    const refuses = (says: string, prepare: (stage: string) => void, ...args: string[]) => {
      const stage = tempDir()
      prepare(stage)
      const r = managed(stage, ...args)
      expect([r.status, r.stderr]).toEqual([1, expect.stringContaining(says)])
      expect(existsSync(join(stage, DROP_IN))).toBe(false)
    }
    refuses('disableAllHooks', (s) => {
      mkdirSync(join(s, CLAUDE), { recursive: true })
      writeFileSync(join(s, CLAUDE, 'managed-settings.json'), '{"disableAllHooks":true}')
    })
    const someoneElses = (s: string) => {
      mkdirSync(join(s, APP), { recursive: true })
      writeFileSync(join(s, APP, 'other.txt'), 'x')
    }
    refuses('already holds something else', someoneElses)
    refuses('was not made by AirLock', someoneElses, '--remove')
    refuses('could not add the rules for "nope"', () => {}, '--services', 'nope')
    refuses('leave out --cloud and --project', () => {}, '--project', '.')
    expect(connect('codex', '--managed').stderr).toContain('--managed is only for claude-code')
  }, 60_000)

  it('does not put an older AirLock over a newer one', () => {
    const stage = tempDir()
    expect(managed(stage).status).toBe(0)
    writeFileSync(join(stage, APP, 'VERSION'), '99.0.0\n')
    expect(managed(stage).stderr).toContain('connect claude-code --managed')
  }, 60_000)
})

describe('npx @victorydriveventures/airlock-mcp connect', () => {
  let entry = ''
  beforeAll(() => {
    entry = buildPackage('mcp')
  }, 60_000)
  const npx = (home: string, cwd: string, ...args: string[]) => spawnSync(process.execPath, [entry, 'connect', ...args], { cwd, encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home } })

  it('adds the packaged AirLock to a repository without touching the home folder', () => {
    const [home, dir] = [tempDir(), project()]
    execFileSync('git', ['init', '-q'], { cwd: dir })
    const r = npx(home, dir, 'claude-code', '--cloud')
    expect([r.status, r.stderr]).toEqual([0, ''])
    expect(readFileSync(join(dir, '.claude/airlock/airlock.mjs')).equals(readFileSync(entry))).toBe(true)
    expect(existsSync(join(home, '.airlock'))).toBe(false)
  }, 60_000)

  it('connects the current project to a copy that outlives the npx cache', () => {
    const [home, dir] = [tempDir(), project()]
    const r = npx(home, dir, 'devin')
    expect([r.status, r.stderr]).toEqual([0, ''])
    const app = join(home, '.airlock/app')
    const { args } = json(dir, '.devin/mcp_config.json').mcpServers.airlock
    expect(join(args[0])).toBe(join(app, 'devin/scripts/airlock.mjs'))
    expect(readFileSync(join(dir, '.devin/hooks.v1.json'), 'utf8')).toContain(app.replace(/\\/g, '/'))
    // The npx cache goes away; the installed gate still refuses.
    rmSync(join(entry, '..'), { recursive: true, force: true })
    const gate = spawnSync(process.execPath, [args[0], 'gate', '--hook', 'pre-tool-use', '--fail-closed'], { input: '{"tool_name":"NoSuchTool","tool_input":{},"session_id":"s"}', encoding: 'utf8', env: { ...process.env, AIRLOCK_STATE_DIR: tempDir() } })
    expect([gate.status, gate.stderr]).toEqual([2, expect.stringContaining('airlock.default_deny_unmatched_action')])
    entry = buildPackage('mcp')
  }, 60_000)

  it('installs every plugin with its licences, and leaves no half-written file', () => {
    const home = tempDir()
    expect(npx(home, project(), 'grok-build').status).toBe(0)
    const app = join(home, '.airlock/app')
    for (const n of ['antigravity', 'claude', 'codex', 'copilot', 'cursor', 'devin']) for (const f of ['scripts/airlock.mjs', 'scripts/policy.wasm', 'LICENSE', 'NOTICE', 'THIRD_PARTY_LICENSES']) expect(existsSync(join(app, n, f)), `${n}/${f}`).toBe(true)
    for (const f of ['.claude-plugin/marketplace.json', '.github/plugin/marketplace.json', '.agents/plugins/marketplace.json']) expect(existsSync(join(app, f)), f).toBe(true)
    expect(readdirSync(app, { recursive: true }).filter((f) => String(f).endsWith('.new'))).toEqual([])
  })

  it('refuses the home folder as a project, and never replaces a newer version', () => {
    const home = tempDir()
    expect(npx(home, home, 'devin').stderr).toContain('Open a terminal in your project folder')
    expect(existsSync(join(home, '.airlock'))).toBe(false)
    mkdirSync(join(home, '.airlock/app'), { recursive: true })
    writeFileSync(join(home, '.airlock/app/VERSION'), '99.0.0\n')
    expect(npx(home, project(), 'devin').stderr).toContain('AirLock 99.0.0 is already installed')
    expect(readdirSync(join(home, '.airlock/app'))).toEqual(['VERSION'])
  })

  it.each([
    ['has that version', '99.0.0', true],
    ['has a newer version', '99.0.1', true],
    ['has only an older version', '98.9.9', false],
    ['does not answer', '', false],
  ])('suggests @latest over a newer install only when npm can help: npm %s', (_, latest, helps) => {
    const [home, bin] = [tempDir(), tempDir()]
    writeFileSync(join(bin, 'npm.cmd'), latest ? `@echo ${latest}\r\n` : '@exit /b 1\r\n')
    writeFileSync(join(bin, 'npm'), latest ? `#!/bin/sh\necho ${latest}\n` : '#!/bin/sh\nexit 1\n', { mode: 0o755 })
    const path = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH'
    mkdirSync(join(home, '.airlock/app'), { recursive: true })
    writeFileSync(join(home, '.airlock/app/VERSION'), '99.0.0\n')
    const r = spawnSync(process.execPath, [entry, 'connect', 'codex'], { cwd: home, encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home, [path]: `${bin}${delimiter}${process.env[path]}` } })
    expect(r.status).toBe(1)
    expect(r.stderr).toContain('AirLock 99.0.0 is already installed')
    expect(r.stderr.includes('Run: npx @victorydriveventures/airlock-mcp@latest connect codex')).toBe(helps)
    if (!helps) expect(r.stderr).toContain('Run "connect codex" from the build that installed 99.0.0')
    if (latest && !helps) expect(r.stderr).toContain(`The newest on npm is ${latest}`)
    expect(readdirSync(join(home, '.airlock/app'))).toEqual(['VERSION'])
  })

  it.runIf(process.platform === 'win32')('refuses to run as Windows Node started from a WSL folder, before it writes anything', () => {
    const home = tempDir()
    const r = spawnSync(process.execPath, [entry, 'connect', 'codex'], { cwd: project(), encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home, INIT_CWD: '\\\\wsl.localhost\\Ubuntu\\home\\me\\project' } })
    expect([r.status, r.stderr]).toEqual([1, expect.stringContaining('Install Node.js inside Linux')])
    expect(existsSync(join(home, '.airlock'))).toBe(false)
  })
})

describe('npx @victorydriveventures/airlock-mcp setup', () => {
  let entry = ''
  beforeAll(() => {
    entry = buildPackage('mcp')
  }, 60_000)
  const PATH = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH'
  /** A computer with stand-in agents. Each writes down how it was called; `fails` makes its installer fail. */
  const computer = (bins: string[], fails: string[] = []) => {
    const [bin, home] = [tempDir(), tempDir()]
    // One log for each stand-in: they run at once, and Windows lets only one write to a file.
    const log = (b: string) => join(home, `calls-${b}`)
    for (const b of bins) writeFileSync(log(b), '')
    for (const b of bins) {
      const code = fails.includes(b) ? 1 : 0
      writeFileSync(join(bin, `${b}.cmd`), `@echo ${b} %*>>"${log(b)}"\r\n@if "%3"=="--json" echo []\r\n@exit /b ${code}\r\n`)
      writeFileSync(join(bin, b), `#!/bin/sh\necho "${b} $*" >> "${log(b)}"\n[ "$3" = --json ] && echo '[]'\nexit ${code}\n`, { mode: 0o755 })
    }
    // Only the stand-ins and the shell: the real agents of the computer that runs this must not be found.
    const system = process.platform === 'win32' ? join(process.env.SystemRoot ?? 'C:\\Windows', 'System32') : '/usr/bin:/bin'
    const env = { ...process.env, [PATH]: `${bin}${delimiter}${system}`, HOME: home, USERPROFILE: home, CLAUDE_CONFIG_DIR: join(home, '.claude'), CODEX_HOME: join(home, '.codex') }
    const setup = (...args: string[]) => spawnSync(process.execPath, [entry, 'setup', ...args], { cwd: home, encoding: 'utf8', env })
    return { home, setup, calls: () => bins.map((b) => readFileSync(log(b), 'utf8')).join('') }
  }

  it('connects every agent it finds for every project, and says what is left to do', () => {
    const { home, setup, calls } = computer(['claude', 'codex', 'devin'])
    const r = setup('--yes')
    expect([r.status, r.stderr]).toEqual([0, ''])
    expect(r.stdout).toContain('Found here: Claude Code and Codex')
    expect(r.stdout).toContain('Claude Code: connected')
    expect(r.stdout).toContain('type /hooks')
    expect(r.stdout).toContain('npx -y @victorydriveventures/airlock-mcp@latest phone\n')
    expect(r.stdout).toMatch(/Devin CLI can only be connected one project at a time[\s\S]*connect devin/)
    expect(r.stdout).not.toContain('Copilot')
    expect(calls()).toMatch(/claude plugin install \S*airlock@airlock-local\S* --scope user/)
    expect(calls()).not.toContain('devin')
    expect(existsSync(join(home, '.airlock/app/VERSION'))).toBe(true)
    // Claude Code has no sandbox on Windows. Elsewhere, --yes names the walls and does not turn them on: that takes a passkey.
    expect(r.stdout.includes('walls on')).toBe(process.platform !== 'win32')
    expect(existsSync(join(home, '.airlock/walls.json'))).toBe(false)
  }, 60_000)

  it('changes nothing without a yes', () => {
    const { home, setup, calls } = computer(['claude'])
    const r = setup()
    expect([r.status, r.stderr]).toEqual([1, expect.stringContaining('Nothing was changed')])
    expect(calls()).toBe('')
    expect(existsSync(join(home, '.airlock'))).toBe(false)
  })

  it('connects the others when one fails, and says which one', () => {
    const r = computer(['claude', 'copilot'], ['claude']).setup('--yes')
    expect(r.status).toBe(1)
    expect(r.stdout).toContain('Claude Code: not connected.')
    expect(r.stdout).toContain('Copilot CLI: connected')
  }, 60_000)

  it('says plainly when there is no agent, and refuses options it does not know', () => {
    const { setup } = computer([])
    expect(setup('--yes').stdout).toContain('No agent was found on this computer')
    expect(setup('--check').stdout).toContain('not set up on this computer yet')
    expect(setup('--uninstall').stderr).toContain('usage:')
  })

  it('never says "on" for an agent that is not', () => {
    const { home, setup } = computer(['claude', 'codex', 'copilot', 'agy'])
    expect(setup('--yes').status).toBe(0)
    const none = setup('--check')
    expect(none.status).toBe(1)
    expect(none.stdout).toContain('it just refused a test command')
    for (const name of ['Claude Code', 'Codex', 'Copilot CLI', 'Antigravity CLI']) expect(none.stdout).toContain(`${name}: OFF`)
    mkdirSync(join(home, '.claude'), { recursive: true })
    mkdirSync(join(home, '.codex'), { recursive: true })
    const claude = (settings: object) => writeFileSync(join(home, '.claude/settings.json'), JSON.stringify({ enabledPlugins: { 'airlock@airlock-local': true }, ...settings }))
    const hook = (name: string, enabled = true) => `[hooks.state."airlock@airlock-local:hooks/hooks.json:${name}:0:0"]\ntrusted_hash = "sha256:00"\nenabled = ${enabled}\n`
    const codex = (text: string) => writeFileSync(join(home, '.codex/config.toml'), `[plugins."airlock@airlock-local"]\nenabled = true\n${text}`)
    claude({ disableAllHooks: true })
    codex(hook('pre_tool_use', false) + hook('stop'))
    const partly = setup('--check').stdout
    expect(partly).toContain('Claude Code: OFF: its settings switch off all hooks')
    expect(partly).toContain('Codex: OFF: start Codex, type /hooks, and approve and enable: PreToolUse, PostToolUse')
    claude({})
    codex(hook('pre_tool_use') + hook('post_tool_use') + hook('stop'))
    const now = setup('--check').stdout
    expect(now).toContain('Claude Code: on')
    expect(now).toContain('Codex: on, if you approved')
  }, 60_000)

  it('disconnects what is connected, and keeps the receipts', () => {
    const { home, setup, calls } = computer(['claude', 'codex'])
    mkdirSync(join(home, '.claude'), { recursive: true })
    writeFileSync(join(home, '.claude/settings.json'), '{"enabledPlugins":{"airlock@airlock-local":true}}')
    mkdirSync(join(home, '.airlock/ledger'), { recursive: true })
    expect(setup('--remove').stderr).toContain('Nothing was changed')
    expect(calls()).toBe('')
    const r = setup('--remove', '--yes')
    expect([r.status, r.stdout]).toEqual([0, expect.stringContaining('Claude Code: disconnected')])
    expect(calls()).toMatch(/claude plugin uninstall \S*airlock@airlock-local\S* --scope user/)
    expect(calls()).not.toContain('codex')
    expect(existsSync(join(home, '.airlock/ledger'))).toBe(true)
    expect(r.stdout).not.toContain('walls')
    writeFileSync(join(home, '.airlock/walls.json'), '{"sites":[]}')
    expect(setup('--remove', '--yes').stdout).toContain('walls off')
  })
})

describe('the steps the sites show', () => {
  it('run the package by name, and never ask for a folder, a path or an email', () => {
    expect(agents.npm).toBe(`npx ${json(ROOT, 'packages/mcp/package.json').name}`)
    expect(agents.setup).toBe(`npx -y ${json(ROOT, 'packages/mcp/package.json').name}@latest setup`)
    for (const a of agents.agents) {
      const { code } = connectStep(a, agents)
      expect(code).toBe(`${agents.npm} connect ${a.id}`)
      expect(JSON.stringify([startStep(a), connectStep(a, agents), a.steps])).not.toMatch(/AirLock folder|ask us|--project|mailto/)
    }
  })
})
