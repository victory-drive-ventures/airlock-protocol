// SPDX-License-Identifier: Apache-2.0
// The wrappers must stay thin: wiring only, every command pointing at one entrypoint.
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, symlinkSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { ROOT, run, tempDir } from '../../cli/tests/helpers'

const files = (dir: string) => readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name).slice(dir.length + 1).replace(/\\/g, '/')).sort()
const read = (dir: string, f: string) => readFileSync(join(dir, f), 'utf8').replace(/\r\n/g, '\n')
const PLUGINS = resolve(ROOT, 'plugins')
const NAMES = ['antigravity', 'claude', 'codex', 'copilot', 'cursor', 'devin']
type Command = { command: string; args?: string[]; plugin: string }
const commands = (dir: string): Command[] => {
  const found: Command[] = []
  for (const f of files(dir).filter((x) => x.endsWith('.json'))) {
    const visit = (n: unknown): void => {
      if (n === null || typeof n !== 'object') return
      // Copilot's own hooks name the program in `exec`.
      const command = (n as Command).command ?? (n as { exec?: unknown }).exec
      if (typeof command === 'string') found.push({ ...(n as Command), command, plugin: f.split('/')[0]! })
      Object.values(n).forEach(visit)
    }
    visit(JSON.parse(read(dir, f)))
  }
  return found
}
const line = (c: Command) => [c.command, ...(c.args ?? [])].join(' ')

const HOOK = 'gate --hook pre-tool-use --fail-closed'
const AGENT: Record<string, string> = { antigravity: 'antigravity', claude: 'claude-code', codex: 'codex', copilot: 'copilot', cursor: 'grok-build', devin: 'devin' }
const OBSERVE: Record<string, string> = { claude: 'observe --hook post-tool-use --agent claude-code', codex: 'observe --hook post-tool-use --agent codex', antigravity: 'observe --hook post-tool-use --agent antigravity', cursor: 'observe --hook post-tool-use --agent grok-build', devin: 'observe --hook post-tool-use --agent devin' }
// Claude Code only: a message from another session arrives as a prompt.
const PROMPT = 'observe --hook user-prompt-submit --agent claude-code'
const SEAL = 'receipt seal --ledger opfs'
// What the client's shell does when node cannot run. Codex, Claude Code and Grok Build have a setting for it instead.
const GUARD: Record<string, string> = { antigravity: ' || cat ./unavailable.json || type unavailable.json', devin: ' || exit 2' }

describe('plugins/', () => {
  it('has six wrappers that hold nothing but JSON', () => {
    expect(readdirSync(PLUGINS, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).sort()).toEqual(NAMES)
    expect(files(PLUGINS).filter((f) => !f.endsWith('.json')).sort()).toEqual(['README.md'])
  })

  it('answers each client in the protocol it enforces', () => {
    // Antigravity reads a deny object. Exit 2 blocks in the others; Copilot also reads its own object for the reason.
    const output: Record<string, string> = { antigravity: ' --output agent-plugins', copilot: ' --output copilot' }
    const gates = commands(PLUGINS).filter((c) => line(c).includes(' gate '))
    expect([...new Set(gates.map((c) => c.plugin))].sort()).toEqual(NAMES)
    // Evidence after the fact, where the client's post-tool events were checked. It never stands in for the gate.
    const observers = commands(PLUGINS).filter((c) => line(c).includes(' observe '))
    expect(observers.map((c) => c.plugin)).toEqual(['antigravity', ...Array(6).fill('claude'), 'codex', 'cursor', 'devin'])
    expect(observers.filter((c) => line(c).endsWith(PROMPT)).map((c) => c.plugin)).toEqual(['claude', 'claude'])
    for (const c of observers) expect(line(c).endsWith(OBSERVE[c.plugin]!) || line(c).endsWith(PROMPT)).toBe(true)
    for (const c of gates) expect(line(c).endsWith(`${HOOK} --agent ${AGENT[c.plugin]}` + (output[c.plugin] ?? '') + (GUARD[c.plugin] ?? ''))).toBe(true)
  })

  it('blocks when node is missing: by a client setting, or by the hook command itself', () => {
    const hook = (f: string) => JSON.stringify(JSON.parse(read(PLUGINS, f)))
    expect(hook('claude/hooks/hooks.json')).toContain('"onFailure":"block"')
    expect(hook('codex/hooks/hooks.json')).toContain('"onFailure":"block"')
    expect(hook('cursor/hooks.grok.json')).toContain('"failClosed":true')
    // Copilot refuses a call when a hook in its own format cannot start, but not one in the Agent Plugins format.
    const copilot = ['plugin.json', 'hooks.json', 'mcp.json'].map((f) => JSON.parse(read(PLUGINS, `copilot/${f}`)))
    expect(copilot.map((f) => f.$schema)).toEqual([undefined, undefined, undefined])
    expect([copilot[0].hooks, copilot[0].mcpServers, copilot[1].version]).toEqual(['hooks.json', 'mcp.json', 1])
    expect(copilot[1].hooks.PreToolUse).toEqual([expect.objectContaining({ type: 'command', exec: 'node' })])
    // The default shell here is sh on Linux and macOS and cmd.exe on Windows, as Antigravity documents for its hooks.
    // Without node on the PATH; the shell itself is found by its full path.
    const PATH = process.platform === 'win32' ? join(process.env.SystemRoot!, 'System32') : join(tempDir(), 'bin')
    if (process.platform !== 'win32') {
      mkdirSync(PATH)
      symlinkSync('/bin/cat', join(PATH, 'cat'))
    }
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toUpperCase() !== 'PATH'))
    const without = (plugin: string) => {
      const c = commands(PLUGINS).find((x) => x.plugin === plugin && line(x).includes(' gate '))!
      return spawnSync(line(c), { shell: true, cwd: join(PLUGINS, plugin), encoding: 'utf8', input: '{}', env: { ...env, PATH } })
    }
    const devin = without('devin')
    expect([devin.status, devin.stderr]).toEqual([2, expect.stringMatching(/node/)])
    const agy = without('antigravity')
    expect(agy.status).toBe(0)
    expect(JSON.parse(agy.stdout)).toEqual({ decision: 'deny', reason: expect.stringContaining('Node.js') })
  })

  it('declares Agent Plugins 1.1 only where the client enforces its hooks', () => {
    const portable = files(PLUGINS).filter((f) => f.endsWith('.json') && read(PLUGINS, f).includes('agent-plugins.org/schemas/'))
    expect([...new Set(portable.map((f) => f.split('/')[0]))].sort()).toEqual(['devin'])
  })
})

describe('build-plugins', () => {
  const out = tempDir()
  beforeAll(() => {
    if (!existsSync(join(ROOT, 'packages/mcp/dist/index.js'))) execFileSync(process.execPath, ['scripts/build-package.mjs', 'mcp'], { cwd: ROOT })
    execFileSync(process.execPath, [join(ROOT, 'scripts/build-plugins.mjs'), '--out', out])
  }, 60_000)

  it('gives every plugin its own entrypoint and points every command at it', () => {
    const all = commands(out)
    expect([...new Set(all.map((c) => c.plugin))].sort()).toEqual(NAMES)
    for (const c of all) {
      const m = /^node (?:"([^"]+)"|(\S+)) (.*)$/.exec(line(c).replace(/\$\{(CLAUDE_)?PLUGIN_ROOT\}/, join(out, c.plugin)))!
      expect(resolve(out, c.plugin, m[1] ?? m[2]!)).toBe(resolve(out, c.plugin, 'scripts/airlock.mjs'))
      const guard = GUARD[c.plugin] ?? ''
      expect(['--stdio', `${HOOK} --agent ${AGENT[c.plugin]}${guard}`, `${HOOK} --agent ${AGENT[c.plugin]} --output agent-plugins${guard}`, `${HOOK} --agent copilot --output copilot`, SEAL, `${SEAL} --output agent-plugins`, ...(OBSERVE[c.plugin] ? [OBSERVE[c.plugin]] : []), ...(c.plugin === 'claude' ? [PROMPT, 'question --hook permission-request --agent claude-code'] : [])]).toContain(m[3])
    }
    for (const n of NAMES) for (const f of ['airlock.mjs', 'policy.wasm']) expect(existsSync(join(out, n, 'scripts', f))).toBe(true)
  })

  it('leaves no placeholder and lists marketplaces that resolve', () => {
    for (const f of files(out).filter((x) => x.endsWith('.json'))) expect(read(out, f)).not.toContain('{{')
    for (const f of ['.claude-plugin/marketplace.json', '.github/plugin/marketplace.json', '.agents/plugins/marketplace.json']) {
      const { source } = JSON.parse(read(out, f)).plugins[0]
      expect(existsSync(join(out, source.path ?? source))).toBe(true)
    }
  })

  it('gates a call from a copied plugin folder', async () => {
    const r = await run(join(out, 'codex/scripts/airlock.mjs'), HOOK.split(' '), JSON.stringify({ tool_name: 'NoSuchTool', tool_input: {}, session_id: 's' }), { AIRLOCK_STATE_DIR: tempDir() })
    expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('airlock.default_deny_unmatched_action')])
  }, 30_000)
})

describe('release metadata', () => {
  it('keeps server.json, package.json and the namespace in step', () => {
    const server = JSON.parse(read(ROOT, 'packages/mcp/server.json'))
    const pkg = JSON.parse(read(ROOT, 'packages/mcp/package.json'))
    expect(server.name).toBe('com.victorydriveventures/airlock')
    expect(pkg.mcpName).toBe(server.name)
    expect([server.version, server.packages[0].version]).toEqual([pkg.version, pkg.version])
    expect(server.packages[0].identifier).toBe(pkg.name)
    expect(server.description.length).toBeLessThanOrEqual(100)
  })

  it('refuses to publish without the human release gate', () => {
    const cwd = join(ROOT, 'packages/mcp')
    expect(JSON.parse(read(cwd, 'package.json')).scripts.prepublishOnly).toBe('node ../../scripts/daybreak-gate.mjs')
    expect(() => execFileSync(process.execPath, ['../../scripts/daybreak-gate.mjs'], { cwd, env: { ...process.env, npm_config_dry_run: '', AIRLOCK_DAYBREAK_RELEASE: 'yes' }, stdio: 'pipe' })).toThrow(/gate: daybreak/)
    // The link to the source, which npm shows on the package's page.
    expect(JSON.parse(read(cwd, 'package.json')).repository.url).toBe('git+https://github.com/victory-drive-ventures/airlock-protocol.git')
    // npm never publishes a private package. This one is only the source of the commands.
    expect(JSON.parse(read(ROOT, 'packages/cli/package.json')).private).toBe(true)
  })

  it('ships one opt-in model profile and no weights', () => {
    expect(files(join(ROOT, 'profiles').replace(/[\\/]$/, ''))).toEqual(['models/gemma4-edge.yaml'])
    expect(existsSync(join(ROOT, 'packages/cli/package.json'))).toBe(true)
    for (const p of ['cli', 'mcp']) expect(JSON.parse(read(ROOT, `packages/${p}/package.json`)).dependencies).toBeUndefined()
  })
})
