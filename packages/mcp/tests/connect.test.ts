// SPDX-License-Identifier: Apache-2.0
// The one-command setup, as someone who was sent the folder runs it. The clients' own installers are not run here.
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { connectStep, startStep } from '../../../src/lib/agent-steps.mjs'
import agents from '../../../src/lib/agents.json'
import { buildPackage, ROOT, tempDir } from '../../cli/tests/helpers'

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

  it('knows every agent the site lists, with the arguments the site shows', () => {
    const usage = connect().stderr
    for (const a of agents.agents) {
      expect(usage).toContain(a.id)
      const { code } = connectStep(a, { ...agents, published: false })
      expect(code.startsWith(`node connect.mjs ${a.id}`)).toBe(true)
      const wrong = code.includes('--project') ? connect(a.id) : connect(a.id, '--project', share)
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

describe('npx @victorydriveventures/airlock-mcp connect', () => {
  let entry = ''
  beforeAll(() => {
    entry = buildPackage('mcp')
  }, 60_000)
  const npx = (home: string, cwd: string, ...args: string[]) => spawnSync(process.execPath, [entry, 'connect', ...args], { cwd, encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home } })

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
})

describe('the steps the sites show', () => {
  it('switch from the folder to npx when, and only when, the package is marked as published', () => {
    for (const a of agents.agents) {
      expect(startStep(a, { ...agents, published: false }).request).toBe(true)
      const live = { ...agents, published: true }
      expect(startStep(a, live).request).toBe(false)
      expect(connectStep(a, live).code).toBe(`npx @victorydriveventures/airlock-mcp connect ${a.id}`)
    }
    expect(json(ROOT, 'packages/mcp/package.json').name).toBe(agents.npm.replace('npx ', ''))
  })
})
