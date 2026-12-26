// SPDX-License-Identifier: Apache-2.0
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { beforeAll, describe, expect, it } from 'vitest'
import { loadPolicy, type LoadedPolicy } from '@open-policy-agent/opa-wasm'
import type { Decision } from './airlock'
import { CATALOG, RULE_RISK } from './marketplace'
import { MCP_DROP_IN, PLATFORMS, buildHookRollout, buildRollout, enterpriseToolMap, mapFileName, type Platform } from './enterpriseDeploy'

let policy: LoadedPolicy
const decide = (input: object) => (policy.evaluate(input) as Array<{ result: Decision }>)[0].result
const PIN = 'a'.repeat(64)
const byId = (...ids: string[]) => ids.map((id) => CATALOG.find((c) => c.id === id)!)

beforeAll(async () => {
  policy = await loadPolicy(readFileSync(fileURLToPath(new URL('../../public/policy.wasm', import.meta.url))))
})

describe('buildRollout', () => {
  for (const { id: platform, installDir, managedDir } of PLATFORMS) {
    it(`wraps every approved server in the proxy on ${platform}`, () => {
      const b = buildRollout({ approved: byId('payments', 'mail'), blocked: byId('shell'), platform: platform as Platform, policySha256: PIN })
      const mcp = JSON.parse(b.managedMcp) as { mcpServers: Record<string, { command: string; args: string[]; env: Record<string, string> }> }
      expect(Object.keys(mcp.mcpServers).sort()).toEqual(['mail', 'payments'])
      const dir = installDir.replace(/\\/g, '/')
      for (const [name, s] of Object.entries(mcp.mcpServers)) {
        expect(s.command).toBe('node')
        expect(s.args.slice(0, 4)).toEqual([`${dir}/airlock-mcp-proxy.mjs`, '--map', `${dir}/${mapFileName(name)}`, '--'])
        expect(s.env.AIRLOCK_STATE_DIR).toBeTruthy()
      }

      const settings = JSON.parse(b.managedSettings)
      expect(settings.allowManagedMcpServersOnly).toBe(true)
      expect(settings.allowedMcpServers).toEqual(Object.values(mcp.mcpServers).map((s) => ({ serverCommand: [s.command, ...s.args] })))
      expect(settings.deniedMcpServers).toEqual([{ serverName: 'shell' }])

      expect(b.maps.map((m) => m.problems)).toEqual([[], []])
      expect(b.script).toContain(PIN)
      expect(b.script).toContain(platform === 'windows' ? `$Managed = '${managedDir}'` : `MANAGED='${managedDir}'`)
    })
  }

  it('gates install on device posture before touching the filesystem', () => {
    for (const platform of ['windows', 'macos'] as const) {
      const { script } = buildRollout({ approved: byId('mail'), blocked: [], platform, policySha256: PIN, posture: { requireMdm: true, edrProcess: 'falcond' } })
      const posture = script.search(/device posture/i)
      expect(posture, platform).toBeGreaterThan(0)
      expect(posture, platform).toBeLessThan(script.indexOf(platform === 'windows' ? 'New-Item' : 'mkdir -p'))
      expect(script).toContain('falcond')
    }
    expect(() =>
      buildRollout({ approved: [], blocked: [], platform: 'macos', policySha256: PIN, posture: { requireMdm: true, edrProcess: "x'; reboot #" } }),
    ).toThrow()
  })

  it('refuses a policy pin that is not a SHA-256 hex digest', () => {
    expect(() => buildRollout({ approved: [], blocked: [], platform: 'linux', policySha256: "x'; rm -rf / #" })).toThrow()
  })
})

/** Whether the shell itself accepts the script. PowerShell is only checked where it is installed. */
function parses(script: string, windows: boolean) {
  const dir = mkdtempSync(join(tmpdir(), 'airlock-rollout-'))
  const file = join(dir, windows ? 's.ps1' : 's.sh')
  writeFileSync(file, script)
  const r = windows
    ? spawnSync('powershell.exe', ['-NoProfile', '-Command', `$e = $null; [void][Management.Automation.Language.Parser]::ParseFile('${file}', [ref]$null, [ref]$e); $e | ForEach-Object { $_.Message }; exit $e.Count`], { encoding: 'utf8' })
    : spawnSync('sh', ['-n', file], { encoding: 'utf8' })
  rmSync(dir, { recursive: true, force: true })
  return r.error ? '' : `${r.status || ''}${r.stdout}${r.stderr}`.trim()
}

describe('buildHookRollout', () => {
  for (const { id: platform, hookDir, installDir, managedDir } of PLATFORMS) {
    it(`pins one version and one policy, and gates before it changes anything, on ${platform}`, () => {
      const r = buildHookRollout({ platform, policySha256: PIN, services: ['github', 'slack'], posture: { requireMdm: true, edrProcess: 'falcond' } })
      const { version } = JSON.parse(readFileSync('packages/mcp/package.json', 'utf8')) as { version: string }
      const order = ['falcond', `airlock-mcp@${version}'`, PIN, 'connect claude-code --managed'].map((s) => r.script.indexOf(s))
      expect(order.every((at) => at > 0)).toBe(true)
      expect([...order].sort((a, b) => a - b)).toEqual(order)
      expect(r.script).toMatch(/--services '?github,slack/)
      expect(r.detect).toContain(`${hookDir}${platform === 'windows' ? '\\' : '/'}VERSION`)
      expect(r.detect).toContain(version)
      expect(r.uninstall).toMatch(/-Remove$|--remove$/)
      expect([parses(r.script, platform === 'windows'), parses(r.detect, platform === 'windows')]).toEqual(['', ''])
      // The two parts never share a folder or a file.
      const lock = buildRollout({ approved: byId('mail'), blocked: [], platform, policySha256: PIN })
      expect(parses(lock.script, platform === 'windows')).toBe('')
      expect(installDir).not.toBe(hookDir)
      expect(lock.script).not.toContain(`'${hookDir}'`)
      expect(lock.script).toContain(MCP_DROP_IN)
      expect(lock.script).not.toContain('managed-settings.json')
      expect(managedDir).toBeTruthy()
    }, 30_000)
  }

  it('refuses anything that could add to the script', () => {
    const ok = { platform: 'linux', policySha256: PIN } as const
    for (const bad of [{ policySha256: "x'; id #" }, { services: ["github'; id #"] }, { services: ['--remove'] }, { version: '1.0.0 && id' }, { version: 'latest' }, { posture: { requireMdm: true, edrProcess: "x'; id #" } }]) expect(() => buildHookRollout({ ...ok, ...bad })).toThrow()
  })
})

describe('enterpriseToolMap', () => {
  it('never lets a high-risk catalogue tool act without a human, and maps are valid', () => {
    for (const server of CATALOG) {
      const map = enterpriseToolMap(server)
      for (const [tool, e] of Object.entries(map)) {
        const input: Record<string, unknown> = { action: e.action, taint_lineage: e.taint_lineage }
        if (e.amount !== undefined) input.amount = e.amount
        else if (e.amount_arg) input.amount = Number.MAX_SAFE_INTEGER
        if (e.limit !== undefined) input.limit = e.limit
        const rule = e.action.startsWith('mcp.unmapped.') ? 'credential' : undefined
        const d = decide(input)
        // Enterprise posture: tainted session, worst-case amount. High-risk
        // actions (money, egress, shell, credentials) must not come back ALLOW.
        const risky = rule === 'credential' || /p2p|payout|refund|order|auction|booking|webhook|shell|deploy|unmapped/.test(e.action)
        if (risky) expect(d.status, `${server.id}/${tool} -> ${e.action}`).not.toBe('ALLOW')
      }
    }
    expect(Object.keys(RULE_RISK).length).toBeGreaterThan(0)
  })
})
