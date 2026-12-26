// SPDX-License-Identifier: Apache-2.0
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { validateToolMap } from '../../../src/lib/mcpImport'
import { SERVICES } from '../../../src/lib/services'
import { buildPackage, run, tempDir } from './helpers'

let entry = ''
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)

describe('airlock service', () => {
  it('lists every tool once, under a name the tool map accepts', () => {
    for (const s of SERVICES) {
      const all = Object.values(s.tools).flat()
      expect(new Set(all).size).toBe(all.length)
      expect(validateToolMap(Object.fromEntries(all.map((t) => [`mcp__${s.id}__${t}`, { action: 'a.b', taint_lineage: [] }])))).toEqual([])
      expect(s.at).toMatch(/^(https:\/\/|npx -y .+@\d|uvx .+@\d|node PATH_TO\/)/)
      expect(['server', 'docs', 'both', 'code']).toContain(s.list)
      // Claude Code writes every other character in a tool's name as an underscore, and the model accepts at most 128.
      for (const t of all) expect(`mcp__${s.id}__${t}`).toMatch(/^[A-Za-z0-9_-]{1,128}$/)
      expect(s.connect).toMatch(new RegExp(`^claude mcp add .*${s.id} `))
    }
  })

  it('judges each group as described, and refuses the rest', async () => {
    const env = { AIRLOCK_STATE_DIR: tempDir() }
    const service = (...args: string[]) => run(entry, ['service', ...args], '', env)
    const gate = async (tool: string, session = 's', more: string[] = []) => (await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', ...more], JSON.stringify({ session_id: session, tool_name: tool, tool_input: {} }), env)).code
    expect(await gate('mcp__slack__slack_send_message')).toBe(2)
    expect((await service('add', 'slack')).code).toBe(0)
    expect((await service('add', 'notion')).stdout).toContain('5 always refused')
    expect(await gate('mcp__slack__slack_send_message')).toBe(0)
    expect(await gate('mcp__slack__slack_search_channels')).toBe(0)
    expect(await gate('mcp__slack__slack_send_message')).toBe(0)
    expect(await gate('mcp__slack__slack_tool_from_next_year')).toBe(2)
    expect(await gate('mcp__notion__notion-delete-pages')).toBe(2)
    expect(await gate('mcp__notion__notion-fetch')).toBe(0)
    expect(await gate('mcp__slack__slack_send_message')).toBe(2)
    expect(await gate('Bash')).toBe(2)
    // The operator's own file replaces these rules.
    const map = join(tempDir(), 'map.json')
    writeFileSync(map, '{}')
    expect(await gate('mcp__slack__slack_send_message', 'new', ['--map', map])).toBe(2)
    expect((await service('remove', 'slack')).code).toBe(0)
    expect(await gate('mcp__slack__slack_send_message', 'new')).toBe(2)
    expect(await gate('mcp__notion__notion-create-pages', 'new')).toBe(0)
    // Not tested on a real account: the command says so. A tool that can do anything is refused from the first call.
    expect((await service('add', 'entra')).stdout).toContain('Not tested on a real Microsoft Entra ID and Intune account yet')
    expect((await service('list')).stdout).toMatch(/entra +rules added +not tested/)
    expect(await gate('mcp__entra__microsoft_graph_patch', 'admin')).toBe(2)
    expect(await gate('mcp__entra__microsoft_graph_get', 'admin')).toBe(0)
    expect((await service('add', 'nope')).code).toBe(1)
    expect((await service('add')).code).toBe(2)
  }, 60_000)

  it('refuses every call when the rules file is damaged', async () => {
    const state = tempDir()
    writeFileSync(join(state, 'service-tools.json'), '{bad')
    expect((await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', tool_name: 'Read', tool_input: {} }), { AIRLOCK_STATE_DIR: state })).code).toBe(2)
  })
})
