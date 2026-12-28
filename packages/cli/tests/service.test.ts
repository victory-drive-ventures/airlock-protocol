// SPDX-License-Identifier: Apache-2.0
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { validateToolMap } from '../../../src/lib/mcpImport'
import { LOCAL_SERVERS } from '../../../src/lib/localServers'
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

  it('has rules for developer tools that run on this computer', async () => {
    for (const s of LOCAL_SERVERS) {
      const all = Object.values(s.tools).flat()
      expect(new Set(all).size, s.id).toBe(all.length)
      expect(SERVICES.some((x) => x.id === s.id)).toBe(false)
    }
    const env = { AIRLOCK_STATE_DIR: tempDir() }
    const gate = async (tool: string, session = 's') => (await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: session, tool_name: tool, tool_input: {} }), env)).code
    expect(await gate('mcp__opa__rego_check')).toBe(2)
    for (const id of ['opa', 'serena', 'git', 'context7']) expect((await run(entry, ['service', 'add', id], '', env)).code).toBe(0)
    for (const t of ['opa__rego_check', 'opa__rego_eval', 'serena__serena_repl', 'git__git_status', 'git__git_commit', 'context7__query-docs']) expect(await gate(`mcp__${t}`), t).toBe(0)
    // The library documentation counts as outside content. Reading a policy as text goes on; what runs or changes something stops.
    for (const t of ['opa__rego_check', 'serena__initial_instructions', 'context7__query-docs']) expect(await gate(`mcp__${t}`), t).toBe(0)
    for (const t of ['opa__rego_eval', 'serena__serena_repl', 'git__git_status', 'git__git_commit']) expect(await gate(`mcp__${t}`), t).toBe(2)
    for (const t of ['opa__rego_playground_share', 'opa__opa_delete_policy', 'opa__conftest_pull', 'opa__tool_from_next_year']) expect(await gate(`mcp__${t}`, 'new'), t).toBe(2)
  }, 60_000)

  it('knows a service by the name claude.ai gives it, and by a name the person gives', async () => {
    const env = { AIRLOCK_STATE_DIR: tempDir() }
    const service = (...args: string[]) => run(entry, ['service', ...args], '', env)
    const gate = async (tool: string, input: object = {}, session = 's') => (await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: session, tool_name: tool, tool_input: input }), env)).code
    expect(await gate('mcp__claude_ai_Slack__slack_send_message')).toBe(2)
    expect((await service('add', 'slack')).code).toBe(0)
    expect(await gate('mcp__claude_ai_Slack__slack_send_message')).toBe(0)
    expect(await gate('mcp__my-id__firecrawl_search')).toBe(2)
    expect((await service('add', 'firecrawl', '--as', 'my-id')).code).toBe(0)
    expect(await gate('mcp__firecrawl__firecrawl_search')).toBe(2)
    expect(await gate('mcp__my-id__firecrawl_search', { query: 'q' })).toBe(0)
    // It is outside content under that name too.
    expect(await gate('mcp__claude_ai_Slack__slack_send_message')).toBe(2)
    expect((await service('remove', 'firecrawl', '--as', 'my-id')).code).toBe(0)
    expect(await gate('mcp__my-id__firecrawl_search', { query: 'q' }, 'new')).toBe(2)
    expect((await service('add', 'firecrawl', '--as', 'a b')).code).toBe(2)
  }, 60_000)

  it('lets only a person add a rule for a tool it does not know', async () => {
    const env = { AIRLOCK_STATE_DIR: tempDir() }
    const alone = await run(entry, ['service', 'rule', 'mcp__mine__run', 'change'], '', env)
    expect([alone.code, alone.stderr]).toEqual([1, expect.stringContaining('a person has to run this in a terminal')])
    expect((await run(entry, ['service', 'rule', 'Bash', 'lookup'], '', env)).code).toBe(2)
    expect((await run(entry, ['service', 'rule', 'mcp__mine__run', 'all'], '', env)).code).toBe(2)
    for (const command of ['npx @victorydriveventures/airlock-mcp service rule mcp__mine__run lookup', 'airlock service add slack --as mine']) {
      const r = await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', tool_name: 'Bash', tool_input: { command } }), env)
      expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('only a person may do')])
    }
  }, 60_000)

  it('refuses every call when the rules file is damaged', async () => {
    const state = tempDir()
    writeFileSync(join(state, 'service-tools.json'), '{bad')
    expect((await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', tool_name: 'Read', tool_input: {} }), { AIRLOCK_STATE_DIR: state })).code).toBe(2)
  })
})
