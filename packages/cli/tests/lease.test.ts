// SPDX-License-Identifier: Apache-2.0
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { buildPackage, run, tempDir } from './helpers'

let entry = ''
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)

type Who = { agent_id?: unknown; agent_type?: string }
const MAIN: Who = {}
const helper = (id: string, type: string): Who => ({ agent_id: id, agent_type: type })
type Context = { lease?: { sha256: string | null; refused?: string; parent?: string[]; requested?: string[] } }

function world() {
  const state = tempDir()
  const cli = (...args: string[]) => run(entry, args, '', { AIRLOCK_STATE_DIR: state })
  const gate = async (tool_name: string, who: Who, tool_input: object = {}, app = 'claude-code', session_id = 's') => {
    const r = await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', app], JSON.stringify({ session_id, tool_name, tool_input, ...who }), { AIRLOCK_STATE_DIR: state })
    return r.code === 0 ? 'ok' : (/\[(?:airlock\.)?(.+?)\]/.exec(r.stderr)?.[1] ?? r.stderr)
  }
  const start = (type: string | undefined, who: Who) => gate('Agent', who, type === undefined ? {} : { subagent_type: type })
  const contexts = () => readFileSync(join(state, 'ledger', 'airlock-ledger.ndjson'), 'utf8').trim().split('\n').map((l) => (JSON.parse(l) as { unmapped: { context: Context } }).unmapped.context)
  return { state, cli, gate, start, contexts, limit: (type: string, can: string) => cli('lease', 'limit', type, '--can', can), seal: () => cli('receipt', 'seal', '--ledger', 'opfs') }
}
const NOT = 'lease.action_not_granted'
const ESCALATION = 'aisafety.subagent.privilege_decay.deny'

describe('leases for helper agents', () => {
  it('does nothing until a type is limited', async () => {
    const w = world()
    expect(await w.gate('Bash', helper('a', 'reviewer'))).toBe('ok')
    expect(readdirSync(w.state)).not.toContain('leases')
    await w.seal()
    expect(w.contexts()[0]!.lease).toBeUndefined()
  }, 60_000)

  it('holds a helper to its limit, and its own helpers to the same', async () => {
    const w = world()
    expect((await w.limit('reviewer', 'read,agents')).code).toBe(0)
    const [r, child] = [helper('a', 'reviewer'), helper('b', 'general-purpose')]
    expect(await w.start('reviewer', MAIN)).toBe('ok')
    expect(await w.gate('Read', r)).toBe('ok')
    expect(await w.gate('Bash', r)).toBe(NOT)
    expect(await w.gate('WebFetch', r)).toBe(NOT)
    expect(await w.gate('Bash', MAIN)).toBe('ok')
    // The type has no limit of its own, so it gets what its parent has.
    expect(await w.start('general-purpose', r)).toBe('ok')
    expect(await w.gate('Read', child)).toBe('ok')
    expect(await w.gate('Bash', child)).toBe(NOT)
    // Now both the lead agent and the limited helper started one of this type: only what both have.
    expect(await w.start('general-purpose', MAIN)).toBe('ok')
    expect(await w.gate('Bash', helper('c', 'general-purpose'))).toBe(NOT)
  }, 60_000)

  it('lets a limited helper report back, whatever its limit', async () => {
    const w = world()
    await w.limit('browser', 'web')
    await w.start('browser', MAIN)
    const b = helper('a', 'browser')
    expect([await w.gate('Read', b), await w.gate('SubagentHandback', b, { message: 'done' })]).toEqual([NOT, 'ok'])
  }, 60_000)

  it("runs the policy's escalation rule when a helper asks for more than it has", async () => {
    const w = world()
    await w.limit('reviewer', 'read,agents')
    await w.limit('builder', 'read,change')
    expect(await w.start('builder', MAIN)).toBe('ok')
    expect(await w.gate('Bash', helper('b', 'builder'))).toBe('ok')
    expect(await w.start('reviewer', MAIN)).toBe('ok')
    expect(await w.start('builder', helper('a', 'reviewer'))).toBe(ESCALATION)
    // The builder may not start helpers at all.
    expect(await w.start('reviewer', helper('b', 'builder'))).toBe(NOT)
    expect(await w.start('general-purpose', helper('b', 'builder'))).toBe(NOT)
  }, 60_000)

  it('refuses a helper nobody was seen to start, or that does not say who it is', async () => {
    const w = world()
    await w.limit('reviewer', 'read')
    expect(await w.gate('Read', helper('a', 'general-purpose'))).toBe('lease.unknown_parent')
    expect(await w.gate('Read', { agent_id: 7 })).toBe('gate.lease')
    // Another session's start does not count.
    expect(await w.gate('Agent', MAIN, { subagent_type: 'general-purpose' }, 'claude-code', 'other')).toBe('ok')
    expect(await w.gate('Read', helper('a', 'general-purpose'))).toBe('lease.unknown_parent')
    // A skill does not say which type of helper it runs in.
    expect(await w.gate('Skill', MAIN)).toBe('ok')
    expect(await w.gate('Bash', helper('a', 'general-purpose'))).toBe('ok')
    // Other apps do not say enough, so nothing changes for them.
    expect(await w.gate('Bash', helper('z', 'reviewer'), {}, 'codex')).toBe('ok')
  }, 60_000)

  it('keeps web content blocking what a lease would allow, and applies a tightened limit at once', async () => {
    const w = world()
    await w.limit('builder', 'read,web,change')
    const b = helper('b', 'builder')
    await w.start('builder', MAIN)
    expect(await w.gate('Bash', b)).toBe('ok')
    await w.limit('builder', 'read,web')
    expect(await w.gate('Bash', b)).toBe(NOT)
    // Loosened again: the lease that was signed first covers it.
    await w.limit('builder', 'read,web,change')
    expect(await w.gate('WebFetch', b)).toBe('ok')
    expect(await w.gate('Bash', b)).toBe('devops.code.shell_and_deploy_gate.deny')
  }, 60_000)

  it('gives one lease to a helper whose first calls come together', async () => {
    const w = world()
    await w.limit('reviewer', 'read')
    await w.start('reviewer', MAIN)
    expect(await Promise.all(Array.from({ length: 6 }, (_, i) => w.gate(i % 2 ? 'Bash' : 'Read', helper('a', 'reviewer'))))).toEqual(['ok', NOT, 'ok', NOT, 'ok', NOT])
  }, 60_000)

  it('refuses a lease that was edited, and one moved from another helper', async () => {
    const w = world()
    await w.limit('reviewer', 'read')
    await w.start('reviewer', MAIN)
    await w.gate('Read', helper('a', 'reviewer'))
    await w.gate('Read', helper('b', 'reviewer'))
    const dir = join(w.state, 'leases', readdirSync(join(w.state, 'leases'))[0]!)
    const [one, two] = readdirSync(dir).filter((f) => /^[0-9a-f]{12}\.json$/.test(f)).map((f) => join(dir, f))
    const good = readFileSync(one!, 'utf8')
    writeFileSync(one!, good.replace('"mcp.storage.local_wasm_query"', '"devops.code.shell_and_deploy_gate"'))
    writeFileSync(two!, good)
    expect(await w.gate('Read', helper('a', 'reviewer'))).toBe('gate.internal_error')
    expect(await w.gate('Read', helper('b', 'reviewer'))).toBe('gate.internal_error')
  }, 60_000)

  it('names the lease in the receipt, and can check and replay it later', async () => {
    const w = world()
    await w.limit('reviewer', 'read,agents')
    await w.limit('builder', 'change')
    const r = helper('a', 'reviewer')
    await w.start('reviewer', MAIN)
    await w.gate('Read', r)
    await w.gate('Bash', r)
    await w.start('builder', r)
    expect((await w.seal()).code).toBe(0)
    const [spawn, read, bash, escalation] = w.contexts().map((c) => c.lease!)
    expect(spawn).toMatchObject({ sha256: null, requested: ['mcp.storage.local_wasm_query', 'aisafety.subagent.privilege_decay'] })
    expect(read!.sha256).toMatch(/^[0-9a-f]{64}$/)
    expect(bash).toEqual({ sha256: read!.sha256, refused: 'lease_action_not_granted' })
    expect(escalation!.requested).toEqual(['devops.code.shell_and_deploy_gate'])
    const shown = await w.cli('lease', 'verify', read!.sha256!)
    expect([shown.code, shown.stdout]).toEqual([0, expect.stringMatching(/: agents, read, until[^]*from {2}main:[^]*no lease is wider/)])
    for (const n of ['1', '2', '3', '4']) expect((await w.cli('receipt', 'replay', n)).code).toBe(0)
    expect((await w.cli('receipt', 'replay', '3')).stdout).toContain('the lease of the helper agent did not cover it')
  }, 60_000)

  it('checks what a person types', async () => {
    const w = world()
    for (const can of ['', 'everything', 'read,*']) expect((await w.limit('x', can)).code).not.toBe(0)
    expect((await w.cli('lease', 'list')).stdout).toContain('No type')
    await w.limit('reviewer', 'read,web')
    expect((await w.cli('lease', 'list')).stdout).toBe('reviewer: may only read, web\n')
    expect((await w.cli('lease', 'unlimit', 'reviewer')).code).toBe(0)
    expect(await w.gate('Bash', helper('a', 'reviewer'))).toBe('ok')
    writeFileSync(join(w.state, 'helper-limits.json'), '[]')
    expect(await w.gate('Read', MAIN)).toBe('gate.internal_error')
  }, 60_000)
})
