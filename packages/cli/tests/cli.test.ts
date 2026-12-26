// SPDX-License-Identifier: Apache-2.0
import { appendFileSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { buildPackage, run, tempDir } from './helpers'

const GATE = ['gate', '--hook', 'pre-tool-use', '--fail-closed']
const SEAL = ['receipt', 'seal', '--ledger', 'opfs']
const VERIFY = ['receipt', 'verify', '--ledger', 'opfs']
const HEX = /^[0-9a-f]{64}\n$/
vi.setConfig({ testTimeout: 30_000 }) // every case starts real processes
let entry: string
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)

function world(extra: Record<string, string> = {}) {
  const dir = tempDir()
  const env = { AIRLOCK_STATE_DIR: dir, AIRLOCK_FAIL_CLOSED: 'true', AIRLOCK_TOOL_MAP: '', AIRLOCK_POLICY_WASM: '', AIRLOCK_GATE_TIMEOUT_MS: '30000', ...extra }
  return {
    dir,
    gate: (payload: unknown, more: string[] = []) => run(entry, [...GATE, ...more], typeof payload === 'string' ? payload : JSON.stringify(payload), env),
    cli: (args: string[], stdin: string | null = '') => run(entry, args, stdin, env),
  }
}
const call = (tool_name: string, more: object = { session_id: 's1' }) => ({ tool_name, tool_input: {}, ...more })
const tainted = { _meta: { airlock: { taint_lineage: ['UNTRUSTED_EXTERNAL'] } } }

describe('airlock gate: exit codes', () => {
  it('exits 0 and prints nothing on ALLOW, for session_id and for requestState', async () => {
    const w = world()
    for (const id of [{ session_id: 's1' }, { requestState: 'opaque.blob==' }, { session_id: 's1', requestState: 'x' }])
      expect(await w.gate(call('Read', id))).toEqual({ code: 0, stdout: '', stderr: '' })
  })

  it('exits 2 with a stable rule id and reason on DENY, for both payload forms', async () => {
    const w = world()
    for (const id of [{ session_id: 's1' }, { requestState: 'opaque' }]) {
      const r = await w.gate({ ...call('Bash', id), ...tainted })
      expect(r.code).toBe(2)
      expect(r.stdout).toBe('')
      expect(r.stderr).toMatch(/^airlock \[airlock\.devops\.code\.shell_and_deploy_gate\.deny\] DENY: Blocked because this session has read outside content/)
    }
    expect((await w.gate(call('no_such_tool'))).stderr).toContain('[airlock.default_deny_unmatched_action]')
  })

  it("reads Antigravity's own payload, shares taint across its subagents, and refuses a mixed one", async () => {
    const w = world()
    const agy = (name: unknown, conversationId?: string, more: object = {}) => ({ toolCall: { id: '1', name, args: {} }, hookEventName: 'PreToolUse', conversationId, ...more })
    expect((await w.gate(agy('run_command', 'root'))).code).toBe(0)
    expect((await w.gate(agy('search_web', 'sub', { rootConversationId: 'root' }))).code).toBe(0)
    expect((await w.gate(agy('run_command', 'root'))).code).toBe(2)
    for (const bad of [agy('read_file'), agy(7, 'x'), { ...agy('read_file', 'x'), tool_name: 'Read' }, { ...agy('read_file', 'x'), session_id: 's' }, { toolCall: null, conversationId: 'x' }]) {
      const r = await w.gate(bad)
      expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('airlock.gate.invalid_input')])
    }
  })

  it("judges Antigravity's call_mcp_tool by the server and tool it names", async () => {
    const w = world()
    const mcp = (args: unknown) => w.gate({ toolCall: { name: 'call_mcp_tool', args }, conversationId: 'c' })
    expect((await mcp({ ServerName: 'airlock_airlock', ToolName: 'airlock_check', Arguments: {} })).code).toBe(0)
    expect((await mcp({ ServerName: 'airlock_airlock', ToolName: 'airlock_ledger_verify' })).code).toBe(0)
    for (const other of [{ ServerName: 'other', ToolName: 'airlock_check' }, { ServerName: 'airlock_airlock', ToolName: 'delete_all' }]) expect((await mcp(other)).stderr).toContain('[airlock.default_deny_unmatched_action]')
    for (const bad of [null, {}, 'x', { ServerName: 'airlock_airlock' }, { ServerName: 1, ToolName: 'airlock_check' }, { ServerName: '', ToolName: 'airlock_check' }]) expect((await mcp(bad)).stderr).toContain('airlock.gate.invalid_input')
  })

  it('knows the names Codex reports for web search and subagents', async () => {
    const w = world()
    for (const t of ['collaborationspawn_agent', 'collaborationwait_agent', 'webrun']) expect((await w.gate({ tool_name: t, tool_input: {}, session_id: 'c' })).code).toBe(0)
    expect((await w.gate({ tool_name: 'Bash', tool_input: {}, session_id: 'c' })).code).toBe(2)
  })

  it('lets Claude Code show its recap in the cloud, also after a web read', async () => {
    const w = world()
    for (const t of ['WebSearch', 'WrapUp']) expect((await w.gate(call(t))).code).toBe(0)
    expect((await w.gate(call('Bash'))).code).toBe(2)
  })

  it('lets Grok Build look for MCP tools, but not call them through its generic tool', async () => {
    const w = world()
    expect((await w.gate(call('search_tool'))).code).toBe(0)
    expect((await w.gate(call('use_tool'))).code).toBe(2)
  })

  it('carries taint from a Grok Build subagent to its root session', async () => {
    const w = world()
    const sub = (tool_name: string, transcript_path?: string) => w.gate({ tool_name, tool_input: {}, session_id: 'sub', subagentType: 'general', transcript_path })
    expect((await sub('web_fetch', 'C:\\x\\agent-transcripts\\root\\subagents\\sub\\sub.jsonl')).code).toBe(0)
    expect((await w.gate({ tool_name: 'run_terminal_command', tool_input: {}, session_id: 'root' })).code).toBe(2)
    expect((await w.gate({ tool_name: 'run_terminal_command', tool_input: {}, session_id: 'other' })).code).toBe(0)
    for (const path of [undefined, '/x/agent-transcripts/root/root.jsonl']) expect((await sub('read_file', path)).stderr).toContain('airlock.gate.invalid_input')
  })

  it('carries taint from a Copilot subagent, at any depth, to its root session and back', async () => {
    const w = world()
    const sub = (id: string, parent: unknown, tool_name: string) => w.gate({ tool_name, tool_input: {}, session_id: id, agent_id: id, agent_type: 'general-purpose', parent_agent_id: parent })
    const root = (id: string) => w.gate(call('Bash', { session_id: id }))
    expect((await sub('child', 'root', 'Agent')).code).toBe(0)
    expect((await root('root')).code).toBe(0)
    expect((await sub('grandchild', 'child', 'WebFetch')).code).toBe(0)
    for (const r of [await root('root'), await sub('child', 'root', 'Bash'), await sub('sibling', 'root', 'Bash')]) expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('shell_and_deploy_gate.deny')])
    expect((await root('other')).code).toBe(0)
    // A reset by either id clears the shared record and keeps the link.
    expect((await w.cli(['session', 'reset', '--session', 'grandchild'])).code).toBe(0)
    expect((await root('root')).code).toBe(0)
    expect((await sub('grandchild', 'child', 'WebFetch')).code).toBe(0)
    expect((await root('root')).code).toBe(2)
  })

  it('answers Copilot with exit 2 and a reason it shows the agent, also for a broken call', async () => {
    const w = world()
    for (const [payload, rule] of [[{ ...call('Bash'), ...tainted }, 'shell_and_deploy_gate.deny'], ['{bad', 'airlock.gate.malformed_json']] as const) {
      const r = await w.gate(payload, ['--output', 'copilot'])
      expect(r.code).toBe(2)
      expect(JSON.parse(r.stdout)).toEqual({ permissionDecision: 'deny', permissionDecisionReason: expect.stringContaining(rule) })
    }
    expect(await w.gate(call('Read'), ['--output', 'copilot'])).toEqual({ code: 0, stdout: '', stderr: '' })
  })

  it('refuses a subagent call whose parent is missing, odd, or not the one named before', async () => {
    const w = world()
    const sub = (more: object) => w.gate({ tool_name: 'Read', tool_input: {}, session_id: 'a', agent_id: 'a', ...more })
    for (const more of [{}, { parent_agent_id: '' }, { parent_agent_id: 7 }, { parent_agent_id: null }, { parent_agent_id: 'a' }]) {
      const r = await sub(more)
      expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('airlock.gate.invalid_input')])
    }
    const parallel = await Promise.all(Array.from({ length: 6 }, () => sub({ parent_agent_id: 'p' })))
    expect(parallel.map((r) => r.code)).toEqual([0, 0, 0, 0, 0, 0])
    expect((await sub({ parent_agent_id: 'q' })).code).toBe(2)
    // A loop cannot hang the gate or read as a clean session.
    expect((await w.gate({ tool_name: 'Read', tool_input: {}, session_id: 'p', agent_id: 'p', parent_agent_id: 'a' })).code).toBe(2)
    expect((await w.gate(call('Read', { session_id: 'a' }))).code).toBe(2)
  })

  it("leaves Claude Code's subagents alone: their session_id is already the parent's", async () => {
    const w = world()
    expect((await w.gate({ ...call('WebFetch'), agent_id: 'sub', agent_type: 'Explore' })).code).toBe(0)
    expect((await w.gate(call('Bash'))).code).toBe(2)
  })

  it('exits 2 when the policy asks for a challenge', async () => {
    const w = world()
    const map = join(w.dir, 'map.json')
    writeFileSync(map, JSON.stringify({ pay: { action: 'commerce.p2p.transfer_guard', taint_lineage: ['INTERNAL_VERIFIED'], amount_arg: 'usd', limit: 100 } }))
    const pay = (tool_input: object) => w.gate({ tool_name: 'pay', tool_input, session_id: 's' }, ['--map', map])
    expect((await pay({ usd: 5 })).code).toBe(0)
    for (const args of [{ usd: 500 }, {}, { usd: 'lots' }, { usd: -1 }]) {
      const r = await pay(args)
      expect(r.code).toBe(2)
      expect(r.stderr).toContain('[airlock.commerce.p2p.transfer_guard.challenge_required]')
    }
  })

  it.each([
    ['', 'malformed_json'],
    ['{bad', 'malformed_json'],
    ['[]', 'invalid_input'],
    ['null', 'invalid_input'],
    ['{"tool_name":"Read","tool_input":{}}', 'invalid_input'],
    ['{"tool_name":7,"tool_input":{},"session_id":"s"}', 'invalid_input'],
    ['{"tool_name":"Read\\n","tool_input":{},"session_id":"s"}', 'invalid_input'],
    ['{"tool_name":"Read","session_id":"s"}', 'invalid_input'],
    ['{"tool_name":"Read","tool_input":{},"session_id":""}', 'invalid_input'],
    ['{"tool_name":"Read","tool_input":{},"requestState":{}}', 'invalid_input'],
    ['{"tool_name":"Read","tool_input":{},"session_id":"s","_meta":{"airlock":{"taint_lineage":"PHI"}}}', 'invalid_input'],
  ])('exits 2 on bad input %s', async (text, rule) => {
    const r = await world().gate(text)
    expect(r.code).toBe(2)
    expect(r.stderr).toContain(`[airlock.gate.${rule}]`)
  })

  it('exits 2 on a timeout, a broken policy, a bad map, a bad flag and a fail-open setting', async () => {
    const w = world()
    const junk = join(w.dir, 'junk')
    writeFileSync(junk, 'not wasm')
    const ok = JSON.stringify(call('Read'))
    const env = { AIRLOCK_STATE_DIR: w.dir }
    const cases = await Promise.all([
      run(entry, GATE, null, { ...env, AIRLOCK_GATE_TIMEOUT_MS: '300' }),
      w.gate(ok, ['--policy', junk]),
      w.gate(ok, ['--map', junk]),
      w.gate(ok, ['--fail-open']),
      run(entry, ['gate', '--fail-closed'], ok, env),
      run(entry, GATE, ok, { ...env, AIRLOCK_FAIL_CLOSED: 'false' }),
    ])
    expect(cases.map((r) => r.code)).toEqual([2, 2, 2, 2, 2, 2])
    expect(cases.map((r) => /\[airlock\.gate\.(\w+)\]/.exec(r.stderr)?.[1])).toEqual(['timeout', 'policy_error', 'config', 'usage', 'usage', 'config'])
  })

  it('exits 2 when the decision cannot be recorded', async () => {
    const file = join(tempDir(), 'a-file')
    writeFileSync(file, '')
    const r = await run(entry, GATE, JSON.stringify(call('Read')), { AIRLOCK_STATE_DIR: file })
    expect(r.code).toBe(2)
    expect(r.stderr).toContain('[airlock.gate.state_unavailable]')
  })

  it.runIf(process.platform === 'linux')('refuses at once, and does not hang, where Linux allows no new folder', async () => {
    const t0 = Date.now()
    const r = await run(entry, GATE, JSON.stringify(call('Read')), { AIRLOCK_STATE_DIR: '/proc/airlock/state' })
    expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('[airlock.gate.state_unavailable]')])
    expect(Date.now() - t0).toBeLessThan(8000)
  })

  it('creates a state folder several levels deep', async () => {
    const dir = join(tempDir(), 'a/b/c')
    expect((await run(entry, GATE, JSON.stringify(call('Read')), { AIRLOCK_STATE_DIR: dir })).code).toBe(0)
    expect(readdirSync(join(dir, 'pending'))).toHaveLength(1)
  })

  it('accepts a byte-order mark, which Windows PowerShell can prepend', async () => {
    expect((await world().gate('\ufeff' + JSON.stringify(call('Read')))).code).toBe(0)
  })
})

describe('airlock gate: taint', () => {
  it('web content taints the session, and only that session', async () => {
    const w = world()
    expect((await w.gate(call('Bash'))).code).toBe(0)
    expect((await w.gate(call('WebFetch'))).code).toBe(0)
    expect((await w.gate(call('Bash'))).code).toBe(2)
    expect((await w.gate(call('Read'))).code).toBe(0)
    expect((await w.gate(call('Bash', { session_id: 'other' }))).code).toBe(0)
    expect((await w.cli(['session', 'reset', '--session', 's1'])).code).toBe(0)
    expect((await w.gate(call('Bash'))).code).toBe(0)
  })

  it('a new requestState cannot shed taint', async () => {
    const w = world()
    expect((await w.gate(call('web_fetch', { requestState: 'one' }))).code).toBe(0)
    expect((await w.gate(call('exec', { requestState: 'two' }))).code).toBe(2)
  })

  it('a caller can add restriction but never trust', async () => {
    const w = world()
    const claim = { _meta: { airlock: { action: 'x.y', taint_lineage: ['PRINCIPAL_SIGNED', 'INTERNAL_VERIFIED'], attestation_scheme: 'SD-JWT+DPoP' } } }
    expect((await w.gate({ ...call('no_such_tool'), ...claim })).code).toBe(2)
    expect((await w.gate({ ...call('Bash'), ...tainted, session_id: 'l' })).code).toBe(2)
    expect((await w.gate(call('Bash', { session_id: 'l' }))).code).toBe(2)
  })

  it('uses the portable tool profile over a misleading name, and denies an unlisted MCP tool', async () => {
    const w = world()
    const s = { session_id: 's1' }
    expect((await w.gate(call('custom_fetch', { ...s, tool_profile: { name: 'web.fetch', input: { url: 'https://example.com' } } }))).code).toBe(0)
    expect((await w.gate(call('Read', { ...s, tool_profile: { name: 'shell', input: { command: 'x' } } }))).code).toBe(2)
    expect((await w.gate(call('Read', { session_id: 'n', tool_profile: { name: 'mcp', input: { name: 'Read', arguments: {} } } }))).code).toBe(2)
  })

  it('parallel hooks never lose taint', async () => {
    const w = world()
    await Promise.all(['WebFetch', 'Read', 'Read', 'WebSearch', 'Read', 'Grep'].map((t) => w.gate(call(t))))
    expect((await w.gate(call('Bash'))).code).toBe(2)
  })
})

describe('airlock gate --output agent-plugins', () => {
  it('denies with exit 0 and a schema-shaped object, and stays silent on ALLOW', async () => {
    const w = world()
    const flag = ['--output', 'agent-plugins']
    expect(await w.gate(call('Read'), flag)).toEqual({ code: 0, stdout: '', stderr: '' })
    for (const r of [await w.gate(call('no_such_tool'), flag), await w.gate('{bad', flag), await w.gate(call('Read'), [...flag, '--nope'])]) {
      expect(r.code).toBe(0)
      const o = JSON.parse(r.stdout)
      expect(Object.keys(o)).toEqual(['decision', 'reason'])
      expect(o.decision).toBe('deny')
      expect(o.reason).toMatch(/^AirLock \[airlock\./)
    }
  })
})

describe('airlock receipt', () => {
  it('seals every decision, prints one hash, and is idempotent', async () => {
    const w = world()
    expect(await w.cli(SEAL)).toMatchObject({ code: 0, stdout: '' })
    await w.gate(call('Read'))
    await w.gate(call('no_such_tool'))
    await w.gate('{bad')
    const first = await w.cli(SEAL)
    expect(first).toMatchObject({ code: 0, stderr: '' })
    expect(first.stdout).toMatch(HEX)
    expect((await w.cli(SEAL)).stdout).toBe(first.stdout)
    expect((await w.cli(VERIFY)).stdout).toBe(first.stdout)
    expect(readdirSync(join(w.dir, 'pending'))).toEqual([])
    const lines = readFileSync(join(w.dir, 'ledger/airlock-ledger.ndjson'), 'utf8').trim().split('\n').map((l) => JSON.parse(l))
    expect(lines.map((l) => l.status)).toEqual(['ALLOW', 'DENY', 'DENY'])
    expect(new Set(lines.map((l) => l.metadata.product.vendor_name))).toEqual(new Set(['Victory Drive Ventures LLC']))
    // OCSF 1.6.0 class 3003 requires a top-level user and exactly one of privileges or group.
    for (const l of lines) {
      expect(l.user).toEqual(l.actor.user)
      expect(l.privileges).toEqual([l.unmapped.receipt.action])
      expect(l).not.toHaveProperty('group')
    }
    await w.gate(call('Read'))
    const next = await w.cli(SEAL)
    expect(next.stdout).toMatch(HEX)
    expect(next.stdout).not.toBe(first.stdout)
  })

  it('records the agent its hook names, and refuses a name it cannot record', async () => {
    const w = world()
    await w.gate(call('Read'), ['--agent', 'codex'])
    await w.gate('{bad', ['--agent', 'codex'])
    await w.gate(call('Read'))
    for (const bad of ['Codex', 'a:b', 'x#y', '']) expect((await w.gate(call('Read'), ['--agent', bad])).code).toBe(2)
    expect((await w.cli(SEAL)).code).toBe(0)
    expect((await w.cli(VERIFY)).code).toBe(0)
    const lines = readFileSync(join(w.dir, 'ledger/airlock-ledger.ndjson'), 'utf8').trim().split('\n').map((l) => JSON.parse(l))
    expect(lines.map((l) => l.actor.app_name)).toEqual(['codex', 'codex', ...Array(5).fill(undefined)])
    expect(lines[0].unmapped.receipt.scenario_id).toMatch(/^cli-gate@codex:Read#/)
    expect(lines[1].unmapped.receipt.scenario_id).toMatch(/^cli-gate@codex:error#/)
    expect(lines[2].unmapped.receipt.scenario_id).toMatch(/^cli-gate:Read#/)
  })

  it('writes no private key and no raw session id', async () => {
    const w = world()
    await w.gate(call('Read', { session_id: 'secret-session-id' }))
    await w.cli(SEAL)
    const text = readdirSync(w.dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name + readFileSync(join(e.parentPath, e.name), 'utf8')).join('\n')
    expect(text).not.toContain('secret-session-id')
    expect(text).not.toMatch(/"d":/)
  })

  it('keeps stdout empty for Agent Plugins clients', async () => {
    const w = world()
    await w.gate(call('Read'))
    const r = await w.cli([...SEAL, '--output', 'agent-plugins'])
    expect(r).toMatchObject({ code: 0, stdout: '' })
    expect(r.stderr).toMatch(/hash [0-9a-f]{64}\n$/)
  })

  it('refuses, with exit 1, a changed, shortened, unsealed or damaged ledger', async () => {
    const make = async () => {
      const w = world()
      await w.gate(call('Read'))
      await w.gate(call('no_such_tool'))
      await w.cli(SEAL)
      return { ...w, file: join(w.dir, 'ledger/airlock-ledger.ndjson') }
    }
    const edited = await make()
    writeFileSync(edited.file, readFileSync(edited.file, 'utf8').replaceAll('default_deny_unmatched_action', 'fine'))
    const relabelled = await make() // only the OCSF field outside the receipt
    writeFileSync(relabelled.file, readFileSync(relabelled.file, 'utf8').replace(/"status_id":2,"status":"DENY"/, '"status_id":1,"status":"ALLOW"'))
    const cut = await make()
    writeFileSync(cut.file, readFileSync(cut.file, 'utf8').split('\n')[0] + '\n')
    const damaged = await make()
    writeFileSync(join(damaged.dir, 'pending/1.json'), '{"version":1}')
    for (const w of [edited, relabelled, cut, damaged]) expect(await w.cli(SEAL)).toMatchObject({ code: 1, stdout: '' })
    for (const w of [edited, relabelled, cut]) expect((await w.cli(VERIFY)).code).toBe(1)
  })

  it('recovers from a torn final write and from a receipt that was appended but not cleared', async () => {
    const w = world()
    await w.gate(call('Read'))
    const pending = join(w.dir, 'pending')
    const [name] = readdirSync(pending)
    const text = readFileSync(join(pending, name!), 'utf8')
    const { stdout } = await w.cli(SEAL)
    writeFileSync(join(pending, name!), text)
    appendFileSync(join(w.dir, 'ledger/airlock-ledger.ndjson'), '{"torn":')
    expect(await w.cli(SEAL)).toMatchObject({ code: 0, stdout })
    await w.gate(call('Read'))
    expect((await w.cli(SEAL)).code).toBe(0)
    expect((await w.cli(VERIFY)).code).toBe(0)
  })

  it('parallel seals keep one valid chain; a leftover lock is reported', async () => {
    const w = world()
    await Promise.all(Array.from({ length: 4 }, () => w.gate(call('Read'))))
    const seals = await Promise.all([w.cli(SEAL), w.cli(SEAL), w.cli(SEAL)])
    expect(seals.map((s) => s.code)).toEqual([0, 0, 0])
    expect((await w.cli(VERIFY)).code).toBe(0)
    mkdirSync(join(w.dir, 'ledger'), { recursive: true })
    writeFileSync(join(w.dir, 'ledger/seal.lock'), '1')
    const r = await w.cli(SEAL)
    expect(r.code).toBe(1)
    expect(r.stderr).toContain('seal.lock')
  }, 30_000)
})
