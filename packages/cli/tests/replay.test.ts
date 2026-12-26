// SPDX-License-Identifier: Apache-2.0
import { appendFileSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { policyRules } from '../../../scripts/policy-rules.mjs'
import type { Decision, PolicyInput } from '../../../spec/airlock-pep'
import { checkPolicy } from '../src/policycheck'
import { buildPackage, ROOT, run, tempDir } from './helpers'

let entry = ''
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)

const gate = (state: string, tool: string, input: object = {}, args: string[] = []) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', ...args], JSON.stringify({ session_id: 's', tool_name: tool, tool_input: input }), { AIRLOCK_STATE_DIR: state })
const airlock = (state: string, ...args: string[]) => run(entry, args, '', { AIRLOCK_STATE_DIR: state })
const seal = (state: string) => airlock(state, 'receipt', 'seal', '--ledger', 'opfs')

describe('airlock receipt replay', () => {
  it('gives the same result, and says when outside content caused a refusal', async () => {
    const state = tempDir()
    for (const tool of ['Bash', 'WebFetch', 'Bash', 'no_such_tool']) await gate(state, tool)
    await seal(state)
    const [allowed, refused, unknown] = await Promise.all(['1', '3', '4'].map((n) => airlock(state, 'receipt', 'replay', n)))
    expect(allowed!.stdout).toContain('Same policy, same tool map: the same result.')
    expect(refused!.stdout).toContain('Without that it would have been allowed.')
    expect(unknown!.stdout).toContain('a tool AirLock does not know')
    expect([allowed!.code, refused!.code, unknown!.code]).toEqual([0, 0, 0])
    const line = JSON.parse(readFileSync(join(state, 'ledger/airlock-ledger.ndjson'), 'utf8').split('\n')[0]!)
    expect((await airlock(state, 'receipt', 'replay', line.unmapped.entry_hash.slice(0, 12))).stdout).toContain('Receipt 1,')
    // The receipt names the policy check of the policy that decided.
    const check = JSON.parse((await airlock(state, 'policy', 'check', '--json')).stdout)
    expect(line.unmapped.context).toMatchObject({ policy_sha256: check.policy_sha256, policy_check_sha256: check.result_sha256 })
  }, 60_000)

  it('does not guess when the result depends on an amount, and uses the map from then', async () => {
    const [state, map] = [tempDir(), join(tempDir(), 'map.json')]
    writeFileSync(map, JSON.stringify({ refund: { action: 'cx.support.deflection_and_refund_gate', taint_lineage: [], amount_arg: 'amount', limit: 50 }, fixed: { action: 'cx.support.deflection_and_refund_gate', taint_lineage: [], amount: 20, limit: 50 } }))
    await gate(state, 'refund', { amount: 20 }, ['--map', map])
    await gate(state, 'fixed', {}, ['--map', map])
    await seal(state)
    rmSync(map)
    const [arg, fixed] = await Promise.all(['1', '2'].map((n) => airlock(state, 'receipt', 'replay', n)))
    expect(arg!.code).toBe(3)
    expect(arg!.stdout).toContain('Cannot tell')
    expect(fixed!.code).toBe(0)
    expect(fixed!.stdout).toContain('used here now: DENY')
  }, 60_000)

  it('refuses a changed or missing copy, and a receipt that is not there', async () => {
    const state = tempDir()
    await gate(state, 'Bash')
    await seal(state)
    const copies = join(state, 'copies')
    for (const f of readdirSync(copies)) appendFileSync(join(copies, f), 'x')
    const changed = await airlock(state, 'receipt', 'replay', '1')
    expect([changed.code, changed.stderr.includes('was changed')]).toEqual([1, true])
    rmSync(copies, { recursive: true })
    expect((await airlock(state, 'receipt', 'replay', '1')).stderr).toContain('was not saved')
    expect((await airlock(state, 'receipt', 'replay', '7')).stderr).toContain('no sealed receipt 7')
  }, 60_000)
})

describe('airlock policy check', () => {
  const rego = readFileSync(join(ROOT, 'policies/airlock.rego'), 'utf8')
  const small = { source_sha256: '', actions: ['a.b'], schemes: [], tags: ['UNTRUSTED_EXTERNAL', 'MNPI', 'PHI'], rules: [{ action: null, status: 'DENY', reason: 'no' }, { action: 'a.b', status: 'ALLOW', reason: 'up to %v' }] }
  const decision = (allow: boolean, reason: string): Decision => ({ allow, status: allow ? 'ALLOW' : 'DENY', reason, reason_code: '', blast_radius: 'LOW', output_taint_lineage: [] })
  const check = (f: (i: PolicyInput) => Decision, rules = small) => checkPolicy(Object.assign(f, { sha256: '', bytes: new Uint8Array() }), rules)

  it('finds nothing wrong with the shipped policy', async () => {
    const r = await airlock(tempDir(), 'policy', 'check')
    expect(r.code).toBe(0)
    expect(r.stdout).toContain('the one your receipts name')
    expect(r.stdout).toContain('does not prove that the policy is safe')
  }, 60_000)

  it('reports conflicts, dead rules, unexpected allows and tags that loosen', () => {
    const good = (i: PolicyInput) => (i.action === 'a.b' ? decision(true, 'up to 5') : decision(false, 'no'))
    expect(check(good)).toMatchObject({ conflicts: [], dead: [], unexpected: [], allowed_untrusted: ['a.b'], loosened_by: [] })
    expect(check(() => decision(false, 'no')).dead).toEqual(['a.b ALLOW: up to %v'])
    expect(check(() => decision(true, 'up to 5')).unexpected).toContain('an action the policy does not name was allowed')
    expect(check((i) => { if (i.taint_lineage.length === 3) throw new Error('two answers'); return good(i) }).conflicts.length).toBeGreaterThan(0)
    expect(check((i) => (i.taint_lineage.includes('PHI') ? good(i) : decision(false, 'no'))).loosened_by).toEqual(['a.b: PHI'])
  })

  it('stops the build when the policy reads an input the check does not vary', () => {
    expect(policyRules(rego).actions).toHaveLength(29)
    expect(() => policyRules(`${rego}\nx if input.new_field == 1\n`)).toThrow('new_field')
    expect(() => policyRules(`${rego}\ndecision := {"allow": true} if input.action == "q.r"\n`)).toThrow('cannot read this rule')
  })
})
