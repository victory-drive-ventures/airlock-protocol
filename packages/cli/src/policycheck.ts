// SPDX-License-Identifier: Apache-2.0
// `airlock policy check`: runs AirLock's own policy on every combination in a fixed set of inputs. It is exhaustive for that
// set only. It is not a proof that the policy is safe, and it does not look at a policy of your own.
import { canonicalStringify } from '@airlock/tarmac'
import type { Decision, PolicyInput } from '../../../spec/airlock-pep'
import { sha256 } from './context'
import { type Evaluate, loadPolicy } from './gate'
import { err, out } from './io'

interface Rules {
  source_sha256: string
  actions: string[]
  schemes: string[]
  tags: string[]
  /** `action` is null for the default rule. */
  rules: { action: string | null; status: string; reason: string }[]
}
declare const __AIRLOCK_POLICY_RULES__: Rules
declare const __AIRLOCK_POLICY_CHECK__: { policy_sha256: string; result_sha256: string } | null

/** The hash of the check this AirLock was built with, when `policy` is the policy it was run on. */
export const shippedCheck = (policy: string): string | undefined => (__AIRLOCK_POLICY_CHECK__?.policy_sha256 === policy ? __AIRLOCK_POLICY_CHECK__.result_sha256 : undefined)

export interface CheckResult {
  v: 1
  policy_sha256: string
  /** The Rego file the rule list was read from. */
  source_sha256: string
  inputs: { actions: string[]; taint: string; schemes: (string | null)[]; amounts: Partial<PolicyInput>[]; capabilities: object[]; count: number }
  allowed: number
  /** SHA-256 over every decision, in order. */
  decisions_sha256: string
  /** Inputs the policy gave no single well-formed answer for. */
  conflicts: string[]
  /** Rules no input in the set reached. */
  dead: string[]
  /** An action the policy does not name was allowed, or a decision came from no listed rule. */
  unexpected: string[]
  /** For review, not failures: allowed although the call carries content from outside. */
  allowed_untrusted: string[]
  /** For review: adding this restrictive tag turned a refusal into an ALLOW. The gate then keeps the refusal. */
  loosened_by: string[]
}

const UNKNOWN = 'airlock.check.unknown_action'
const AMOUNTS: Partial<PolicyInput>[] = [{}, { amount: 0, limit: 100 }, { amount: 100, limit: 100 }, { amount: 101, limit: 100 }, { limit: 100 }, { amount: 1 }]
const CAPABILITIES = [{}, { parent_capabilities: ['read', 'write'], requested_capabilities: ['read'] }, { parent_capabilities: ['read'], requested_capabilities: ['read', 'write'] }]
const RESTRICTIVE = ['UNTRUSTED_EXTERNAL', 'MNPI', 'PHI']

export function checkPolicy(evaluate: Evaluate, rules: Rules): CheckResult {
  const actions = [...rules.actions, UNKNOWN]
  const schemes = [null, ...rules.schemes, 'other']
  const byAction = new Map<string | null, { key: string; status: string; form: RegExp }[]>()
  const keys: string[] = []
  for (const r of rules.rules) {
    const key = `${r.action ?? 'default'} ${r.status}: ${r.reason}`
    keys.push(key)
    const form = new RegExp(`^${r.reason.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replaceAll('%v', '.+')}$`)
    byAction.set(r.action, [...(byAction.get(r.action) ?? []), { key, status: r.status, form }])
  }
  const [reached, conflicts, unexpected, untrusted, loosened] = [new Set<string>(), new Set<string>(), new Set<string>(), new Set<string>(), new Set<string>()]
  const answers: string[] = []
  let allowed = 0
  for (const action of actions)
    for (const scheme of schemes)
      for (const amount of AMOUNTS)
        for (const capabilities of CAPABILITIES) {
          const allows: (boolean | undefined)[] = []
          for (let mask = 0; mask < 1 << rules.tags.length; mask++) {
            const taint_lineage = rules.tags.filter((_, i) => (mask >> i) & 1)
            const input = { action, taint_lineage, ...(scheme !== null && { attestation_scheme: scheme }), ...amount, ...capabilities }
            let d: Decision
            try {
              d = evaluate(input)
            } catch (e) {
              conflicts.add(`${canonicalStringify(input)}: ${(e as Error).message}`)
              answers.push('error')
              continue
            }
            answers.push(canonicalStringify(d))
            allows[mask] = d.allow
            const hits = [...(byAction.get(action) ?? []), ...(byAction.get(null) ?? [])].filter((r) => r.status === d.status && r.form.test(d.reason))
            if (hits.length !== 1) unexpected.add(`${action} ${d.status}: ${d.reason}: matches ${hits.length} listed rules`)
            for (const h of hits) reached.add(h.key)
            if (!d.allow) continue
            allowed++
            if (action === UNKNOWN) unexpected.add('an action the policy does not name was allowed')
            if (taint_lineage.includes('UNTRUSTED_EXTERNAL')) untrusted.add(action)
          }
          for (const tag of RESTRICTIVE) {
            const bit = 1 << rules.tags.indexOf(tag)
            if (allows.some((a, mask) => a === false && !(mask & bit) && allows[mask | bit])) loosened.add(`${action}: ${tag}`)
          }
        }
  const list = (s: Set<string>): string[] => [...s].sort()
  return {
    v: 1,
    policy_sha256: evaluate.sha256,
    source_sha256: rules.source_sha256,
    inputs: { actions, taint: `every subset of ${rules.tags.join(', ')}`, schemes, amounts: AMOUNTS, capabilities: CAPABILITIES, count: answers.length },
    allowed,
    decisions_sha256: sha256(answers.join('\n')),
    conflicts: list(conflicts),
    dead: keys.filter((k) => !reached.has(k)).sort(),
    unexpected: list(unexpected),
    allowed_untrusted: list(untrusted),
    loosened_by: list(loosened),
  }
}

/** Exit 0 when nothing is wrong, 1 for a conflict, a dead rule or an unexpected allow. */
export async function runPolicy(args: readonly string[]): Promise<number> {
  const json = args[1] === '--json'
  if (args[0] !== 'check' || args.length > (json ? 2 : 1)) {
    err('airlock policy: expected: airlock policy check [--json]\n')
    return 2
  }
  const result = checkPolicy(await loadPolicy(), __AIRLOCK_POLICY_RULES__)
  const hash = sha256(canonicalStringify(result))
  const bad = result.conflicts.length + result.dead.length + result.unexpected.length
  if (json) out(JSON.stringify({ policy_sha256: result.policy_sha256, result_sha256: hash, result }, null, 2) + '\n')
  else {
    const part = (title: string, items: string[]): string => `${title}: ${items.length || 'none'}\n${items.slice(0, 40).map((i) => `  ${i}\n`).join('')}`
    out(
      `Checked ${result.inputs.count.toLocaleString('en-US')} inputs: ${result.inputs.actions.length} actions with every combination of trust labels, proofs, amounts and delegated rights in the set.\n` +
        part('Conflicts', result.conflicts) + part('Rules never reached', result.dead) + part('Unexpected allows', result.unexpected) +
        part('For review, allowed after outside content', result.allowed_untrusted) + part('For review, allowed only with a restrictive label', result.loosened_by) +
        `Result ${hash}${shippedCheck(result.policy_sha256) === hash ? ' (the one your receipts name)' : ''}\nThis covers every combination in that set. It does not prove that the policy is safe.\n`,
    )
  }
  return bad ? 1 : 0
}
