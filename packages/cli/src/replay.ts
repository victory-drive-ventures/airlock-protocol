// SPDX-License-Identifier: Apache-2.0
// `airlock receipt replay`: decides a past call again from its receipt, with the exact policy and tool map that decided it.
// It explains AirLock's decision, not why the model made the call.
import { canonicalStringify, sha256Hex } from '@airlock/tarmac'
import type { Decision, PolicyInput } from '../../../spec/airlock-pep'
import type { LedgerEntry } from '../../../src/lib/ledger'
import { CONTROL, EGRESS } from './inspect'
import { envPath, type Evaluate, loadPolicy, STOPPED, WALLS_DOWN } from './gate'
import { oneLine, out } from './io'
import { replayLease } from './lease'
import { LATE_EDIT } from './observe'
import { LEDGER, verifyLedger } from './seal'
import { readCopy, readLines, restrictive } from './state'
import { BUILTIN, loadToolMap, parseBuiltin, parseMap, WEB, type Entry, type ToolMap } from './toolmap'

const CONTENT = { control: 'it would change AirLock itself', agent_settings: 'it changes the agent\'s own settings', outside_walls: 'it asked to run outside the walls', destructive: 'the command can destroy work', downloads: 'it downloads something', read_only: 'the command only reads', handoff: 'the lock goes with the message', project_check: 'the command only runs the project\'s own checks, and nothing from outside can have reached its files', network_path: 'the file is on another computer', sends_address: 'the web address could carry data out', sends_search: 'the search could carry data out' }
type Same = 'yes' | 'no' | 'unknown'
const facts = (d: Pick<Decision, 'status' | 'reason' | 'blast_radius' | 'output_taint_lineage'>): string => canonicalStringify([d.status, d.reason, d.blast_radius, [...d.output_taint_lineage].sort()])

/** Every answer the policy could have given: a receipt does not record an amount, so both ends are tried. */
function answers(evaluate: Evaluate, action: string, taint_lineage: string[], entry: Entry | undefined, rights = {}): Decision[] {
  const base: PolicyInput = { action, taint_lineage, ...rights, ...(entry?.limit !== undefined && { limit: entry.limit }) }
  const amounts = entry?.amount_arg !== undefined ? [0, Number.MAX_SAFE_INTEGER] : [entry?.amount]
  return amounts.map((amount) => evaluate({ ...base, ...(amount !== undefined && { amount }) }))
}
const compare = (all: Decision[], recorded: Decision): Same => (all.every((d) => facts(d) === facts(recorded)) ? 'yes' : all.length > 1 && all.some((d) => facts(d) === facts(recorded)) ? 'unknown' : 'no')

/** Exit 0 same result, 1 different or not possible, 3 when the receipt cannot tell. */
export async function runReplay(args: readonly string[]): Promise<number> {
  const [which] = args
  if (args.length !== 1 || !/^(\d{1,9}|[0-9a-f]{12,64})$/.test(which!)) throw new Error('expected: npx @victorydriveventures/airlock-mcp receipt replay <receipt number, or 12 or more characters of its hash>')
  const state = await verifyLedger()
  const entries = readLines(LEDGER).map((l) => (JSON.parse(l) as LedgerEntry).unmapped)
  const found = entries.filter((u) => (/^\d{1,9}$/.test(which!) ? u.seq === Number(which) : u.entry_hash.startsWith(which!)))
  if (found.length !== 1) throw new Error(found.length ? `more than one receipt starts with ${which}` : `there is no sealed receipt ${which}`)
  const { receipt, context, seq } = found[0]!
  const recorded = receipt.decision as Decision
  const [source, tool] = /^([^:]+):(.+)#[^#]*$/.exec(receipt.scenario_id)?.slice(1) ?? [receipt.scenario_id, '']
  const say = (text: string): void => out(`${text}\n`)
  say(`Receipt ${seq}, ${receipt.issued_at}: ${oneLine(tool!)} was ${recorded.status} (${oneLine(source!)})`)
  say(`Reason recorded: ${oneLine(recorded.reason)}`)
  say(seq <= state.sealed ? 'The ledger verifies, and this receipt is sealed.' : 'The ledger verifies, but this receipt is not sealed yet.')
  if (receipt.action.startsWith('airlock.gate.')) throw new Error('no policy decided this call: AirLock refused it because of an error')
  if (receipt.action === LATE_EDIT) throw new Error('no policy decided this: it adds what an edit changed after the receipt for that edit was sealed')
  if (context && context.policy_sha256 === null) throw new Error('no policy decided this call: it was reported as run without a check')
  if (!context?.policy_sha256 || !context.tool_map) throw new Error('this receipt does not name its policy, so it cannot be replayed (AirLock 0.1.9 or earlier)')

  const { builtin_sha256, operator_sha256 } = context.tool_map
  const [policy, builtin, operator] = [context.policy_sha256, builtin_sha256, operator_sha256].map((h) => (h === null ? null : readCopy(h)))
  if (!policy || !builtin || operator === undefined) throw new Error('the exact policy or tool map was not saved for this receipt (AirLock saves them since 0.1.11)')
  const then = await loadPolicy(policy)
  if (then.sha256 !== (await sha256Hex(new Uint8Array(policy))) || then.sha256 !== context.policy_sha256) throw new Error('the saved policy is not the one the receipt names')
  // What was in the call led to another action than the tool's name alone.
  const { content, approval } = context
  const moved = content !== undefined && (content === 'read_only' || content === 'project_check' || [CONTROL, EGRESS, WEB.action].includes(receipt.action))
  const entry = moved ? undefined : find(tool!, receipt.action, { ...parseBuiltin(builtin.toString('utf8')), entries: operator ? parseMap(operator.toString('utf8')) : new Map() })
  if (!entry && !moved && receipt.action !== `mcp.unmapped.${tool}`) throw new Error('the saved tool map does not lead to the action in the receipt')
  const taint = [...receipt.taint_lineage] as string[]
  const { lease } = context
  if (lease?.refused) {
    if (!lease.sha256) throw new Error('the receipt does not name the lease that refused this call')
    const again = await replayLease(lease.sha256, receipt.action, Math.floor(Date.parse(receipt.issued_at) / 1000))
    const agrees = again === lease.refused
    say(agrees ? '\nThe policy allowed this call, but the lease of the helper agent did not cover it. The saved lease gives the same result.' : `\nThe saved lease gives a DIFFERENT result (${again}). A limit that was tightened after the lease was signed can cause that.`)
    return agrees ? 0 : 1
  }
  if (recorded.reason_code === STOPPED) {
    say('\nA person had stopped this session from their phone, so nothing could run in it. The policy did not decide this.')
    return 0
  }
  if (recorded.reason_code === WALLS_DOWN) {
    say('\nThe walls around the commands of Claude Code were not standing, so nothing could run. The policy did not decide this.')
    return 0
  }
  const rights = lease?.parent && lease.requested ? { parent_capabilities: lease.parent, requested_capabilities: lease.requested } : {}
  const held = content === 'destructive' || content === 'agent_settings' || content === 'outside_walls'
  const step = (e: Entry | undefined): Entry | undefined => (e && held ? { ...e, amount_arg: undefined, amount: 1, limit: 0 } : e)
  const all = answers(then, receipt.action, taint, step(entry), rights)
  if (approval) {
    const refused = all.every((d) => !d.allow)
    say(refused ? `\nThe policy ${receipt.action.startsWith('mcp.unmapped.') ? 'has no rule for this tool' : held ? 'does not allow this call by itself' : 'refuses this call after outside content'}, and a person approved it (${approval.passkey ? `with the passkey ${approval.passkey.slice(0, 16)}, ` : ''}code ${approval.id}, ${approval.scope === 'call' ? 'this one call' : 'file edits in one folder'}).` : '\nThe policy gives a DIFFERENT result: it did not refuse this call, so it needed no approval.')
    return refused ? 0 : 1
  }
  if (content === 'handoff') {
    const refused = all.every((d) => !d.allow)
    say(refused ? '\nThe policy refuses this call after outside content. AirLock let the message go, because the session that gets it is then marked too.' : '\nThe saved policy gives a DIFFERENT result: it allows this call by itself.')
    return refused ? 0 : 1
  }
  const same = compare(all, recorded)
  say(`\nTreated as: ${receipt.action}${held ? `, step-up: ${CONTENT[content]}` : entry ? '' : moved ? `, because of what was in the call: ${CONTENT[content]}` : ' (a tool AirLock does not know)'}`)
  const carried = restrictive(taint).filter((t) => !entry?.taint_lineage.includes(t))
  if (carried.length) {
    const clean = answers(then, receipt.action, taint.filter((t) => !carried.includes(t)), step(entry), rights)
    say(`The session already carried: ${carried.join(', ')}.${!recorded.allow && clean.every((d) => d.allow) ? ' Without that it would have been allowed.' : ''}`)
  }
  say({ yes: 'Same policy, same tool map: the same result.', no: `Same policy, same tool map: a DIFFERENT result (${all.map((d) => d.status).join(' or ')}).`, unknown: 'Cannot tell: the result depends on an amount, and receipts do not record amounts.' }[same])

  // Would it be decided the same way now? Only informative: it does not change the exit code.
  const now = loadToolMap(envPath('AIRLOCK_TOOL_MAP'))
  const current = await loadPolicy(envPath('AIRLOCK_POLICY_WASM'))
  const today = find(tool!, undefined, { ...parseBuiltin(BUILTIN), entries: now.entries })
  const unchanged = current.sha256 === then.sha256 && now.hashes!.builtin_sha256 === builtin_sha256 && now.hashes!.operator_sha256 === operator_sha256
  if (unchanged) say('AirLock still uses that policy and tool map here.')
  else {
    const trust = [...new Set([...(today?.taint_lineage ?? []), ...carried])].sort()
    say(`With the policy and tool map used here now: ${[...new Set(answers(current, moved ? receipt.action : today?.action ?? `mcp.unmapped.${tool}`, trust, step(today), rights).map((d) => d.status))].join(' or ')}.`)
  }
  return { yes: 0, no: 1, unknown: 3 }[same]
}

/** The entry that classified `tool`. A portable profile is not in the receipt, so one that leads to the recorded action counts. */
function find(tool: string, action: string | undefined, map: { defaults: ReadonlyMap<string, Entry>; profiles: ReadonlyMap<string, Entry>; entries: ToolMap['entries'] }): Entry | undefined {
  const direct = map.entries.get(tool) ?? map.defaults.get(tool)
  if (action === undefined || direct?.action === action) return direct
  return [...map.profiles.values()].find((e) => e.action === action)
}
