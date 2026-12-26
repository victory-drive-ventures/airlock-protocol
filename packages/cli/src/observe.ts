// SPDX-License-Identifier: Apache-2.0
// `airlock observe`: runs after a tool. It notes whether the tool ran or failed, never what it returned, and adds a receipt when the gate never saw the call or had refused it.
// It is evidence, not enforcement: the tool has already run. It cannot see a call when its own hook is off too.
import { randomBytes } from 'node:crypto'
import { canonicalStringify } from '@airlock/tarmac'
import type { Decision } from '../../../spec/airlock-pep'
import { buildReceipt } from '../../../src/wire/index'
import { agentTag, appFacts, buildContext } from './context'
import { gateSource, toToolCall } from './gate'
import { err, GateError, oneLine, option, out, readStdin, rejectUnknown } from './io'
import { callKey, callMarks, markCall, writePending } from './state'

const FINDINGS = {
  missing: { action: 'airlock.receipt.missing', reason: 'This tool ran, but AirLock has no record of checking it first.' },
  ignored: { action: 'airlock.refusal.ignored', reason: 'This tool ran although AirLock had refused it.' },
} as const

/** Exit 0, also with a finding. Exit 1 means it could not look; the client carries on either way. */
export async function runObserve(args: readonly string[]): Promise<number> {
  try {
    rejectUnknown(args, ['--hook', '--agent'], [])
    if (option(args, '--hook') !== 'post-tool-use') throw new GateError('usage', '--hook must be post-tool-use')
    const app = option(args, '--agent')
    const v: unknown = JSON.parse(await readStdin())
    const { tool_use_id: id, hook_event_name: event, duration_ms: ms } = (v ?? {}) as Record<string, unknown>
    // Without the id of the call there is nothing to compare, and a guess would be a false alarm.
    if (typeof id !== 'string' || id === '') throw new GateError('invalid_input', 'tool_use_id is missing')
    const key = callKey(id)
    const marks = callMarks(key)
    // Codex reports a failed command the same way as one that worked.
    markCall(key, event === 'PostToolUseFailure' ? 'failed' : app === 'codex' ? 'finished' : 'ran', Number.isSafeInteger(ms) && (ms as number) >= 0 ? String(ms) : '')
    const finding = marks.has('refused') ? FINDINGS.ignored : marks.has('allowed') ? undefined : FINDINGS.missing
    // Two installed copies of the hook report one call once.
    if (!finding || marks.has('reported') || !markCall(key, 'reported')) return 0
    const call = await toToolCall(v)
    const decision: Decision = { allow: false, status: 'CHALLENGE_REQUIRED', reason: finding.reason, reason_code: finding.action, blast_radius: 'HIGH', output_taint_lineage: [] }
    const receipt = buildReceipt({ action: finding.action, taint_lineage: [] }, decision, 0, `${gateSource(app, 'cli-observe')}:${call.tool}#${call.session.slice(0, 12)}-${randomBytes(4).toString('hex')}`)
    // No policy decided this, so the record names none.
    writePending(receipt, buildContext(canonicalStringify(receipt), call, { policy_sha256: null, tool_map: null }, { agent: agentTag(v, app, call.session), app: appFacts(v), key }))
    out(JSON.stringify({ systemMessage: `AirLock: ${oneLine(call.tool)}: ${finding.reason} See your receipts.` }) + '\n')
    return 0
  } catch (e) {
    err(`airlock observe: ${oneLine((e as Error).message)}\n`)
    return 1
  }
}
