// SPDX-License-Identifier: Apache-2.0
// `airlock observe`: runs after a tool. It notes whether the tool ran or failed, never what it returned (of a search, a keyed hash of each address), and adds a receipt when the gate never saw the call or had refused it.
// It is evidence, not enforcement: the tool has already run. It cannot see a call when its own hook is off too.
import { randomBytes } from 'node:crypto'
import { canonicalStringify } from '@airlock/tarmac'
import type { Decision } from '../../../spec/airlock-pep'
import { signsOf } from './signs'
import { buildReceipt } from '../../../src/wire/index'
import { agentTag, appFacts, buildContext } from './context'
import { recordCommand } from './commandfiles'
import { recordEdits } from './coverage'
import { callId, gateSource, SEARCH_APPS, SEARCH_TOOLS, toToolCall, type ToolCall } from './gate'
import { returnedAddresses, serverSays, SHELLS, withShorter } from './inspect'
import { runReceive } from './peers'
import { err, GateError, oneLine, option, out, readStdin, rejectUnknown } from './io'
import { noteFailure, notePages, SIGNS } from './trust'
import { addLinks, addSources, addTaint, noteBrought, OTHER, readTaint, readTrusts, callKey, callMarks, markCall, writePending } from './state'

const FINDINGS = {
  missing: { action: 'airlock.receipt.missing', reason: 'This tool ran, but AirLock has no record of checking it first.' },
  ignored: { action: 'airlock.refusal.ignored', reason: 'This tool ran although AirLock had refused it.' },
} as const
/** Another session can seal the receipts while a command runs, or while a person is still being asked about this call. */
export const LATE_EDIT = 'airlock.edit.late'

/** In these apps the hook runs after a web search only, for the addresses it returned. It reports no findings about other tools. */
async function noteSearch(v: unknown, app: string): Promise<number> {
  // Antigravity reads an object back. An empty one changes nothing.
  if (app === 'antigravity') out('{}\n')
  const id = callId(v)
  const payload = (v ?? {}) as Record<string, unknown>
  if (id === undefined || ('toolCall' in payload && payload.toolCall === null)) return 0
  const { tool, args, session } = await toToolCall(v)
  if (!SEARCH_TOOLS.has(tool)) return 0
  const key = callKey(id)
  const marks = callMarks(key)
  const response = payload.tool_response ?? payload.result
  const failed = Boolean(payload.error) || (response as { success?: unknown } | null | undefined)?.success === false
  const ms = payload.duration_ms
  markCall(key, failed ? 'failed' : 'ran', Number.isSafeInteger(ms) && (ms as number) >= 0 ? String(ms) : '')
  if (!failed && marks.has('allowed') && !marks.has('refused')) addLinks(session, withShorter(returnedAddresses(tool, args, response)))
  return 0
}

/** Adds a receipt that no policy decided, so its record names none. */
function note(v: unknown, app: string | undefined, key: string, call: ToolCall, action: string, decision: Decision): void {
  const receipt = buildReceipt({ action, taint_lineage: [] }, decision, 0, `${gateSource(app, 'cli-observe')}:${call.tool}#${call.session.slice(0, 12)}-${randomBytes(4).toString('hex')}`)
  writePending(receipt, buildContext(canonicalStringify(receipt), call, { policy_sha256: null, tool_map: null }, { agent: agentTag(v, app, call.session), app: appFacts(v), cwd: (v as Record<string, unknown>).cwd, key }))
}

/** Exit 0, also with a finding. Exit 1 means it could not look; the client carries on either way. */
export async function runObserve(args: readonly string[]): Promise<number> {
  try {
    rejectUnknown(args, ['--hook', '--agent'], [])
    if (option(args, '--hook') === 'user-prompt-submit') return await runReceive(args)
    if (option(args, '--hook') !== 'post-tool-use') throw new GateError('usage', '--hook must be post-tool-use or user-prompt-submit')
    const app = option(args, '--agent')
    const v: unknown = JSON.parse(await readStdin())
    const { hook_event_name: event, duration_ms: ms } = (v ?? {}) as Record<string, unknown>
    if (app !== undefined && SEARCH_APPS.has(app)) return await noteSearch(v, app)
    const id = callId(v)
    // Without the id of the call there is nothing to compare, and a guess would be a false alarm.
    if (id === undefined) throw new GateError('invalid_input', 'tool_use_id is missing')
    const key = callKey(id)
    const marks = callMarks(key)
    // Codex reports a failed command the same way as one that worked.
    markCall(key, event === 'PostToolUseFailure' ? 'failed' : app === 'codex' ? 'finished' : 'ran', Number.isSafeInteger(ms) && (ms as number) >= 0 ? String(ms) : '')
    // It counted as refused, and ran after all.
    if (callMarks(key).has('lifted')) {
      const { tool, session } = await toToolCall(v)
      addSources(session, ['?'], `lifted:${key}`, oneLine(tool).slice(0, 80))
      addTaint(session, ['UNTRUSTED_EXTERNAL'])
    }
    // The addresses a search returned may be opened later. Only their keyed hashes are kept.
    if (marks.has('allowed') && !marks.has('refused')) {
      const { tool, args: sent, session } = await toToolCall(v)
      addLinks(session, withShorter(returnedAddresses(tool, sent, (v as Record<string, unknown>).tool_response)))
      if (event === 'PostToolUseFailure') noteFailure(session, tool, (v as Record<string, unknown>).error, key)
      const pages = notePages(session, tool, (v as Record<string, unknown>).tool_response, key, sent)
      // A click can lead to a site that nobody has trusted, and the answer already shows its page.
      const trusts = readTrusts(session).length > 0
      if (pages.length && (trusts || readTaint(session).includes('UNTRUSTED_EXTERNAL'))) {
        noteBrought(session, OTHER)
        addSources(session, pages, `pages:${key}`, oneLine(tool).slice(0, 80))
        if (trusts) addTaint(session, ['UNTRUSTED_EXTERNAL'])
      }
      // A clone locks nothing until one of its files is read, but its server can also send a message of its own.
      const said = SHELLS.has(tool) ? serverSays(sent, (v as Record<string, unknown>).cwd, (v as Record<string, unknown>).tool_response ?? (v as Record<string, unknown>).error) : []
      if (said.length) {
        noteBrought(session, OTHER)
        addSources(session, said, `server:${key}`, oneLine(tool).slice(0, 80))
        addTaint(session, ['UNTRUSTED_EXTERNAL'])
      }
      // A page that seems to talk to the agent. The session is locked already; now it cannot be trusted as a whole either.
      const signs = readTaint(session).includes('UNTRUSTED_EXTERNAL') ? signsOf((v as Record<string, unknown>).tool_response) : []
      if (signs.length) {
        addSources(session, ['?'], `signs:${key}`, SIGNS)
        addTaint(session, ['UNTRUSTED_EXTERNAL'])
        out(JSON.stringify({ systemMessage: `AirLock: what ${oneLine(tool)} returned has ${signs.join(', and ')}. Look at it before you approve anything in this session. The session can no longer be trusted as a whole.` }) + '\n')
      }
      const done = { tool, args: sent, cwd: (v as Record<string, unknown>).cwd }
      // A command that failed can have changed files before it did.
      const recorded = [event !== 'PostToolUseFailure' && recordEdits(key, done), recordCommand(key, done)].some(Boolean)
      if (recorded && callMarks(key).has('sealed') && markCall(key, 'reported')) {
        note(v, app, key, await toToolCall(v), LATE_EDIT, { allow: true, status: 'ALLOW', reason: 'This call finished after its receipt was sealed. This record adds what it changed.', reason_code: LATE_EDIT, blast_radius: 'NONE', output_taint_lineage: [] })
        return 0
      }
    }
    const finding = marks.has('refused') ? FINDINGS.ignored : marks.has('allowed') ? undefined : FINDINGS.missing
    // Two installed copies of the hook report one call once.
    if (!finding || marks.has('reported') || !markCall(key, 'reported')) return 0
    const call = await toToolCall(v)
    note(v, app, key, call, finding.action, { allow: false, status: 'CHALLENGE_REQUIRED', reason: finding.reason, reason_code: finding.action, blast_radius: 'HIGH', output_taint_lineage: [] })
    out(JSON.stringify({ systemMessage: `AirLock: ${oneLine(call.tool)}: ${finding.reason} See your receipts.` }) + '\n')
    return 0
  } catch (e) {
    err(`airlock observe: ${oneLine((e as Error).message)}\n`)
    return 1
  }
}
