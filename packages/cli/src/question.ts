// SPDX-License-Identifier: Apache-2.0
// `airlock question`: lets a paired phone answer a question that an agent asks with Claude Code's own question tool. Claude Code runs this
// beside the question at the computer, takes whichever answer comes first, and drops the other. This only waits. It answers with nothing but
// the agent's own fixed choices, and only once a phone's passkey has signed this very question and choice. The number that is signed lives in
// this process alone, so an old answer is worth nothing. An answer is no approval: no decision about a command ever reads it.
// It also answers one question about a command: whether it may run outside the walls, when a person has just allowed exactly that from their phone.
import { randomBytes } from 'node:crypto'
import { buildReceipt } from '../../../src/wire/index'
import { canonicalStringify } from '@airlock/tarmac'
import { mayPassOutside } from './approve'
import { agentTag, appFacts, buildContext } from './context'
import { gateSource, toToolCall } from './gate'
import { err, GateError, oneLine, option, out, readStdin, rejectUnknown } from './io'
import { askingCall, askOnPhone, dropQuestion, keepQuestion, questionId, QUESTION_TOOL, recording, takeAnswer, type Asked } from './live'
import { hasPhone, signedBy } from './passkey'
import { callOutcome, stoppedBy, writePending } from './state'
import { INSIDE } from './walls'

/** Claude Code ends the hook a minute later. */
const WAIT_MS = 60 * 60_000
const EVERY_MS = 500
export const ANSWERED = 'airlock.question.answered'

/** What a phone signs: the session, this one asking of the question, all of its text, and the number of each chosen answer. */
export const signedAnswer = (session: string, nonce: string, question: string, picks: readonly number[], until: number): object => ({ v: 1, kind: 'answer.question', session, nonce, question, picks, until })

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const isText = (v: unknown, most: number): v is string => typeof v === 'string' && v.trim() !== '' && v.length <= most
/** The questions, when each has a few fixed choices and exactly one can be picked. Anything else is answered at the computer. */
export function fixedChoices(args: unknown): Asked[] | undefined {
  const all = isObject(args) ? args.questions : undefined
  if (!Array.isArray(all) || all.length < 1 || all.length > 4) return
  const asked: Asked[] = []
  for (const q of all as unknown[]) {
    if (!isObject(q) || !isText(q.question, 4000) || q.multiSelect === true || !Array.isArray(q.options) || q.options.length < 2 || q.options.length > 10) return
    const options = (q.options as unknown[]).flatMap((o) => (isObject(o) && isText(o.label, 500) ? [{ label: o.label, ...(isText(o.description, 4000) && { about: o.description }) }] : []))
    // Two choices that read the same would leave open which one was meant.
    if (options.length !== q.options.length || new Set(options.map((o) => o.label)).size !== options.length) return
    asked.push({ question: q.question, options })
  }
  return new Set(asked.map((q) => q.question)).size === asked.length ? asked : undefined
}

/** Whether the app that started this is gone. Nobody would hear the answer. */
function alone(parent: number): boolean {
  if (process.ppid !== parent) return true
  try {
    process.kill(parent, 0)
    return false
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'ESRCH'
  }
}

/** Always exits 0. Without an answer it prints nothing, and the question stays at the computer. */
export async function runQuestion(args: readonly string[]): Promise<number> {
  let open: { session: string; id: string; nonce: string } | undefined
  try {
    rejectUnknown(args, ['--hook', '--agent'], [])
    if (option(args, '--hook') !== 'permission-request' || option(args, '--agent') !== 'claude-code') throw new GateError('usage', 'expected: airlock question --hook permission-request --agent claude-code')
    const parent = process.ppid
    const v: unknown = JSON.parse(await readStdin())
    if (isObject(v) && v.hook_event_name === 'PermissionRequest' && INSIDE.has(String(v.tool_name)) && isObject(v.tool_input) && v.tool_input.dangerouslyDisableSandbox === true) {
      const call = await toToolCall(v)
      if (stoppedBy(call.session) === undefined && mayPassOutside({ ...call, cwd: v.cwd })) out(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'allow' } } }) + '\n')
      return 0
    }
    // Never for another tool: a yes from here would let it run.
    if (!isObject(v) || v.tool_name !== QUESTION_TOOL || v.hook_event_name !== 'PermissionRequest' || !isObject(v.tool_input)) return 0
    if (!recording() || !hasPhone()) return 0
    const call = await toToolCall(v)
    const asked = fixedChoices(v.tool_input)
    if (!asked) return 0
    const [id, nonce, at] = [questionId(v.tool_input), randomBytes(16).toString('hex'), Date.now()]
    // The gate has noted it a moment ago.
    const key = askingCall(call.session, id)
    if (!key) return 0
    // A second installed copy of this hook leaves it to the first.
    if (!askOnPhone(call.session, id, { nonce, at, asked })) return 0
    open = { session: call.session, id, nonce }
    for (const end = at + WAIT_MS; Date.now() < end; await new Promise((ok) => setTimeout(ok, EVERY_MS))) {
      if (!recording() || alone(parent) || stoppedBy(call.session) !== undefined || callOutcome(key) || !keepQuestion(open)) return 0
      const given = takeAnswer(open)
      if (!given || Date.now() >= given.until || given.picks.length !== asked.length || !given.picks.every((p, i) => Number.isInteger(p) && asked[i]!.options[p])) continue
      const passkey = await signedBy(signedAnswer(call.session, nonce, id, given.picks, given.until), given.proof)
      if (!passkey) continue
      // Before the answer: one that cannot be recorded is not given.
      const receipt = buildReceipt({ action: ANSWERED, taint_lineage: [] }, { allow: true, status: 'ALLOW', reason: 'A person answered this question from their paired phone, with one of its fixed choices. It approves no other call.', reason_code: ANSWERED, blast_radius: 'NONE', output_taint_lineage: [] }, 0, `${gateSource('claude-code', 'cli-question')}:${QUESTION_TOOL}#${call.session.slice(0, 12)}-${randomBytes(4).toString('hex')}`)
      writePending(receipt, buildContext(canonicalStringify(receipt), call, { policy_sha256: null, tool_map: null }, { agent: agentTag(v, 'claude-code', call.session), app: appFacts(v), cwd: v.cwd }))
      const answers = Object.fromEntries(asked.map((q, i) => [q.question, q.options[given.picks[i]!]!.label]))
      out(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'allow', updatedInput: { ...v.tool_input, answers } } } }) + '\n')
      return 0
    }
    return 0
  } catch (e) {
    err(`airlock question: ${oneLine((e as Error).message)}\n`)
    return 0
  } finally {
    if (open) dropQuestion(open)
  }
}
