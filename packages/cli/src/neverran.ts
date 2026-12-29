// SPDX-License-Identifier: Apache-2.0
// The gate marks a session before a call runs, so that nothing which goes wrong afterwards can leave it unmarked. Another hook, or the
// app itself, can still refuse that call, and Claude Code runs no hook then. Its own record of the session does say so. When every
// call that brought something in was refused before it ran, nothing came in, and the mark goes.
// Whatever is missing, late or unusual in that record leaves the session marked.
// Limit: a program that already runs as this person can write to that record. It could change AirLock's own files just as well.
import { randomBytes } from 'node:crypto'
import { closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { buildReceipt } from '../../../src/wire/index'
import { addSources, addTaint, callKey, callOutcome, forgetOutside, markCall, OTHER, readBrought, writePending } from './state'

/** A refusal is written right after its call, so the end of the record is enough. */
const TAIL = 4 * 1024 * 1024
const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

function endOf(file: string): string {
  const fd = openSync(file, 'r')
  try {
    const { size } = fstatSync(fd)
    const data = Buffer.alloc(Math.min(size, TAIL))
    return data.toString('utf8', 0, readSync(fd, data, 0, data.length, size - data.length))
  } finally {
    closeSync(fd)
  }
}

/** The calls that Claude Code recorded as refused before they ran, by the key that AirLock knows them by. */
function refusedIn(file: string): Set<string> {
  const found = new Set<string>()
  for (const line of endOf(file).split('\n')) {
    if (!line.includes('"toolDenialKind"')) continue
    let v: unknown
    try {
      v = JSON.parse(line)
    } catch {
      continue
    }
    // Only fields that Claude Code writes itself. What a tool returned is text further down in `message`.
    if (!isObject(v) || v.type !== 'user' || typeof v.toolDenialKind !== 'string' || !isObject(v.permissionDecision) || !isObject(v.message)) continue
    const { decision, source, reasonType, reasonCode } = v.permissionDecision
    if (decision !== 'reject' || !((source === 'hook' && reasonCode === 'hook:PreToolUse') || reasonType === 'classifier')) continue
    const { content } = v.message
    // One record is about one call.
    if (!Array.isArray(content) || content.length !== 1) continue
    const [r] = content as unknown[]
    if (isObject(r) && r.type === 'tool_result' && r.is_error === true && typeof r.tool_use_id === 'string') found.add(callKey(r.tool_use_id))
  }
  return found
}

/** Takes the mark away when nothing that could have brought outside content in ever ran. */
export function liftIfNeverRan(session: string, record: unknown): void {
  const brought = readBrought(session)
  if (typeof record !== 'string' || !brought.length || brought.includes(OTHER) || brought.some((c) => callOutcome(c))) return
  try {
    const refused = refusedIn(record)
    if (!brought.every((c) => refused.has(c))) return
  } catch {
    return
  }
  // If one of them runs after all, `observe` finds this and marks the session again.
  for (const c of brought) markCall(c, 'lifted')
  if (brought.some((c) => callOutcome(c))) return
  writePending(buildReceipt({ action: 'airlock.session.never_ran', taint_lineage: [] }, { allow: true, status: 'ALLOW', reason: `This session was locked by ${brought.length === 1 ? 'a call' : `${brought.length} calls`} that something else then refused. By Claude Code's own record, nothing ran, so nothing came in.`, reason_code: 'airlock.session.never_ran', blast_radius: 'MEDIUM', output_taint_lineage: [] }, 0, `cli-gate@claude-code:lift#${session.slice(0, 12)}-${randomBytes(4).toString('hex')}`))
  const again = (): void => {
    addSources(session, ['?'], 'lifted', 'another call at the same moment')
    addTaint(session, ['UNTRUSTED_EXTERNAL'])
  }
  try {
    forgetOutside(session, brought)
  } catch (e) {
    again()
    throw e
  }
  // A call beside this one may have brought something in meanwhile, and its mark may be among those that just went.
  if (readBrought(session).length) again()
}
