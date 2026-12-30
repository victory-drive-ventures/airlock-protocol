// SPDX-License-Identifier: Apache-2.0
// Messages between two sessions of Claude Code on one computer. What a session has read goes with what it writes: when a session
// that read outside content sends a message, the session that gets it counts as having read the same, from the same sources.
// The gate notes each message before it is sent. The hook for new prompts finds that note before the agent sees the message, also
// in the middle of a task. A message without a note, such as one from another computer, counts as outside content of no known source.
import { randomBytes } from 'node:crypto'
import { buildReceipt } from '../../../src/wire/index'
import { sessionKey } from './gate'
import { err, GateError, oneLine, option, out, readStdin, rejectUnknown } from './io'
import { noteTurn } from './live'
import { addSources, addTaint, dropOldMessages, markTouched, readMessages, readPeers, readSources, readTaint, restrictive, rootOf, wasTouched, writeMessage, writePeer, writePending } from './state'
import { APP_MESSAGE } from './toolmap'
import { moved, shown, UNKNOWN, untrusted } from './trust'

const OUTSIDE = 'UNTRUSTED_EXTERNAL'
/** A session that has had no prompt for this long may be gone, and its name may now belong to one on another computer. */
const RECENT = 24 * 3_600_000
const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const plain = (s: string): string => s.replace(/\r\n?/g, '\n').trim()

/**
 * What Claude Code's `SendMessage` sends, and to whom. The desktop app's own tool gets a note too, but no `to`: nobody has seen yet how its
 * messages arrive, so a locked session may not send one on the promise that the lock goes with it.
 */
export function messageOf(tool: string, args: unknown): { to?: string; text: string } | undefined {
  if (tool === APP_MESSAGE) return isObject(args) && typeof args.message === 'string' ? { text: plain(args.message) } : undefined
  if (tool !== 'SendMessage' || !isObject(args) || typeof args.to !== 'string') return
  const { message = '' } = args
  return { to: args.to.trim(), text: plain(typeof message === 'string' ? message : JSON.stringify(message)) }
}

/** Whether AirLock also watches the session this message goes to. Only then does the lock arrive with it. */
export function watched(to: string, sender: string): boolean {
  // `worker [3fa9c1]` is the session named worker.
  const names = [to, to.replace(/ \[[0-9a-f]{4,}\]$/, '')]
  return readPeers(names).some((p) => p.session !== sender && Date.now() - p.at < RECENT)
}

/** Before the message is sent. `carried` is what this session's own calls carry, also where a person trusts the sources: they trusted them here. */
export function noteMessage(session: string, text: string, carried: readonly string[]): void {
  const tags = restrictive(carried)
  const known = tags.includes(OUTSIDE) ? readSources(session) : []
  const sources = tags.includes(OUTSIDE) ? [...new Set([...(known.length ? known : [UNKNOWN]), ...(moved(session) ? [UNKNOWN] : [])])] : []
  writeMessage(text, { from: session, tags, sources, touched: wasTouched(session), at: Date.now() })
}

const FIRST = /^\s*<cross-session-message\b/
/** The messages in a prompt, and whether there is anything beside them. */
function messagesIn(prompt: string): { found: { from?: string; text: string }[]; whole: boolean } {
  const found: { from?: string; text: string }[] = []
  const rest = prompt.replace(/<cross-session-message\b([^>]*)>([\s\S]*?)<\/cross-session-message>/g, (_, about: string, text: string) => {
    const from = /\sfrom="([^"]*)"/.exec(about)?.[1]
    found.push({ ...(from && { from }), text: plain(text) })
    return ''
  })
  return { found, whole: found.length > 0 && rest.trim() === '' }
}

/** Marks the session that gets these messages like the ones that wrote them. Returns the sources that came with them. */
export function receive(session: string, prompt: string): string[] {
  const { found, whole } = messagesIn(prompt)
  const tags = new Set<string>(), sources = new Set<string>()
  if (!whole) sources.add(UNKNOWN)
  for (const { from, text } of found) {
    const notes = readMessages(text)
    if (!notes.length) sources.add(UNKNOWN)
    for (const n of notes) {
      for (const t of n.tags) tags.add(t)
      for (const s of n.sources) sources.add(s)
      if (n.touched) markTouched(session)
    }
    // An answer goes to this address, not to the name.
    const senders = new Set(notes.map((n) => n.from))
    if (from && senders.size === 1) writePeer([...senders][0]!, { address: from })
  }
  if (sources.size) tags.add(OUTSIDE)
  if (tags.has(OUTSIDE)) addSources(session, [...sources], undefined, 'a message from another session')
  addTaint(session, [...tags])
  return [...sources]
}

/**
 * `airlock observe --hook user-prompt-submit`. An ordinary prompt always goes through: a person must be able to write to their
 * agent. A message from another session that AirLock cannot judge is held back (exit 2).
 */
export async function runReceive(args: readonly string[]): Promise<number> {
  let raw = ''
  const fail = (e: unknown): number => {
    const held = raw.includes('<cross-session-message')
    err(`airlock observe: ${oneLine((e as Error).message)}${held ? '. AirLock held back a message from another session, because it could not note where it comes from. Ask that session to send it again.' : ''}\n`)
    return held ? 2 : 1
  }
  const late = setTimeout(() => process.exit(fail(new GateError('timeout', 'no answer within 8 seconds'))), 8000)
  try {
    rejectUnknown(args, ['--hook', '--agent'], [])
    if (option(args, '--agent') !== 'claude-code') throw new GateError('usage', '--hook user-prompt-submit is only for claude-code')
    raw = await readStdin()
    const v = JSON.parse(raw) as Record<string, unknown>
    if (typeof v.session_id !== 'string' || v.session_id === '' || typeof v.prompt !== 'string') throw new GateError('invalid_input', 'session_id or prompt is missing')
    const session = rootOf(await sessionKey(v.session_id))
    writePeer(session, { ...(typeof v.session_title === 'string' && v.session_title !== '' && { name: v.session_title.trim() }) })
    noteTurn(session, false)
    if (!FIRST.test(v.prompt)) return 0
    const before = readTaint(session).includes(OUTSIDE) ? await untrusted(session, v.cwd) : []
    const from = receive(session, v.prompt)
    dropOldMessages()
    const now = readTaint(session).includes(OUTSIDE) ? await untrusted(session, v.cwd) : []
    const added = now.filter((s) => !before.includes(s))
    if (!from.length || !added.length) return 0
    const where = added.includes(UNKNOWN) ? 'from a source that AirLock cannot name' : `from ${added.map(shown).join(', ')}`
    writePending(buildReceipt({ action: 'airlock.session.message', taint_lineage: [OUTSIDE] }, { allow: true, status: 'ALLOW', reason: `A message from another session brought in outside content ${where}. This session now counts as having read it too.`, reason_code: 'airlock.session.message', blast_radius: 'MEDIUM', output_taint_lineage: [OUTSIDE] }, 0, `cli-message@claude-code:message#${session.slice(0, 12)}-${randomBytes(4).toString('hex')}`))
    out(JSON.stringify({ systemMessage: `AirLock: this message comes from a session that has read outside content, ${where}. ${before.length ? 'That now counts here too.' : 'This session is now locked in the same way: commands and edits wait for you.'}` }) + '\n')
    return 0
  } catch (e) {
    return fail(e)
  } finally {
    clearTimeout(late)
  }
}
