// SPDX-License-Identifier: Apache-2.0
// `airlock approve` and `airlock web`: how a person lets something through after the session has read outside content, or a
// command that can destroy work.
// An approval covers one exact call, once, or the file edits in one folder for a few minutes. It never covers payments, other
// restricted data, or AirLock itself, and the session stays marked. Both commands need a terminal and a typed answer, and the
// gate refuses them in an agent's shell. A program running as the same person can still write these files: see SECURITY.md.
import { createHmac } from 'node:crypto'
import { homedir } from 'node:os'
import { isAbsolute, relative, resolve, sep } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { canonicalCall, sha256 } from './context'
import { editedFile, inside, normal, realPath } from './inspect'
import { err, GateError, oneLine, option, out, rejectUnknown } from './io'
import { visible } from './pin'
import { actionKey, clearApprovals, dropAsk, readAsk, readEdits, readHosts, takeGrant, writeAsk, writeEdits, writeGrant, writeHosts, type Ask } from './state'

const MINUTE = 60_000
export const ASK_MINUTES = 60
const GRANT_MINUTES = 10
const MOST_MINUTES = 60
const SHOWN = 4000
/** What cannot be read cannot be approved, and nobody reads more than this in a terminal. */
const LONGEST = 200_000

const macOf = (tool: string, args: unknown): string => createHmac('sha256', actionKey().key).update(canonicalCall({ v: 1, tool, args })).digest('hex')

/** Files that later start programs or instruct agents, so an open edit window does not cover them. */
const INSTRUCTIONS = /^(?:agents|claude|gemini|copilot-instructions|skill)(?:\.local)?\.md$/i
function editable(root: string, file: string): boolean {
  if (!inside(root, file)) return false
  const parts = relative(realPath(root), realPath(file)).split(sep)
  return !parts.some((p) => p.startsWith('.')) && !INSTRUCTIONS.test(parts.at(-1)!)
}

export interface Approval {
  readonly id: string
  readonly scope: 'call' | 'edits'
}

/** The approval that covers this call, if a person gave one. An approval for one call is used up here. */
export function approvedBy(call: { session: string; tool: string; args: unknown; cwd?: unknown; key?: string }): Approval | undefined {
  const id = takeGrant(call.session, macOf(call.tool, call.args), call.key)
  if (id !== undefined) return { id, scope: 'call' }
  const edits = readEdits(call.session)
  const file = editedFile(call.tool, call.args, call.cwd)
  return edits && file !== undefined && Date.now() < edits.until && editable(edits.root, file) ? { id: edits.id, scope: 'edits' } : undefined
}

/** Remembers a refused call, so that a person can look at it. Returns what to tell the agent; undefined when there is nothing to offer. */
export function offer(call: { session: string; tool: string; args: unknown; cwd?: unknown }, why: NonNullable<Ask['why']>): string | undefined {
  const text = JSON.stringify(call.args, null, 2)
  if (text.length > LONGEST) return
  const file = editedFile(call.tool, call.args, call.cwd)
  const root = typeof call.cwd === 'string' && isAbsolute(call.cwd) ? resolve(call.cwd) : undefined
  // Never a whole home folder or disk.
  const edits = file !== undefined && root !== undefined && !inside(root, homedir()) && editable(root, file)
  const mac = macOf(call.tool, call.args)
  // The same call asked twice keeps one code.
  const id = sha256(`airlock:ask:${call.session}:${mac}`).slice(0, 8)
  writeAsk({ id, session: call.session, mac, tool: call.tool, text, at: Date.now(), why, ...(edits && { root }) })
  return `A person can allow this one call. Ask them to run this in their own terminal, then repeat the call unchanged: npx @victorydriveventures/airlock-mcp approve ${id}`
}

const terminal = (): boolean => Boolean(process.stdin.isTTY && process.stdout.isTTY)
async function typed(question: string, expected: string): Promise<boolean> {
  const ask = createInterface({ input: process.stdin, output: process.stdout })
  const answer = await ask.question(question)
  ask.close()
  return answer.trim() === expected
}

/** Every argument as it is. Lines of one argument are marked, so its text cannot pass for another, and hidden characters are spelled out. */
export function show(ask: Pick<Ask, 'tool' | 'text'>): string {
  const args: unknown = JSON.parse(ask.text)
  const lines = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v, null, 2)).split('\n').map((l) => `  | ${l}`).join('\n')
  const parts = args !== null && typeof args === 'object' && !Array.isArray(args) ? Object.entries(args).map(([k, v]) => `${oneLine(k)}:\n${lines(v)}`) : [lines(args)]
  return visible([`Tool: ${ask.tool}`, ...parts].join('\n'))
}

const USAGE = 'expected: airlock approve (<code> [--edits <minutes>] | revoke)'
export async function runApprove(args: readonly string[]): Promise<number> {
  try {
    const [id = '', ...rest] = args
    if (id === 'revoke' && rest.length === 0) {
      clearApprovals()
      out('All approvals that were still open are gone.\n')
      return 0
    }
    rejectUnknown(rest, ['--edits'], [])
    const given = option(rest, '--edits')
    const minutes = given === undefined ? undefined : Number(given)
    if (!/^[0-9a-f]{8}$/.test(id) || (minutes !== undefined && (!Number.isInteger(minutes) || minutes < 1 || minutes > MOST_MINUTES))) throw new GateError('usage', `${USAGE}, with 1 to ${MOST_MINUTES} minutes`)
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    const ask = readAsk(id)
    if (!ask || Date.now() - ask.at > ASK_MINUTES * MINUTE) throw new Error(`there is no refused call ${id} from the last ${ASK_MINUTES} minutes`)
    if (minutes !== undefined && !ask.root) throw new Error('this call is not an edit of an ordinary file inside its project, so only the call itself can be approved')
    const { why = ['outside'] } = ask
    if (why.includes('destructive')) out('This command can change production or destroy work that is hard to get back. Check what it is aimed at.\n')
    if (why.includes('agent_settings')) out('This changes the agent\'s own settings. That can switch AirLock off, or make another program run at every step. Read it closely.\n')
    if (why.includes('outside')) out('This session has read outside content, such as a web page, which can carry hidden instructions.\n')
    out('AirLock refused this call:\n\n')
    const text = show(ask)
    out(`${text.slice(0, SHOWN)}\n`)
    if (text.length > SHOWN) {
      if (!(await typed(`\n... ${text.length - SHOWN} more characters. Type more to read them: `, 'more'))) {
        out('Not approved. Nothing changed.\n')
        return 1
      }
      out(`${text.slice(SHOWN)}\n`)
    }
    const what = minutes === undefined ? `this exact call, once, within ${GRANT_MINUTES} minutes` : `this session to edit files in ${visible(ask.root!)} for ${minutes} minutes`
    out(`\nThis allows ${what}. ${minutes === undefined ? '' : 'Not covered: shell commands, hidden files and folders, and files with instructions for agents. '}${why.includes('outside') ? 'The session stays marked, and the' : 'The'} receipt says that you approved it.\n`)
    if (!(await typed(`To allow it, type ${id}: `, id))) {
      out('Not approved. Nothing changed.\n')
      return 1
    }
    if (minutes === undefined) writeGrant(ask.session, ask.mac, { id, until: Date.now() + GRANT_MINUTES * MINUTE })
    else writeEdits(ask.session, { id, root: ask.root!, until: Date.now() + minutes * MINUTE })
    dropAsk(id)
    out('Approved. Tell your agent to try again.\n')
    return 0
  } catch (e) {
    err(`airlock approve: ${(e as Error).message}\n`)
    return e instanceof GateError ? 2 : 1
  }
}

/** `airlock web`: hosts an agent may still open, at any address, after it has read outside content. */
export async function runWeb(args: readonly string[]): Promise<number> {
  try {
    const [verb, name = ''] = args
    const url = normal(name)
    const host = url && url.startsWith('https:') && new URL(url).pathname === '/' && !new URL(url).search && !new URL(url).username && /^(?:[a-z0-9-]+\.)+[a-z0-9-]+(?::\d+)?$/.test(new URL(url).host) ? new URL(url).host : undefined
    if (!((verb === 'list' && args.length === 1) || ((verb === 'allow' || verb === 'remove') && args.length === 2 && host))) throw new GateError('usage', 'expected: airlock web (list | allow <host> | remove <host>), with a host such as docs.python.org')
    const hosts = readHosts()
    if (verb === 'list') {
      out(hosts.length ? `${hosts.join('\n')}\n` : 'No hosts are allowed.\n')
      return 0
    }
    if (verb === 'remove') writeHosts(hosts.filter((h) => h !== host))
    else {
      if (!terminal()) throw new Error('a person has to run this in a terminal')
      out(`Every session may then open any address on ${host}, also after it has read outside content. An address can carry data, so allow only a host\nwhose owner may see what your agent has read, and where strangers cannot read the logs.\n`)
      if (!(await typed(`To allow it, type ${host}: `, host!))) {
        out('Not allowed. Nothing changed.\n')
        return 1
      }
      writeHosts([...new Set([...hosts, host!])].sort())
    }
    out(verb === 'allow' ? `Allowed ${host}\n` : `Removed ${host}\n`)
    return 0
  } catch (e) {
    err(`airlock web: ${oneLine((e as Error).message)}\n`)
    return e instanceof GateError ? 2 : 1
  }
}
