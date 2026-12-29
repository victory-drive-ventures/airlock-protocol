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
import { confirmed, hasPasskeys, signedBy } from './passkey'
import { visible } from './pin'
import { riskOf } from './unlisted'
import { actionKey, answeredAsk, clearApprovals, readAsk, readEdits, readHosts, takeGrant, writeAsk, writeEdits, writeGrant, writeHosts, type Ask } from './state'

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
  /** The passkey that signed it. */
  readonly passkey?: string
}

/** What a passkey signs. The gate works it out again from the call in front of it. */
const signedCall = (session: string, mac: string, id: string, until: number): object => ({ v: 1, kind: 'approve.call', session, mac, id, until })
const signedEdits = (session: string, root: string, id: string, until: number): object => ({ v: 1, kind: 'approve.edits', session, root, id, until })

/** The approval that covers this call, if a person gave one. An approval for one call is used up here. */
export async function approvedBy(call: { session: string; tool: string; args: unknown; cwd?: unknown; key?: string }): Promise<Approval | undefined> {
  const mac = macOf(call.tool, call.args)
  // Once the person has a passkey, only its signature counts.
  const need = hasPasskeys()
  const grant = takeGrant(call.session, mac, call.key)
  if (grant) {
    const passkey = need ? await signedBy(signedCall(call.session, mac, grant.id, grant.until), grant.proof) : undefined
    if (!need || passkey) return { id: grant.id, scope: 'call', ...(passkey && { passkey }) }
  }
  const edits = readEdits(call.session)
  const file = editedFile(call.tool, call.args, call.cwd)
  if (!edits || file === undefined || Date.now() >= edits.until || !editable(edits.root, file)) return
  const passkey = need ? await signedBy(signedEdits(call.session, edits.root, edits.id, edits.until), edits.proof) : undefined
  return !need || passkey ? { id: edits.id, scope: 'edits', ...(passkey && { passkey }) } : undefined
}

/** The refused call that a person names by its code. */
export function askOf(id: string): Ask {
  const ask = readAsk(id)
  if (!ask || Date.now() - ask.at > ASK_MINUTES * MINUTE) throw new Error(`there is no refused call ${id} from the last ${ASK_MINUTES} minutes. Tell your agent to try again, and use the code from the new refusal`)
  return ask
}
/** The same, when a person is to answer it: each code is good for one answer. */
export function openAsk(id: string): Ask {
  const ask = askOf(id)
  if (ask.used) throw new Error(`the code ${id} has been used already. Tell your agent to try again, and use the code from the new refusal. To unlock the whole session, this code still works: npx @victorydriveventures/airlock-mcp session reset ${id}`)
  return ask
}

/** Remembers a refused call, so that a person can look at it. Returns what to tell the agent; undefined when there is nothing to offer. */
export function offer(call: { session: string; tool: string; args: unknown; cwd?: unknown }, why: NonNullable<Ask['why']>, more?: (id: string) => string | undefined): string | undefined {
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
  const also = more?.(id)
  return `A person can allow this one call. Ask them to run this in their own terminal, then repeat the call unchanged: npx @victorydriveventures/airlock-mcp approve ${id}${also ? `. ${also}` : ''}`
}

export const terminal = (): boolean => Boolean(process.stdin.isTTY && process.stdout.isTTY)
export async function typed(question: string, expected: string): Promise<boolean> {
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

const USAGE = 'expected: npx @victorydriveventures/airlock-mcp approve (<code> [--edits <minutes>] | revoke)'
export async function runApprove(args: readonly string[]): Promise<number> {
  try {
    const [id = '', ...rest] = args
    if (id === 'revoke' && rest.length === 0) {
      clearApprovals()
      out('All approvals that were still open are gone, and no session trusts a site any more. Sites you trust in every session stay: npx @victorydriveventures/airlock-mcp trust list\n')
      return 0
    }
    rejectUnknown(rest, ['--edits'], [])
    const given = option(rest, '--edits')
    const minutes = given === undefined ? undefined : Number(given)
    if (!/^[0-9a-f]{8}$/.test(id) || (minutes !== undefined && (!Number.isInteger(minutes) || minutes < 1 || minutes > MOST_MINUTES))) throw new GateError('usage', `${USAGE}, with 1 to ${MOST_MINUTES} minutes`)
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    const ask = openAsk(id)
    if (minutes !== undefined && !ask.root) throw new Error('this call is not an edit of an ordinary file inside its project, so only the call itself can be approved')
    const { why = ['outside'] } = ask
    const risky = why.includes('unlisted') && riskOf(ask.tool) === 'high'
    if (risky && !hasPasskeys()) throw new Error('this tool can delete, pay, publish, run code or change access, going by its name, so approving it takes a passkey: npx @victorydriveventures/airlock-mcp passkey add <name>')
    if (why.includes('unlisted')) out(`AirLock has no rule for this tool, so it cannot say what the tool does. ${risky ? 'By its name, it can delete, pay, publish, run code or change access. ' : ''}Its name comes from the server, which can call it anything.\n`)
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
    const until = Date.now() + (minutes ?? GRANT_MINUTES) * MINUTE
    let proof
    if (hasPasskeys()) proof = await confirmed(minutes === undefined ? signedCall(ask.session, ask.mac, id, until) : signedEdits(ask.session, ask.root!, id, until), minutes === undefined ? 'Allow this one call?' : `Allow file edits for ${minutes} minutes?`, minutes === undefined ? text : `Folder: ${ask.root!}\n\nThe call that was refused:\n${text}`)
    else if (!(await typed(`To allow it, type ${id}: `, id))) {
      out('Not approved. Nothing changed.\n')
      return 1
    }
    if (minutes === undefined) writeGrant(ask.session, ask.mac, { id, until, ...(proof && { proof }) })
    else writeEdits(ask.session, { id, root: ask.root!, until, ...(proof && { proof }) })
    answeredAsk(ask)
    out('Approved. Tell your agent to try again.\n')
    if (why.includes('unlisted') && ask.tool.startsWith('mcp__')) out(`If you use this tool often, say once what it does: npx @victorydriveventures/airlock-mcp service rule ${ask.tool} (lookup | outside | change)\n`)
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
    if (!((verb === 'list' && args.length === 1) || ((verb === 'allow' || verb === 'remove') && args.length === 2 && host))) throw new GateError('usage', 'expected: npx @victorydriveventures/airlock-mcp web (list | allow <host> | remove <host>), with a host such as docs.python.org')
    const hosts = readHosts()
    if (verb === 'list') {
      out(hosts.length ? `${hosts.join('\n')}\n` : 'No hosts are allowed.\n')
      return 0
    }
    if (verb === 'remove') writeHosts(hosts.filter((h) => h !== host))
    else {
      if (!terminal()) throw new Error('a person has to run this in a terminal')
      out(`Every session may then open any address on ${host}, also after it has read outside content. An address can carry data, so allow only a host\nwhose owner may see what your agent has read, and where strangers cannot read the logs.\n`)
      if (hasPasskeys()) await confirmed({ v: 1, kind: 'web.allow', host }, 'Allow a web host?', `Host: ${host}\nEvery session may open any address there, also after it has read outside content.`)
      else if (!(await typed(`To allow it, type ${host}: `, host!))) {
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
