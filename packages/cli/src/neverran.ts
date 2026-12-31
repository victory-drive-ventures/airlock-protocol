// SPDX-License-Identifier: Apache-2.0
// The gate marks a session before a call runs, so that nothing which goes wrong afterwards can leave it unmarked. Another hook, or the
// app itself, can still refuse that call, and Claude Code runs no hook then. Its own record of the session does say so. When every
// call that brought something in was refused before it ran, nothing came in, and the mark goes. The same holds for one plain `curl`
// that never reached its site, by the exit code in that record, and for a program that is not on this computer.
// Whatever is missing, late or unusual in that record leaves the session marked.
// Limit: a program that already runs as this person can write to that record. It could change AirLock's own files just as well.
import { randomBytes } from 'node:crypto'
import { closeSync, existsSync, fstatSync, openSync, readSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { buildReceipt } from '../../../src/wire/index'
import { commands, inspect } from './inspect'
import { addSources, addTaint, callKey, callMarks, callOutcome, forgetOutside, markCall, OTHER, readBrought, readCallFile, writePending } from './state'
import { EXEC } from './toolmap'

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

/** curl found no address, no connection or no TLS session. It sends its request only after that, so the site has said nothing. */
const UNREACHED = /^Error: Exit code (?:5|6|7|35|60)(?:\n|$)/
/** What may stand before the `curl`. A shell runs some words itself, and those can change what `curl` means or which exit code comes out. */
const BEFORE = new Set(['cd', 'date', 'echo', 'printf', 'pwd', 'ls', 'sleep', 'whoami', 'hostname', 'tailscale', 'ping', 'netstat', 'ss', 'lsof', 'ps', 'tasklist', 'grep', 'head', 'tail', 'cut', 'sort', 'uniq', 'wc', 'tr', 'curl'])
/** Variables that change how a program is found, or where `curl` connects. */
const SPECIAL = /^(?:.*PATH|HOME|ENV|IFS|BASH.*|SHELL.*|LD_.*|DYLD_.*|CURL.*|.*PROXY.*|XDG_.*|SSL.*)$/i
const ANY_QUOTED = /'[^'\n]*'|"(?:[^"\\\n]|\\.)*"/g
/** A quoted part, or a redirection that hides something. */
const QUIET = /('[^'\n]*'|"(?:[^"$`\\\n]|\\[nrt])*")| (?:2>&1|[12]?> ?\/dev\/null)(?=[\s;&]|$)/g
const WITH_VALUE = /^(?:-[sSfkg]*[mowAHXd]|--(?:max-time|connect-timeout|output|write-out|user-agent|header|request|data))$/
const ALONE = /^(?:-[sSfkgI46]+|--(?:silent|show-error|fail|insecure|globoff|head|compressed|http1\.1|http2))$/

/**
 * Whether the command ends with one plain `curl` of one address, and nothing before it brings anything in. Only then does the exit code
 * speak for all of it. Redirects, retries, several addresses and printed headers are left out: something may have come before the failure.
 */
export function oneConnection(command: unknown): boolean {
  if (typeof command !== 'string' || command.length > 4000) return false
  const whole = command.trim()
  const masked = whole.replace(ANY_QUOTED, (q) => 'Q'.repeat(q.length))
  const cut = /^[^]*(?:&&|[;\n])/.exec(masked)?.[0].length ?? 0
  const last = whole.slice(cut).replace(QUIET, (_, quoted?: string) => quoted ?? '')
  // Without the quoted parts and the usual redirections, nothing may be left that a shell reads as more than words.
  if (!/^[\w\s./:=@%+,~?-]+$/.test(last.replace(QUIET, 'Q'))) return false
  const [[name, ...rest] = [], ...more] = commands(last)
  if (name !== 'curl' || more.length) return false
  let addresses = 0
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]!
    if (WITH_VALUE.test(w)) {
      const value = rest[++i]
      if (value === undefined || value.startsWith('@')) return false
    } else if (/^https?:\/\/[^\s{}[\]]+$/i.test(w)) addresses++
    else if (!ALONE.test(w)) return false
  }
  return addresses === 1 && (!cut || harmless(whole.slice(0, cut), masked.slice(0, cut)))
}

/** Whether what stands before the `curl` is only known programs, joined by `;`, `&&` or pipes, and brings nothing in by itself. */
function harmless(text: string, masked: string): boolean {
  const bare = masked.replace(QUIET, '').replaceAll('&&', ';')
  if (!/^[\w\s./:=@%+,~?;|$-]*$/.test(bare) || /`|\$\(/.test(text.replace(/'[^'\n]*'/g, ''))) return false
  const values = new Map<string, string>()
  for (const l of commands(text.replace(QUIET, (_, quoted?: string) => quoted ?? ''))) {
    const [, variable, value] = /^([A-Za-z_]\w*)=([^$]*)$/.exec(l[0]!) ?? []
    if (variable !== undefined) {
      if (l.length > 1 || SPECIAL.test(variable)) return false
      values.set(variable, value!)
      continue
    }
    const from = /^\$\{?(\w+)\}?$/.exec(l[0]!)?.[1]
    const name = (from === undefined ? l[0]! : (values.get(from) ?? '')).replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase()
    if (!BEFORE.has(name)) return false
  }
  // Also a `curl` that only asks this computer, or prints only a status.
  const found = inspect({ tool: 'Bash', args: { command: text } }, EXEC.action, () => false)
  return !found.content && !found.brings && !found.mentions && !found.reads && !found.clones
}

const onPath = (name: string): boolean =>
  (process.env.PATH ?? '').split(delimiter).some((d) => d !== '' && ['', ...(process.platform === 'win32' ? ['.exe', '.cmd', '.bat', '.com', '.ps1'] : [])].some((end) => existsSync(join(d, name + end))))

/**
 * The one program in this command that is not on this computer, when nothing else in the command brings anything in. The shell can still
 * know a function by that name, or have a longer PATH. So this alone proves nothing: the record has to say that the shell did not find it.
 */
export function absentProgram(command: unknown): string | undefined {
  if (typeof command !== 'string' || command.length > 4000) return
  const names = new Set(commands(command.trim()).map(([n]) => n!).filter((n) => /^[a-z][\w.-]{0,40}$/i.test(n) && !BEFORE.has(n) && !onPath(n)))
  const [name] = names
  if (name === undefined || names.size > 1) return
  // Without that program, only commands may be left that bring nothing in. Quoted text is only text here.
  const text = command.trim().replace(new RegExp(`(?<![\\w./-])${name.replaceAll('.', '\\.')}(?![\\w./-])`, 'g'), 'echo')
  return harmless(text, text.replace(ANY_QUOTED, (q) => 'Q'.repeat(q.length))) ? name : undefined
}

/**
 * Whether bash or zsh did not find the program, and nothing else was printed but words of the command itself. A page could hold that line
 * too, but then nothing came in that the agent did not write.
 */
function notFound(noted: string, text: string): boolean {
  const [name, command] = JSON.parse(noted) as [string, string]
  const missing = new RegExp(`^\\S*(?:sh|\\(eval\\))(?:: line \\d+|:\\d+)?: (?:${name.replaceAll('.', '\\.')}: command not found|command not found: ${name.replaceAll('.', '\\.')})$`)
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== '')
  return lines.some((l) => missing.test(l)) && lines.every((l) => missing.test(l) || l === 'Error: Exit code 127' || command.includes(l))
}

type Nothing = 'refused' | 'unreached' | 'absent'
/** The calls that Claude Code recorded as refused before they ran, those that never reached their site, and those without their program, by AirLock's key for them. */
function nothingCame(file: string): Map<string, Nothing> {
  const found = new Map<string, Nothing>()
  for (const line of endOf(file).split('\n')) {
    if (!line.includes('"toolDenialKind"') && !line.includes('"Error: Exit code ') && !line.includes('command not found')) continue
    let v: unknown
    try {
      v = JSON.parse(line)
    } catch {
      continue
    }
    // Only fields that Claude Code writes itself. What a tool returned is text further down in `message`.
    if (!isObject(v) || v.type !== 'user' || !isObject(v.message)) continue
    const { content } = v.message
    // One record is about one call.
    if (!Array.isArray(content) || content.length !== 1) continue
    const [r] = content as unknown[]
    if (!isObject(r) || r.type !== 'tool_result' || typeof r.tool_use_id !== 'string') continue
    const key = callKey(r.tool_use_id)
    if (v.toolDenialKind === undefined) {
      const { toolUseResult: got } = v
      const said = typeof got === 'string' ? got : isObject(got) ? `${String(got.stdout)}\n${String(got.stderr)}` : ''
      const noted = said.includes('command not found') ? readCallFile(key, 'absent') : undefined
      if (noted !== undefined && notFound(noted, said)) {
        found.set(key, 'absent')
        continue
      }
    }
    if (r.is_error !== true) continue
    const unreached = v.toolDenialKind === undefined && typeof v.toolUseResult === 'string' && UNREACHED.test(v.toolUseResult)
    if (!unreached) {
      if (typeof v.toolDenialKind !== 'string' || !isObject(v.permissionDecision)) continue
      const { decision, source, reasonType, reasonCode } = v.permissionDecision
      if (decision !== 'reject' || !((source === 'hook' && reasonCode === 'hook:PreToolUse') || reasonType === 'classifier')) continue
    }
    if (!unreached || callMarks(key).has('single')) found.set(key, unreached ? 'unreached' : 'refused')
  }
  return found
}

/** What a hook saw speaks against a record that says the call never ran. A call that never reached its site did run, and failed. One
 * without its program ran too, and a pipe after it can even make it end well. */
const agrees = (key: string, record?: Nothing): boolean => {
  const outcome = callOutcome(key)
  return record !== undefined && (outcome === null || record === 'absent' || (record === 'unreached' && outcome.status === 'failed'))
}

/** Takes the mark away when nothing that could have brought outside content in ever did. */
export function liftIfNeverRan(session: string, record: unknown): void {
  const brought = readBrought(session)
  if (typeof record !== 'string' || !brought.length || brought.includes(OTHER)) return
  let nothing: ReturnType<typeof nothingCame>
  try {
    nothing = nothingCame(record)
    if (!brought.every((c) => agrees(c, nothing.get(c)))) return
  } catch {
    return
  }
  // If one of them runs after all, `observe` finds this and marks the session again.
  for (const c of brought) markCall(c, 'lifted')
  if (!brought.every((c) => agrees(c, nothing.get(c)))) return
  writePending(buildReceipt({ action: 'airlock.session.never_ran', taint_lineage: [] }, { allow: true, status: 'ALLOW', reason: `This session was locked by ${brought.length === 1 ? 'a call' : `${brought.length} calls`} that something else then refused, that never reached a site, or whose program is not on this computer. By Claude Code's own record, nothing came in.`, reason_code: 'airlock.session.never_ran', blast_radius: 'MEDIUM', output_taint_lineage: [] }, 0, `cli-gate@claude-code:lift#${session.slice(0, 12)}-${randomBytes(4).toString('hex')}`))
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
