// SPDX-License-Identifier: Apache-2.0
// What the agents are doing, for the paired phone and nobody else. The gate notes each step only while `airlock phone` runs on this
// computer. The notes stay in AirLock's own folder, the phone reads them from this computer, and they are deleted when `phone` stops.
// They only show: no decision reads them, and a note that cannot be written changes nothing. Receipts still hold no command.
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { canonicalStringify, type StepUpCounterSignature } from '@airlock/tarmac'
import { callParts } from './approve'
import { oneLine } from './io'
import { visible } from './pin'
import { callOutcome, readTaint, stateDir, stoppedBy, writeNew } from './state'
import { shown, UNKNOWN, untrusted } from './trust'

const DAY = 86_400_000
/** After this long without a sign of the page, nothing is noted. */
const SILENT_MS = 60_000
const LONGEST = 280
/** Longer texts are cut before they are searched for secrets, so that a huge one costs nothing. */
const SEARCHED = 4000
const dir = (): string => join(stateDir(), 'live')
const onFile = (): string => join(dir(), 'on')
const sessionDir = (session: string): string => join(dir(), session)
const isSession = (name: string): boolean => /^[0-9a-f]{64}$/.test(name)

/** The page has started. What an earlier one left behind goes. */
export function startLive(): void {
  rmSync(dir(), { recursive: true, force: true })
  writeNew(dir(), 'on', '')
}
/** The page still runs. Steps older than a day go. */
export function keepLive(): void {
  if (!existsSync(onFile())) writeNew(dir(), 'on', '')
  utimesSync(onFile(), new Date(), new Date())
}
export function endLive(): void {
  rmSync(dir(), { recursive: true, force: true })
}
/** For a page that ended without a word, as when the computer was switched off. A sleeping one is given a day. */
export function dropOldLive(): void {
  if (existsSync(dir()) && Date.now() - (statSync(onFile(), { throwIfNoEntry: false })?.mtimeMs ?? 0) > DAY) endLive()
}
export function recording(): boolean {
  const at = statSync(onFile(), { throwIfNoEntry: false })?.mtimeMs
  return at !== undefined && Date.now() - at < SILENT_MS
}

const HIDDEN = '[hidden]'
const NAMES = String.raw`(?:[\w-]*(?:passw(?:or)?d|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|authorization|cookie))`
const SECRETS: readonly (readonly [RegExp, string])[] = [
  [/-----BEGIN [A-Z0-9 ]{1,40}-----[^]*?(?:-----END [A-Z0-9 ]{1,40}-----|$)/g, HIDDEN],
  // https://name:password@host
  [/(\b[a-z][a-z0-9+.-]{0,20}:\/\/)[^\s/@'"]{1,500}@/gi, `$1${HIDDEN}@`],
  [/\b(bearer|basic)\s+[\w.~+/=-]{6,}/gi, `$1 ${HIDDEN}`],
  // NAME=value, "name": "value", --name value, X-Name: value
  [new RegExp(String.raw`(${NAMES}["']?\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s"',;&|]+)`, 'gi'), `$1${HIDDEN}`],
  [new RegExp(String.raw`(--?${NAMES}\s+)(?:"[^"]*"|'[^']*'|[^\s"']+)`, 'gi'), `$1${HIDDEN}`],
  // curl -u name:password
  [/(\s(?:-u|--user)[\s=]*)(?:"[^"]*"|'[^']*'|[^\s"':]+:[^\s"']+)/g, `$1${HIDDEN}`],
  // mysql -psecret
  [/(\b(?:mysql|mysqldump|mariadb|mongosh?|sshpass)\b[^|;&\n]*?\s-p)(?:"[^"]*"|'[^']*'|[^\s"']+)/g, `$1${HIDDEN}`],
  [/\b(?:sk|pk|rk|gh[pousr]|github_pat|glpat|xox[abeoprs]|npm|hf|pypi|AKIA|ASIA|AIza|ya29|eyJ)[-_.]?[\w.-]{12,}/g, HIDDEN],
  // Anything else that looks made by a machine: a long mix of small letters, capitals and digits, or long hexadecimal.
  [/\b[0-9a-f]{32,}\b/gi, HIDDEN],
  [/(?<![\w+=-])(?=[\w+=-]*[a-z])(?=[\w+=-]*[A-Z])(?=[\w+=-]*\d)[\w+=-]{32,}/g, HIDDEN],
]
/** Takes out what looks like a password or a key. It goes by the look, so it can miss one. */
export function mask(text: string): string {
  const cut = text.length > SEARCHED ? text.slice(0, SEARCHED) : text
  const clean = SECRETS.reduce((t, [find, to]) => t.replace(find, to), cut)
  return text.length > SEARCHED ? clean.slice(0, Math.max(0, clean.length - 1000)) : clean
}

/** In plain words, where the request cards have none. */
const NAMES_OF: Readonly<Record<string, string>> = { Read: 'Read a file', view: 'Read a file', view_file: 'Read a file', Glob: 'Look for files', glob: 'Look for files', Grep: 'Search in files', grep: 'Search in files', Agent: 'Start a helper', Task: 'Start a helper', TodoWrite: 'Update its plan', AskUserQuestion: 'Ask you a question' }
const SAFE = ['command', 'cmd', 'CommandLine', 'file_path', 'notebook_path', 'path', 'TargetFile', 'AbsolutePath', 'pattern', 'query', 'url', 'Url'] as const
/** One line about a call: the command, the file or the address. Never what a file holds, and nothing of a connected service but its name. */
export function brief(tool: string, args: unknown, cwd?: unknown): { what: string; text: string } {
  const { what } = callParts({ tool, text: '' })
  const plain = Object.hasOwn(NAMES_OF, tool) ? NAMES_OF[tool]! : what.startsWith('Use ') ? visible(oneLine(tool.startsWith('mcp__') ? what : tool)) : what
  if (tool.startsWith('mcp__') || args === null || typeof args !== 'object' || Array.isArray(args)) return { what: plain, text: '' }
  const given = SAFE.map((k) => [k, (args as Record<string, unknown>)[k]] as const).find(([, v]) => typeof v === 'string' && v !== '')
  if (!given) return { what: plain, text: '' }
  let text = given[1] as string
  // What comes after ? often carries a key.
  if (URL.canParse(text) && /^https?:/i.test(text)) {
    const { protocol, host, pathname } = new URL(text)
    text = `${protocol}//${host}${pathname}`
  } else if (typeof cwd === 'string' && cwd && text.toLowerCase().startsWith(cwd.toLowerCase()) && /^[\\/]/.test(text.slice(cwd.length))) text = text.slice(cwd.length + 1)
  const clean = visible(oneLine(mask(text)))
  return { what: plain, text: clean.length > LONGEST ? `${clean.slice(0, LONGEST)} ...` : clean }
}

interface Step {
  at: number
  app?: string
  folder?: string
  what: string
  text: string
  /** Whether AirLock let it through. */
  ok: boolean
  why?: string
  /** The name of the marks that `airlock observe` leaves. Only some apps run it. */
  call?: string
  /** For a question to the person: which one. */
  asks?: string
}

/** Claude Code's own tool for a question with fixed choices. */
export const QUESTION_TOOL = 'AskUserQuestion'
/** Names the questions of one call by their whole text, before and while they are asked. */
export const questionId = (args: unknown): string => createHash('sha256').update(canonicalStringify({ v: 1, questions: (args as { questions?: unknown } | null)?.questions ?? null })).digest('hex')
export interface Asked { question: string; options: { label: string; about?: string }[] }
/** A question whose hook waits for the phone. It stays only as long as that hook runs. */
export interface Waiting { nonce: string; at: number; asked: Asked[] }
export interface Given { picks: number[]; until: number; proof: StepUpCounterSignature }
/** The hook touches its file twice a second. A computer that was busy gets some time. */
const GONE_MS = 10_000
const questionFile = (session: string, id: string): string => join(sessionDir(session), `${id}.question`)
const answerFile = (session: string, nonce: string): string => join(sessionDir(session), `${nonce}.answer`)
const fresh = (file: string): boolean => Date.now() - (statSync(file, { throwIfNoEntry: false })?.mtimeMs ?? 0) < GONE_MS
/** False when another copy of the hook already waits with the same question. */
export function askOnPhone(session: string, id: string, q: Waiting): boolean {
  const file = questionFile(session, id)
  if (fresh(file)) return false
  rmSync(file, { force: true })
  try {
    if (!existsSync(sessionDir(session))) return false
    writeFileSync(file, JSON.stringify(q), { flag: 'wx', mode: 0o600 })
    return true
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false
    throw e
  }
}
export function waitingQuestion(session: string, id: string): Waiting | undefined {
  const file = questionFile(session, id)
  try {
    return fresh(file) ? (JSON.parse(readFileSync(file, 'utf8')) as Waiting) : undefined
  } catch {
    return
  }
}
type Own = { session: string; id: string; nonce: string }
/** Still there, and still this hook's own. */
export function keepQuestion({ session, id, nonce }: Own): boolean {
  if (waitingQuestion(session, id)?.nonce !== nonce) return false
  utimesSync(questionFile(session, id), new Date(), new Date())
  return true
}
export function dropQuestion({ session, id, nonce }: Own): void {
  try {
    if ((JSON.parse(readFileSync(questionFile(session, id), 'utf8')) as Waiting).nonce === nonce) rmSync(questionFile(session, id), { force: true })
    rmSync(answerFile(session, nonce), { force: true })
  } catch {
    /* It went with everything else when the page stopped. */
  }
}
export const giveAnswer = (session: string, nonce: string, given: Given): void => writeNew(sessionDir(session), `${nonce}.answer`, JSON.stringify(given))
/** Read once, whatever it says. */
export function takeAnswer({ session, nonce }: Own): Given | undefined {
  const file = answerFile(session, nonce)
  if (!existsSync(file)) return
  const text = readFileSync(file, 'utf8')
  rmSync(file, { force: true })
  try {
    const given = JSON.parse(text) as Given
    return Array.isArray(given.picks) && typeof given.until === 'number' ? given : undefined
  } catch {
    return
  }
}
/** The call that asked this last, by the name of its marks. They say when it got its answer at the computer. */
export function askingCall(session: string, id: string): string | undefined {
  if (!existsSync(sessionDir(session))) return
  return readdirSync(sessionDir(session)).filter((f) => f.endsWith('.step')).flatMap((f) => {
    const step = JSON.parse(readFileSync(join(sessionDir(session), f), 'utf8')) as Step
    return step.asks === id && step.call ? [step] : []
  }).sort((a, b) => b.at - a.at)[0]?.call
}
/** After the decision, and never part of it. Two installed copies of the hook judge one call twice; it is one step. */
export function noteStep(call: { session: string; tool: string; args: unknown; cwd?: unknown; app?: string | undefined; key?: string | undefined }, allowed: boolean, reason: string, id: string): void {
  try {
    if (!recording()) return
    const step: Step = { at: Date.now(), ...brief(call.tool, call.args, call.cwd), ok: allowed, ...(call.app && { app: call.app }), ...(typeof call.cwd === 'string' && call.cwd && { folder: visible(oneLine(call.cwd)) }), ...(!allowed && { why: visible(oneLine(reason)).slice(0, LONGEST) }), ...(call.key && { call: call.key }), ...(allowed && call.key && call.tool === QUESTION_TOOL && { asks: questionId(call.args) }) }
    const name = `${call.key ?? id}.step`
    if (!existsSync(join(sessionDir(call.session), name))) writeNew(sessionDir(call.session), name, JSON.stringify(step))
  } catch {
    /* The decision stands without it. */
  }
}
/** The agent has finished its turn, or the person has written to it again. Only for a session that is on the page. */
export function noteTurn(session: string, ended: boolean): void {
  try {
    if (recording() && existsSync(sessionDir(session))) writeFileSync(join(sessionDir(session), ended ? 'ended' : 'prompted'), String(Date.now()), { mode: 0o600 })
  } catch {
    /* The page shows it as quiet instead. */
  }
}

export type State = 'stopped' | 'waiting' | 'asking' | 'finished' | 'working' | 'long' | 'quiet'
export interface Agent {
  id: string
  app?: string
  project: string
  folder?: string
  state: State
  /** When it last did something. */
  at: number
  /** Since when it has been finished. */
  ended?: number
  /** When it began what it does now, or what it finished last. Missing when AirLock cannot know. */
  since?: number
  /** Outside content that holds it back now, by name. */
  locked?: string[]
  ran: number
  failed: number
  refused: number
  /** It asked the person something, and waits. */
  asks?: { id: string; at: number }
  steps: { at: number; what: string; text: string; how: 'running' | 'ran' | 'failed' | 'refused' | 'allowed' }[]
}
export interface Refused { at: number; what: string; text: string; why: string; project: string }
export interface Live { agents: Agent[]; refused: Refused[]; ran: number; failed: number; stopped: number }

const SHOWN_STEPS = 8
const MOST_REFUSED = 30
const MOST_AGENTS = 30
/** A step takes this long at most before the page says that it may be waiting for something. */
const LONG_MS = 90_000
const BUSY_MS = 120_000
/** Not every app says when its turn ends. After such a pause, the next step begins something new. */
const PAUSE_MS = 30 * 60_000

/** Reads what was noted. Steps never change, so each is read once. */
export function reader(): { read: (waits: (session: string) => boolean) => Promise<Live>; find: (id: unknown) => string | undefined; finished: () => Map<string, number> } {
  const steps = new Map<string, Step>()
  const done = new Map<string, 'ran' | 'failed'>()
  const sessions = (): string[] => (existsSync(dir()) ? readdirSync(dir()).filter(isSession) : [])
  const time = (session: string, name: 'ended' | 'prompted'): number => {
    const file = join(sessionDir(session), name)
    return existsSync(file) ? Number(readFileSync(file, 'utf8')) || 0 : 0
  }
  const stepsOf = (session: string): Step[] =>
    readdirSync(sessionDir(session)).filter((f) => f.endsWith('.step')).flatMap((f) => {
      const file = join(sessionDir(session), f)
      try {
        const step = steps.get(file) ?? (JSON.parse(readFileSync(file, 'utf8')) as Step)
        steps.set(file, step)
        if (Date.now() - step.at < DAY) return [step]
        steps.delete(file)
        rmSync(file, { force: true })
      } catch {
        /* Gone meanwhile. */
      }
      return []
    }).sort((a, b) => a.at - b.at)
  const how = (s: Step): Agent['steps'][number]['how'] => {
    if (!s.ok) return 'refused'
    if (!s.call) return 'allowed'
    const known = done.get(s.call)
    if (known) return known
    const o = callOutcome(s.call)
    if (!o) return 'running'
    const now = o.status === 'failed' ? 'failed' : 'ran'
    done.set(s.call, now)
    return now
  }
  const endOf = (session: string, last: number): number => {
    const at = time(session, 'ended')
    return at >= last && at >= time(session, 'prompted') ? at : 0
  }
  /** The person's last message began it, or else the first step after the turn before. */
  const sinceOf = (session: string, mine: readonly Step[], ended: number): number => {
    const asked = time(session, 'prompted')
    if (ended) return asked
    const turn = time(session, 'ended')
    const from = mine.filter((s) => s.at > Math.max(turn, asked))
    const paused = from.findLastIndex((s, i) => i > 0 && s.at - from[i - 1]!.at > PAUSE_MS)
    return paused > 0 ? from[paused]!.at : asked > turn ? asked : (from[0]?.at ?? 0)
  }
  return {
    find: (id) => sessions().find((s) => s.slice(0, 16) === id),
    finished: () => new Map(sessions().flatMap((s) => {
      const at = endOf(s, stepsOf(s).at(-1)?.at ?? 0)
      return at ? [[s, at] as const] : []
    })),
    read: async (waits) => {
      const all: Live = { agents: [], refused: [], ran: 0, failed: 0, stopped: 0 }
      for (const session of sessions()) {
        const mine = stepsOf(session).map((s) => ({ ...s, how: how(s) }))
        const last = mine.at(-1)
        if (!last) continue
        const asked = mine.findLast((s) => s.asks !== undefined)
        // Once the person wrote something else, or the turn ended, the question is gone. So it is when its hook was cut off.
        const asks = asked?.how === 'running' && asked.at >= Math.max(time(session, 'prompted'), time(session, 'ended')) && !(existsSync(questionFile(session, asked.asks!)) && !fresh(questionFile(session, asked.asks!))) ? { id: asked.asks!, at: asked.at } : undefined
        const count = (...hows: string[]): number => mine.filter((s) => hows.includes(s.how)).length
        const at = Math.max(last.at, time(session, 'prompted'))
        const ended = endOf(session, last.at)
        const since = sinceOf(session, mine, ended)
        const idle = Date.now() - at
        const doubt = readTaint(session).includes('UNTRUSTED_EXTERNAL') ? await untrusted(session, last.folder) : []
        const state: State = stoppedBy(session) !== undefined ? 'stopped' : waits(session) ? 'waiting' : asks ? 'asking' : ended ? 'finished' : last.how === 'running' ? (idle < LONG_MS ? 'working' : 'long') : idle < BUSY_MS ? 'working' : 'quiet'
        const project = last.folder ? basename(last.folder.replaceAll('\\', '/')) || last.folder : 'Unknown folder'
        const [ran, failed, refused] = [count('ran', 'failed', 'allowed'), count('failed'), count('refused')]
        all.agents.push({ id: session.slice(0, 16), project, state, at, ran, failed, refused, ...(last.app && { app: last.app }), ...(last.folder && { folder: last.folder }), ...(ended && { ended }), ...(since && { since }), ...(asks && state !== 'stopped' && { asks }), ...(doubt.length && { locked: doubt.map((s) => (s === UNKNOWN ? 'something AirLock cannot name' : shown(s))) }), steps: mine.slice(-SHOWN_STEPS).reverse().map(({ at: when, what, text, how: h }) => ({ at: when, what, text, how: h })) })
        all.refused.push(...mine.filter((s) => s.how === 'refused').map((s) => ({ at: s.at, what: s.what, text: s.text, why: s.why ?? '', project })))
        all.ran += ran
        all.failed += failed
        all.stopped += refused
      }
      const first: readonly State[] = ['waiting', 'asking', 'long', 'working', 'stopped', 'finished', 'quiet']
      all.agents.sort((a, b) => first.indexOf(a.state) - first.indexOf(b.state) || b.at - a.at)
      all.agents.length = Math.min(all.agents.length, MOST_AGENTS)
      all.refused = all.refused.sort((a, b) => b.at - a.at).slice(0, MOST_REFUSED)
      return all
    },
  }
}
