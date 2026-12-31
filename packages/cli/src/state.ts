// SPDX-License-Identifier: Apache-2.0
// Local state. Node has no Origin Private File System, so `--ledger opfs` is backed here by a plain
// directory that implements the same handle interface: the record format, the append-only log and the
// hash chain are the browser ledger's own code (src/lib/ledger.ts), but files are ordinary files that
// the same OS user can edit. See packages/cli/README.md, "What a receipt proves".
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs'
import { homedir, hostname } from 'node:os'
import { dirname, join } from 'node:path'
import type { SigningIdentity, StepUpCounterSignature } from '@airlock/tarmac'
import type { ReceiptContext } from '../../../src/lib/ledger'
import type { WireReceipt } from '../../../src/wire/index'

/** Tags that only ever restrict. INTERNAL_VERIFIED and PRINCIPAL_SIGNED are never carried or accepted from a caller. */
export const RESTRICTIVE = ['UNTRUSTED_EXTERNAL', 'MNPI', 'PHI'] as const
export const restrictive = (tags: readonly string[]): string[] => RESTRICTIVE.filter((t) => tags.includes(t))

export const stateDir = (): string => process.env.AIRLOCK_STATE_DIR?.trim() || join(homedir(), '.airlock')
export const ledgerDir = (): string => join(stateDir(), 'ledger')
const pendingDir = (): string => join(stateDir(), 'pending')
const sessionDir = (key: string): string => join(stateDir(), 'sessions', key)
/**
 * Not `recursive: true`: on Linux, Node retries that forever where a parent exists but refuses new folders with
 * ENOENT (/proc). It blocks the thread, so the gate's own deadline cannot fire. This tries each level at most twice.
 */
function ensure(dir: string): string {
  const make = (): void => {
    try {
      mkdirSync(dir, { mode: 0o700 })
    } catch (e) {
      if (!existsSync(dir)) throw e
    }
  }
  try {
    make()
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT' || dirname(dir) === dir) throw e
    ensure(dirname(dir))
    make()
  }
  return dir
}

export function writeNew(dir: string, name: string, data: string | Uint8Array): void {
  const tmp = join(ensure(dir), `${name}.${randomBytes(6).toString('hex')}.tmp`)
  writeFileSync(tmp, data, { flag: 'wx', mode: 0o600 })
  try {
    patiently(() => renameSync(tmp, join(dir, name)))
  } catch (e) {
    rmSync(tmp, { force: true })
    throw e
  }
}

/** Windows refuses to replace or open a file for the moment that another process is replacing it. Tries for up to 2 seconds. */
export function patiently<T>(act: () => T): T {
  const end = Date.now() + 2000
  for (;;) {
    try {
      return act()
    } catch (e) {
      if (process.platform !== 'win32' || !['EPERM', 'EACCES', 'EBUSY'].includes((e as NodeJS.ErrnoException).code ?? '') || Date.now() > end) throw e
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2 + Math.random() * 15)
    }
  }
}

// ---------------------------------------------------------------- taint: one marker file per tag,
// so parallel hooks can only add to a session's taint and never overwrite each other. A file holds the call that made it:
// two installed copies of the hook judge one call twice, and what the call itself brings in must not count against it.

export function readTaint(key: string, call?: string): string[] {
  try {
    return restrictive(readdirSync(sessionDir(key))).filter((tag) => call === undefined || readFileSync(join(sessionDir(key), tag), 'utf8') !== call)
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw e
  }
}
export function addTaint(key: string, tags: readonly string[], call = ''): void {
  for (const tag of restrictive(tags)) {
    const file = join(ensure(sessionDir(key)), tag)
    if (tag === OUTSIDE && (!call || !existsSync(file))) noteBrought(key, call || OTHER)
    try {
      writeFileSync(file, call, { flag: 'wx', mode: 0o600 })
    } catch (e) {
      // The first call that brought it in stays the owner, so that it counts for every other call.
      if (!existsSync(file)) throw e
    }
  }
}

const OUTSIDE = 'UNTRUSTED_EXTERNAL'
/** Something that no call of this session can answer for, such as a message from another session. */
export const OTHER = 'other'
const broughtDir = (key: string): string => join(sessionDir(key), 'brought')
/** Before the mark itself: which calls may have brought outside content in. */
export function noteBrought(key: string, call: string): void {
  // A session that an older AirLock marked has no such list, so nobody knows what is missing from it.
  const older = !existsSync(broughtDir(key)) && existsSync(join(sessionDir(key), OUTSIDE))
  for (const c of new Set([call, ...(older ? [OTHER] : [])])) if (!existsSync(join(broughtDir(key), c))) writeFileSync(join(ensure(broughtDir(key)), c), '', { mode: 0o600 })
}
export const readBrought = (key: string): string[] => (existsSync(broughtDir(key)) ? readdirSync(broughtDir(key)) : [])
/** Takes away the mark for outside content and what goes with it. Every other mark stays, and so does all that a newer call wrote. */
export function forgetOutside(key: string, calls: readonly string[]): void {
  const dir = sessionDir(key)
  rmSync(join(dir, OUTSIDE), { force: true })
  for (const d of ['causes', 'sources']) rmSync(join(dir, d), { recursive: true, force: true })
  forgetLostPages(key)
  for (const c of calls) rmSync(join(broughtDir(key), c), { force: true })
}

/** Beside the taint, but not taint: `readTaint` never returns it, and `session reset` clears both. */
const LOCAL = 'LOCAL_FROM_OUTSIDE'
export const markLocal = (key: string): void => writeFileSync(join(ensure(sessionDir(key)), LOCAL), '', { mode: 0o600 })
export const hasLocal = (key: string): boolean => existsSync(join(sessionDir(key), LOCAL))

// ---------------------------------------------------------------- where the outside content came from, one file per source, and
// which pages a browser has open. `session reset` clears both with the taint. A person's trust is kept with the approvals.

const sourcesDir = (key: string): string => join(sessionDir(key), 'sources')
export const readSources = (key: string): string[] => readReads(key).map((r) => r.source)
/** The same with the name of each record. Something without a source has a record of its own for each call, so a person can answer for exactly those. */
export function readReads(key: string): { name: string; source: string }[] {
  try {
    return readdirSync(sourcesDir(key)).map((f) => ({ name: f, source: readFileSync(join(sourcesDir(key), f), 'utf8') || '?' }))
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw e
  }
}
/** What first brought in each source, and when, so that a refusal can say it. Names of tools and programs only: never an argument, and never text from outside. */
export interface Cause { source: string; by: string; at: number; name?: string }
const causesDir = (key: string): string => join(sessionDir(key), 'causes')
export function readCauses(key: string): Cause[] {
  try {
    // A source that was named after all, or is gone, has no cause any more.
    return readdirSync(causesDir(key)).filter((f) => existsSync(join(sourcesDir(key), f))).map((f) => ({ ...(JSON.parse(readFileSync(join(causesDir(key), f), 'utf8')) as Cause), name: f }))
  } catch {
    // It only explains. A refusal must not depend on it.
    return []
  }
}
/** Before the mark itself. A session marked by an older AirLock has read something that has no name here. */
export function addSources(key: string, sources: readonly string[], call?: string, by?: string): void {
  const older = !existsSync(sourcesDir(key)) && existsSync(join(sessionDir(key), 'UNTRUSTED_EXTERNAL'))
  for (const s of new Set([...sources, ...(older || !sources.length ? ['?'] : [])])) {
    const name = s === '?' && call !== undefined && !older ? nameless(call) : createHash('sha256').update(s).digest('hex').slice(0, 32)
    if (existsSync(join(sourcesDir(key), name))) continue
    if (by) try { writeNew(causesDir(key), name, JSON.stringify({ source: s, by, at: Date.now() } satisfies Cause)) } catch { /* It only explains. */ }
    writeNew(sourcesDir(key), name, s)
  }
}
/** What looked like instructions to the agent keeps a name of its own kind, because no phone may unlock a session that has it. */
const nameless = (call: string): string => `${call.startsWith('signs:') ? 'signs' : 'call'}-${createHash('sha256').update(call).digest('hex').slice(0, 32)}`
/** The answer to this call named its source after all. */
export const dropNameless = (key: string, call: string): void => rmSync(join(sourcesDir(key), nameless(call)), { force: true })
const pagesFile = (browser: string): string => `${browser.replace(/\W/g, '_')}.json`
export function readPages(key: string, browser: string): string[] | undefined {
  const file = join(sessionDir(key), 'pages', pagesFile(browser))
  return existsSync(file) ? (JSON.parse(patiently(() => readFileSync(file, 'utf8'))) as string[]) : undefined
}
/** Names this state of a page that nobody knows. Once the browser says anything new, it has another name. */
export const pageMark = (key: string, browser: string): string => `page-${pagesFile(browser)}-${statSync(join(sessionDir(key), 'pages', pagesFile(browser))).mtimeMs}`
export const writePages = (key: string, browser: string, pages: readonly string[]): void => writeNew(join(sessionDir(key), 'pages'), pagesFile(browser), JSON.stringify(pages))

// ---------------------------------------------------------------- subagents that have a session id of their own:
// one file per subagent, naming its parent. Only the hook writes them, never a what-if check, whose input a model chooses.

const parentOf = (key: string): string | undefined => {
  try {
    return readFileSync(join(stateDir(), 'parents', key), 'utf8')
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    throw e
  }
}
export function linkParent(key: string, parent: string): void {
  if (parentOf(key) === undefined) {
    try {
      writeNew(join(stateDir(), 'parents'), key, parent)
    } catch (e) {
      // Windows refuses the rename while a parallel hook writes or reads the same link.
      if (parentOf(key) === undefined) throw e
    }
  }
  if (parentOf(key) !== parent) throw new Error('a subagent named two parents')
}
/** The session whose taint record a call uses. A parent has always made a call of its own first, so its link is there. */
export function rootOf(key: string): string {
  let at = key
  for (let depth = 0; depth < 64; depth++) {
    const up = parentOf(at)
    if (up === undefined) return at
    if (!/^[0-9a-f]{64}$/.test(up)) break
    at = up
  }
  throw new Error('the chain of parent sessions is damaged')
}

// ---------------------------------------------------------------- web addresses a session may open again after outside
// content, as keyed hashes: those it opened before, and those a search returned. `session reset` clears them with the taint.

const linksDir = (key: string): string => join(sessionDir(key), 'links')
const linkName = (secret: Buffer, url: string): string => createHmac('sha256', secret).update(`airlock:link:${url}`).digest('hex').slice(0, 32)
export function addLinks(key: string, urls: readonly string[]): void {
  if (!urls.length) return
  const [dir, secret] = [ensure(linksDir(key)), actionKey().key]
  for (const url of urls) writeFileSync(join(dir, linkName(secret, url)), '', { mode: 0o600 })
}
export const hasLink = (key: string, url: string): boolean => existsSync(linksDir(key)) && existsSync(join(linksDir(key), linkName(actionKey().key, url)))

// ---------------------------------------------------------------- the sessions that AirLock watches here, and the messages between
// them. Names and texts are kept as keyed hashes only.

const keyed = (kind: string, text: string): string => createHmac('sha256', actionKey().key).update(`airlock:${kind}:${text}`).digest('hex')
export interface Peer {
  session: string
  names: string[]
  at: number
}
const peersDir = (): string => join(stateDir(), 'peers')
function readPeer(session: string): Peer & { address?: string; name?: string } | undefined {
  const file = join(peersDir(), `${session}.json`)
  if (!existsSync(file)) return
  const p = JSON.parse(patiently(() => readFileSync(file, 'utf8'))) as { name?: string; address?: string; at: number }
  return { ...p, session, names: [p.name, p.address].filter((n) => typeof n === 'string') }
}
/** The session's present name, or the address its last message came from. A prompt without a name leaves the one it had. */
export function writePeer(session: string, { name, address }: { name?: string; address?: string }): void {
  const had = readPeer(session)
  if (address !== undefined && !had) return
  const [n, a] = [name === undefined ? had?.name : keyed('peer', name), address === undefined ? had?.address : keyed('peer', address)]
  // Only a prompt shows that the session is there. An address alone does not.
  writeNew(peersDir(), `${session}.json`, JSON.stringify({ ...(n && { name: n }), ...(a && { address: a }), at: address === undefined ? Date.now() : had!.at }))
}
export function readPeers(names: readonly string[]): Peer[] {
  if (!existsSync(peersDir())) return []
  const wanted = names.map((n) => keyed('peer', n))
  return readdirSync(peersDir()).filter((f) => f.endsWith('.json')).flatMap((f) => readPeer(f.slice(0, -5)) ?? []).filter((p) => p.names.some((n) => wanted.includes(n)))
}

/** What the session that sends a message has read. Several sessions can send the same text, and then all of it counts. */
export interface Message {
  from: string
  tags: string[]
  sources: string[]
  touched: boolean
  at: number
}
const messagesDir = (): string => join(stateDir(), 'messages')
export const writeMessage = (text: string, m: Message): void => writeNew(messagesDir(), `${keyed('message', text)}.${randomBytes(6).toString('hex')}.json`, JSON.stringify(m))
export function readMessages(text: string): Message[] {
  if (!existsSync(messagesDir())) return []
  const name = keyed('message', text)
  return readdirSync(messagesDir()).filter((f) => f.startsWith(`${name}.`) && f.endsWith('.json')).map((f) => JSON.parse(patiently(() => readFileSync(join(messagesDir(), f), 'utf8'))) as Message)
}
export function dropOldMessages(): void {
  for (const dir of [messagesDir(), peersDir()]) if (existsSync(dir)) for (const f of readdirSync(dir)) if (Date.now() - (statSync(join(dir, f), { throwIfNoEntry: false })?.mtimeMs ?? 0) > CALL_DAYS * 864e5) rmSync(join(dir, f), { force: true })
}

/** The repositories this session downloaded, one file each. `session reset` forgets them with the rest. */
const clonesDir = (key: string): string => join(sessionDir(key), 'clones')
export function addClones(key: string, clones: readonly { folder: string; site: string }[]): void {
  for (const c of clones) writeNew(clonesDir(key), `${createHash('sha256').update(c.folder).digest('hex').slice(0, 32)}.json`, JSON.stringify({ folder: c.folder, site: c.site }))
}
export const readClones = (key: string): { folder: string; site: string }[] =>
  existsSync(clonesDir(key)) ? readdirSync(clonesDir(key)).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(readFileSync(join(clonesDir(key), f), 'utf8')) as { folder: string; site: string }) : []

/** From now on, files here may hold something from outside: a command downloaded, or something ran while the session was marked. */
export function markTouched(key: string): void {
  if (!wasTouched(key)) writeNew(sessionDir(key), 'touched', '')
}
export const wasTouched = (key: string): boolean => existsSync(join(sessionDir(key), 'touched'))

/** A person stopped this session from their phone. The code of the call they were looking at unlocks it, and `session reset` takes this away. */
export const stopSession = (key: string, code: string): void => writeNew(sessionDir(key), 'stopped', code)
export function stoppedBy(key: string): string | undefined {
  const file = join(sessionDir(key), 'stopped')
  return existsSync(file) ? readFileSync(file, 'utf8') : undefined
}

const sinceFile = (key: string): string => join(sessionDir(key), 'writes-since')
/** From now on, every file that changes may hold something this session wrote. */
export function watchFiles(key: string): void {
  if (!existsSync(sinceFile(key))) writeNew(sessionDir(key), 'writes-since', '')
}
/** Whether the file changed since then. A program can set the time of writing back, but not the time of the last change. */
export function changedSince(key: string, file: string): boolean {
  try {
    return existsSync(sinceFile(key)) && statSync(file).ctimeMs >= statSync(sinceFile(key)).ctimeMs
  } catch {
    return true
  }
}

// ---------------------------------------------------------------- what a person allowed (`airlock approve`, `airlock web`)

/** A refused call, kept for an hour so that a person can read it before deciding. It holds the call's arguments. */
export interface Ask {
  id: string
  session: string
  mac: string
  tool: string
  /** The arguments, as JSON. */
  text: string
  /** The folder it was to run in. */
  cwd?: string
  /** The app that asked, as its hook names it. Nothing depends on it. */
  app?: string
  at: number
  /** What stood in the way. */
  why?: ('outside' | 'destructive' | 'agent_settings' | 'unlisted' | 'outside_walls')[]
  /** The project folder, when this is an edit of an ordinary file in it. */
  root?: string
  /** A person has answered it. Only its session is kept, so that the same code can still unlock that. */
  used?: true
  /** The answer was no. */
  denied?: true
  /** There was no answer: the person unlocked the session, so nothing stood in the way any more, or put the request aside. */
  closed?: 'unlocked' | 'cleared'
}
const asksDir = (): string => join(stateDir(), 'asks')
const grantsDir = (session = ''): string => join(stateDir(), 'grants', session)
/** `sure`: a person answered, so it has to be written, or they have to hear that it was not. */
export function writeAsk(ask: Ask, sure = false): void {
  try {
    writeNew(asksDir(), `${ask.id}.json`, JSON.stringify(ask))
  } catch (e) {
    // Windows refuses the rename while a parallel hook writes the same call.
    if (sure || !existsSync(join(asksDir(), `${ask.id}.json`))) throw e
  }
}
export function readAsk(id: string): Ask | undefined {
  const file = join(asksDir(), `${id}.json`)
  return existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as Ask) : undefined
}
/** After the answer nobody needs the arguments. Without them an older AirLock cannot approve the call again either. */
export const answeredAsk = (ask: Ask, denied = false): void => writeAsk({ id: ask.id, session: ask.session, mac: ask.mac, tool: ask.tool, text: '', at: ask.at, used: true, ...(denied && { denied }) }, true)
/** Takes a request off the list. This never allows the call. An older AirLock, which does not know `closed`, reads it as a no. */
export const closeAsk = (ask: Ask, closed: NonNullable<Ask['closed']>): void => writeAsk({ id: ask.id, session: ask.session, mac: ask.mac, tool: ask.tool, text: '', at: ask.at, used: true, denied: true, closed }, true)
export const readAsks = (): Ask[] => (existsSync(asksDir()) ? readdirSync(asksDir()).flatMap((f) => (/^[0-9a-f]{8}\.json$/.test(f) ? (readAsk(f.slice(0, 8)) ?? []) : [])) : [])
/** Refused calls hold arguments, so they do not stay. */
export function dropOldAsks(minutes: number): void {
  if (existsSync(asksDir())) for (const f of readdirSync(asksDir())) if (Date.now() - statSync(join(asksDir(), f)).mtimeMs > minutes * 60_000) rmSync(join(asksDir(), f), { force: true })
  const spent = join(stateDir(), 'spent')
  if (existsSync(spent)) for (const f of readdirSync(spent)) if (Date.now() - statSync(join(spent, f)).mtimeMs > CALL_DAYS * 864e5) rmSync(join(spent, f), { force: true })
  if (existsSync(grantsDir())) for (const s of readdirSync(grantsDir())) if (Date.now() - statSync(grantsDir(s)).mtimeMs > CALL_DAYS * 864e5) rmSync(grantsDir(s), { recursive: true, force: true })
}
/** `proof` is the signature of the person's passkey, when they have one. */
export interface Grant {
  id: string
  until: number
  proof?: StepUpCounterSignature
  /** What the same signature trusts, when it came from a phone. */
  trust?: { sources: string[]; until: number; marks?: string[] }
}
export const writeGrant = (session: string, mac: string, grant: Grant): void => writeNew(grantsDir(session), `${mac}.once`, JSON.stringify(grant))
/**
 * Uses up the approval for one call and returns it. The mark beside it is what uses it up, so of two calls at once only one gets it.
 * Two installed copies of the hook judge one call twice; with the app's id for the call, the second gets the same answer.
 */
export function takeGrant(session: string, mac: string, call = randomBytes(8).toString('hex')): Grant | undefined {
  const file = join(grantsDir(session), `${mac}.once`)
  if (!existsSync(file)) return
  const text = readFileSync(file, 'utf8')
  const grant = JSON.parse(text) as Grant
  if (!(Date.now() < grant.until) || !claim(join(grantsDir(session), `${mac}.${createHash('sha256').update(text).digest('hex').slice(0, 32)}`), call)) return
  // One signature allows one call, also when someone puts a changed copy of the approval back.
  if (grant.proof && !(/^[\w-]{22}$/.test(grant.proof.nonce) && claim(join(ensure(join(stateDir(), 'spent')), grant.proof.nonce), call))) return
  return grant
}
/** The person allowed this very call outside the walls from their phone, and it is about to run. Claude Code still asks about that once, and nobody is there. */
export const writeOutside = (session: string, mac: string, until: number): void => writeNew(grantsDir(session), `${mac}.outside`, String(until))
/** Once, for whichever hook comes first. */
export function takeOutside(session: string, mac: string): boolean {
  const file = join(grantsDir(session), `${mac}.outside`)
  try {
    const until = Number(readFileSync(file, 'utf8'))
    rmSync(file)
    return Date.now() < until
  } catch {
    return false
  }
}
/**
 * Whether `call` is the one that made this file. Making a file that must not exist yet works for one process only. A rename does not:
 * on Windows, two processes can both rename the same file.
 */
function claim(file: string, call: string): boolean {
  try {
    writeFileSync(file, call, { flag: 'wx', mode: 0o600 })
    return true
  } catch (e) {
    if (!existsSync(file)) throw e
  }
  // The other copy of the hook may have made the file and not written to it yet.
  for (let i = 0; i < 50; i++) {
    const owner = readFileSync(file, 'utf8')
    if (owner) return owner === call
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10)
  }
  return false
}
export interface EditWindow extends Grant {
  root: string
}
export const writeEdits = (session: string, w: EditWindow): void => writeNew(grantsDir(session), 'edits.json', JSON.stringify(w))
export function readEdits(session: string): EditWindow | undefined {
  const file = join(grantsDir(session), 'edits.json')
  return existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as EditWindow) : undefined
}
export const writeTrust = (session: string, id: string, trust: object): void => writeNew(grantsDir(session), `${id}.trust`, JSON.stringify(trust))
export function readTrusts<T>(session: string): T[] {
  const dir = grantsDir(session)
  return existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.trust')).map((f) => JSON.parse(readFileSync(join(dir, f), 'utf8')) as T) : []
}
/** A site that a person trusts in one project. The passkey's signature covers every other field. */
export interface SiteTrust {
  readonly id: string
  /** A site, or `docs:official`, `service:context7` or `github:<owner>`. */
  readonly origin: string
  /** For `docs:official`: the sites that the person saw. */
  readonly sites?: readonly string[]
  readonly project: string
  readonly until: number
  /** Also in the person's own repositories inside the project. Trust from before 0.1.21 does not have it, and keeps to its project. */
  readonly inside?: true
  /** Signed on a phone, which can only take up a suggestion: one site, for the usual time. */
  readonly phone?: true
  readonly proof?: StepUpCounterSignature
}
const sitesFile = (): string => join(stateDir(), 'trusted-sites.json')
export function readSites(): SiteTrust[] {
  if (!existsSync(sitesFile())) return []
  const d = JSON.parse(readFileSync(sitesFile(), 'utf8')) as unknown
  if (!Array.isArray(d) || !d.every((s: SiteTrust | null) => typeof s?.project === 'string' && typeof s.until === 'number' && URL.canParse(s.origin))) throw new Error(`${sitesFile()} is damaged`)
  return d as SiteTrust[]
}
export const writeSites = (sites: readonly SiteTrust[]): void => writeNew(stateDir(), 'trusted-sites.json', JSON.stringify(sites, null, 2) + '\n')
/** What a person ticked on one page: places to read and the projects where that holds. The signature covers every field but the last two. */
export interface TrustSetup {
  readonly id: string
  /** Like `SiteTrust.origin`. */
  readonly origins: readonly string[]
  readonly projects: readonly string[]
  readonly sites?: readonly string[]
  readonly until: number
  readonly proof?: StepUpCounterSignature
  /** Names taken out again later. This can only make it smaller. */
  readonly removed?: readonly string[]
}
const setupsFile = (): string => join(stateDir(), 'trusted-setup.json')
export function readSetups(): TrustSetup[] {
  if (!existsSync(setupsFile())) return []
  const d = JSON.parse(readFileSync(setupsFile(), 'utf8')) as unknown
  const words = (v: unknown): boolean => Array.isArray(v) && v.every((w) => typeof w === 'string')
  if (!Array.isArray(d) || !d.every((s: TrustSetup | null) => words(s?.origins) && words(s?.projects) && s!.origins.every((o) => URL.canParse(o)) && typeof s!.until === 'number' && (s!.removed === undefined || words(s!.removed)))) throw new Error(`${setupsFile()} is damaged`)
  return d as TrustSetup[]
}
export const writeSetups = (setups: readonly TrustSetup[]): void => writeNew(stateDir(), 'trusted-setup.json', JSON.stringify(setups, null, 2) + '\n')
export function clearApprovals(): void {
  rmSync(sitesFile(), { force: true })
  rmSync(setupsFile(), { force: true })
  for (const dir of [asksDir(), grantsDir()]) rmSync(dir, { recursive: true, force: true })
}

/** The person's passkeys: only the public half. */
export interface Passkey {
  id: string
  name: string
  publicKeyJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string }
  signCount: number
  /** Whether it can be copied to other devices. */
  synced: boolean
  added: string
  /** Of a phone's passkey: the address of the page it signs on. */
  address?: string
}

/** The paired phones: which passkey each has, and the hash of the cookie with which it may look at the refused calls. */
export interface Phone {
  id: string
  token: string
  /** Where this browser gets its alerts, once the person has turned them on. */
  push?: string
  /** Whether it also wants to know when an agent has finished. */
  done?: true
}
const pushKeyFile = (): string => join(stateDir(), 'push-key.json')
export const readPushKey = (): JsonWebKey | undefined => (existsSync(pushKeyFile()) ? (JSON.parse(readFileSync(pushKeyFile(), 'utf8')) as JsonWebKey) : undefined)
export const writePushKey = (key: JsonWebKey): void => writeNew(stateDir(), 'push-key.json', JSON.stringify(key) + '\n')
const phonesFile = (): string => join(stateDir(), 'phones.json')
export const readPhones = (): Phone[] => (existsSync(phonesFile()) ? (JSON.parse(readFileSync(phonesFile(), 'utf8')) as Phone[]) : [])
export const writePhones = (phones: readonly Phone[]): void => writeNew(stateDir(), 'phones.json', JSON.stringify(phones, null, 2) + '\n')

/** Official documentation is read without a lock unless the person switched that off. A file that cannot be read counts as off. */
const docsFile = (): string => join(stateDir(), 'official-docs.json')
export function docsOn(): boolean {
  if (!existsSync(docsFile())) return true
  try {
    return (JSON.parse(readFileSync(docsFile(), 'utf8')) as { on?: unknown } | null)?.on === true
  } catch {
    return false
  }
}
export const writeDocsOn = (on: boolean): void => writeNew(stateDir(), 'official-docs.json', JSON.stringify({ on }) + '\n')

/** Set once a person put walls around Claude Code's commands: the sites that commands may reach, and the settings from before. */
export interface Walls { sites: string[]; before?: unknown }
const wallsFile = (): string => join(stateDir(), 'walls.json')
/** A file that cannot be read counts as on, so a damaged one never takes the walls down. */
export function readWalls(): Walls | undefined {
  if (!existsSync(wallsFile())) return
  try {
    const d = JSON.parse(readFileSync(wallsFile(), 'utf8')) as Partial<Walls> | null
    return { sites: Array.isArray(d?.sites) ? d.sites.filter((s) => typeof s === 'string') : [], ...(d?.before !== undefined && { before: d.before }) }
  } catch {
    return { sites: [] }
  }
}
export const writeWalls = (w: Walls | undefined): void => (w ? writeNew(stateDir(), 'walls.json', JSON.stringify(w, null, 2) + '\n') : rmSync(wallsFile(), { force: true }))

const hostsFile = (): string => join(stateDir(), 'web-hosts.json')
export function readHosts(): string[] {
  if (!existsSync(hostsFile())) return []
  const d = JSON.parse(readFileSync(hostsFile(), 'utf8')) as unknown
  if (!Array.isArray(d) || !d.every((h) => typeof h === 'string')) throw new Error(`${hostsFile()} is damaged`)
  return d
}
export const writeHosts = (hosts: readonly string[]): void => writeNew(stateDir(), 'web-hosts.json', JSON.stringify(hosts, null, 2) + '\n')

/** Which pages a browser has open is still true afterwards. Where nobody knows the page, forget it: reading it again then counts as unknown. */
export function clearTaint(key: string): void {
  const dir = sessionDir(key)
  forgetLostPages(key)
  if (existsSync(dir)) for (const f of readdirSync(dir)) if (f !== 'pages') rmSync(join(dir, f), { recursive: true, force: true })
}

function forgetLostPages(key: string): void {
  const pages = join(sessionDir(key), 'pages')
  if (existsSync(pages)) for (const f of readdirSync(pages)) if ((JSON.parse(readFileSync(join(pages, f), 'utf8')) as string[]).includes('?')) rmSync(join(pages, f), { force: true })
}

// ---------------------------------------------------------------- receipts waiting to be sealed

/** The context has a file of its own, so an older AirLock that shares this folder can still seal the receipt. */
const contextFile = (file: string): string => file.replace(/\.json$/, '.context')

export function writePending(receipt: WireReceipt, context?: ReceiptContext): void {
  const name = `${String(Date.now()).padStart(15, '0')}-${String(process.hrtime.bigint()).padStart(20, '0')}-${randomBytes(4).toString('hex')}.json`
  // Context first: a seal that sees the receipt then always finds its context too.
  if (context) writeNew(pendingDir(), contextFile(name), JSON.stringify(context))
  writeNew(pendingDir(), name, JSON.stringify(receipt))
}
export function readPending(): { file: string; text: string; context?: string }[] {
  const dir = ensure(pendingDir())
  return readdirSync(dir).filter((f) => f.endsWith('.json')).sort().map((f) => {
    const file = join(dir, f)
    const context = contextFile(file)
    return { file, text: readFileSync(file, 'utf8'), ...(existsSync(context) && { context: readFileSync(context, 'utf8') }) }
  })
}
export function dropPending(file: string): void {
  rmSync(file, { force: true })
  rmSync(contextFile(file), { force: true })
}

// ---------------------------------------------------------------- which calls the gate decided, for `airlock observe`:
// a small marker file per decision and result, in a folder per day so that old ones go in one step.

const CALL_DAYS = 7
const callsDir = (): string => join(stateDir(), 'calls')
const today = (): number => Math.floor(Date.now() / 864e5)
export const callKey = (id: string): string => createHash('sha256').update(`airlock:call:${id}`).digest('hex')
type Outcome = NonNullable<ReceiptContext['outcome']>
export type CallMark = 'allowed' | 'refused' | 'reported' | 'sealed' | 'lifted' | 'single' | Outcome['status']

/** False when the mark was there already. Two gates can judge one call, so a refusal never replaces an ALLOW or the reverse. */
export function markCall(key: string, mark: CallMark, data = ''): boolean {
  try {
    writeFileSync(join(ensure(join(callsDir(), String(today()))), `${key}.${mark}`), data, { flag: 'wx', mode: 0o600 })
    return true
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false
    throw e
  }
}
const callDays = (): string[] => (existsSync(callsDir()) ? readdirSync(callsDir()).filter((d) => /^\d+$/.test(d)) : [])
export function callMarks(key: string): ReadonlySet<CallMark> {
  const days = callDays()
  return new Set((['allowed', 'refused', 'reported', 'sealed', 'lifted', 'single'] as const).filter((m) => days.some((d) => existsSync(join(callsDir(), d, `${key}.${m}`)))))
}
/** What `airlock observe` saw: whether the tool ran or failed, and for how long. */
export function callOutcome(key: string): Outcome | null {
  for (const status of ['ran', 'failed', 'finished'] as const)
    for (const d of callDays()) {
      const file = join(callsDir(), d, `${key}.${status}`)
      if (!existsSync(file)) continue
      const text = readFileSync(file, 'utf8')
      return { status, ms: /^\d{1,12}$/.test(text) ? Number(text) : null }
    }
  return null
}
/**
 * Notes about one call that are more than a mark: what an edit should do and what it did, the repository before a command and what
 * changed while it ran. The first one written stays.
 */
type CallFile = 'plan' | 'edits' | 'before' | 'changes' | 'absent'
export function writeCallFile(key: string, kind: CallFile, data: string): void {
  try {
    writeFileSync(join(ensure(join(callsDir(), String(today()))), `${key}.${kind}`), data, { flag: 'wx', mode: 0o600 })
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e
  }
}
export function readCallFile(key: string, kind: CallFile): string | undefined {
  const file = callDays().map((d) => join(callsDir(), d, `${key}.${kind}`)).find((f) => existsSync(f))
  return file && readFileSync(file, 'utf8')
}
/** Repositories where looking at the files takes too long, by keyed hash. Each is tried again the next day. */
export const isSlow = (id: string): boolean => existsSync(join(callsDir(), String(today()), `${id}.slow`))
export const markSlow = (id: string): void => writeFileSync(join(ensure(join(callsDir(), String(today()))), `${id}.slow`), '', { mode: 0o600 })
export function dropOldCalls(): void {
  for (const d of callDays()) if (Number(d) < today() - CALL_DAYS) rmSync(join(callsDir(), d), { recursive: true, force: true })
}

// ---------------------------------------------------------------- the secret behind action hashes

/** Named by its own hash, so two first calls at once can each make one and both stay usable. */
export function actionKey(): { kid: string; key: Buffer } {
  const dir = ensure(join(stateDir(), 'action-keys'))
  const id = (key: Buffer): string => createHash('sha256').update(key).digest('hex').slice(0, 16)
  for (const f of readdirSync(dir).sort()) {
    if (!/^[0-9a-f]{16}\.key$/.test(f)) continue
    const key = readFileSync(join(dir, f))
    if (key.length === 32 && `${id(key)}.key` === f) return { kid: id(key), key }
  }
  const key = randomBytes(32)
  writeNew(dir, `${id(key)}.key`, key)
  return { kid: id(key), key }
}

// ---------------------------------------------------------------- exact copies of the policies and tool maps that decided,
// named by their own hash, for `airlock receipt replay`

const copiesDir = (): string => join(stateDir(), 'copies')
/** A copy that cannot be saved only costs a later replay, so it never changes a decision. */
export function keepCopies(files: readonly (readonly [string, string | Uint8Array])[]): void {
  for (const [hash, data] of files) {
    try {
      if (!existsSync(join(copiesDir(), hash))) writeNew(copiesDir(), hash, data)
    } catch {
      /* a parallel hook may have saved it first */
    }
  }
}
/** Undefined when there is no copy. A copy that no longer matches its name is an error. */
export function readCopy(hash: string): Buffer | undefined {
  const file = join(copiesDir(), hash)
  if (!/^[0-9a-f]{64}$/.test(hash) || !existsSync(file)) return
  const data = readFileSync(file)
  if (createHash('sha256').update(data).digest('hex') !== hash) throw new Error(`the saved copy ${file} was changed`)
  return data
}

// ---------------------------------------------------------------- keys (public halves only)

const keyFile = (kid: string): string => join(stateDir(), '.well-known', 'airlock', 'keys', `${kid}.jwk`)
export function publishKey(signer: SigningIdentity): void {
  writeNew(join(stateDir(), '.well-known', 'airlock', 'keys'), `${signer.kid}.jwk`, JSON.stringify({ ...signer.publicKeyJwk, kid: signer.kid, alg: 'ES256', use: 'sig' }) + '\n')
}
export const readKey = (kid: string): JsonWebKey => JSON.parse(readFileSync(keyFile(kid), 'utf8')) as JsonWebKey

// ---------------------------------------------------------------- ledger directory

/** Committed lines only; a torn tail is dropped when the append log next opens the file. */
export function readLines(name: string): string[] {
  const file = join(ledgerDir(), name)
  if (!existsSync(file)) return []
  const text = readFileSync(file, 'utf8')
  return text.slice(0, text.lastIndexOf('\n') + 1).split('\n').filter((l) => l.length > 0)
}

// ---------------------------------------------------------------- rules for connected services (`airlock service add`)

export const serviceFile = (): string => join(stateDir(), 'service-tools.json')
export const writeServices = (map: object): void => writeNew(stateDir(), 'service-tools.json', JSON.stringify(map, null, 2) + '\n')

// ---------------------------------------------------------------- what MCP servers say about their tools (`airlock pin`)

/** Tool name to its whole definition, as canonical JSON. */
export type Definitions = Readonly<Record<string, string>>
const pinFile = (name: string, which: 'approved' | 'seen'): string => `${name}.${which}.json`
export function readPin(name: string, which: 'approved' | 'seen'): Definitions | undefined {
  const file = join(stateDir(), 'pins', pinFile(name, which))
  if (!existsSync(file)) return
  const d = JSON.parse(readFileSync(file, 'utf8')) as unknown
  if (typeof d !== 'object' || d === null || Array.isArray(d) || Object.values(d).some((v) => typeof v !== 'string')) throw new Error(`${file} is damaged`)
  return d as Definitions
}
export const writePin = (name: string, which: 'approved' | 'seen', d: Definitions): void => writeNew(join(stateDir(), 'pins'), pinFile(name, which), JSON.stringify(d, null, 2) + '\n')

// ---------------------------------------------------------------- limits on helper agents, and the leases made from them

/** Type of helper agent to the policy actions it may use. Undefined, and leases are off, when there are none. */
export function readLimits(): Readonly<Record<string, string[]>> | undefined {
  const file = join(stateDir(), 'helper-limits.json')
  if (!existsSync(file)) return
  const d = JSON.parse(readFileSync(file, 'utf8')) as Record<string, string[]>
  if (typeof d !== 'object' || d === null || Array.isArray(d) || !Object.values(d).every((v) => Array.isArray(v) && v.length > 0 && v.every((a) => typeof a === 'string'))) throw new Error(`${file} is damaged`)
  return Object.keys(d).length ? d : undefined
}
export const writeLimits = (d: Readonly<Record<string, string[]>>): void => writeNew(stateDir(), 'helper-limits.json', JSON.stringify(d, null, 2) + '\n')

const leasesDir = (session = ''): string => join(stateDir(), 'leases', session)
export function readLease(session: string, holder: string): string | undefined {
  const file = join(leasesDir(session), `${holder}.json`)
  return existsSync(file) ? readFileSync(file, 'utf8') : undefined
}
export function writeLease(session: string, holder: string, text: string): void {
  try {
    writeNew(leasesDir(session), `${holder}.json`, text)
  } catch (e) {
    // Windows refuses the rename while a parallel hook reads or writes the same lease. That one is as good.
    if (readLease(session, holder) === undefined) throw e
  }
}
/** Which agents started a helper of this type (or, for `any`, of a type they did not name). One marker file each. */
export const recordStart = (session: string, type: string, by: string): void => writeFileSync(join(ensure(leasesDir(session)), `${by}.started.${type}`), '', { mode: 0o600 })
export function readStarters(session: string, type: string): string[] {
  const dir = leasesDir(session)
  if (!existsSync(dir)) return []
  return [...new Set(readdirSync(dir).map((f) => f.split('.started.')).filter(([, t]) => t === type || t === 'any').map(([by]) => by!))]
}
export function dropOldLeases(): void {
  if (existsSync(leasesDir())) for (const s of readdirSync(leasesDir())) if (Date.now() - statSync(leasesDir(s)).mtimeMs > CALL_DAYS * 864e5) rmSync(leasesDir(s), { recursive: true, force: true })
}

// ---------------------------------------------------------------- where fingerprints are backed up to

export interface Backup {
  folder: string
  id: string
  /** Receipts in the ledger at the last good save, and when that was. */
  count: number
  at?: string
  problem?: string
}
export function readBackup(): Backup | undefined {
  const file = join(stateDir(), 'backup.json')
  if (!existsSync(file)) return
  const b = JSON.parse(patiently(() => readFileSync(file, 'utf8'))) as Backup
  if (typeof b?.folder !== 'string' || !/^[0-9a-f]{8}$/.test(b.id) || !Number.isInteger(b.count)) throw new Error('backup.json is damaged; set the backup up again')
  return b
}
export const writeBackup = (b: Backup): void => writeNew(stateDir(), 'backup.json', JSON.stringify(b))
export const dropBackup = (): void => rmSync(join(stateDir(), 'backup.json'), { force: true })

// ---------------------------------------------------------------- where copies of the ledger go (`airlock audit`)

export interface Audit {
  url: string
  /** The collector's public key. Its answers must be signed with it. */
  key: JsonWebKey
  tokenFile: string
  deviceKey?: string
  /** A random name for this record. */
  ledger: string
  /** What the collector has signed for, and when. */
  count: number
  head: string
  log: string
  at?: string
  /** Why the last try failed. The next one may work. */
  problem?: string
  /** This record is not the one the collector has. Only a person can go on from here. */
  mismatch?: string
}
const auditFile = (): string => join(stateDir(), 'audit.json')
export function readAudit(): Audit | undefined {
  if (!existsSync(auditFile())) return
  const a = JSON.parse(readFileSync(auditFile(), 'utf8')) as Audit
  if (typeof a?.url !== 'string' || typeof a.key !== 'object' || typeof a.tokenFile !== 'string' || !/^[0-9a-f]{32}$/.test(a.ledger) || !Number.isInteger(a.count)) throw new Error('audit.json is damaged; connect the collector again')
  return a
}
export const writeAudit = (a: Audit): void => writeNew(stateDir(), 'audit.json', JSON.stringify(a))
export const dropAudit = (): void => rmSync(auditFile(), { force: true })
export const addAck = (line: string): void => writeFileSync(join(ensure(stateDir()), 'audit-acks.ndjson'), line + '\n', { flag: 'a', mode: 0o600 })
export function readAcks(): string[] {
  const file = join(stateDir(), 'audit-acks.ndjson')
  return existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : []
}
/** One sender at a time; false when another one is at work. A lock older than any try is from a crash. */
export async function oneAtATime(run: () => Promise<void>): Promise<boolean> {
  const lock = join(ensure(stateDir()), 'audit.lock')
  if (existsSync(lock) && Date.now() - statSync(lock).mtimeMs > 300_000) rmSync(lock, { force: true })
  try {
    writeFileSync(lock, String(process.pid), { flag: 'wx', mode: 0o600 })
  } catch (e) {
    if (['EEXIST', 'EPERM'].includes((e as NodeJS.ErrnoException).code ?? '')) return false
    throw e
  }
  try {
    await run()
    return true
  } finally {
    rmSync(lock, { force: true })
  }
}

/** Installs a file-backed `navigator.storage.getDirectory()` so src/lib/ledger.ts runs unchanged in Node. */
export function installOpfs(): void {
  const dir = ensure(ledgerDir())
  const directory = {
    getFileHandle: async (name: string, options?: { create?: boolean }) => {
      if (!/^[a-z0-9.-]+$/.test(name)) throw new Error('bad ledger file name')
      const path = join(dir, name)
      if (options?.create) closeSync(openSync(path, 'a', 0o600))
      return {
        getFile: async () => {
          const bytes = readFileSync(path)
          return { size: bytes.length, arrayBuffer: async () => new Uint8Array(bytes).buffer }
        },
        createWritable: async (o?: { keepExistingData?: boolean }) => {
          const fd = openSync(path, 'r+')
          if (!o?.keepExistingData) ftruncateSync(fd, 0)
          let at = 0
          return {
            seek: async (n: number) => void (at = n),
            truncate: async (n: number) => ftruncateSync(fd, n),
            write: async (data: string | Uint8Array) => {
              const bytes = Buffer.from(data as Uint8Array)
              for (let done = 0; done < bytes.length; ) done += writeSync(fd, bytes, done, bytes.length - done, at + done)
              at += bytes.length
            },
            close: async () => {
              fsyncSync(fd)
              closeSync(fd)
            },
          }
        },
      }
    },
  }
  if (typeof navigator === 'undefined') Object.defineProperty(globalThis, 'navigator', { value: {}, configurable: true })
  Object.defineProperty(navigator, 'storage', { value: { getDirectory: async () => directory }, configurable: true })
}

/** Process ids mean something on one system only: Linux inside Windows has the same computer name, and a container has another. */
const here = (): string => `${process.platform} ${hostname()}`
/**
 * Clears a lock whose process ended without doing so, as after a crash. Two sealers at once can fork the chain, so this needs a
 * lock that says which system it is from, and a process that is certain to be gone. Only the one who makes the claim may clear
 * it, and looks again afterwards, so nobody can take away the lock of someone who came later.
 */
export function clearDeadLock(lock: string): boolean {
  const dead = (): string | undefined => {
    let text: string
    try {
      text = readFileSync(lock, 'utf8')
    } catch {
      // Its owner is done and took it away, perhaps just now.
      return
    }
    const [, pid, where] = /^([1-9]\d{0,9}) (.+)$/.exec(text) ?? []
    if (pid === undefined || where !== here()) return
    try {
      process.kill(Number(pid), 0)
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ESRCH') return text
    }
    return
  }
  const claimed = `${lock}.clearing`
  if (dead() === undefined) return false
  try {
    writeFileSync(claimed, '', { flag: 'wx', mode: 0o600 })
  } catch {
    return false
  }
  try {
    if (dead() === undefined) return false
    rmSync(lock, { force: true })
    return true
  } finally {
    rmSync(claimed, { force: true })
  }
}

/** One sealer at a time. A lock that may still be in use is reported, not taken: taking it can fork the chain. */
export async function withLock<T>(run: () => Promise<T>): Promise<T> {
  const lock = join(ensure(ledgerDir()), 'seal.lock')
  for (let tries = 0; ; tries++) {
    try {
      writeFileSync(lock, `${process.pid} ${here()}`, { flag: 'wx', mode: 0o600 })
      break
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code
      // Windows reports EPERM while another process is deleting the file.
      if (code !== 'EEXIST' && code !== 'EPERM') throw e
      if (tries % 20 === 1 && clearDeadLock(lock)) continue
      if (tries >= 100) {
        const age = Math.round((Date.now() - (statSync(lock, { throwIfNoEntry: false })?.mtimeMs ?? Date.now())) / 1000)
        throw new Error(`another seal holds ${lock} (${age} s old); delete it only if no seal is running`)
      }
      await new Promise((r) => setTimeout(r, 50))
    }
  }
  try {
    return await run()
  } finally {
    // Another sealer may be reading it at this moment.
    patiently(() => rmSync(lock, { force: true }))
  }
}
