// SPDX-License-Identifier: Apache-2.0
// Local state. Node has no Origin Private File System, so `--ledger opfs` is backed here by a plain
// directory that implements the same handle interface: the record format, the append-only log and the
// hash chain are the browser ledger's own code (src/lib/ledger.ts), but files are ordinary files that
// the same OS user can edit. See packages/cli/README.md, "What a receipt proves".
import { createHash, randomBytes } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import type { SigningIdentity } from '@airlock/tarmac'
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
  renameSync(tmp, join(dir, name))
}

// ---------------------------------------------------------------- taint: one marker file per tag,
// so parallel hooks can only add to a session's taint and never overwrite each other.

export function readTaint(key: string): string[] {
  try {
    return restrictive(readdirSync(sessionDir(key)))
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw e
  }
}
export function addTaint(key: string, tags: readonly string[]): void {
  for (const tag of restrictive(tags)) writeFileSync(join(ensure(sessionDir(key)), tag), '', { mode: 0o600 })
}

/** Beside the taint, but not taint: `readTaint` never returns it, and `session reset` clears both. */
const LOCAL = 'LOCAL_FROM_OUTSIDE'
export const markLocal = (key: string): void => writeFileSync(join(ensure(sessionDir(key)), LOCAL), '', { mode: 0o600 })
export const hasLocal = (key: string): boolean => existsSync(join(sessionDir(key), LOCAL))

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

export const clearTaint = (key: string): void => rmSync(sessionDir(key), { recursive: true, force: true })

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
export type CallMark = 'allowed' | 'refused' | 'reported' | Outcome['status']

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
  return new Set((['allowed', 'refused', 'reported'] as const).filter((m) => days.some((d) => existsSync(join(callsDir(), d, `${key}.${m}`)))))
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
  const b = JSON.parse(readFileSync(file, 'utf8')) as Backup
  if (typeof b?.folder !== 'string' || !/^[0-9a-f]{8}$/.test(b.id) || !Number.isInteger(b.count)) throw new Error('backup.json is damaged; set the backup up again')
  return b
}
export const writeBackup = (b: Backup): void => writeNew(stateDir(), 'backup.json', JSON.stringify(b))
export const dropBackup = (): void => rmSync(join(stateDir(), 'backup.json'), { force: true })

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

/** One sealer at a time. A lock left by a crash is reported, not stolen: stealing it can fork the chain. */
export async function withLock<T>(run: () => Promise<T>): Promise<T> {
  const lock = join(ensure(ledgerDir()), 'seal.lock')
  for (let tries = 0; ; tries++) {
    try {
      writeFileSync(lock, String(process.pid), { flag: 'wx', mode: 0o600 })
      break
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code
      // Windows reports EPERM while another process is deleting the file.
      if (code !== 'EEXIST' && code !== 'EPERM') throw e
      if (tries >= 100) {
        const age = existsSync(lock) ? Math.round((Date.now() - statSync(lock).mtimeMs) / 1000) : 0
        throw new Error(`another seal holds ${lock} (${age} s old); delete it only if no seal is running`)
      }
      await new Promise((r) => setTimeout(r, 50))
    }
  }
  try {
    return await run()
  } finally {
    rmSync(lock, { force: true })
  }
}
