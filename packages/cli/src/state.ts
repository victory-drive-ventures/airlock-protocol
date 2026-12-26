// SPDX-License-Identifier: Apache-2.0
// Local state. Node has no Origin Private File System, so `--ledger opfs` is backed here by a plain
// directory that implements the same handle interface: the record format, the append-only log and the
// hash chain are the browser ledger's own code (src/lib/ledger.ts), but files are ordinary files that
// the same OS user can edit. See packages/cli/README.md, "What a receipt proves".
import { randomBytes } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import type { SigningIdentity } from '@airlock/tarmac'
import type { WireReceipt } from '../../../src/wire/index'

/** Tags that only ever restrict. INTERNAL_VERIFIED and PRINCIPAL_SIGNED are never carried or accepted from a caller. */
export const RESTRICTIVE = ['UNTRUSTED_EXTERNAL', 'MNPI', 'PHI'] as const
export const restrictive = (tags: readonly string[]): string[] => RESTRICTIVE.filter((t) => tags.includes(t))

const stateDir = (): string => process.env.AIRLOCK_STATE_DIR?.trim() || join(homedir(), '.airlock')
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

function writeNew(dir: string, name: string, data: string): void {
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

export function writePending(receipt: WireReceipt): void {
  writeNew(pendingDir(), `${String(Date.now()).padStart(15, '0')}-${String(process.hrtime.bigint()).padStart(20, '0')}-${randomBytes(4).toString('hex')}.json`, JSON.stringify(receipt))
}
export function readPending(): { file: string; text: string }[] {
  const dir = ensure(pendingDir())
  return readdirSync(dir).filter((f) => f.endsWith('.json')).sort().map((f) => ({ file: join(dir, f), text: readFileSync(join(dir, f), 'utf8') }))
}
export const dropPending = (file: string): void => rmSync(file, { force: true })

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
