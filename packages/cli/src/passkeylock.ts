// SPDX-License-Identifier: Apache-2.0
// The list of passkeys, and `airlock passkey lock`. A program that runs as the person can change any file the person can, so an
// administrator can keep a copy of the list where only an administrator can change it. Then only that copy counts.
import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { userInfo } from 'node:os'
import { join, resolve } from 'node:path'
import { GateError, out } from './io'
import { stateDir, writeNew, type Passkey } from './state'

/** No setting names this folder: a program that runs as the person could change the setting. */
export const lockPlace = {
  dir: process.platform === 'win32' ? 'C:\\Program Files\\AirLock passkeys' : process.platform === 'darwin' ? '/Library/Application Support/AirLock passkeys' : '/etc/airlock-passkeys',
  owner: 0,
}
/** The person's account as the system knows it, not as the environment says. */
export const account = (): string => (process.getuid ? String(process.getuid()) : encodeURIComponent(userInfo().username.toLowerCase()))
const lockedFile = (who = account()): string => join(lockPlace.dir, `${who}.json`)
const ownFile = (): string => join(stateDir(), 'passkeys.json')
const countsFile = (): string => join(stateDir(), 'passkey-counts.json')

export function isLocked(): boolean {
  try {
    const both = [statSync(lockedFile()), statSync(lockPlace.dir)]
    // On Windows, Program Files itself keeps others out.
    if (process.getuid && both.some((s) => s.uid !== lockPlace.owner || s.mode & 0o022)) throw new GateError('config', `someone other than an administrator can change ${lockedFile()}`)
    return true
  } catch (e) {
    // Only a file that is not there means "not locked". Anything else refuses.
    if (['ENOENT', 'ENOTDIR'].includes((e as NodeJS.ErrnoException).code ?? '')) return false
    throw e
  }
}

function parse(file: string): Passkey[] {
  let d: unknown
  try {
    d = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    d = undefined
  }
  const good = (k: Partial<Passkey> | null): boolean => typeof k?.id === 'string' && typeof k.name === 'string' && typeof k.publicKeyJwk?.x === 'string' && typeof k.publicKeyJwk.y === 'string' && k.publicKeyJwk.crv === 'P-256' && Number.isInteger(k.signCount) && typeof k.synced === 'boolean' && typeof k.added === 'string' && (k.address === undefined || (typeof k.address === 'string' && k.address.startsWith('https://')))
  if (!Array.isArray(d) || !d.every(good)) throw new GateError('config', `the list of your passkeys is damaged: ${file}`)
  return d as Passkey[]
}
/**
 * Which list AirLock itself wrote last. Without it, a program could delete the list of passkeys, and approvals would ask for a typed code
 * again, which that program can type. A program that knows about this file too can still change both: only a locked list stops that.
 */
const seenFile = (): string => join(stateDir(), 'passkeys-seen.json')
const writeSeen = (...lists: string[]): void => writeNew(stateDir(), 'passkeys-seen.json', JSON.stringify({ v: 1, lists }) + '\n')
function readSeen(): string[] | undefined {
  let text
  try {
    text = readFileSync(seenFile(), 'utf8')
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return
    throw e
  }
  try {
    const { lists } = JSON.parse(text) as { lists?: unknown }
    if (Array.isArray(lists) && lists.every((l) => typeof l === 'string')) return lists as string[]
  } catch {
    /* Then it names no list, and none counts. */
  }
  return []
}
/** The person's own list, which counts only while there is no locked one. */
export function ownPasskeys(): Passkey[] {
  const keys = existsSync(ownFile()) ? parse(ownFile()) : []
  const seen = readSeen()
  // From a version before 0.1.24.
  if (seen === undefined) {
    if (keys.length) writeSeen(fingerprint(keys))
  } else if (!seen.includes(fingerprint(keys))) throw new GateError('config', 'your list of passkeys is gone, or something other than AirLock changed it, so nothing can be approved. What to do: see "If your list of passkeys is gone" in the README of AirLock')
  return keys
}
export function writePasskeys(keys: readonly Passkey[]): void {
  const next = fingerprint(keys)
  const before = readSeen()
  const same = before?.length === 1 && before[0] === next
  // Both lists count while the files change, so that stopping in between locks nobody out.
  if (!same) writeSeen(...new Set([...(before ?? []), next]))
  writeNew(stateDir(), 'passkeys.json', JSON.stringify(keys, null, 2) + '\n')
  if (!same) writeSeen(next)
}

/** The passkeys that count. */
export function readPasskeys(): Passkey[] {
  if (!isLocked()) return ownPasskeys()
  const counts = readCounts()
  return parse(lockedFile()).map((k) => ({ ...k, signCount: Math.max(k.signCount, counts[k.id] ?? 0) }))
}

/** A locked list cannot keep the last use of each passkey, so that goes in the person's folder. Losing it loses only the check for a copied key. */
function readCounts(): Record<string, number> {
  try {
    const d = JSON.parse(readFileSync(countsFile(), 'utf8')) as Record<string, unknown>
    return Object.fromEntries(Object.entries(d).filter((e): e is [string, number] => Number.isInteger(e[1])))
  } catch {
    return {}
  }
}
export function writeCount(id: string, signCount: number): void {
  if (isLocked()) writeNew(stateDir(), 'passkey-counts.json', JSON.stringify({ ...readCounts(), [id]: signCount }) + '\n')
  else writePasskeys(ownPasskeys().map((k) => (k.id === id ? { ...k, signCount } : k)))
}

/** Names an exact list. The counters are left out, because they change with every use. */
export const fingerprint = (keys: readonly Passkey[]): string => createHash('sha256').update(JSON.stringify(keys.map((k) => [k.id, k.name, k.publicKeyJwk.x, k.publicKeyJwk.y, k.synced, k.added, ...(k.address === undefined ? [] : [k.address])]))).digest('hex')

declare const __AIRLOCK_VERSION__: string
export const ADMIN_WINDOW = process.platform === 'win32' ? 'a terminal opened with "Run as administrator"' : 'a terminal'
/** What an administrator runs to accept the person's list. It names the list, so a change in between is refused. */
export function adminCommand(list: string): string {
  const file = resolve(ownFile())
  if (/["$`%!\r\n]/.test(file)) throw new Error(`the name of this folder cannot be put in a command: ${file}`)
  const version = typeof __AIRLOCK_VERSION__ === 'string' ? __AIRLOCK_VERSION__ : 'latest'
  return `${process.platform === 'win32' ? '' : 'sudo '}npx -y @victorydriveventures/airlock-mcp@${version} passkey lock --account "${account()}" --list ${list} --file "${file}"`
}

function asAdmin(act: () => void): void {
  try {
    act()
  } catch (e) {
    if (!['EACCES', 'EPERM', 'EROFS'].includes((e as NodeJS.ErrnoException).code ?? '')) throw e
    throw new Error(`this needs an administrator. ${process.platform === 'win32' ? 'Open a terminal with "Run as administrator"' : 'Put sudo in front of it'} and try again`)
  }
}

/** The administrator's half: keeps this exact list where the person's own programs cannot change it. */
export function acceptList(who: string, list: string, file: string): void {
  const keys = parse(file)
  if (fingerprint(keys) !== list) throw new Error('this is not the list that was confirmed, so nothing was changed. Run this again: npx @victorydriveventures/airlock-mcp passkey lock')
  if (process.platform === 'win32' && (process.env.ProgramFiles ?? 'C:\\Program Files').toLowerCase() !== 'c:\\program files') throw new Error('the list can be locked only when Program Files is on drive C')
  asAdmin(() => {
    mkdirSync(lockPlace.dir, { recursive: true, mode: 0o755 })
    const next = join(lockPlace.dir, `${who}.${randomBytes(6).toString('hex')}.tmp`)
    try {
      writeFileSync(next, JSON.stringify(keys, null, 2) + '\n', { flag: 'wx', mode: 0o644 })
      // Whatever the administrator's umask is, everyone may read the list and only an administrator may change it.
      if (process.platform !== 'win32') {
        chmodSync(lockPlace.dir, 0o755)
        chmodSync(next, 0o644)
      }
      renameSync(next, lockedFile(who))
    } finally {
      rmSync(next, { force: true })
    }
  })
  out(`Locked: ${keys.map((k) => k.name).join(', ') || 'an empty list'}\nOnly an administrator can change it now: ${lockedFile(who)}\nTo undo this, as an administrator: npx @victorydriveventures/airlock-mcp passkey unlock --account "${who}"\n`)
}

export function removeLock(who: string): void {
  if (!existsSync(lockedFile(who))) throw new Error(`no list is locked for the account ${who}`)
  asAdmin(() => rmSync(lockedFile(who)))
  out("Unlocked. The person's own file counts again, so check what is in it: npx @victorydriveventures/airlock-mcp passkey list\n")
}
