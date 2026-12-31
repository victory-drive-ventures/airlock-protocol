// SPDX-License-Identifier: Apache-2.0
// Copies of the databases inside a project, for a person who switched that on. A command can always change its own project, and one that looks
// harmless can empty a database there: walls and rules do not help against that, and a copy does. It covers database files on this computer
// (SQLite and DuckDB), also those that Git ignores. A server such as Postgres keeps its data elsewhere, and is not covered.
import { randomBytes } from 'node:crypto'
import { closeSync, constants, copyFileSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, relative } from 'node:path'
import { repoOf } from './coverage'
import { stateDir, writeNew } from './state'

const FLAG = 'keep-databases.json'
const EVERY = 10 * 60_000
const MOST_BYTES = 200 * 1024 * 1024
/** The gate has to answer within a few seconds, and this is a part of that. */
const LOOK_MS = 500, COPY_MS = 3000
const NAME = /\.(?:db3?|sqlite3?|duckdb)$/i
/** Written beside a database while it is in use. Without them, the newest changes would be missing. */
export const BESIDE = ['-wal', '-journal', '.wal'] as const
const SKIP = /^(?:node_modules|vendor|target|venv|__pycache__|\.git|\.venv|\.cache|\.next|\.turbo)$/i
const KEEP_NEWEST = 3, KEEP_DAYS = 7

export const keepsDatabases = (): boolean => existsSync(join(stateDir(), FLAG))
export function setKeep(on: boolean): void {
  if (on) writeNew(stateDir(), FLAG, '{"on":true}\n')
  else rmSync(join(stateDir(), FLAG), { force: true })
}

/** By its first bytes, so that another program's `.db` file is left alone. */
function isDatabase(file: string): boolean {
  let fd: number | undefined
  try {
    fd = openSync(file, 'r')
    const head = Buffer.alloc(16)
    readSync(fd, head, 0, 16, 0)
    return head.toString('latin1') === 'SQLite format 3\0' || head.subarray(8, 12).toString('latin1') === 'DUCK'
  } catch {
    return false
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}
function find(top: string, end: number): string[] {
  const found: string[] = []
  let level = [top]
  for (let depth = 0; depth < 7 && level.length; depth++) {
    const next: string[] = []
    for (const dir of level) {
      if (Date.now() > end || found.length >= 20) return found
      try {
        for (const e of readdirSync(dir, { withFileTypes: true })) {
          if (e.isDirectory() && !SKIP.test(e.name)) next.push(join(dir, e.name))
          else if (e.isFile() && NAME.test(e.name) && isDatabase(join(dir, e.name))) found.push(join(dir, e.name))
        }
      } catch {
        /* A folder that cannot be read has nothing to copy. */
      }
    }
    level = next
  }
  return found
}
/** Changes whenever something is written. */
const stamp = (file: string): string =>
  ['', ...BESIDE].map((b) => {
    const s = statSync(file + b, { throwIfNoEntry: false })
    return s ? `${s.size}:${s.mtimeMs}` : ''
  }).join(' ')

interface Kept { readonly id: string; readonly at: number; readonly top: string; readonly databases?: true; readonly stamps?: Record<string, string> }
function kept(top: string): Kept[] {
  const dir = join(stateDir(), 'saved')
  if (!existsSync(dir)) return []
  return readdirSync(dir).flatMap((d) => {
    try {
      const c = JSON.parse(readFileSync(join(dir, d, 'copy.json'), 'utf8')) as Kept
      return c.id === d && c.databases === true && c.top === top ? [c] : []
    } catch {
      return []
    }
  }).sort((a, b) => b.at - a.at)
}
/** Which copies to let go: all but the newest ones and the first of each day. Many copies in a row cannot push out the good one. */
export function tooMany(all: readonly Kept[], now = Date.now()): string[] {
  const day = (at: number): string => new Date(at).toDateString()
  const first = new Map<string, string>()
  for (const c of all) first.set(day(c.at), c.id)
  return all.filter((c, i) => i >= KEEP_NEWEST && !(first.get(day(c.at)) === c.id && now - c.at < KEEP_DAYS * 86_400_000)).map((c) => c.id)
}

/** Before a shell command. `now` skips the wait between two looks: a person has just approved a command that can destroy work. */
export function keepDatabases(cwd: unknown, now = false): void {
  try {
    if (!keepsDatabases() || typeof cwd !== 'string' || !isAbsolute(cwd)) return
    const top = repoOf(cwd)?.top
    if (!top) return
    const looks = join(stateDir(), 'databases-looked.json')
    let looked: Record<string, number> = {}
    try {
      looked = JSON.parse(readFileSync(looks, 'utf8')) as Record<string, number>
    } catch {
      /* The first look. */
    }
    if (!now && Date.now() - (looked[top] ?? 0) < EVERY) return
    writeNew(stateDir(), 'databases-looked.json', JSON.stringify(Object.fromEntries([...Object.entries({ ...looked, [top]: Date.now() })].sort((a, b) => b[1] - a[1]).slice(0, 100))) + '\n')
    const all = kept(top), had = all[0]?.stamps ?? {}
    const found = find(top, Date.now() + LOOK_MS)
    if (!found.length || found.every((f) => had[relative(top, f)] === stamp(f)) ) return
    const id = randomBytes(4).toString('hex'), to = join(stateDir(), 'saved', id), end = Date.now() + COPY_MS
    const files: string[] = [], left: string[] = [], unsure: string[] = [], stamps: Record<string, string> = {}
    let bytes = 0
    try {
      for (const f of found) {
        const name = relative(top, f), parts = ['', ...BESIDE].filter((b) => existsSync(f + b))
        const size = parts.reduce((n, b) => n + (statSync(f + b, { throwIfNoEntry: false })?.size ?? 0), 0)
        if (bytes + size > MOST_BYTES || Date.now() > end) {
          left.push(name)
          continue
        }
        // A program may write while this copies. Then the parts do not fit together, so it tries once more, and says so if that is no better.
        for (let again = 0; again < 2; again++) {
          const before = stamp(f)
          mkdirSync(dirname(join(to, 'files', name)), { recursive: true, mode: 0o700 })
          for (const b of parts) copyFileSync(f + b, join(to, 'files', name + b), constants.COPYFILE_FICLONE)
          stamps[name] = before
          if (stamp(f) === before) break
          if (again) unsure.push(name)
        }
        files.push(...parts.map((b) => name + b))
        bytes += size
      }
      // Written last: a copy without it is not whole, and is never shown.
      if (files.length) writeFileSync(join(to, 'copy.json'), JSON.stringify({ id, at: Date.now(), top, databases: true, files, left, unsure, stamps }), { mode: 0o600 })
    } catch {
      rmSync(to, { recursive: true, force: true })
      return
    }
    for (const old of tooMany(kept(top))) rmSync(join(stateDir(), 'saved', old), { recursive: true, force: true })
  } catch {
    /* The command goes on. This is a safety net, and no gate. */
  }
}
