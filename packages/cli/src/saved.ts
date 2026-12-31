// SPDX-License-Identifier: Apache-2.0
// A copy of the work that is not committed yet, made just before a command runs that a person approved although it can destroy work.
// It holds plain files in AirLock's own folder, so it survives when the command deletes the whole project. It covers Git projects on this
// computer: no cloud, and nothing that Git ignores. databases.ts adds the project's databases, when a person switched that on. Files whose name says that they hold a secret are left out and named.
import { constants, copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import { terminal } from './approve'
import { gitAt } from './git'
import { err, GateError, oneLine, out } from './io'
import { visible } from './pin'
import { repoOf } from './coverage'
import { BESIDE, keepsDatabases, setKeep } from './databases'
import { stateDir } from './state'

const MOST_FILES = 5000
const MOST_BYTES = 300 * 1024 * 1024
/** The gate has to answer within a few seconds, and the copy is a part of that. */
const MOST_MS = 3000
const MOST_COPIES = 20
const DAYS = 30
const SECRET = /(?:^|\/)(?:\.env(?:\..*)?|\.npmrc|\.pypirc|\.netrc|id_(?:rsa|dsa|ecdsa|ed25519)[^/]*|credentials[^/]*|secrets?\.[^/]*|[^/]*\.(?:pem|key|p12|pfx|jks|keystore|kdbx|tfstate(?:\.backup)?|tfvars))$/i

/** Only these touch files here. Publishing or changing a cloud does not. */
const ON_DISK = /\b(?:rm|rmdir|rd|ri|del|erase|remove-item|find|truncate|dd|rimraf|rmtree|rm_rf?|rmSync|rmdirSync|remove_dir_all|remove_tree|reset|clean|checkout|restore|switch|stash|worktree)\b/i

interface Copy {
  readonly id: string
  readonly at: number
  readonly top: string
  readonly head?: string
  readonly files: readonly string[]
  /** Not copied: files that may hold a secret, and what did not fit. */
  readonly left: readonly string[]
  /** Made by databases.ts, which also lets them go. */
  readonly databases?: true
  /** Written to while they were copied. */
  readonly unsure?: readonly string[]
}
const savedDir = (): string => join(stateDir(), 'saved')

/** The projects a command can reach: the one it runs in, and those of the folders it names. */
function projectsOf(command: string, cwd: string): string[] {
  const words = [...command.matchAll(/"([^"]+)"|'([^']+)'|([^\s;&|()<>]+)/g)].map((m) => m[1] ?? m[2] ?? m[3]!)
  const tops = new Set<string>()
  for (const w of ['.', ...words.slice(0, 200)]) {
    if (/^-|[$*?\n]/.test(w) || /^[\\/]{2}/.test(w)) continue
    const path = resolve(cwd, (process.platform === 'win32' ? w.replace(/^\/([a-z])(?=\/|$)/i, '$1:/') : w).replace(/^~(?=[\\/]|$)/, () => homedir()))
    try {
      const top = lstatSync(path).isDirectory() ? repoOf(path)?.top : undefined
      if (top) tops.add(top)
    } catch {
      /* Not a folder. */
    }
    if (tops.size >= 3) break
  }
  return [...tops]
}

const names = (b: Buffer): string[] => b.toString('utf8').split('\0').filter(Boolean)
/** What is changed since the last commit, and what Git does not know yet. */
function uncommitted(top: string, ms: number): string[] {
  let changed: string[]
  try {
    changed = names(gitAt(top, ['diff', '--no-ext-diff', '--no-textconv', '--name-only', '--no-renames', '-z', 'HEAD', '--'], ms))
  } catch {
    // Before the first commit, everything is.
    changed = names(gitAt(top, ['ls-files', '-z'], ms))
  }
  return [...new Set([...changed, ...names(gitAt(top, ['ls-files', '--others', '--exclude-standard', '-z'], ms))])].sort()
}

/** What to tell the person. Undefined when there was nothing to save. It never stops the command: the person has approved that. */
export function saveWork(args: unknown, cwd: unknown): string | undefined {
  const given = (args ?? {}) as Record<string, unknown>
  const typed = given.command ?? given.cmd ?? given.CommandLine
  const command = Array.isArray(typed) ? typed.join(' ') : typed
  if (typeof command !== 'string' || !ON_DISK.test(command) || typeof cwd !== 'string' || !isAbsolute(cwd)) return
  const end = Date.now() + MOST_MS
  const said: string[] = []
  for (const top of projectsOf(command, cwd)) {
    const id = randomBytes(4).toString('hex')
    const to = join(savedDir(), id)
    try {
      const all = uncommitted(top, Math.max(200, end - Date.now()))
      if (!all.length) continue
      const files: string[] = [], left: string[] = []
      let bytes = 0
      // Small files first: what a person wrote is small. One that is deleted already is gone, and a link could lead anywhere.
      const sizes = all.flatMap((f) => {
        const at = lstatSync(join(top, f), { throwIfNoEntry: false })
        return at?.isFile() ? [{ f, size: at.size }] : []
      })
      for (const { f, size } of sizes.sort((a, b) => a.size - b.size)) {
        const from = join(top, f)
        if (SECRET.test(f) || files.length >= MOST_FILES || bytes + size > MOST_BYTES || Date.now() > end) {
          left.push(f)
          continue
        }
        const target = join(to, 'files', f)
        mkdirSync(dirname(target), { recursive: true, mode: 0o700 })
        copyFileSync(from, target, constants.COPYFILE_FICLONE)
        files.push(f)
        bytes += size
      }
      if (files.length) {
        let head: string | undefined
        try {
          head = gitAt(top, ['rev-parse', 'HEAD'], 1500).toString('utf8').trim()
        } catch {
          /* There is no commit yet. */
        }
        // Written last: a copy without it is not whole, and is never shown.
        writeFileSync(join(to, 'copy.json'), JSON.stringify({ id, at: Date.now(), top, ...(head && { head }), files, left } satisfies Copy), { mode: 0o600 })
        said.push(`saved ${files.length} uncommitted ${files.length === 1 ? 'file' : 'files'} of ${basename(top)} first. To get them back: npx @victorydriveventures/airlock-mcp saved restore ${id}`)
      }
      if (left.length) said.push(`not saved in ${basename(top)}, because they may hold a secret or are too much: ${left.slice(0, 5).join(', ')}${left.length > 5 ? ` and ${left.length - 5} more` : ''}`)
    } catch (e) {
      rmSync(to, { recursive: true, force: true })
      said.push(`could not save the uncommitted work of ${basename(top)} first (${oneLine((e as Error).message).slice(0, 120)})`)
    }
  }
  prune()
  return said.length ? visible(said.join('. ')) : undefined
}

function copies(): Copy[] {
  if (!existsSync(savedDir())) return []
  return readdirSync(savedDir())
    .filter((d) => /^[0-9a-f]{8}$/.test(d))
    .flatMap((d) => {
      try {
        const c = JSON.parse(readFileSync(join(savedDir(), d, 'copy.json'), 'utf8')) as Copy
        return c.id === d && typeof c.top === 'string' && Array.isArray(c.files) ? [c] : []
      } catch {
        return []
      }
    })
    .sort((a, b) => b.at - a.at)
}
function prune(): void {
  try {
    for (const [i, c] of copies().filter((x) => !x.databases).entries()) if (i >= MOST_COPIES || Date.now() - c.at > DAYS * 86_400_000) rmSync(join(savedDir(), c.id), { recursive: true, force: true })
  } catch {
    /* The next one tries again. */
  }
}

/** `airlock saved [list | restore <id>]`. It never replaces a file that has other content now. */
export async function runSaved(args: readonly string[]): Promise<number> {
  try {
    const [verb = 'list', id = ''] = args
    if (verb === 'list' && args.length <= 1) {
      const all = copies()
      for (const c of all) out(`${c.id}  ${new Date(c.at).toLocaleString()}  ${c.files.length} ${c.files.length === 1 ? 'file' : 'files'} of ${visible(c.top)}${c.databases ? `  (databases${c.left.length ? `; too large to copy: ${visible(c.left.join(', '))}` : ''})` : ''}\n`)
      out(all.length ? `\nTo get one back: npx @victorydriveventures/airlock-mcp saved restore <id>\nThe newest ${MOST_COPIES} are kept, for ${DAYS} days.\n` : 'Nothing is saved. AirLock saves uncommitted work before a command that you approved and that can destroy work.\n')
      return 0
    }
    if (verb === 'databases' && args.length <= 2 && ['', 'on', 'off'].includes(id)) {
      if (id && !terminal()) throw new Error('a person has to run this in a terminal')
      if (id) setKeep(id === 'on')
      out(keepsDatabases()
        ? 'On: before your agents run commands, AirLock copies the SQLite and DuckDB files of the project when they have changed, every 10 minutes at most.\nThe copies are in its own folder on this computer, and hold everything that is in those databases. It keeps the newest 3 and the first of each of the last 7 days.\nTo see them: npx @victorydriveventures/airlock-mcp saved list\n'
        : 'Off: AirLock does not copy databases. To switch it on: npx @victorydriveventures/airlock-mcp saved databases on\n')
      return 0
    }
    if (verb !== 'restore' || args.length !== 2 || !/^[0-9a-f]{8}$/.test(id)) throw new GateError('usage', 'expected: npx @victorydriveventures/airlock-mcp saved [list | restore <id> | databases [on | off]]')
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    const copy = copies().find((c) => c.id === id)
    if (!copy) throw new Error(`there is no saved copy ${id}. To see them: npx @victorydriveventures/airlock-mcp saved list`)
    let [back, same] = [0, 0]
    const beside: string[] = []
    // The parts of a database only fit together, so they go to the same place or none does.
    const main = (f: string): string => (copy.databases ? (copy.files.find((m) => BESIDE.some((b) => m + b === f)) ?? f) : f)
    const equal = (f: string): boolean => {
      const [to, from] = [join(copy.top, f), join(savedDir(), id, 'files', f)]
      return existsSync(to) === existsSync(from) && (!existsSync(to) || (lstatSync(to).isFile() && readFileSync(to).equals(readFileSync(from))))
    }
    /** Each database to bring back, and whether something is in its place already. One that has not changed is not here. */
    const aside = new Map<string, boolean>()
    for (const m of copy.databases ? new Set(copy.files.map(main)) : []) {
      const parts = [m, ...BESIDE.map((b) => m + b)]
      if (!parts.every(equal)) aside.set(m, parts.some((p) => existsSync(join(copy.top, p)) || isLink(join(copy.top, p))))
    }
    for (const f of copy.files) {
      const from = join(savedDir(), id, 'files', f)
      const to = join(copy.top, f)
      if (copy.databases ? !aside.has(main(f)) : existsSync(to) && lstatSync(to).isFile() && readFileSync(to).equals(readFileSync(from))) {
        same++
        continue
      }
      const m = main(f)
      const taken = existsSync(to) || isLink(to)
      const name = copy.databases ? (aside.get(m) ? `${m}.saved-${id}${f.slice(m.length)}` : f) : taken ? `${f}.saved-${id}` : f
      const free = join(copy.top, name)
      if (existsSync(free) && copy.databases) throw new Error(`${visible(name)} is already there. Move it away first`)
      if (name !== f) beside.push(name)
      mkdirSync(dirname(free), { recursive: true })
      copyFileSync(from, free)
      back++
    }
    out(`Restored ${back} ${back === 1 ? 'file' : 'files'} in ${visible(copy.top)}.${same ? ` ${same} had not changed.` : ''}\n`)
    if (beside.length) out(`\nThese have other content now, so the saved ones are beside them:\n${beside.map((f) => `  ${visible(f)}`).join('\n')}\n`)
    if (copy.unsure?.length) out(`\nA program was writing to these while they were copied, so check them: ${visible(copy.unsure.join(', '))}\n`)
    if (copy.left.length) out(`\nThese were not saved:\n${copy.left.map((f) => `  ${visible(f)}`).join('\n')}\n`)
    return 0
  } catch (e) {
    err(`airlock saved: ${oneLine((e as Error).message)}\n`)
    return e instanceof GateError ? 2 : 1
  }
}
const isLink = (path: string): boolean => {
  try {
    return lstatSync(path).isSymbolicLink()
  } catch {
    return false
  }
}
