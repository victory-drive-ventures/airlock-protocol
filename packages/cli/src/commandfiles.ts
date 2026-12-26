// SPDX-License-Identifier: Apache-2.0
// Which files changed while a recorded shell command ran. Nobody can tell from a command what it will write, so this compares the
// repository just before the command with the repository just after it. That is weaker than an edit: something else may have
// changed the file at that moment. So it is a record of its own, and never makes a file "covered".
import { isAbsolute, join, resolve } from 'node:path'
import type { FileEdit } from '../../../src/lib/ledger'
import { ABSENT, dataMac, fileState, pathMac, repoOf } from './coverage'
import { gitAt, parseBatch } from './git'
import { commandLines, program, SHELLS } from './inspect'
import { isSlow, markSlow, readCallFile, writeCallFile } from './state'

/** Every command waits for the first look, so a repository where it takes longer is left alone for a day. */
const FIRST_MS = 1500
const SECOND_MS = 5000
const MOST_PLACES = 3
/** Beyond this many files nothing is recorded: a partial list would look complete. */
const MOST_FILES = 500

interface Call {
  tool: string
  args: unknown
  cwd?: unknown
}
interface Place {
  repo: string
  top: string
  /** A keyed hash that names the working folder. */
  id: string
}
/** The repository before the command. A file that is not in `files` was as in the commit `head`. */
interface Before {
  id: string
  head: string | null
  files: Record<string, string | null>
}

/** The working folders of the call: where it starts, and where `cd` and `git -C` lead. */
function places({ tool, args, cwd }: Call): Place[] {
  if (!SHELLS.has(tool)) return []
  const workdir = (args as { workdir?: unknown } | null)?.workdir
  let at = [workdir, cwd].find((d): d is string => typeof d === 'string' && isAbsolute(d))
  const folders = at === undefined ? [] : [at]
  const go = (to: string | undefined): string | undefined => {
    // Only a `~` at the start is the home folder: Windows also has short names such as RUNNER~1.
    if (!to || /^~|[$*%`]/.test(to)) return
    // Git Bash writes C:\ as /c/.
    const path = process.platform === 'win32' ? to.replace(/^\/([a-z])(?=\/|$)/i, '$1:/') : to
    const next = isAbsolute(path) ? resolve(path) : at === undefined ? undefined : resolve(at, path)
    if (next) folders.push(next)
    return next
  }
  for (const line of commandLines(args)) {
    const [name = '', ...rest] = program(line)
    if (/^(?:cd|pushd|set-location|sl)$/.test(name)) at = go(rest.find((w) => !w.startsWith('-')))
    else if (name === 'git' && rest[0] === '-C') go(rest[1])
  }
  const found = new Map<string, Place>()
  for (const f of folders) {
    const r = repoOf(f)
    if (r) found.set(r.top, { ...r, id: pathMac('', r.top) })
  }
  return [...found.values()].slice(0, MOST_PLACES)
}

/** The commit, and every file that is not as in that commit. Undefined when there are too many. */
function look(top: string, timeout: number): { head: string | null; paths: string[] } | undefined {
  const parts = gitAt(top, ['status', '--porcelain=v2', '-z', '--branch', '--untracked-files=all', '--no-renames', '--ignore-submodules=all'], timeout).toString('utf8').split('\0')
  let head: string | null | undefined
  const paths: string[] = []
  for (const p of parts) {
    const oid = /^# branch\.oid (.+)$/.exec(p)?.[1]
    if (oid) head = /^[0-9a-f]{40,64}$/.test(oid) ? oid : null
    const path = /^(?:1(?: \S+){7}|u(?: \S+){9}|\?) ([\s\S]+)$/.exec(p)?.[1]
    // A folder is another repository inside this one.
    if (path && !path.endsWith('/')) paths.push(path)
  }
  if (head === undefined) throw new Error('git named no commit')
  return paths.length > MOST_FILES ? undefined : { head, paths }
}

/** Before an allowed command. Whatever goes wrong here only leaves the changes unexplained later. */
export function planCommand(key: string, call: Call): void {
  try {
    const states = places(call).flatMap((p): Before[] => {
      if (isSlow(p.id)) return []
      try {
        const now = look(p.top, FIRST_MS)
        return now ? [{ id: p.id, head: now.head, files: Object.fromEntries(now.paths.map((f) => [pathMac(p.repo, f), fileState(join(p.top, f)) ?? null])) }] : []
      } catch (e) {
        if ((e as { slow?: boolean }).slow) markSlow(p.id)
        return []
      }
    })
    if (states.length) writeCallFile(key, 'before', JSON.stringify(states))
  } catch {
    /* the decision stands */
  }
}

/** After the command, also when it failed: records every file whose content is not what it was. True when there was one. */
export function recordCommand(key: string, call: Call): boolean {
  const saved = readCallFile(key, 'before')
  if (saved === undefined) return false
  const states = new Map((JSON.parse(saved) as Before[]).map((s) => [s.id, s]))
  const changed = places(call).flatMap((p): FileEdit[] => {
    const was = states.get(p.id)
    const now = was && look(p.top, SECOND_MS)
    if (!was || !now) return []
    const moved = now.head === was.head || now.head === null ? [] : gitAt(p.top, was.head === null ? ['ls-tree', '-r', '-z', '--name-only', now.head] : ['diff-tree', '-r', '-z', '--name-only', '--no-renames', was.head, now.head], SECOND_MS).toString('utf8').split('\0').filter(Boolean)
    const files = [...new Set([...now.paths, ...moved])].filter((f) => !f.includes('\n')).map((name) => ({ name, path: pathMac(p.repo, name) }))
    if (files.length > MOST_FILES) return []
    // What was as in the commit has to be read from it.
    const clean = files.filter((f) => !Object.hasOwn(was.files, f.path))
    const names = was.head === null ? [] : clean.map((f) => `${was.head}:${f.name}`)
    const blobs = names.length ? parseBatch(names, gitAt(p.top, ['cat-file', '--batch'], SECOND_MS, `${names.join('\n')}\n`)) : []
    const before = new Map<string, string | null | undefined>(clean.map((f, i) => [f.path, blobs[i] ? dataMac(blobs[i]) : ABSENT]))
    return files.flatMap(({ name, path }) => {
      const [a, b] = [before.has(path) ? before.get(path) : was.files[path], fileState(join(p.top, name))]
      return a && b && a !== b ? [{ path, before: a, after: b }] : []
    })
  })
  if (changed.length) writeCallFile(key, 'changes', JSON.stringify(changed))
  return changed.length > 0
}
