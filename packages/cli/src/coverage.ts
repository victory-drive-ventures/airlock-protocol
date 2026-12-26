// SPDX-License-Identifier: Apache-2.0
// Which recorded edits explain the changes in a commit. Before an allowed edit the gate works out what the file should become;
// `airlock observe` records the edit only when the file became that. A commit's file is covered when recorded edits lead, without
// a gap, from its old content to its new content. The ledger gets keyed hashes only: no file name, and nothing of a file's text.
import { createHmac } from 'node:crypto'
import { existsSync, lstatSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import type { FileEdit } from '../../../src/lib/ledger'
import { changedFiles, realPath } from './inspect'
import { actionKey, readCallFile, writeCallFile } from './state'

const MAX_BYTES = 8 * 1024 * 1024
/** A file that does not exist. It is told apart from an empty one. */
export const ABSENT = 'absent'
const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const mac = (kind: string, text: string | Buffer): string => createHmac('sha256', actionKey().key).update(`airlock:${kind}:`).update(text).digest('hex')

/** Git may change line endings when it stores a file, so they do not count. */
const unix = (text: string): string => text.replaceAll('\r\n', '\n')
export const contentMac = (text: string | null): string => (text === null ? ABSENT : mac('content', unix(text)))
export const pathMac = (repo: string, path: string): string => mac('path', JSON.stringify([repo, path]))
export const projectMac = (repo: string): string => mac('project', repo)

/** The text of a file or Git blob. Undefined when it is not exact UTF-8, because two such files could then look the same. */
export function textOf(data: Buffer): string | undefined {
  if (data.length > MAX_BYTES) return
  const text = data.toString('utf8')
  return Buffer.from(text, 'utf8').equals(data) ? text : undefined
}
/** The keyed hash of a file's content, as text when it is text. Undefined when it is too large. */
export function dataMac(data: Buffer): string | undefined {
  if (data.length > MAX_BYTES) return
  const text = textOf(data)
  return text === undefined ? mac('bytes', data) : contentMac(text)
}
/** The same for a file on this computer, or `absent`. Undefined for a link or a folder. */
export function fileState(file: string): string | undefined {
  try {
    const s = lstatSync(file)
    return s.isFile() && s.size <= MAX_BYTES ? dataMac(readFileSync(file)) : undefined
  } catch (e) {
    if (['ENOENT', 'ENOTDIR'].includes((e as NodeJS.ErrnoException).code ?? '')) return ABSENT
    return undefined
  }
}
function readText(file: string): string | null | undefined {
  if (!existsSync(file)) return null
  const s = statSync(file)
  return s.isFile() && s.size <= MAX_BYTES ? textOf(readFileSync(file)) : undefined
}

/** Windows and macOS give one folder several spellings. */
export const repoName = (folder: string): string => {
  const real = realPath(folder)
  return process.platform === 'win32' ? real.toLowerCase() : real
}
/** The Git repository a folder is in, without running Git. All worktrees of a repository give the same `repo`. */
export function repoOf(folder: string): { repo: string; top: string } | undefined {
  for (let top = realPath(folder); ; top = dirname(top)) {
    const git = join(top, '.git')
    if (existsSync(git)) {
      if (statSync(git).isDirectory()) return { repo: repoName(git), top }
      const to = /^gitdir: (.+)$/m.exec(readFileSync(git, 'utf8'))?.[1]?.trim()
      if (!to) return
      const real = resolve(top, to)
      return { repo: repoName(/^(.+)[\\/]worktrees[\\/][^\\/]+$/.exec(real)?.[1] ?? real), top }
    }
    if (dirname(top) === top) return
  }
}
/** The keyed hash naming the repository a call was made in, or null when that is not known. It never changes a decision. */
export function projectOf(cwd: unknown): string | null {
  try {
    const at = typeof cwd === 'string' && cwd !== '' ? repoOf(cwd) : undefined
    return at ? projectMac(at.repo) : null
  } catch {
    return null
  }
}
function fileMac(file: string): string | undefined {
  const real = realPath(file)
  const at = repoOf(dirname(real))
  return at && pathMac(at.repo, relative(at.top, real).split(sep).join('/'))
}

// ---------------------------------------------------------------- what an edit should leave behind

const count = (text: string, part: string): number => text.split(part).length - 1

/** Replaces text exactly as asked. Undefined when the edit does not fit the file. */
function replaced(text: string | null, edit: unknown): string | undefined {
  if (!isObject(edit) || typeof edit.old_string !== 'string' || typeof edit.new_string !== 'string') return
  const [old, next] = [unix(edit.old_string), unix(edit.new_string)]
  if (old === '') return text === null || text === '' ? next : undefined
  if (text === null) return
  const n = count(text, old)
  if (n === 0 || (n > 1 && edit.replace_all !== true)) return
  return text.split(old).join(next)
}

const bare = (text: string): string[] => (text === '' ? [] : text.replace(/\n$/, '').split('\n'))
/** The lines in any order: a patch says where its lines go only by the lines around them. */
const lineMac = (lines: readonly string[]): string => mac('lines', JSON.stringify([...lines].sort()))

interface PatchPart {
  kind: 'Add' | 'Update' | 'Delete'
  add: string[]
  remove: string[]
}
/** The parts of a Codex patch, in the order `changedFiles` lists them. Undefined when a file is moved or named twice. */
function patchParts(args: unknown): PatchPart[] | undefined {
  const parts: PatchPart[] = []
  const names = new Set<string>()
  for (const text of isObject(args) ? Object.values(args).filter((v): v is string => typeof v === 'string') : []) {
    let part: PatchPart | undefined
    for (const line of unix(text).split('\n')) {
      const head = /^\*\*\* (Add|Update|Delete) File: (.+)$/.exec(line)
      if (head) {
        if (names.has(head[2]!.trim())) return
        names.add(head[2]!.trim())
        parts.push((part = { kind: head[1] as PatchPart['kind'], add: [], remove: [] }))
      } else if (line.startsWith('*** Move to: ')) return
      else if (line.startsWith('*** End Patch')) part = undefined
      else if (line.startsWith('+')) part?.add.push(line.slice(1))
      else if (line.startsWith('-')) part?.remove.push(line.slice(1))
    }
  }
  return parts
}
function patched(text: string | null, { kind, add, remove }: PatchPart): Pick<Plan, 'text' | 'lines'> | undefined {
  if (kind === 'Delete') return text === null ? undefined : { text: ABSENT }
  if (kind === 'Add') return { lines: lineMac(add) }
  if (text === null) return
  const left = new Map<string, number>()
  for (const l of [...bare(text), ...add]) left.set(l, (left.get(l) ?? 0) + 1)
  for (const l of remove) {
    const n = left.get(l) ?? 0
    if (n === 0) return
    left.set(l, n - 1)
  }
  return { lines: lineMac([...left].flatMap(([l, n]) => Array<string>(n).fill(l))) }
}

/** What the gate keeps until the tool has run: the file's hash, and the hash of the text, or of the lines, that should follow. */
interface Plan {
  path: string
  before: string
  text?: string
  lines?: string
}

interface Edit {
  tool: string
  args: unknown
  cwd?: unknown
}
function expected(call: Edit, index: number, text: string | null): Pick<Plan, 'text' | 'lines'> | undefined {
  const { tool, args } = call
  if (!isObject(args)) return
  if (tool === 'Write' && typeof args.content === 'string') return { text: contentMac(args.content) }
  if (tool === 'Edit' || tool === 'MultiEdit') {
    let now: string | null | undefined = text === null ? null : unix(text)
    for (const e of tool === 'Edit' ? [args] : Array.isArray(args.edits) ? args.edits : [undefined]) {
      now = replaced(now, e)
      if (now === undefined) return
    }
    return { text: contentMac(now) }
  }
  const part = patchParts(args)?.[index]
  return part && patched(text, part)
}

/** Before an allowed call. Whatever goes wrong here only leaves the change unexplained later. */
export function planEdits(key: string, call: Edit): void {
  try {
    const files = changedFiles(call)
    if (!files.length || files.length > 500) return
    const plans = files.map((file, i): Plan | null => {
      try {
        const text = readText(file)
        const path = fileMac(file)
        const next = text === undefined || !path ? undefined : expected(call, i, text)
        return next ? { path: path!, before: contentMac(text!), ...next } : null
      } catch {
        return null
      }
    })
    if (plans.some(Boolean)) writeCallFile(key, 'plan', JSON.stringify(plans))
  } catch {
    /* the decision stands */
  }
}

/** After the call: records each file that became exactly what the edit asked for. True when there was one. */
export function recordEdits(key: string, call: Edit): boolean {
  const saved = readCallFile(key, 'plan')
  if (saved === undefined) return false
  const files = changedFiles(call)
  const edits = (JSON.parse(saved) as (Plan | null)[]).flatMap((plan, i): FileEdit[] => {
    if (!plan || !files[i] || fileMac(files[i]) !== plan.path) return []
    const text = readText(files[i])
    if (text === undefined) return []
    const after = contentMac(text)
    const fits = plan.text !== undefined ? plan.text === after : text !== null && plan.lines === lineMac(bare(unix(text)))
    return fits && after !== plan.before ? [{ path: plan.path, before: plan.before, after }] : []
  })
  if (edits.length) writeCallFile(key, 'edits', JSON.stringify(edits))
  return edits.length > 0
}

const HASH = /^[0-9a-f]{64}$/
/** What `recordEdits` or `recordCommand` saved, for the receipt that is being sealed. */
export function savedEdits(key: string, kind: 'edits' | 'changes'): FileEdit[] | undefined {
  const saved = readCallFile(key, kind)
  if (saved === undefined) return
  const edits = JSON.parse(saved) as FileEdit[]
  const state = (s: unknown): boolean => s === ABSENT || (typeof s === 'string' && HASH.test(s))
  if (!Array.isArray(edits) || !edits.every((e) => HASH.test(e?.path) && state(e.before) && state(e.after))) throw new Error('the record of a file edit is damaged')
  return edits.map(({ path, before, after }) => ({ path, before, after }))
}

// ---------------------------------------------------------------- comparing with a commit

export type Coverage = 'covered' | 'command' | 'partly' | 'unknown'
function leads(steps: readonly FileEdit[], before: string, after: string): boolean {
  const seen = new Set([before])
  for (const state of seen) for (const e of steps) if (e.before === state) seen.add(e.after)
  return before !== after && seen.has(after)
}
/**
 * `edits`: every recorded edit of this file. An edit by anyone else leaves a gap, because the next recorded edit starts from its result.
 * `commands`: how it changed while recorded commands ran. Those only help to close the gaps. By themselves they do not make a file
 * partly covered: a command such as `git switch` changes many files that someone else then works on.
 */
export function coverageOf(edits: readonly FileEdit[], before: string, after: string, commands: readonly FileEdit[] = []): Coverage {
  if (leads(edits, before, after)) return 'covered'
  if (leads([...edits, ...commands], before, after)) return 'command'
  return edits.length ? 'partly' : 'unknown'
}
