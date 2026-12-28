// SPDX-License-Identifier: Apache-2.0
// `airlock commit sign` and `airlock commit verify`: a signed summary of AirLock's record, tied to one Git commit.
// The signature is made by ssh-keygen with the person's own SSH key: AirLock holds no long-lived key, and a CI job can
// trust a list of public keys that reviewers control. It says for each changed file how much of the change recorded agent edits
// explain (coverage.ts). It is the signer's statement: it does not prove that the signer's computer was honest.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { canonicalStringify } from '@airlock/tarmac'
import type { FileEdit, LedgerEntry } from '../../../src/lib/ledger'
import { ABSENT, coverageOf, dataMac, pathMac, projectMac, repoName, type Coverage } from './coverage'
import { parseBatch, program } from './git'
import { isBundle, readStatement, signStatement } from './intoto'
import { err, GateError, oneLine, option, out, rejectUnknown } from './io'
import { LATE_EDIT } from './observe'
import { seal } from './seal'
import { readLines } from './state'

const NAMESPACE = 'airlock-commit'
/** Work starts before its first commit, and a rebase moves the base later. */
const MARGIN_MS = 24 * 60 * 60 * 1000
const HEX = /^[0-9a-f]{64}$/

interface Summary {
  v: 1
  type: typeof NAMESPACE
  commit: string
  /** What AirLock recorded on the signer's computer from `since` to `until`, in this repository or in a place it does not know. */
  since: string
  until: string
  checked: number
  refused: number
  needs_approval: number
  /** Tools that ran although AirLock had not checked them, or had refused them. */
  unchecked: number
  refusal_ignored: number
  apps: string[]
  /** SHA-256 of each policy that decided; "unknown" when a receipt does not say. */
  policies: string[]
  ledger: { count: number; head: string }
  /** The commit's changed files, and how much of each change recorded edits explain. Left out by AirLock 0.1.14 and older. */
  files?: SignedFile[]
}
interface Change {
  path: string
  /** Git's ids of the content before and after; zeros when the file is not there. */
  old: string
  new: string
  /** Git's file types, for example 100644. */
  modes: string
}
/**
 * A file that changed during a recorded command is signed as unknown, with `command` beside it: AirLock 0.1.15 knows three labels
 * and refuses a summary with another one.
 */
type SignedFile = Omit<Change, 'modes'> & { coverage: Exclude<Coverage, 'command'>; command?: true }
const COUNTS = ['checked', 'refused', 'needs_approval', 'unchecked', 'refusal_ignored'] as const

function run(name: string, args: readonly string[], input = '', showErrors = false, timeout?: number): { ok: boolean; out: string; err: string } {
  const r = spawnSync(program(name), args, { input, encoding: 'utf8', windowsHide: true, maxBuffer: 64 * 1024 * 1024, timeout, stdio: ['pipe', 'pipe', showErrors ? 'inherit' : 'pipe'] })
  return { ok: r.status === 0, out: r.stdout ?? '', err: oneLine((r.stderr ?? '') || (r.error?.message ?? '')) }
}
function git(...args: string[]): string {
  const r = run('git', args)
  if (!r.ok) throw new Error(`git ${args[0]} failed: ${r.err}`)
  return r.out.trim()
}
function commitOf(rev: string): string {
  const r = run('git', ['rev-parse', '--verify', '--quiet', '--end-of-options', `${rev}^{commit}`])
  if (!r.ok) throw new Error(`there is no commit ${oneLine(rev)} here`)
  return r.out.trim()
}
const noteRef = (commit: string): string => `refs/notes/airlock/${commit}`

/** From when the record must count. Signer and CI work it out from the same commits, so the signer cannot choose it. */
function windowStart(base: string, commit: string): number {
  const fork = git('merge-base', base, commit)
  const seconds = [git('show', '-s', '--format=%ct', fork), ...git('log', '--format=%at', `${fork}..${commit}`).split('\n')].filter(Boolean).map(Number)
  if (seconds.some((s) => !Number.isSafeInteger(s))) throw new Error('git gave a commit without a usable date')
  return seconds.reduce((a, b) => Math.min(a, b)) * 1000 - MARGIN_MS
}

/** Recorded edits cover a file's text only. Links and submodules are not files, and becoming executable is a change of its own. */
function limit(modes: string, found: Coverage): Coverage {
  const [old, now] = modes.split(' ') as [string, string]
  if (![old, now].every((m) => m === '000000' || m.startsWith('100'))) return 'unknown'
  const same = now === '000000' || now === old || (old === '000000' && now === '100644')
  if (same) return found
  return found === 'covered' ? 'partly' : found === 'command' ? 'unknown' : found
}
/** Every file that differs between the fork point and the commit. A renamed file is one deleted and one added. */
function changes(base: string, commit: string): Change[] {
  const r = run('git', ['diff-tree', '-r', '-z', '--raw', '--no-renames', '--no-abbrev', git('merge-base', base, commit), commit])
  if (!r.ok) throw new Error(`git diff-tree failed: ${r.err}`)
  const parts = r.out.split('\0')
  const list: Change[] = []
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const m = /^:(\d{6}) (\d{6}) ([0-9a-f]{40,64}) ([0-9a-f]{40,64}) [A-Z]$/.exec(parts[i]!)
    if (!m) throw new Error('git gave an unexpected list of changed files')
    list.push({ path: parts[i + 1]!, old: m[3]!, new: m[4]!, modes: `${m[1]} ${m[2]}` })
  }
  return list
}
const nowhere = (id: string): boolean => /^0+$/.test(id)

/** The keyed hash of each Git blob's content, or undefined for one that is too large. */
function blobs(ids: readonly string[]): Map<string, string | undefined> {
  if (!ids.length) return new Map()
  const r = spawnSync(program('git'), ['cat-file', '--batch'], { input: `${ids.join('\n')}\n`, windowsHide: true, maxBuffer: 1024 * 1024 * 1024 })
  if (r.status !== 0) throw new Error('git cat-file failed')
  const found = parseBatch(ids, r.stdout)
  return new Map(ids.map((id, i) => {
    if (!found[i]) throw new Error(`git has no content for ${short(id)}`)
    return [id, dataMac(found[i])]
  }))
}

/** Compares the commit's changes with the record. Every one of this repository's worktrees counts as the same place. */
function coverage(list: readonly Change[], entries: readonly LedgerEntry[], repo: string): SignedFile[] {
  const gather = (kind: 'files' | 'command_files'): Map<string, FileEdit[]> => {
    const by = new Map<string, FileEdit[]>()
    for (const { unmapped: u } of entries) for (const e of u.context?.[kind] ?? []) by.set(e.path, [...(by.get(e.path) ?? []), e])
    return by
  }
  const [edits, commands] = [gather('files'), gather('command_files')]
  const known = list.map((c) => {
    const path = pathMac(repo, c.path)
    return { ...c, edits: edits.get(path) ?? [], commands: commands.get(path) ?? [] }
  })
  const macs = blobs([...new Set(known.filter((c) => c.edits.length + c.commands.length && limit(c.modes, 'partly') === 'partly').flatMap((c) => [c.old, c.new]).filter((id) => !nowhere(id)))])
  return known.map((c) => {
    const [before, after] = [c.old, c.new].map((id) => (nowhere(id) ? ABSENT : macs.get(id)))
    const found = limit(c.modes, before === undefined || after === undefined ? (c.edits.length ? 'partly' : 'unknown') : coverageOf(c.edits, before, after, c.commands))
    return { path: c.path, old: c.old, new: c.new, ...(found === 'command' ? { coverage: 'unknown' as const, command: true as const } : { coverage: found }) }
  })
}

const labelOf = (f: SignedFile): Coverage => (f.command ? 'command' : f.coverage)
/** The label of each file that really changed. One the signer left out, or signed with other content, is unknown. */
function labels(list: readonly Change[], signed: readonly SignedFile[]): { path: string; coverage: Coverage }[] {
  const by = new Map(signed.map((f) => [f.path, f]))
  return list.map((c) => {
    const f = by.get(c.path)
    return { path: c.path, coverage: f && f.old === c.old && f.new === c.new ? limit(c.modes, labelOf(f)) : 'unknown' }
  })
}
const SHOWN = 200
function report(files: readonly { path: string; coverage: Coverage }[]): string {
  const n = (c: Coverage): number => files.filter((f) => f.coverage === c).length
  const open = files.filter((f) => f.coverage !== 'covered')
  const NAMES = { covered: '', command: 'during a command', partly: 'partly covered', unknown: 'unknown' }
  const row = (f: (typeof files)[number]): string => `  ${NAMES[f.coverage].padEnd(n('command') ? 16 : 14)}  ${oneLine(f.path).replaceAll('##[', '## [')}\n`
  return [
    `Files changed: ${files.length}. Covered by recorded agent edits: ${n('covered')}. Changed during a recorded command: ${n('command')}. Partly covered: ${n('partly')}. Unknown: ${n('unknown')}.\n`,
    ...open.slice(0, SHOWN).map(row),
    ...(open.length > SHOWN ? [`  and ${open.length - SHOWN} more\n`] : []),
    ...(n('command') ? ['"During a command": the file changed while a command that AirLock had checked was running. Usually the command did it, but AirLock cannot be sure.\n'] : []),
    ...(n('partly') + n('unknown') ? ['Partly covered and unknown can be a person\'s own edits, or an agent that AirLock did not see. AirLock cannot tell which.\n'] : []),
  ].join('')
}

/** Calls in this repository, and those that do not say where they were made. */
const here = (entries: readonly LedgerEntry[], since: number, project: string): LedgerEntry[] =>
  entries.filter(({ time, unmapped: u }) => time >= since && (u.context?.project === undefined || u.context.project === project))

function summarize(entries: readonly LedgerEntry[]): Pick<Summary, (typeof COUNTS)[number] | 'apps' | 'policies'> {
  const n = { checked: 0, refused: 0, needs_approval: 0, unchecked: 0, refusal_ignored: 0 }
  const apps = new Set<string>()
  const policies = new Set<string>()
  for (const { unmapped: u } of entries) {
    const app = /^cli-(?:gate|observe)@([a-z0-9-]+):/.exec(u.receipt.scenario_id)?.[1]
    if (app) apps.add(app)
    if (u.receipt.action === 'airlock.receipt.missing') n.unchecked++
    else if (u.receipt.action === 'airlock.refusal.ignored') n.refusal_ignored++
    // Its call was counted already.
    else if (u.receipt.action === LATE_EDIT) continue
    else {
      const { status } = u.receipt.decision
      n.checked++
      if (status === 'DENY') n.refused++
      if (status === 'CHALLENGE_REQUIRED') n.needs_approval++
      const policy = u.context?.policy_sha256
      if (policy) policies.add(policy)
      else if (status === 'ALLOW') policies.add('unknown')
    }
  }
  return { ...n, apps: [...apps].sort(), policies: [...policies].sort() }
}

function parseSummary(text: string): Summary {
  const s = JSON.parse(text) as Summary
  const strings = (v: unknown, each: RegExp): boolean => Array.isArray(v) && v.every((x) => typeof x === 'string' && each.test(x))
  const ok =
    s?.v === 1 &&
    s.type === NAMESPACE &&
    typeof s.commit === 'string' &&
    [s.since, s.until].every((t) => typeof t === 'string' && Number.isFinite(Date.parse(t))) &&
    COUNTS.every((k) => Number.isSafeInteger(s[k]) && s[k] >= 0) &&
    strings(s.apps, /^[a-z0-9-]{1,64}$/) &&
    strings(s.policies, /^([0-9a-f]{64}|unknown)$/) &&
    Number.isSafeInteger(s.ledger?.count) &&
    HEX.test(s.ledger.head) &&
    (s.files === undefined || (Array.isArray(s.files) && s.files.every((f) => typeof f?.path === 'string' && [f.old, f.new].every((id) => /^[0-9a-f]{40,64}$/.test(id)) && ['covered', 'partly', 'unknown'].includes(f.coverage) && (f.command === undefined || (f.command === true && f.coverage === 'unknown')))))
  if (!ok) throw new Error('the summary is malformed')
  return s
}

/** The same summary for other tools. The statement names the commit itself, and each label has its own name here. */
function toPredicate(s: Summary): object {
  const { commit: _commit, type: _type, files, ...rest } = s
  return { ...rest, files: files?.map((f) => ({ path: f.path, old: f.old, new: f.new, coverage: labelOf(f) })) }
}
function fromPredicate(commit: string, predicate: unknown): Summary {
  const p = (predicate ?? {}) as { files?: unknown }
  const files = Array.isArray(p.files) ? p.files.map((f: { coverage?: unknown } | null) => (f?.coverage === 'command' ? { ...f, coverage: 'unknown', command: true } : { ...f, command: undefined })) : p.files
  return parseSummary(JSON.stringify({ ...p, files, commit, type: NAMESPACE }))
}

function inTemp<T>(work: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), 'airlock-commit-'))
  try {
    return work(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function sign(text: string, given: string | undefined): string {
  let key = given
  if (key === undefined) {
    if (run('git', ['config', '--get', 'gpg.format']).out.trim() === 'ssh') key = run('git', ['config', '--type=path', '--get', 'user.signingkey']).out.trim()
    if (!key) throw new GateError('usage', 'name your SSH key with --key <file>, or set up SSH signing in Git (gpg.format ssh and user.signingkey)')
  }
  return sshSign(text, key, NAMESPACE)
}

/** Signs with an SSH key: a file, or one in an SSH agent, a security key or a TPM. */
export function sshSign(text: string, chosen: string, namespace: string, timeout?: number): string {
  return inTemp((dir) => {
    let file = chosen
    // Git also allows the public key itself here. The private half is then in the SSH agent.
    if (/^(key::|ssh-)/.test(chosen)) {
      file = join(dir, 'key.pub')
      writeFileSync(file, `${chosen.replace(/^key::/, '')}\n`)
    }
    if (!existsSync(file)) throw new Error(`there is no key file ${oneLine(file)}`)
    // Its messages are shown: it may ask for a passphrase, or for a touch on a hardware key.
    const r = run('ssh-keygen', ['-Y', 'sign', '-f', file, '-n', namespace], text, true, timeout)
    if (!r.ok || !r.out.includes('BEGIN SSH SIGNATURE')) throw new Error('ssh-keygen did not sign')
    return r.out
  })
}

/** The name the signers file gives this key. Throws unless the signature is good and the key is listed. */
function signerOf(text: string, signature: string, signers: string): string {
  return inTemp((dir) => {
    const sig = join(dir, 'sig')
    writeFileSync(sig, signature)
    const who = run('ssh-keygen', ['-Y', 'find-principals', '-s', sig, '-f', signers]).out.split(/\r?\n/)[0]?.trim()
    if (!who) throw new Error('it was not signed with a key from the signers file')
    if (!run('ssh-keygen', ['-Y', 'verify', '-f', signers, '-I', who, '-n', NAMESPACE, '-s', sig], text).ok) throw new Error('the signature does not match')
    return oneLine(who)
  })
}

const short = (commit: string): string => commit.slice(0, 12)
const describe = (s: Summary): string =>
  s.checked + s.unchecked + s.refusal_ignored === 0
    ? 'AirLock recorded no agent activity'
    : `AirLock tool calls checked: ${s.checked} (${s.refused} refused, ${s.needs_approval} sent for approval), from ${s.apps.join(', ') || 'an unnamed agent'}`

function problems(s: Summary): string[] {
  return [
    ...(s.unchecked ? [`tool calls that ran without being checked: ${s.unchecked}`] : []),
    ...(s.refusal_ignored ? [`tool calls that ran although AirLock had refused them: ${s.refusal_ignored}`] : []),
  ]
}

async function signCommit(args: readonly string[]): Promise<number> {
  rejectUnknown(args, ['--base', '--commit', '--key'], ['--in-toto'])
  const base = option(args, '--base')
  const given = option(args, '--key')
  const standard = args.includes('--in-toto')
  if (!base || (standard && !given)) throw new GateError('usage', 'expected: airlock commit sign --base <branch> [--commit <rev>] [--key <file>], or with --in-toto --key <PEM file>')
  const commit = commitOf(option(args, '--commit') ?? 'HEAD')
  const since = windowStart(commitOf(base), commit)
  const repo = repoName(resolve(git('rev-parse', '--git-common-dir')))
  const { count, head } = await seal()
  const entries = here(readLines('airlock-ledger.ndjson').slice(0, count).map((line) => JSON.parse(line) as LedgerEntry), since, projectMac(repo))
  const files = coverage(changes(commitOf(base), commit), entries, repo)
  const summary: Summary = {
    v: 1,
    type: NAMESPACE,
    commit,
    since: new Date(since).toISOString(),
    until: new Date().toISOString(),
    ...summarize(entries),
    ledger: { count, head },
    files,
  }
  const text = canonicalStringify(summary)
  const statement = standard ? signStatement(commit, toPredicate(summary), given!) : undefined
  const note = statement?.text ?? JSON.stringify({ v: 1, summary: text, signature: sign(text, given) })
  const r = run('git', ['notes', `--ref=${noteRef(commit)}`, 'add', '-f', '-F', '-', commit], note)
  if (!r.ok) throw new Error(`git could not save the note: ${r.err}`)
  out(`Signed ${short(commit)}${statement ? ` as an in-toto statement, with key ${short(statement.keyid)}` : ''}. ${describe(summary)}.\n${report(files.map((f) => ({ path: f.path, coverage: labelOf(f) })))}`)
  for (const p of problems(summary)) err(`airlock commit: ${p}. The check in CI will fail.\n`)
  out(`Nothing was sent. To share it, push it together with your branch:\n  git push origin HEAD ${noteRef(commit)}\n`)
  return 0
}

function verifyCommit(args: readonly string[]): number {
  rejectUnknown(args, ['--base', '--commit', '--allowed-signers', '--public-key', '--policy'], ['--require-covered'])
  const [base, signers, keys, policy] = [option(args, '--base'), option(args, '--allowed-signers'), option(args, '--public-key'), option(args, '--policy')]
  if (!base || (signers === undefined) === (keys === undefined) || (policy !== undefined && !HEX.test(policy))) throw new GateError('usage', 'expected: airlock commit verify --base <rev> (--allowed-signers <file> | --public-key <PEM file>) [--commit <rev>] [--policy <sha256>] [--require-covered]')
  if (signers !== undefined && (!existsSync(signers) || readFileSync(signers, 'utf8').trim() === '')) throw new Error('the signers file is missing or empty')
  const commit = commitOf(option(args, '--commit') ?? 'HEAD')
  const r = run('git', ['notes', `--ref=${noteRef(commit)}`, 'show', commit])
  if (!r.ok) throw new Error(`${short(commit)} has no AirLock summary. Run "airlock commit sign", then push ${noteRef(commit)}`)
  let note: { v: unknown; summary: unknown; signature: unknown } | null
  try {
    note = JSON.parse(r.out) as typeof note
  } catch {
    throw new Error('the note is not an AirLock summary')
  }
  // The caller says which kind of key it trusts. A note of the other kind is never accepted in its place.
  if (isBundle(note) !== (keys !== undefined)) throw new Error(keys === undefined ? 'the summary is an in-toto statement. Check it with --public-key <PEM file>' : 'the summary is signed with an SSH key. Check it with --allowed-signers <file>, or sign again with --in-toto')
  // Nothing in the summary is read before its signature holds.
  let who: string, s: Summary
  if (keys !== undefined) {
    const found = readStatement(note, keys)
    who = `key ${short(found.keyid)}`
    s = fromPredicate(found.commit, found.predicate)
  } else {
    if (note?.v !== 1 || typeof note.summary !== 'string' || typeof note.signature !== 'string') throw new Error('the note is not an AirLock summary')
    who = signerOf(note.summary, note.signature, signers!)
    s = parseSummary(note.summary)
  }
  if (s.commit !== commit) throw new Error(`the summary is for another commit, ${oneLine(s.commit).slice(0, 12)}`)
  if (Date.parse(s.since) > windowStart(commitOf(base), commit)) throw new Error('the summary starts too late to cover this work. Sign again with the same --base')
  const wrong = problems(s)
  if (policy) for (const p of s.policies) if (p !== policy) wrong.push(`calls were decided by another policy: ${p}`)
  const files = s.files && labels(changes(commitOf(base), commit), s.files)
  if (args.includes('--require-covered')) {
    const open = files?.filter((f) => f.coverage !== 'covered').length
    if (open === undefined) wrong.push('the summary does not say which files are covered. Sign again with AirLock 0.1.15 or later')
    else if (open) wrong.push(`files whose changes AirLock cannot fully explain: ${open}`)
  }
  if (wrong.length && files) err(report(files))
  if (wrong.length) throw new Error(`${short(commit)}, signed by ${who}: ${wrong.join('; ')}`)
  out(`OK: ${short(commit)}, signed by ${who}. ${describe(s)}. None were recorded as unchecked.\n${files ? report(files) : ''}${s.policies.map((p) => `policy ${p}\n`).join('')}`)
  return 0
}

/** Exit 0: signed, or verified. Exit 1: anything else. */
export async function runCommit(args: readonly string[]): Promise<number> {
  try {
    const [verb, ...rest] = args
    if (verb === 'sign') return await signCommit(rest)
    if (verb === 'verify') return verifyCommit(rest)
    throw new GateError('usage', 'expected: airlock commit <sign|verify>')
  } catch (e) {
    err(`airlock commit: ${(e as Error).message}\n`)
    return 1
  }
}
