// SPDX-License-Identifier: Apache-2.0
// `airlock commit sign` and `airlock commit verify`: a signed summary of AirLock's record, tied to one Git commit.
// The signature is made by ssh-keygen with the person's own SSH key: AirLock holds no long-lived key, and a CI job can
// trust a list of public keys that reviewers control. It is the signer's statement. It does not prove that every line
// came from an agent AirLock saw, or that the signer's computer was honest.
import { spawnSync } from 'node:child_process'
import { accessSync, constants, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, isAbsolute, join } from 'node:path'
import { canonicalStringify } from '@airlock/tarmac'
import type { LedgerEntry } from '../../../src/lib/ledger'
import { err, GateError, oneLine, option, out, rejectUnknown } from './io'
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
  /** Everything AirLock recorded on the signer's computer from `since` to `until`, in every project. */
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
}
const COUNTS = ['checked', 'refused', 'needs_approval', 'unchecked', 'refusal_ignored'] as const

/** An absolute path from PATH only: Windows would otherwise look in the repository first, where anyone can put a git.exe. */
function program(name: string): string {
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    if (!isAbsolute(dir)) continue
    const file = join(dir, process.platform === 'win32' ? `${name}.exe` : name)
    try {
      accessSync(file, constants.X_OK)
      if (statSync(file).isFile()) return file
    } catch {
      /* not here */
    }
  }
  throw new Error(`"${name}" was not found`)
}

function run(name: string, args: readonly string[], input = '', showErrors = false): { ok: boolean; out: string; err: string } {
  const r = spawnSync(program(name), args, { input, encoding: 'utf8', windowsHide: true, maxBuffer: 64 * 1024 * 1024, stdio: ['pipe', 'pipe', showErrors ? 'inherit' : 'pipe'] })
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

function summarize(lines: readonly string[], since: number): Pick<Summary, (typeof COUNTS)[number] | 'apps' | 'policies'> {
  const n = { checked: 0, refused: 0, needs_approval: 0, unchecked: 0, refusal_ignored: 0 }
  const apps = new Set<string>()
  const policies = new Set<string>()
  for (const line of lines) {
    const { time, unmapped: u } = JSON.parse(line) as LedgerEntry
    if (time < since) continue
    const app = /^cli-(?:gate|observe)@([a-z0-9-]+):/.exec(u.receipt.scenario_id)?.[1]
    if (app) apps.add(app)
    if (u.receipt.action === 'airlock.receipt.missing') n.unchecked++
    else if (u.receipt.action === 'airlock.refusal.ignored') n.refusal_ignored++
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
    HEX.test(s.ledger.head)
  if (!ok) throw new Error('the summary is malformed')
  return s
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
  const chosen = key
  return inTemp((dir) => {
    let file = chosen
    // Git also allows the public key itself here. The private half is then in the SSH agent.
    if (/^(key::|ssh-)/.test(chosen)) {
      file = join(dir, 'key.pub')
      writeFileSync(file, `${chosen.replace(/^key::/, '')}\n`)
    }
    if (!existsSync(file)) throw new Error(`there is no key file ${oneLine(file)}`)
    // Its messages are shown: it may ask for a passphrase, or for a touch on a hardware key.
    const r = run('ssh-keygen', ['-Y', 'sign', '-f', file, '-n', NAMESPACE], text, true)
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
  rejectUnknown(args, ['--base', '--commit', '--key'], [])
  const base = option(args, '--base')
  if (!base) throw new GateError('usage', 'expected: airlock commit sign --base <branch> [--commit <rev>] [--key <file>]')
  const commit = commitOf(option(args, '--commit') ?? 'HEAD')
  const since = windowStart(commitOf(base), commit)
  const { count, head } = await seal()
  const summary: Summary = {
    v: 1,
    type: NAMESPACE,
    commit,
    since: new Date(since).toISOString(),
    until: new Date().toISOString(),
    ...summarize(readLines('airlock-ledger.ndjson').slice(0, count), since),
    ledger: { count, head },
  }
  const text = canonicalStringify(summary)
  const note = JSON.stringify({ v: 1, summary: text, signature: sign(text, option(args, '--key')) })
  const r = run('git', ['notes', `--ref=${noteRef(commit)}`, 'add', '-f', '-F', '-', commit], note)
  if (!r.ok) throw new Error(`git could not save the note: ${r.err}`)
  out(`Signed ${short(commit)}. ${describe(summary)}.\n`)
  for (const p of problems(summary)) err(`airlock commit: ${p}. The check in CI will fail.\n`)
  out(`Nothing was sent. To share it, push it together with your branch:\n  git push origin HEAD ${noteRef(commit)}\n`)
  return 0
}

function verifyCommit(args: readonly string[]): number {
  rejectUnknown(args, ['--base', '--commit', '--allowed-signers', '--policy'], [])
  const [base, signers, policy] = [option(args, '--base'), option(args, '--allowed-signers'), option(args, '--policy')]
  if (!base || !signers || (policy !== undefined && !HEX.test(policy))) throw new GateError('usage', 'expected: airlock commit verify --base <rev> --allowed-signers <file> [--commit <rev>] [--policy <sha256>]')
  if (!existsSync(signers) || readFileSync(signers, 'utf8').trim() === '') throw new Error('the signers file is missing or empty')
  const commit = commitOf(option(args, '--commit') ?? 'HEAD')
  const r = run('git', ['notes', `--ref=${noteRef(commit)}`, 'show', commit])
  if (!r.ok) throw new Error(`${short(commit)} has no AirLock summary. Run "airlock commit sign", then push ${noteRef(commit)}`)
  let note: { v: unknown; summary: unknown; signature: unknown } | null
  try {
    note = JSON.parse(r.out) as typeof note
  } catch {
    throw new Error('the note is not an AirLock summary')
  }
  if (note?.v !== 1 || typeof note.summary !== 'string' || typeof note.signature !== 'string') throw new Error('the note is not an AirLock summary')
  // Nothing in the summary is read before its signature holds.
  const who = signerOf(note.summary, note.signature, signers)
  const s = parseSummary(note.summary)
  if (s.commit !== commit) throw new Error(`the summary is for another commit, ${oneLine(s.commit).slice(0, 12)}`)
  if (Date.parse(s.since) > windowStart(commitOf(base), commit)) throw new Error('the summary starts too late to cover this work. Sign again with the same --base')
  const wrong = problems(s)
  if (policy) for (const p of s.policies) if (p !== policy) wrong.push(`calls were decided by another policy: ${p}`)
  if (wrong.length) throw new Error(`${short(commit)}, signed by ${who}: ${wrong.join('; ')}`)
  out(`OK: ${short(commit)}, signed by ${who}. ${describe(s)}. None were recorded as unchecked.\n${s.policies.map((p) => `policy ${p}\n`).join('')}`)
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
