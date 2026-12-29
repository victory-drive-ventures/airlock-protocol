// SPDX-License-Identifier: Apache-2.0
// `airlock receipt backup`: after each seal, saves the ledger's fingerprint in a folder the person chose, and first
// checks that the ledger still contains the one saved before. It sends nothing itself. A saved fingerprint is only
// as safe as that folder: one that keeps old versions, or belongs to someone else, is what makes it evidence.
import { randomBytes } from 'node:crypto'
import { appendFileSync, existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { err, GateError, oneLine, option, out, rejectUnknown } from './io'
import { dropBackup, readBackup, readLines, stateDir, writeBackup, type Backup } from './state'

const HEADER = 'saved_at,receipts,fingerprint\n'
const FILE = /^airlock-fingerprints-([0-9a-f]{8})\.csv$/
const fileOf = (b: Pick<Backup, 'folder' | 'id'>): string => join(b.folder, `airlock-fingerprints-${b.id}.csv`)
const isFolder = (path: string): boolean => existsSync(path) && statSync(path).isDirectory()

/** The last saved line; undefined when none was saved yet. */
function lastSaved(file: string): { count: number; head: string; at: string } | undefined {
  const rows = readFileSync(file, 'utf8').split(/\r?\n/).filter((l) => l !== '' && `${l}\n` !== HEADER)
  if (!rows.length) return
  const m = /^([\dT:.Z-]{20,30}),(\d{1,15}),([0-9a-f]{64})$/.exec(rows.at(-1)!)
  if (!m) throw new Error('The file with the saved fingerprints is damaged.')
  return { at: m[1]!, count: Number(m[2]), head: m[3]! }
}

const headAt = (lines: readonly string[], count: number): string | undefined => {
  try {
    return (JSON.parse(lines[count - 1]!) as { unmapped: { entry_hash: string } }).unmapped.entry_hash
  } catch {
    return undefined
  }
}

/** Checks, then saves. Call it only on a ledger that was just verified. Returns the problem, if there is one. */
function save(b: Backup): string | undefined {
  if (!isFolder(b.folder)) return 'The backup folder can\'t be reached, so no fingerprint was saved.'
  const file = fileOf(b)
  if (!existsSync(file)) {
    // Never start again without a word: a missing file can mean that someone removed the evidence.
    if (b.count > 0) return 'The file with the saved fingerprints is gone from the backup folder.'
    writeFileSync(file, HEADER, { flag: 'wx' })
  }
  // In this order: another session may seal and save meanwhile, and the ledger only grows. This runs outside the seal
  // lock on purpose, so a network folder that hangs cannot keep others from sealing.
  const saved = lastSaved(file)
  const lines = readLines('airlock-ledger.ndjson')
  if (saved && headAt(lines, saved.count) !== saved.head) {
    const problem = `Your receipts no longer contain the fingerprint saved on ${saved.at} (receipt ${saved.count}). The record may have been replaced or shortened.`
    writeFileSync(join(b.folder, `AIRLOCK RECEIPTS DO NOT MATCH ${b.id}.txt`), `${new Date().toISOString()}\n${problem}\nNo new fingerprints are saved until someone looks. Keep ${stateDir()} and this folder as they are.\n`)
    return problem
  }
  const head = headAt(lines, lines.length)
  if (head && saved?.head !== head) appendFileSync(file, `${new Date().toISOString()},${lines.length},${head}\n`)
  return undefined
}

/** After a seal. The receipts are sealed already, so nothing here may turn that into a failure. */
export function backupAfterSeal(): void {
  try {
    const b = readBackup()
    if (!b) return
    let problem: string | undefined
    try {
      problem = save(b)
    } catch (e) {
      problem = `The fingerprint could not be saved: ${oneLine((e as Error).message)}`
    }
    writeBackup(problem ? { ...b, problem } : { folder: b.folder, id: b.id, count: readLines('airlock-ledger.ndjson').length, at: new Date().toISOString() })
    if (problem) err(`airlock backup: ${problem}\n`)
  } catch (e) {
    err(`airlock backup: ${oneLine((e as Error).message)}\n`)
  }
}

/** `--folder <path>` turns it on, `--off` turns it off and keeps what was saved. The caller has verified the ledger. */
export function setUpBackup(args: readonly string[]): number {
  rejectUnknown(args, ['--folder'], ['--off'])
  const given = option(args, '--folder')
  if ((given !== undefined) === args.includes('--off')) throw new GateError('usage', 'expected: npx @victorydriveventures/airlock-mcp receipt backup (--folder <path> | --off)')
  if (given === undefined) {
    dropBackup()
    out('Fingerprint backup is off. Fingerprints already saved were kept.\n')
    return 0
  }
  const folder = resolve(given)
  if (!isFolder(folder)) throw new Error(`there is no folder ${folder}`)
  const inside = relative(resolve(stateDir()), folder)
  if (!inside.startsWith('..') && !isAbsolute(inside)) throw new Error('choose a folder outside AirLock\'s own: whoever replaces the receipts would replace the backup too')
  // A file that already matches this record is continued, so the history survives setting it up again.
  const lines = readLines('airlock-ledger.ndjson')
  const others = readdirSync(folder).flatMap((f) => FILE.exec(f)?.[1] ?? [])
  const mine = others.find((id) => {
    try {
      const saved = lastSaved(fileOf({ folder, id }))
      return saved !== undefined && headAt(lines, saved.count) === saved.head
    } catch {
      return false
    }
  })
  const b: Backup = { folder, id: mine ?? randomBytes(4).toString('hex'), count: 0 }
  const problem = save(b)
  if (problem) throw new Error(problem)
  writeBackup({ ...b, count: lines.length, at: new Date().toISOString() })
  out(`Fingerprint backup is on: ${fileOf(b)}\nEach time receipts are sealed, AirLock checks the last saved fingerprint and adds the new one.\nThis only helps if the folder keeps old versions, or if someone else controls it. AirLock can't check that.\n`)
  if (others.length > (mine ? 1 : 0)) out('This folder also has fingerprints that don\'t match these receipts. They may be from another computer, or from receipts that were replaced.\n')
  return 0
}
