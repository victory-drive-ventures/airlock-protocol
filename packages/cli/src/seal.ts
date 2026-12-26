// SPDX-License-Identifier: Apache-2.0
// `airlock receipt seal`, `airlock receipt verify` and `airlock receipt backup`.
import { canonicalStringify, createSigningIdentity, jwkThumbprint, openAppendLog, sha256Hex, signText, verifyText } from '@airlock/tarmac'
import type { ContestabilityReceipt } from '../../../src/lib/airlock'
import { appendToLedger, type LedgerEntry, type ReceiptContext } from '../../../src/lib/ledger'
import { backupAfterSeal, setUpBackup } from './backup'
import { parseContext } from './context'
import { err, GateError, option, out, rejectUnknown } from './io'
import { runReplay } from './replay'
import { callOutcome, dropOldCalls, dropOldLeases, dropPending, installOpfs, publishKey, readKey, readLines, readPending, withLock } from './state'

export const LEDGER = 'airlock-ledger.ndjson'
const SEALS = 'airlock-seals.ndjson'
const GENESIS = '0'.repeat(64)

/** Signs the ledger head. `prev` chains seals, so one cannot be removed from the middle. */
interface SealBody {
  v: 1
  count: number
  head: string
  /** Running hash of the raw ledger lines: entry_hash covers only the receipt, not the OCSF fields around it. */
  log: string
  prev: string
  issued_at: string
  kid: string
}

export interface LedgerState {
  readonly count: number
  readonly head: string
  readonly log: string
  readonly sealed: number
  readonly lastSeal: string
  readonly rids: ReadonlySet<string>
}

/** Recomputes the whole chain and checks every seal signature. Throws on the first problem. */
export async function verifyLedger(): Promise<LedgerState> {
  const heads: string[] = [GENESIS]
  const logs: string[] = [GENESIS]
  const rids = new Set<string>()
  for (const [i, line] of readLines(LEDGER).entries()) {
    const at = `ledger entry ${i + 1}`
    let u: LedgerEntry['unmapped']
    try {
      u = (JSON.parse(line) as LedgerEntry).unmapped
    } catch {
      throw new Error(`${at} is not JSON`)
    }
    const canonical = canonicalStringify(u?.receipt)
    if (!u || u.seq !== i + 1 || u.prev_hash !== heads[i] || u.entry_hash !== (await sha256Hex(heads[i] + canonical))) throw new Error(`${at} breaks the hash chain`)
    heads.push(u.entry_hash)
    logs.push(await sha256Hex(logs[i] + line))
    const rid = await sha256Hex(canonical)
    if (u.context !== undefined && u.context?.receipt_sha256 !== rid) throw new Error(`${at} has the context of another receipt`)
    rids.add(rid)
  }
  let lastSeal = GENESIS
  let sealed = 0
  for (const [i, line] of readLines(SEALS).entries()) {
    const at = `seal ${i + 1}`
    let body: SealBody
    let sig: string
    try {
      ;({ sig, ...body } = JSON.parse(line) as SealBody & { sig: string })
    } catch {
      throw new Error(`${at} is not JSON`)
    }
    if (body.prev !== lastSeal || !Number.isInteger(body.count) || body.count <= sealed) throw new Error(`${at} is out of order`)
    if (heads[body.count] !== body.head || logs[body.count] !== body.log) throw new Error(`${at} does not match the ledger (entries were changed or removed)`)
    if (!/^[\w-]{43}$/.test(body.kid)) throw new Error(`${at} has a malformed key id`)
    const jwk = readKey(body.kid)
    if ((await jwkThumbprint(jwk)) !== body.kid || !(await verifyText(jwk, canonicalStringify(body), sig))) throw new Error(`${at} has a bad signature`)
    sealed = body.count
    lastSeal = await sha256Hex(canonicalStringify({ ...body, sig }))
  }
  return { count: heads.length - 1, head: heads.at(-1)!, log: logs.at(-1)!, sealed, lastSeal, rids }
}

function parseReceipt(file: string, text: string): ContestabilityReceipt {
  try {
    const r = JSON.parse(text) as ContestabilityReceipt
    if (r.version === 1 && typeof r.action === 'string' && typeof r.scenario_id === 'string' && Array.isArray(r.taint_lineage) && ['ALLOW', 'DENY', 'CHALLENGE_REQUIRED'].includes(r.decision.status) && typeof r.decision.blast_radius === 'string') return r
  } catch {
    /* reported below */
  }
  throw new Error(`pending receipt ${file} is damaged`)
}

function readContext(file: string, text: string): ReceiptContext {
  const context = parseContext(text)
  if (!context) throw new Error(`the context of pending receipt ${file} is damaged`)
  return context
}

export function seal(): Promise<LedgerState> {
  return withLock(async () => {
    const before = await verifyLedger()
    installOpfs()
    let { count, head } = before
    const pending = readPending()
    const parsed = pending.map((p) => ({ receipt: parseReceipt(p.file, p.text), context: p.context === undefined ? undefined : readContext(p.file, p.context) }))
    for (const { receipt, context } of parsed) {
      const rid = await sha256Hex(canonicalStringify(receipt))
      if (context && context.receipt_sha256 !== rid) throw new Error('a pending receipt has the context of another receipt')
      // Already appended by a run that stopped before it could clear the pending file.
      if (before.rids.has(rid)) continue
      ;({ seq: count, head } = await appendToLedger(receipt, 'airlock-mcp', /^cli-(?:gate|observe)@([a-z0-9-]+):/.exec(receipt.scenario_id)?.[1], context?.call ? { ...context, outcome: callOutcome(context.call) } : context))
    }
    if (count > before.sealed) {
      let { log: digest } = before
      for (const line of readLines(LEDGER).slice(before.count)) digest = await sha256Hex(digest + line)
      const signer = await createSigningIdentity() // extractable: false; the private key ends with this process
      publishKey(signer)
      const body: SealBody = { v: 1, count, head, log: digest, prev: before.lastSeal, issued_at: new Date().toISOString(), kid: signer.kid }
      const log = await openAppendLog(SEALS)
      await log.append(JSON.stringify({ ...body, sig: await signText(signer, canonicalStringify(body)) }))
      await log.close()
    }
    for (const p of pending) dropPending(p.file)
    dropOldCalls()
    dropOldLeases()
    return { ...before, count, head, sealed: count }
  })
}

/** Exit 1, not 2, on failure: a Stop hook that exits 2 tells several clients to keep the agent running. */
export async function runReceipt(args: readonly string[]): Promise<number> {
  try {
    const [verb, ...rest] = args
    if (verb === 'replay') return await runReplay(rest)
    if (verb === 'backup') {
      if (!rest.includes('--off')) {
        const s = await verifyLedger()
        if (s.sealed !== s.count) throw new Error('some receipts are not sealed yet; run "airlock receipt seal --ledger opfs" first')
      }
      return setUpBackup(rest)
    }
    rejectUnknown(rest, ['--ledger', '--output'], [])
    if ((verb !== 'seal' && verb !== 'verify') || option(rest, '--ledger') !== 'opfs') throw new GateError('usage', 'expected: airlock receipt <seal|verify> --ledger opfs')
    const output = option(rest, '--output')
    if (output !== undefined && output !== 'agent-plugins' && output !== 'exit-code') throw new GateError('usage', '--output must be exit-code or agent-plugins')
    const s = verb === 'seal' ? await seal() : await verifyLedger()
    if (verb === 'seal') backupAfterSeal()
    if (s.count === 0) {
      err('airlock: no receipts yet\n')
      return 0
    }
    if (s.sealed !== s.count) throw new Error(`${s.count - s.sealed} ledger entries are not covered by a seal`)
    // Agent Plugins 1.1 allows only JSON or nothing on a Stop hook's stdout.
    if (output === 'agent-plugins') err(`airlock: sealed ${s.count} receipts, hash ${s.head}\n`)
    else out(s.head + '\n')
    return 0
  } catch (e) {
    err(`airlock receipt: ${(e as Error).message}\n`)
    return 1
  }
}
