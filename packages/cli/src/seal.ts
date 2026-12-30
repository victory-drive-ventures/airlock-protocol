// SPDX-License-Identifier: Apache-2.0
// `airlock receipt seal`, `airlock receipt verify`, and what `backup` and `anchor` check first.
import { canonicalStringify, createSigningIdentity, jwkThumbprint, openAppendLog, sha256Hex, signText, verifyText } from '@airlock/tarmac'
import { createHash } from 'node:crypto'
import type { HorizonTextSignature } from '@airlock/tarmac/internal/cove'
import type { ContestabilityReceipt } from '../../../src/lib/airlock'
import { appendToLedger, type LedgerEntry, type ReceiptContext } from '../../../src/lib/ledger'
import { ASK_MINUTES } from './approve'
import { runAnchor } from './anchor'
import { auditAfterSeal } from './audit'
import { backupAfterSeal, setUpBackup } from './backup'
import { parseContext } from './context'
import { savedEdits } from './coverage'
import { err, GateError, option, out, readStdin, rejectUnknown } from './io'
import { checkSeal, signSeal, strongPq } from './pq'
import { dropOldLive, noteTurn, recording } from './live'
import { runReplay } from './replay'
import { sessionKey } from './gate'
import { callOutcome, rootOf, dropOldCalls, dropOldAsks, dropOldLeases, dropPending, installOpfs, markCall, publishKey, readKey, readLines, readPending, withLock } from './state'

export const LEDGER = 'airlock-ledger.ndjson'
export const SEALS = 'airlock-seals.ndjson'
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
  /** With ML-DSA-87: SHA-384 of the exact ledger lines this seal covers, so that signature does not rest on SHA-256. */
  sha384?: string
  /** ML-DSA over the fields above. The ES256 signature covers it too, so AirLock versions that do not know it still verify the seal. */
  pq?: HorizonTextSignature
}

export interface LedgerState {
  readonly count: number
  readonly head: string
  readonly log: string
  readonly sealed: number
  readonly lastSeal: string
  readonly rids: ReadonlySet<string>
  /** The newest seal covers every receipt before it, so its post-quantum signature covers the whole ledger. */
  readonly pq: { readonly seals: number; readonly signed: number; readonly unchecked: number; readonly newest: 'ok' | 'unsupported' | 'none'; readonly alg: string | undefined }
}

/** SHA-384 of each count of ledger lines that a seal names. One pass, however many seals there are. */
function sha384At(lines: readonly string[]): (count: number) => string {
  const hash = createHash('sha384')
  let done = 0
  return (count) => {
    for (; done < count; done++) hash.update(lines[done] + '\n')
    return hash.copy().digest('hex')
  }
}

/** Recomputes the whole chain and checks every seal signature. Throws on the first problem. */
export async function verifyLedger(): Promise<LedgerState> {
  const heads: string[] = [GENESIS]
  const logs: string[] = [GENESIS]
  const rids = new Set<string>()
  const ledger = readLines(LEDGER)
  for (const [i, line] of ledger.entries()) {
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
  const pq = { seals: 0, signed: 0, unchecked: 0, newest: 'none' as LedgerState['pq']['newest'], alg: undefined as string | undefined }
  const sha384 = sha384At(ledger)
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
    const { pq: second, ...first } = body
    // ML-DSA-87 always comes with the SHA-384 of the ledger; without it the strong signature would rest on SHA-256.
    if ('sha384' in body || second?.alg === 'ML-DSA-87') {
      if (body.sha384 !== sha384(body.count)) throw new Error(`${at} does not match the ledger (SHA-384)`)
    }
    const checked = 'pq' in body ? await checkSeal(second, canonicalStringify(first)) : 'none'
    if (checked === 'bad') throw new Error(`${at} has a bad post-quantum signature`)
    pq.seals++
    if (checked !== 'none') pq.signed++
    if (checked === 'unsupported') pq.unchecked++
    pq.newest = checked
    pq.alg = second?.alg
    sealed = body.count
    lastSeal = await sha256Hex(canonicalStringify({ ...body, sig }))
  }
  return { count: heads.length - 1, head: heads.at(-1)!, log: logs.at(-1)!, sealed, lastSeal, rids, pq }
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

const withEdits = (key: string): Pick<ReceiptContext, 'files' | 'command_files'> => {
  const [files, command_files] = [savedEdits(key, 'edits'), savedEdits(key, 'changes')]
  return { ...(files && { files }), ...(command_files && { command_files }) }
}

export function seal(): Promise<LedgerState> {
  return withLock(async () => {
    const strong = strongPq()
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
      // Marked before the edits are read, and `airlock observe` looks for the mark after it saved them: one of the two always sees the other.
      if (context?.call) markCall(context.call, 'sealed')
      ;({ seq: count, head } = await appendToLedger(receipt, 'airlock-mcp', /^cli-(?:gate|observe)@([a-z0-9-]+):/.exec(receipt.scenario_id)?.[1], context?.call ? { ...context, outcome: callOutcome(context.call), ...withEdits(context.call) } : context))
    }
    if (count > before.sealed) {
      let { log: digest } = before
      for (const line of readLines(LEDGER).slice(before.count)) digest = await sha256Hex(digest + line)
      const signer = await createSigningIdentity() // extractable: false; the private key ends with this process
      publishKey(signer)
      const first: SealBody = { v: 1, count, head, log: digest, prev: before.lastSeal, issued_at: new Date().toISOString(), kid: signer.kid, ...(strong && { sha384: sha384At(readLines(LEDGER))(count) }) }
      const pq = await signSeal(canonicalStringify(first), strong)
      const body: SealBody = pq ? { ...first, pq } : first
      const log = await openAppendLog(SEALS)
      await log.append(JSON.stringify({ ...body, sig: await signText(signer, canonicalStringify(body)) }))
      await log.close()
    }
    for (const p of pending) dropPending(p.file)
    dropOldCalls()
    dropOldLeases()
    dropOldLive()
    dropOldAsks(ASK_MINUTES)
    return { ...before, count, head, sealed: count }
  })
}

/** On stderr, because scripts read the hash from stdout. */
function reportPq({ seals, signed, unchecked, newest, alg }: LedgerState['pq'], required: boolean): void {
  const missing = newest === 'none' ? 'the newest seal has no post-quantum signature; seal with Node 24 or later' : 'this Node version cannot check post-quantum signatures; use Node 24 or later'
  if (required && newest !== 'ok') throw new Error(missing)
  const weak = strongPq() && newest === 'ok' && alg !== 'ML-DSA-87'
  if (weak && required) throw new Error(`the newest seal has ${alg}, and AIRLOCK_PQ asks for ML-DSA-87`)
  if (signed === 0) err('airlock: no seal has a post-quantum signature; the ES256 signatures were checked\n')
  else if (newest === 'none') err(`airlock: warning: ${missing}. An older AirLock or Node may have made it\n`)
  else if (weak) err(`airlock: warning: the newest seal has ${alg}, and AIRLOCK_PQ asks for ML-DSA-87\n`)
  else if (unchecked) err(`airlock: ${missing}. The ES256 signatures were checked\n`)
  else err(`airlock: the newest seal's post-quantum signature (${alg}) covers every receipt; ${signed} of ${seals} seals have one\n`)
}

/** The hook at the end of a turn says which session it was. Only the phone's page wants to know, so nobody waits for it otherwise. */
async function turnEnded(): Promise<void> {
  if (!recording() || process.stdin.isTTY) return
  const { stdin } = process
  let timer: NodeJS.Timeout | undefined
  try {
    const text = await Promise.race([readStdin(), new Promise<string>((ok) => (timer = setTimeout(() => ok(''), 1000)))])
    if (!text.trim()) return
    const v = JSON.parse(text) as Record<string, unknown> | null
    const id = v?.session_id ?? v?.rootConversationId ?? v?.conversationId
    if (typeof id === 'string' && id) noteTurn(rootOf(await sessionKey(id)), true)
  } catch {
    /* The page shows the session as quiet instead. */
  } finally {
    clearTimeout(timer)
    // A caller that never closes its end must not keep this open.
    stdin.destroy()
  }
}

/** Exit 1, not 2, on failure: a Stop hook that exits 2 tells several clients to keep the agent running. */
export async function runReceipt(args: readonly string[]): Promise<number> {
  try {
    const [verb, ...rest] = args
    if (verb === 'replay') return await runReplay(rest)
    if (verb === 'anchor' || (verb === 'backup' && !rest.includes('--off'))) {
      const s = await verifyLedger()
      if (s.sealed !== s.count) throw new Error('some receipts are not sealed yet; run "npx @victorydriveventures/airlock-mcp receipt seal --ledger opfs" first')
      if (verb === 'anchor') return await runAnchor(rest, s.count)
    }
    if (verb === 'backup') return setUpBackup(rest)
    rejectUnknown(rest, ['--ledger', '--output'], ['--require-pq'])
    if ((verb !== 'seal' && verb !== 'verify') || option(rest, '--ledger') !== 'opfs') throw new GateError('usage', 'expected: npx @victorydriveventures/airlock-mcp receipt <seal|verify> --ledger opfs')
    const requirePq = rest.includes('--require-pq')
    if (requirePq && verb !== 'verify') throw new GateError('usage', '--require-pq belongs to airlock receipt verify')
    const output = option(rest, '--output')
    if (output !== undefined && output !== 'agent-plugins' && output !== 'exit-code') throw new GateError('usage', '--output must be exit-code or agent-plugins')
    if (verb === 'seal') await turnEnded()
    const s = verb === 'seal' ? await seal() : await verifyLedger()
    if (verb === 'seal') {
      backupAfterSeal()
      await auditAfterSeal(s.sealed)
    }
    if (s.count === 0) {
      err('airlock: no receipts yet\n')
      return 0
    }
    if (s.sealed !== s.count) throw new Error(`${s.count - s.sealed} ledger entries are not covered by a seal`)
    if (verb === 'verify') reportPq(s.pq, requirePq)
    // Agent Plugins 1.1 allows only JSON or nothing on a Stop hook's stdout.
    if (output === 'agent-plugins') err(`airlock: sealed ${s.count} receipts, hash ${s.head}\n`)
    else out(s.head + '\n')
    return 0
  } catch (e) {
    err(`airlock receipt: ${(e as Error).message}\n`)
    return 1
  }
}
