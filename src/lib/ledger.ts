// SPDX-License-Identifier: Apache-2.0
import { opfsAvailable, openAppendLog, type AppendLog } from '@airlock/tarmac'
import type { BlastRadius, ContestabilityReceipt, DecisionStatus } from './airlock'
import { canonicalStringify, sha256Hex } from './crypto'

const LEDGER_FILENAME = 'airlock-ledger.ndjson'
const GENESIS_HASH = '0'.repeat(64)

/**
 * OCSF-aligned envelope (field names + base-event enums per the OCSF 1.6.0
 * dictionary). class_uid 3003 is "Authorize Session" (category 3, Identity &
 * Access Management) -- the closest predefined OCSF class to a capability
 * authorization decision; this is an alignment, not a certified OCSF
 * integration. Everything the schema has no attribute for lives in
 * `unmapped`, which is OCSF's own documented escape hatch.
 */
export interface LedgerEntry {
  time: number
  class_uid: 3003
  class_name: 'Authorize Session'
  category_uid: 3
  category_name: 'Identity & Access Management'
  activity_id: 99
  activity_name: 'Capability Decision'
  type_uid: 300399
  severity_id: number
  severity: BlastRadius
  status_id: number
  status: DecisionStatus
  metadata: {
    version: '1.6.0'
    product: { name: 'Airlock Protocol'; vendor_name: string }
  }
  /** `app_name`: the agent that asked, when its hook names itself. */
  actor: { user: { name: string }; app_name?: string }
  /** Required by class 3003, with exactly one of `privileges` or `group`. */
  user: { name: string }
  /** The capability that was asked for, whatever the decision; `status` says if it was granted. */
  privileges: [string]
  unmapped: {
    seq: number
    prev_hash: string
    entry_hash: string
    receipt: ContestabilityReceipt
  }
}

const SEVERITY_ID: Record<BlastRadius, number> = {
  NONE: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  CRITICAL: 5,
}

const STATUS_ID: Record<DecisionStatus, number> = {
  ALLOW: 1,
  DENY: 2,
  CHALLENGE_REQUIRED: 99,
}

export function isOpfsSupported(): boolean {
  return opfsAvailable()
}

// Persistence is the @airlock/tarmac append-only log: each entry is written
// once at the end of the file (never a whole-file rewrite), appends are
// serialized, and a torn final line from a crash is truncated on open. The
// record format below -- the OCSF envelope and the entry_hash formula -- is
// Airlock's, and is unchanged.
let logPromise: Promise<AppendLog> | null = null

function ledgerLog(): Promise<AppendLog> {
  logPromise ??= openAppendLog(LEDGER_FILENAME)
  return logPromise
}

/** Test hook: forget the opened log so the next call reopens the file. */
export function resetLedgerForTests(): void {
  logPromise = null
}

async function readLedgerLines(): Promise<string[]> {
  return [...(await (await ledgerLog()).lines())].filter((line) => line.trim().length > 0)
}

function lastEntryHash(lines: string[]): string {
  if (lines.length === 0) return GENESIS_HASH
  try {
    const last = JSON.parse(lines[lines.length - 1]) as LedgerEntry
    return last.unmapped.entry_hash
  } catch {
    return GENESIS_HASH
  }
}

export async function getLedgerHead(): Promise<{ head: string; seq: number }> {
  const lines = await readLedgerLines()
  return { head: lastEntryHash(lines), seq: lines.length }
}

// Computing an entry reads the current head, so the read and the append must
// never interleave with another append: two concurrent appends would both
// chain onto the same head and fork the hash chain. Every append is chained
// onto this queue and runs strictly after the previous one.
let appendQueue: Promise<unknown> = Promise.resolve()

/** Appends one decision receipt to the hash-chained OPFS ledger. Never mutates or removes prior lines -- only ever extends the file. Safe to call concurrently. */
export function appendToLedger(receipt: ContestabilityReceipt, actor = 'airlock-browser-session', app?: string): Promise<{ head: string; seq: number }> {
  const next = appendQueue.then(() => appendNow(receipt, actor, app))
  // Keep the queue alive past a failed append; the caller still sees the rejection.
  appendQueue = next.catch(() => undefined)
  return next
}

async function appendNow(receipt: ContestabilityReceipt, actor: string, app?: string): Promise<{ head: string; seq: number }> {
  const lines = await readLedgerLines()
  const prevHash = lastEntryHash(lines)
  const seq = lines.length + 1

  const canonicalReceipt = canonicalStringify(receipt)
  const entryHash = await sha256Hex(prevHash + canonicalReceipt)

  const entry: LedgerEntry = {
    time: Date.now(),
    class_uid: 3003,
    class_name: 'Authorize Session',
    category_uid: 3,
    category_name: 'Identity & Access Management',
    activity_id: 99,
    activity_name: 'Capability Decision',
    type_uid: 300399,
    severity_id: SEVERITY_ID[receipt.decision.blast_radius],
    severity: receipt.decision.blast_radius,
    status_id: STATUS_ID[receipt.decision.status],
    status: receipt.decision.status,
    metadata: {
      version: '1.6.0',
      product: { name: 'Airlock Protocol', vendor_name: 'Victory Drive Ventures LLC' },
    },
    actor: { user: { name: actor }, ...(app && { app_name: app }) },
    user: { name: actor },
    privileges: [receipt.action],
    unmapped: { seq, prev_hash: prevHash, entry_hash: entryHash, receipt },
  }

  await (await ledgerLog()).append(JSON.stringify(entry))

  return { head: entryHash, seq }
}

export async function exportLedgerNdjson(): Promise<void> {
  const lines = await readLedgerLines()
  const blob = new Blob([lines.join('\n') + (lines.length > 0 ? '\n' : '')], {
    type: 'application/x-ndjson',
  })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `airlock-audit-ledger-${Date.now()}.ndjson`
  a.click()
  URL.revokeObjectURL(url)
}
