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
    /** Written by the local gate. A seal's `log` hash covers it; `entry_hash` covers only the receipt. */
    context?: ReceiptContext
  }
}

/** One file an agent's editing tool changed: keyed hashes of its path and of its content before and after, or `absent`. */
export interface FileEdit {
  path: string
  before: string
  after: string
}

/** What a v1 receipt has no field for. See packages/cli/README.md, "The context record". */
export interface ReceiptContext {
  v: 1
  /** SHA-256 of the canonical receipt this record belongs to. */
  receipt_sha256: string
  /** SHA-256 of the compiled policy file that decided, or null for what `airlock observe` found: no policy decided that. */
  policy_sha256: string | null
  /** Hash of the `airlock policy check` result for that policy, when AirLock shipped with one. It covers a fixed set of inputs, not every possible one. */
  policy_check_sha256?: string
  /** The built-in tool classification, and the operator's map file, or null when there is none. */
  tool_map: { builtin_sha256: string; operator_sha256: string | null } | null
  /**
   * A trial that only records. `read`: this call read a local file that someone else wrote. `would_refuse`: it was allowed, and
   * would have been refused if such a file counted as outside content.
   */
  local?: 'read' | 'would_refuse'
  /**
   * Only while a person limits helper agents. `sha256` names the signed lease the call was made under, or is null for the lead
   * agent. `refused`: the lease did not cover the call. `parent` and `requested`: the rights compared when a helper was started.
   */
  lease?: { sha256: string | null; refused?: string; parent?: string[]; requested?: string[] }
  /**
   * What the call held beyond what its tool's name says. `control`: it would change AirLock itself. `agent_settings`: it would
   * change the agent's own settings, which can switch AirLock off, so a person has to approve it. `destructive`: a command
   * that can destroy work, so a person has to approve it. `downloads`: a command that brings in outside content. `network_path`: a file on another computer. `sends_address`, `sends_search`: after outside content,
   * a web address or a search that could carry data out. `read_only`: a command that only reads local files or Git's history, allowed after outside content.
   * `project_check`: the project's own test, lint, type check or build, allowed after outside content while nothing from outside can have reached its files.
   * `handoff`: a message to another session on this computer, allowed after outside content because that session is then marked too.
   */
  content?: 'control' | 'agent_settings' | 'destructive' | 'downloads' | 'network_path' | 'sends_address' | 'sends_search' | 'read_only' | 'project_check' | 'handoff' | 'outside_walls'
  /** The policy did not allow this call by itself, because of outside content or what it can destroy, and a person approved it: `id` is the code of the refused call, and `passkey` the thumbprint of the passkey that signed. */
  approval?: { id: string; scope: 'call' | 'edits'; passkey?: string }
  /** Keyed, because a plain hash of a short argument can be guessed. The key never leaves the state folder. */
  action: { alg: 'HMAC-SHA256'; kid: string; mac: string }
  /** `main`, a short hash naming one subagent of the session, or null when the app does not say. */
  agent: string | null
  /** What the app said about itself, as it said it: its permission mode and model. */
  app: { mode: string | null; model: string | null }
  /** SHA-256 naming the app's own id for this call; only where `airlock observe` also runs. */
  call: string | null
  /**
   * What happened next, as known when sealed. `finished`: it ended, and the app does not say if it failed.
   * Null: no result was seen, so it may have been declined, stopped partway or still running.
   */
  outcome: { status: 'ran' | 'failed' | 'finished'; ms: number | null } | null
  /** The Git repository the app was working in, as a keyed hash. Left out when that is not known. */
  project?: string
  /** The files this call changed exactly as it asked to. Added when sealed, like `outcome`. */
  files?: FileEdit[]
  /**
   * The files that changed while this shell command ran, by the command or by something else at that moment. Apart from `files`,
   * so that an AirLock that does not know this field never takes one for the other.
   */
  command_files?: FileEdit[]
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
export function appendToLedger(receipt: ContestabilityReceipt, actor = 'airlock-browser-session', app?: string, context?: ReceiptContext): Promise<{ head: string; seq: number }> {
  const next = appendQueue.then(() => appendNow(receipt, actor, app, context))
  // Keep the queue alive past a failed append; the caller still sees the rejection.
  appendQueue = next.catch(() => undefined)
  return next
}

async function appendNow(receipt: ContestabilityReceipt, actor: string, app?: string, context?: ReceiptContext): Promise<{ head: string; seq: number }> {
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
    unmapped: { seq, prev_hash: prevHash, entry_hash: entryHash, receipt, ...(context && { context }) },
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
