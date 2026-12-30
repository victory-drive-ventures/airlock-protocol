// SPDX-License-Identifier: Apache-2.0
// What the phone shows of the receipts: the newest ones, and whether the whole record still checks out. Receipts hold no command and
// no text that an agent wrote, so neither does this. The check runs on this computer, and again only after the record has changed.
import { createHash } from 'node:crypto'
import { LEDGER, SEALS, verifyLedger } from './seal'
import { readLines } from './state'
import { brief } from './live'
import { visible } from './pin'
import type { LedgerEntry } from '../../../src/lib/ledger'

const MOST = 60
export interface ReceiptLine {
  n: number
  at: number
  app?: string
  what: string
  /** The tool's own name. */
  tool: string
  how: 'allowed' | 'stopped' | 'approved'
  why: string
  hash: string
  signed: boolean
  outside: boolean
}
export interface Receipts { count: number; signed: number; ok: boolean; problem?: string; all: ReceiptLine[]; stopped: ReceiptLine[] }

function line(text: string, signed: number): ReceiptLine | undefined {
  try {
    const { actor, unmapped: u } = JSON.parse(text) as LedgerEntry
    const r = u.receipt
    // `cli-gate@claude-code:Bash#...`: the tool, as the agent's own hook named it.
    const tool = /^[^:]*:(.+?)#/.exec(r.scenario_id)?.[1] ?? r.action
    return {
      n: u.seq, at: Date.parse(r.issued_at), what: brief(tool, {}).what.slice(0, 120), tool: visible(tool).slice(0, 120),
      how: u.context?.approval ? 'approved' : r.decision.allow ? 'allowed' : 'stopped', why: visible(r.decision.reason).slice(0, 400), hash: u.entry_hash.slice(0, 16),
      signed: u.seq <= signed, outside: r.taint_lineage.includes('UNTRUSTED_EXTERNAL'), ...(actor.app_name && { app: visible(actor.app_name).slice(0, 40) }),
    }
  } catch {
    return
  }
}

let kept: { key: string; value: Promise<Receipts> } | undefined
export function receipts(): Promise<Receipts> {
  const [ledger, seals] = [readLines(LEDGER), readLines(SEALS)]
  // Any change at all, also one in the middle.
  const hash = createHash('sha256')
  for (const l of [...ledger, '', ...seals]) hash.update(l + '\n')
  const key = hash.digest('hex')
  if (kept?.key === key) return kept.value
  const value = verifyLedger().then((s) => ({ ok: true, signed: s.sealed }), (e: Error) => ({ ok: false, signed: 0, problem: visible(e.message).slice(0, 300) })).then((state) => {
    const pick = (only: boolean): ReceiptLine[] => {
      const found: ReceiptLine[] = []
      for (let i = ledger.length - 1; i >= 0 && found.length < MOST; i--) {
        const l = line(ledger[i]!, state.signed)
        if (l && (!only || l.how === 'stopped')) found.push(l)
      }
      return found
    }
    return { count: ledger.length, ...state, all: pick(false), stopped: pick(true) }
  })
  kept = { key, value }
  return value
}
