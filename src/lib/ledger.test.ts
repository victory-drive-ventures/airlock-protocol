// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { ContestabilityReceipt } from './airlock'
import { appendToLedger, getLedgerHead, resetLedgerForTests, type LedgerEntry } from './ledger'
import { canonicalStringify, sha256Hex } from './crypto'

// Minimal in-memory OPFS (async path, as on the main thread): writable
// streams honor keepExistingData + seek, and every operation yields to the
// event loop so unserialized appends would genuinely interleave. Each write
// is recorded so the test can prove no append rewrites earlier bytes.
let fileBytes = new Uint8Array()
let writeOffsets: number[] = []
const tick = () => new Promise((r) => setTimeout(r, 0))
const handle = {
  getFile: async () => {
    await tick()
    const snapshot = fileBytes.slice()
    return { size: snapshot.byteLength, arrayBuffer: async () => snapshot.buffer }
  },
  createWritable: async ({ keepExistingData = false } = {}) => {
    let buf = keepExistingData ? fileBytes.slice() : new Uint8Array()
    let pos = 0
    return {
      seek: async (p: number) => {
        pos = p
      },
      write: async (d: string | Uint8Array) => {
        await tick()
        const bytes = typeof d === 'string' ? new TextEncoder().encode(d) : d
        writeOffsets.push(pos)
        const next = new Uint8Array(Math.max(buf.byteLength, pos + bytes.byteLength))
        next.set(buf)
        next.set(bytes, pos)
        buf = next
        pos += bytes.byteLength
      },
      truncate: async (n: number) => {
        buf = buf.slice(0, n)
      },
      close: async () => {
        fileBytes = buf
      },
    }
  },
}

beforeEach(() => {
  fileBytes = new Uint8Array()
  writeOffsets = []
  resetLedgerForTests()
  vi.stubGlobal('navigator', { storage: { getDirectory: async () => ({ getFileHandle: async () => handle }) } })
})

function receipt(i: number): ContestabilityReceipt {
  return {
    version: 1,
    scenario_id: `s${i}`,
    action: 'mcp.storage.local_wasm_query',
    taint_lineage: ['INTERNAL_VERIFIED'],
    attestation_scheme: null,
    decision: { allow: true, status: 'ALLOW', reason: 'r', blast_radius: 'NONE', output_taint_lineage: [] },
    latency_us: i,
    issued_at: '2026-01-01T00:00:00.000Z',
  }
}

const fileText = () => new TextDecoder().decode(fileBytes)

describe('appendToLedger', () => {
  it('keeps every entry and an unbroken hash chain under concurrent appends', async () => {
    const results = await Promise.all(Array.from({ length: 12 }, (_, i) => appendToLedger(receipt(i))))
    expect(results.map((r) => r.seq).sort((a, b) => a - b)).toEqual(Array.from({ length: 12 }, (_, i) => i + 1))

    const entries = fileText().trim().split('\n').map((l) => JSON.parse(l) as LedgerEntry)
    expect(entries).toHaveLength(12)
    let prev = '0'.repeat(64)
    for (const [i, e] of entries.entries()) {
      expect(e.unmapped.seq).toBe(i + 1)
      expect(e.unmapped.prev_hash).toBe(prev)
      expect(e.unmapped.entry_hash).toBe(await sha256Hex(prev + canonicalStringify(e.unmapped.receipt)))
      prev = e.unmapped.entry_hash
    }
    expect((await getLedgerHead()).head).toBe(prev)
  })

  it('appends at the end of the file only: no append rewrites earlier entries', async () => {
    await appendToLedger(receipt(1))
    const afterFirst = fileBytes.byteLength
    await appendToLedger(receipt(2))
    expect(writeOffsets).toEqual([0, afterFirst])
  })

  it('reopens an existing ledger, drops a torn tail, and continues the same chain', async () => {
    await appendToLedger(receipt(1))
    const head1 = await getLedgerHead()
    // Simulate a crash mid-write: a partial JSON line with no newline.
    fileBytes = new Uint8Array([...fileBytes, ...new TextEncoder().encode('{"time":1,"class_')])
    resetLedgerForTests()
    expect(await getLedgerHead()).toEqual(head1)
    const r2 = await appendToLedger(receipt(2))
    expect(r2.seq).toBe(2)
    const lines = fileText().trim().split('\n').map((l) => JSON.parse(l) as LedgerEntry)
    expect(lines).toHaveLength(2)
    expect(lines[1].unmapped.prev_hash).toBe(head1.head)
  })
})
