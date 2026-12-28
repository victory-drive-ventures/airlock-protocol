// SPDX-License-Identifier: Apache-2.0
import { expect, test, type Page } from '@playwright/test'

// Airlock on the @airlock/tarmac substrate, in a real browser: the policy is
// loaded by Tarmac's Wasm evaluator, keys are Tarmac non-extractable P-256,
// and the OCSF ledger is persisted through Tarmac's append-only OPFS log.

const LEDGER_PILL = /LEDGER #(\d+) /

async function ledgerSeq(page: Page): Promise<number> {
  const text = await page.getByText(LEDGER_PILL).first().textContent()
  return Number(LEDGER_PILL.exec(text ?? '')?.[1] ?? 0)
}

/** Reads airlock-ledger.ndjson from OPFS and re-verifies the hash chain in the page. */
async function verifyOpfsChain(page: Page) {
  return page.evaluate(async () => {
    const root = await navigator.storage.getDirectory()
    const file = await (await root.getFileHandle('airlock-ledger.ndjson')).getFile()
    const text = await file.text()
    const canon = (v: unknown): unknown =>
      Array.isArray(v)
        ? v.map(canon)
        : v && typeof v === 'object'
          ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon((v as Record<string, unknown>)[k])]))
          : v
    const hex = async (s: string) =>
      [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))].map((b) => b.toString(16).padStart(2, '0')).join('')
    let prev = '0'.repeat(64)
    const lines = text.split('\n').filter(Boolean)
    for (const [i, line] of lines.entries()) {
      const e = JSON.parse(line)
      if (e.unmapped.seq !== i + 1 || e.unmapped.prev_hash !== prev) return { ok: false, at: i, lines: lines.length, endsWithNewline: text.endsWith('\n') }
      if ((await hex(prev + JSON.stringify(canon(e.unmapped.receipt)))) !== e.unmapped.entry_hash) return { ok: false, at: i, lines: lines.length, endsWithNewline: text.endsWith('\n') }
      prev = e.unmapped.entry_hash
    }
    return { ok: true, at: -1, lines: lines.length, endsWithNewline: text.endsWith('\n') }
  })
}

test('policy loads through Tarmac, receipts persist to an intact OPFS hash chain across reloads', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))

  await page.goto('/')
  await expect(page.getByText(/POLICY\.WASM · [\d.]+µs/).first()).toBeVisible({ timeout: 20_000 })
  await expect(page.getByText(/ES256 · /).first()).toBeVisible()
  await expect(page.getByText('LEDGER EMPTY')).toBeVisible()
  await page.getByRole('button', { name: 'See it in everyday apps' }).click()
  // Each consumer action evaluates via Tarmac, signs, and seals one receipt.
  for (const name of ['Pay with agent', 'Let my agent pay', 'Auto-checkout', 'Resolve ticket']) {
    await page.getByRole('button', { name }).first().click()
    await page.keyboard.press('Escape')
  }
  await expect.poll(() => ledgerSeq(page), { timeout: 20_000 }).toBeGreaterThanOrEqual(4)

  const first = await verifyOpfsChain(page)
  expect(first.ok, JSON.stringify(first)).toBe(true)
  expect(first.endsWithNewline).toBe(true)
  const seqBefore = await ledgerSeq(page)

  await page.reload()
  await expect(page.getByText(/POLICY\.WASM · [\d.]+µs/).first()).toBeVisible({ timeout: 20_000 })
  // Append-only: the reloaded session reads the same file back...
  await expect.poll(() => ledgerSeq(page), { timeout: 20_000 }).toBe(seqBefore)
  // ...and continues the same chain, once the demo is on screen again.
  await page.getByRole('button', { name: 'See it in everyday apps' }).click()
  await page.getByRole('button', { name: 'Pay with agent' }).first().click()
  await expect.poll(() => ledgerSeq(page), { timeout: 20_000 }).toBe(seqBefore + 1)
  const second = await verifyOpfsChain(page)
  expect(second.ok, JSON.stringify(second)).toBe(true)
  expect(second.lines).toBeGreaterThan(first.lines)

  expect(errors).toEqual([])
})
