// SPDX-License-Identifier: Apache-2.0
// viewer/receipts.html must agree with `airlock receipt verify` on real ledgers, good and damaged.
import { spawn } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { expect, test, type Page } from '@playwright/test'
import { canonicalStringify, createSigningIdentity, signText } from '@airlock/tarmac'
import { buildPackage, ROOT, run, tempDir } from '../../packages/cli/tests/helpers'

const VIEWER = pathToFileURL(join(ROOT, 'viewer/receipts.html')).href
const HOSTILE = '<img src=x onerror=alert(1)>'
const LEDGER = 'ledger/airlock-ledger.ndjson'
let cli: string
let good: string
let mcp: string

const airlock = (dir: string, args: string[], stdin = '') => run(cli, args, stdin, { AIRLOCK_STATE_DIR: dir })
const gate = (dir: string, tool: string, session = 's', agent = '') => airlock(dir, ['gate', '--hook', 'pre-tool-use', '--fail-closed', ...(agent ? ['--agent', agent] : [])], JSON.stringify({ session_id: session, tool_name: tool, tool_input: {} }))
const seal = (dir: string) => airlock(dir, ['receipt', 'seal', '--ledger', 'opfs'])
const verify = (dir: string) => airlock(dir, ['receipt', 'verify', '--ledger', 'opfs'])
const copy = (edit?: (dir: string) => void): string => {
  const dir = join(tempDir(), '.airlock')
  cpSync(good, dir, { recursive: true })
  edit?.(dir)
  return dir
}
const receipts = (dir: string, ...args: string[]) => run(mcp, ['receipts', ...args], '', { AIRLOCK_STATE_DIR: dir })
const pageOf = (dir: string) => join(dir, 'view/receipts.html')
const editEntry = (dir: string, i: number, change: (e: any) => void) => {
  const all = readFileSync(join(dir, LEDGER), 'utf8').trim().split('\n').map((l) => JSON.parse(l))
  change(all[i])
  writeFileSync(join(dir, LEDGER), all.map((e) => JSON.stringify(e) + '\n').join(''))
}
const open = async (page: Page, dir: string) => {
  await page.goto(VIEWER)
  await page.locator('#folder').setInputFiles(dir)
}

test.beforeAll(async () => {
  cli = buildPackage('cli')
  mcp = buildPackage('mcp')
  good = join(tempDir(), '.airlock')
  await gate(good, 'Bash')
  await gate(good, 'WebFetch')
  await seal(good)
  await gate(good, 'Bash')
  await gate(good, 'mcp__x__send', 'other')
  await seal(good)
})

test('a good ledger is verified, explained and searchable, with nothing sent or run', async ({ page }) => {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))
  page.on('dialog', (d) => { problems.push('dialog'); void d.dismiss() })
  await page.setViewportSize({ width: 390, height: 844 })
  await open(page, good)
  await expect(page.locator('#status')).toContainText('Verified: no changes found')
  await expect(page.locator('#totals button')).toHaveText(['4Actions checked', '2Allowed', '2Blocked', '0Needs approval'])
  await expect(page.locator('#why')).toContainText('already read outside content')
  await expect(page.locator('#why')).toContainText('unknown tools are blocked')
  await expect(page.locator('.row')).toHaveCount(4)
  await page.getByRole('button', { name: 'Blocked' }).click()
  await expect(page.locator('.row')).toHaveCount(2)
  await page.getByRole('searchbox').fill('send')
  await expect(page.locator('.row')).toHaveCount(1)
  await page.locator('.row > summary').click()
  await expect(page.locator('.row dl')).toContainText('No rule covers this tool')
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect(problems).toEqual([])
  const head = (await verify(good)).stdout.trim()
  await expect(page.locator('#head')).toHaveText(head)
  expect(await page.evaluate(() => fetch('https://example.com').then(() => 'sent', () => 'blocked'))).toBe('blocked')
})

test('it checks the post-quantum signature, or says that this browser cannot', async ({ page }) => {
  const seals = 'ledger/airlock-seals.ndjson'
  const last = (dir: string) => JSON.parse(readFileSync(join(dir, seals), 'utf8').trim().split('\n').at(-1)!)
  test.skip(!last(good).pq, 'this Node version has no ML-DSA')
  await open(page, good)
  await expect(page.locator('#status')).toContainText('Verified: no changes found')
  const able = await page.evaluate(() => crypto.subtle.generateKey({ name: 'ML-DSA-65' } as Algorithm, false, ['sign', 'verify']).then(() => true, () => false))
  await expect(page.locator('#status')).toContainText(able ? 'also has a valid post-quantum signature' : "This browser can't check the post-quantum signature")

  // A browser without ML-DSA must never call it valid.
  await page.addInitScript(() => {
    const real = crypto.subtle.importKey.bind(crypto.subtle) as (...a: unknown[]) => Promise<CryptoKey>
    crypto.subtle.importKey = ((...a: unknown[]) => ((a[2] as Algorithm).name?.startsWith('ML-DSA') ? Promise.reject(new DOMException('no', 'NotSupportedError')) : real(...a))) as typeof crypto.subtle.importKey
  })
  await open(page, good)
  await expect(page.locator('#status')).toContainText("This browser can't check the post-quantum signature")

  // Re-signed with a valid ES256 key, as someone who has broken P-256 could.
  const forged = copy()
  const { sig: _, ...body } = last(forged)
  const signer = await createSigningIdentity()
  Object.assign(body, { kid: signer.kid, pq: { ...body.pq, kid: 'mldsa65:' + '0'.repeat(64) } })
  writeFileSync(join(forged, '.well-known/airlock/keys', `${signer.kid}.jwk`), JSON.stringify(signer.publicKeyJwk))
  const lines = readFileSync(join(forged, seals), 'utf8').trim().split('\n')
  writeFileSync(join(forged, seals), [...lines.slice(0, -1), JSON.stringify({ ...body, sig: await signText(signer, canonicalStringify(body)) })].join('\n') + '\n')
  await open(page, forged)
  await expect(page.locator('#status')).toContainText("post-quantum signature that doesn't match")
})

test('it checks an ML-DSA-87 seal and its SHA-384, and refuses a wrong one', async ({ page }) => {
  const dir = copy()
  await gate(dir, 'Read', 'strong')
  await run(cli, ['receipt', 'seal', '--ledger', 'opfs'], '', { AIRLOCK_STATE_DIR: dir, AIRLOCK_PQ: 'ML-DSA-87' })
  const path = join(dir, 'ledger/airlock-seals.ndjson')
  const lines = readFileSync(path, 'utf8').trim().split('\n')
  const { sig: _, ...body } = JSON.parse(lines.at(-1)!)
  test.skip(body.pq?.alg !== 'ML-DSA-87', 'this Node version has no ML-DSA')
  await open(page, dir)
  await expect(page.locator('#status')).toContainText(/also has a valid post-quantum signature|This browser can't check the post-quantum signature/)
  const signer = await createSigningIdentity()
  Object.assign(body, { kid: signer.kid, sha384: '0'.repeat(96) })
  writeFileSync(join(dir, '.well-known/airlock/keys', `${signer.kid}.jwk`), JSON.stringify(signer.publicKeyJwk))
  writeFileSync(path, [...lines.slice(0, -1), JSON.stringify({ ...body, sig: await signText(signer, canonicalStringify(body)) })].join('\n') + '\n')
  await open(page, dir)
  await expect(page.locator('#status')).toContainText("doesn't match the receipts (SHA-384)")
})

test('the example passes the real checks, is marked as made up, and tells the story of a block', async ({ page }) => {
  await page.goto(VIEWER)
  await page.getByRole('button', { name: 'See an example first' }).click()
  await expect(page.locator('#status')).toContainText('Verified: no changes found')
  await expect(page.locator('#sample')).toContainText('Example data')
  await expect(page.locator('#totals button')).toHaveText(['10Actions checked', '6Allowed', '3Blocked', '1Needs approval'])
  await expect(page.getByRole('heading', { name: 'AirLock stopped 4 actions' })).toBeVisible()
  await page.locator('.row > summary').filter({ hasText: 'Command line (Bash)' }).first().click()
  await expect(page.locator('.steps li')).toHaveText([/Read outside content.*Allowed/, /Run a command.*Blocked/])
  await expect(page.locator('.row[open] dl')).toContainText('start a new agent session')
  await page.getByRole('searchbox').fill('nothing like this')
  await page.getByRole('button', { name: 'Show all receipts' }).click()
  await expect(page.locator('.row')).toHaveCount(10)
  await page.locator('#folder').setInputFiles(good)
  await expect(page.locator('#sample')).toBeHidden()
})

test('it names the agent and filters by it, and says when an older receipt has no name', async ({ page }) => {
  const dir = copy()
  await gate(dir, 'Bash', 'c', 'codex')
  await gate(dir, 'Read', 'd', 'claude-code')
  await seal(dir)
  await open(page, dir)
  await expect(page.locator('#status')).toContainText('Verified')
  await expect(page.getByRole('combobox', { name: 'Agent' }).locator('option')).toHaveText(['All agents', 'Claude Code', 'Codex', 'Not recorded'])
  await page.getByRole('combobox', { name: 'Agent' }).selectOption('Codex')
  await expect(page.locator('.row .w')).toHaveText(['Run a command, change a file or deployCodex, Command line (Bash)'])
  await expect(page.locator('#count')).toContainText('1 receipt from Codex')
  await page.locator('.row > summary').click()
  await expect(page.locator('.row dl')).toContainText('AgentCodex')
  await page.getByRole('combobox', { name: 'Agent' }).selectOption('Not recorded')
  await expect(page.locator('.row')).toHaveCount(4)
  await page.locator('.row > summary').first().click()
  await expect(page.locator('.row[open] dl')).toContainText('AgentNot recorded')
})

test('it counts the agents of a swarm, names the one that was stopped, and never guesses', async ({ page }) => {
  const dir = copy()
  const swarm = (tool: string, agent_id?: string) => airlock(dir, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 'swarm', tool_name: tool, tool_input: {}, agent_id }))
  await open(page, dir)
  await expect(page.locator('#status')).toContainText('Verified')
  await expect(page.locator('#swarm')).toBeHidden()
  await swarm('Read')
  for (const id of ['a', 'b', 'c']) await swarm('Read', id)
  await swarm('mcp__x__send', 'c')
  await swarm('mcp__x__send', 'c')
  await seal(dir)
  await open(page, dir)
  await expect(page.locator('#status')).toContainText('Verified')
  await expect(page.locator('#swarm')).toHaveText("4 agents seen, including 3 helpers. They made 6 checked actions; 2 were stopped, all from one agent. For 4 other actions, the agent wasn't reported.")
  await page.locator('.row > summary').first().click()
  await expect(page.locator('.row[open] dl')).toContainText(/Made byHelper agent [0-9a-f]{12}/)
  await page.getByRole('combobox', { name: 'Agent' }).selectOption('Not recorded')
  await expect(page.locator('#swarm')).toBeHidden()
})

test('it says what happened after an allow, and when permission questions were off', async ({ page }) => {
  const dir = copy()
  await open(page, dir)
  await expect(page.locator('#ran')).toBeHidden()
  const payload = (tool_use_id: string, more = {}) => JSON.stringify({ session_id: 'r', tool_name: 'Read', tool_input: {}, tool_use_id, permission_mode: 'bypassPermissions', model: 'some-model', ...more })
  for (const id of ['a', 'b', 'c']) await airlock(dir, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], payload(id))
  const after = (id: string, hook_event_name: string) => airlock(dir, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], payload(id, { hook_event_name, duration_ms: 1400 }))
  await after('a', 'PostToolUse')
  await after('b', 'PostToolUseFailure')
  await seal(dir)
  await open(page, dir)
  await expect(page.locator('#status')).toContainText('Verified')
  await expect(page.locator('#gaps')).toBeHidden()
  await expect(page.locator('#ran')).toHaveText("After AirLock allowed 3 actions: 1 ran; 1 returned an error; 1 had no result, so it may have been declined, stopped partway or still running. The app's own permission questions were off for 3 actions.")
  const details = page.locator('.row')
  for (const [i, result] of ['None seen', 'Returned an error, 1.4 seconds', 'Ran, 1.4 seconds'].entries()) {
    await details.nth(i).locator(':scope > summary').click()
    await expect(details.nth(i).locator('dl')).toContainText(result)
    await expect(details.nth(i).locator('dl')).toContainText('App permissionsNever asksModelsome-model')
  }
})

test('a tool that ran unchecked is an alert, and never counts as allowed, blocked or stopped', async ({ page }) => {
  const dir = copy()
  await open(page, dir)
  await expect(page.locator('#gaps')).toBeHidden()
  const found = await airlock(dir, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], JSON.stringify({ session_id: 's', tool_name: 'Bash', tool_input: {}, tool_use_id: 'never-checked' }))
  expect(found.stdout).toContain('systemMessage')
  await seal(dir)
  await open(page, dir)
  await expect(page.locator('#status')).toContainText('Verified')
  await expect(page.locator('#gaps')).toHaveText('1 tool call ran without AirLock\'s approval. Search for "ran" to see it.')
  await expect(page.locator('#totals button')).toHaveText(['4Actions checked', '2Allowed', '2Blocked', '0Needs approval'])
  await expect(page.getByRole('heading', { name: 'AirLock stopped 2 actions' })).toBeVisible()
  await expect(page.locator('#count')).not.toContainText('advisory')
  await page.getByRole('combobox', { name: 'Agent' }).selectOption('Claude Code')
  await expect(page.getByRole('heading', { name: 'AirLock stopped nothing it checked' })).toBeVisible()
  await page.getByRole('combobox', { name: 'Agent' }).selectOption('All agents')
  await page.getByRole('searchbox').fill('ran')
  await expect(page.locator('.row')).toHaveCount(1)
  await expect(page.locator('.row')).toContainText('Not stopped')
  await page.locator('.row > summary').click()
  await expect(page.locator('.row dl')).toContainText('no record of checking it first')
})

test('an edit that finished after its receipt was sealed is shown, without an alert and without counting twice', async ({ page }) => {
  const dir = copy()
  const repo = tempDir()
  mkdirSync(join(repo, '.git'))
  const file = join(repo, 'a.txt')
  const call = JSON.stringify({ session_id: 'late', tool_name: 'Write', tool_input: { file_path: file, content: 'x' }, tool_use_id: 'late-1', cwd: repo, hook_event_name: 'PostToolUse' })
  expect((await airlock(dir, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], call)).code).toBe(0)
  await seal(dir)
  writeFileSync(file, 'x')
  expect(await airlock(dir, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], call)).toMatchObject({ code: 0, stdout: '' })
  await seal(dir)
  await open(page, dir)
  await expect(page.locator('#status')).toContainText('Verified')
  await expect(page.locator('#gaps')).toBeHidden()
  await expect(page.locator('#totals button')).toHaveText(['5Actions checked', '3Allowed', '2Blocked', '0Needs approval'])
  await page.getByRole('searchbox').fill('finish a call')
  await expect(page.locator('.row')).toHaveCount(1)
  await page.locator('.row > summary').click()
  await expect(page.locator('.row dl')).toContainText('finished after its receipt was sealed')
  expect((await airlock(dir, ['receipt', 'replay', '6'])).stderr).toContain('no policy decided this')
})

test('every kind of change the command catches, the viewer catches too', async ({ page }) => {
  const cases: [string, (dir: string) => void][] = [
    ['decision', (d) => editEntry(d, 2, (e) => (e.unmapped.receipt.decision.status = 'ALLOW'))],
    ['OCSF status', (d) => editEntry(d, 2, (e) => (e.status = 'ALLOW'))],
    ['context agent', (d) => editEntry(d, 2, (e) => (e.unmapped.context.agent = 'main'))],
    ['swapped context', (d) => editEntry(d, 2, (e) => (e.unmapped.context.receipt_sha256 = '0'.repeat(64)))],
    ['time', (d) => editEntry(d, 0, (e) => (e.time -= 1000))],
    ['removed last receipt', (d) => writeFileSync(join(d, LEDGER), readFileSync(join(d, LEDGER), 'utf8').trim().split('\n').slice(0, -1).join('\n') + '\n')],
    ['damaged line', (d) => writeFileSync(join(d, LEDGER), readFileSync(join(d, LEDGER), 'utf8').replace('{', '['))],
    ['forged signature', (d) => {
      const f = join(d, 'ledger/airlock-seals.ndjson')
      writeFileSync(f, readFileSync(f, 'utf8').replace(/"sig":"(.)/, (_, c) => `"sig":"${c === 'A' ? 'B' : 'A'}`))
    }],
  ]
  for (const [name, edit] of cases) {
    const dir = copy(edit)
    expect((await verify(dir)).code, name).toBe(1)
    await open(page, dir)
    await expect(page.locator('#status'), name).toContainText('Don\'t rely on this record')
    await expect(page.locator('#fpform'), name).toBeHidden()
  }
})

test('it says what in a call was the reason, and that a person approved one', async ({ page }) => {
  const dir = join(tempDir(), '.airlock')
  const call = (tool_name: string, tool_input: object) => airlock(dir, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', tool_name, tool_input }))
  await call('Bash', { command: 'curl https://example.com' })
  await call('Bash', { command: 'curl https://example.com' })
  await call('WebFetch', { url: 'https://example.com/?d=1' })
  await call('Bash', { command: 'airlock approve 1234abcd' })
  await seal(dir)
  await open(page, dir)
  await expect(page.locator('#totals button')).toHaveText(['4Actions checked', '1Allowed', '3Blocked', '0Needs approval'])
  const why = page.locator('#why')
  await expect(why).toContainText('already read outside content, which could carry hidden instructions')
  await expect(why).toContainText('this web address could carry data out')
  await expect(why).toContainText('would have changed AirLock itself')
  await expect(why).not.toContainText('downloads something')
  await page.locator('.row', { hasText: 'Change AirLock itself' }).locator('summary').click()
  await expect(page.locator('.row[open]')).toContainText('do it yourself in a terminal')
  // The same record with an approval in it. The seal no longer fits, but the row must still say who allowed the call.
  editEntry(dir, 0, (e) => { e.unmapped.context.approval = { id: '4f2a1c9e', scope: 'call' }; e.unmapped.receipt.decision.reason = 'A person approved this exact call.' })
  await open(page, dir)
  await page.getByRole('button', { name: 'Allowed' }).click()
  await page.locator('.row > summary').first().click()
  await expect(page.locator('.row dl').first()).toContainText('A person approved this exact call.')
})

test('it says that a command waits for a person because it can destroy work', async ({ page }) => {
  const dir = join(tempDir(), '.airlock')
  await airlock(dir, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } }))
  await seal(dir)
  await open(page, dir)
  await expect(page.locator('#totals button')).toHaveText(['1Actions checked', '0Allowed', '0Blocked', '1Needs approval'])
  await page.locator('.row > summary').click()
  await expect(page.locator('.row[open]')).toContainText('can destroy work that is hard to get back')
  await expect(page.locator('.row[open]')).toContainText('approve the call with the code')
})

test('markup planted in a ledger file is shown as text', async ({ page }) => {
  let dialogs = 0
  page.on('dialog', (d) => { dialogs++; void d.dismiss() })
  await open(page, copy((d) => editEntry(d, 2, (e) => {
    e.unmapped.receipt.scenario_id = `cli-gate:${HOSTILE}#0123456789ab-01234567`
    e.unmapped.receipt.action = HOSTILE
    e.unmapped.receipt.taint_lineage = []
    e.unmapped.receipt.decision.reason = HOSTILE
  })))
  await expect(page.locator('#why')).toContainText(HOSTILE)
  await page.getByRole('searchbox').fill('onerror')
  await page.locator('.row > summary').click()
  await expect(page.locator('.row dl')).toContainText(HOSTILE)
  await expect(page.locator('main img')).toHaveCount(0)
  expect(dialogs).toBe(0)
})

test('it never says verified without the keys or the seals', async ({ page }) => {
  await open(page, copy((d) => rmSync(join(d, '.well-known'), { recursive: true })))
  await expect(page.locator('#status')).toContainText('Not fully checked')
  await open(page, copy((d) => rmSync(join(d, 'ledger/airlock-seals.ndjson'))))
  await expect(page.locator('#status')).toContainText('Some receipts aren\'t sealed')
  await page.goto(VIEWER)
  await page.locator('#folder').setInputFiles(join(good, '.well-known'))
  await expect(page.locator('#problem')).toContainText('No AirLock receipts were found')
})

test('one command writes a page that opens with the receipts already checked', async ({ page }) => {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))
  const dir = copy()
  await gate(dir, 'Read')
  const before = readFileSync(join(dir, LEDGER), 'utf8')
  const r = await receipts(dir, '--no-open')
  expect([r.code, r.stderr]).toEqual([0, ''])
  expect(r.stdout).toContain(pageOf(dir))
  await page.goto(pathToFileURL(pageOf(dir)).href)
  await expect(page.locator('#status')).toContainText('Verified: no changes found')
  await expect(page.locator('#asof')).toContainText('1 more action will appear')
  await expect(page.locator('.row')).toHaveCount(4)
  await expect(page.locator('#head')).toHaveText((await verify(dir)).stdout.trim())
  expect(await page.evaluate(() => fetch('https://example.com').then(() => 'sent', () => 'blocked'))).toBe('blocked')
  expect(problems.filter((p) => !p.includes('example.com'))).toEqual([])
  // It only reads the record: nothing sealed, nothing changed, and no half-written page left behind.
  expect(readFileSync(join(dir, LEDGER), 'utf8')).toBe(before)
  expect(readdirSync(join(dir, 'view'))).toEqual(['receipts.html'])
})

test('the page says when the fingerprint was last saved, and warns when the record no longer matches', async ({ page }) => {
  const dir = copy()
  const folder = tempDir()
  expect((await airlock(dir, ['receipt', 'backup', '--folder', folder])).code).toBe(0)
  await receipts(dir, '--no-open')
  await page.goto(pathToFileURL(pageOf(dir)).href)
  await expect(page.locator('#backup')).toContainText('Fingerprint backup: last saved')
  const [file] = readdirSync(folder)
  writeFileSync(join(folder, file!), `saved_at,receipts,fingerprint\n2026-12-24T00:00:00.000Z,1,${'a'.repeat(64)}\n`)
  await seal(dir)
  await receipts(dir, '--no-open')
  await page.goto(pathToFileURL(pageOf(dir)).href)
  await expect(page.locator('#status')).toContainText('Verified')
  await expect(page.locator('#backup')).toContainText('may have been replaced or shortened')
  await expect(page.locator('#backup')).toHaveClass('DENY')
})

test('the live page updates itself, keeps the chosen filter, and says when updates stop', async ({ page }) => {
  test.setTimeout(60_000)
  const dir = copy()
  const p = spawn(process.execPath, [mcp, 'receipts', '--watch', '--no-open'], { env: { ...process.env, AIRLOCK_STATE_DIR: dir }, stdio: 'ignore' })
  try {
    await expect.poll(() => existsSync(pageOf(dir))).toBe(true)
    await page.goto(pathToFileURL(pageOf(dir)).href)
    await expect(page.locator('#asof')).toContainText('Live. Updated')
    await page.getByRole('button', { name: 'Blocked' }).click()
    await expect(page.locator('.row')).toHaveCount(2)
    await gate(dir, 'mcp__x__later', 'z', 'codex')
    await seal(dir)
    await expect(page.locator('.row')).toHaveCount(3, { timeout: 30_000 })
    await expect(page.getByRole('button', { name: 'Blocked' })).toHaveAttribute('aria-pressed', 'true')
    await expect(page.locator('#status')).toContainText('Verified')
  } finally {
    p.kill('SIGKILL')
  }
  writeFileSync(pageOf(dir), readFileSync(pageOf(dir), 'utf8').replace(/(id="snapshot">{"at":)\d+/, (_, a) => a + (Date.now() - 60_000)))
  await page.reload()
  await expect(page.locator('#asof')).toContainText('Live updates stopped')
})

test('the daily summary shows the last 24 hours, and stays quiet when nothing happened', async ({ page }) => {
  const dir = copy()
  expect((await receipts(dir, '--daily', '--no-open')).stdout).toContain('daily.html')
  await page.goto(pathToFileURL(join(dir, 'view/daily.html')).href)
  await expect(page.locator('#asof')).toContainText('Daily summary: your last 24 hours')
  await expect(page.getByRole('heading', { name: 'AirLock: AirReceipts' })).toBeVisible()
  await expect(page.getByLabel('Time period')).toHaveValue('1')
  await expect(page.locator('.row')).toHaveCount(4)
  const quiet = copy((d) => { for (const i of [0, 1, 2, 3]) editEntry(d, i, (e) => (e.time -= 2 * 864e5)) })
  const r = await receipts(quiet, '--daybreak', '--no-open')
  expect([r.code, r.stdout.trim()]).toEqual([0, 'No agent activity in the last 24 hours.'])
  expect(existsSync(join(quiet, 'view'))).toBe(false)
  expect((await receipts(dir, '--daily', '--watch')).code).toBe(2)
})

test('the command shows damage, keeps planted markup inert, and handles nothing to show', async ({ page }) => {
  let dialogs = 0
  page.on('dialog', (d) => { dialogs++; void d.dismiss() })
  const planted = "</script><!--<script>alert(1)</script>$&$'"
  const bad = copy((d) => editEntry(d, 2, (e) => (e.unmapped.receipt.action = planted)))
  expect((await receipts(bad, '--no-open')).code).toBe(0)
  await page.goto(pathToFileURL(pageOf(bad)).href)
  await expect(page.locator('#status')).toContainText('Don\'t rely on this record')
  await expect(page.locator('#rows')).toContainText(planted)
  expect(dialogs).toBe(0)
  const empty = join(tempDir(), 'none')
  const r = await receipts(empty, '--no-open')
  expect([r.code, r.stdout]).toEqual([0, expect.stringContaining('No receipts yet')])
  expect(existsSync(empty)).toBe(false)
  expect((await receipts(good, '--bogus')).code).toBe(2)
})

test('a saved fingerprint tells a grown ledger from a replaced one', async ({ page }) => {
  const saved = (await verify(good)).stdout.trim()
  const grown = copy()
  await gate(grown, 'Read')
  await seal(grown)
  const replaced = join(tempDir(), '.airlock')
  await gate(replaced, 'Read')
  await seal(replaced)
  for (const [dir, text] of [[grown, 'Match. This record still contains everything up to receipt 4.'], [replaced, 'No match.']]) {
    await open(page, dir)
    await expect(page.locator('#status')).toContainText('Verified')
    await page.getByLabel('Saved fingerprint').fill(saved)
    await page.getByRole('button', { name: 'Check', exact: true }).click()
    await expect(page.locator('#fpresult')).toContainText(text)
  }
})

test('the local file trial shows what would have been blocked, and blocks nothing', async ({ page }) => {
  const dir = join(tempDir(), '.airlock')
  // Its README would count as outside content for real.
  const file = join(tempDir(), 'node_modules/x/index.js')
  await airlock(dir, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', tool_name: 'Read', tool_input: { file_path: file } }))
  await gate(dir, 'Bash')
  await seal(dir)
  await open(page, dir)
  await expect(page.locator('#trial')).toHaveText('Trial, nothing was blocked: agents read 1 local file that someone else wrote. 1 later action would have been blocked if AirLock treated those files like web pages.')
  await page.locator('.row > summary').first().click()
  await expect(page.locator('.row dl').first()).toContainText('AirLock allowed this, and would block it')
  await open(page, good)
  await expect(page.locator('#trial')).toBeHidden()
})
