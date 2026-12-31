// SPDX-License-Identifier: Apache-2.0
// The phone's page as `airlock phone` serves it, in a real browser at phone size. The computer behind it is a stand-in.
import { expect, test, type Page } from '@playwright/test'
import { PAGE } from '../../packages/cli/src/phonepage'

const AT = 'https://laptop.example.ts.net'
const now = Date.now()
const step = (min: number, what: string, text: string, how: string) => ({ at: now - min * 60_000, what, text, how })
const agents = [
  { id: 'a'.repeat(16), app: 'claude-code', project: 'web-shop', folder: '/home/me/web-shop', state: 'waiting', at: now - 60_000, ran: 41, failed: 1, refused: 1, locked: ['docs.example.com'], steps: [step(1, 'Run a command', 'terraform destroy', 'refused'), step(3, 'Run a command', 'npm test -- --run checkout', 'ran'), step(4, 'Change a file', 'src/checkout/total.ts', 'ran')] },
  { id: 'b'.repeat(16), app: 'codex', project: 'billing-api', folder: '/home/me/billing-api', state: 'working', at: now - 5000, since: now - 72.5 * 60_000, ran: 12, failed: 0, refused: 0, steps: [step(0, 'Run a command', 'cargo test --workspace --all-features -- --nocapture payments::refunds::partial', 'running'), step(1, 'Change a file', 'src/refunds.rs', 'ran'), step(2, 'Search', 'refund', 'ran')] },
  { id: 'c'.repeat(16), app: 'claude-code', project: 'docs', folder: '/home/me/docs', state: 'finished', at: now - 20 * 60_000, ended: now - 20 * 60_000, since: now - 32 * 60_000, ran: 8, failed: 0, refused: 0, steps: [step(20, 'Write a file', 'guide.md', 'ran')] },
]
const LIVE = { since: now - 50 * 60_000, agents, refused: [{ at: now - 60_000, what: 'Run a command', text: 'terraform destroy', why: 'This can change production or destroy work that is hard to get back.', project: 'web-shop' }], ran: 61, failed: 1, stopped: 1, answers: [{ say: 'Allowed', yes: true, what: 'Run a command', at: now - 30 * 60_000 }], answered: 1 }
const CALL = { id: '0123abcd', mac: 'm', at: now - 60_000, app: 'Claude Code', kind: 'danger', what: 'Run a command', folder: '/home/me/web-shop', parts: [{ name: 'Command', kind: 'run', text: 'terraform destroy' }], why: ['This can change production or destroy work that is hard to get back.'], can: true }

async function open(page: Page, live: object = LIVE, calls: object[] = [CALL], hash = '', asks: () => object[] = () => []): Promise<{ posts: [string, unknown][]; errors: string[] }> {
  const seen = { posts: [] as [string, unknown][], errors: [] as string[] }
  page.on('console', (m) => m.type() === 'error' && seen.errors.push(m.text()))
  page.on('pageerror', (e) => seen.errors.push(e.message))
  await page.route(`${AT}/**`, async (r) => {
    const { pathname } = new URL(r.request().url())
    if (r.request().method() === 'POST') {
      seen.posts.push([pathname, r.request().postDataJSON()])
      return r.fulfill({ json: { say: 'Stopped.', done: true } })
    }
    if (pathname === '/calls') return r.fulfill({ json: { calls, asks: asks(), past: [] } })
    if (pathname === '/live') return r.fulfill({ json: live })
    if (pathname === '/') return r.fulfill({ contentType: 'text/html', headers: { 'content-security-policy': "default-src 'none'; script-src 'nonce-x'; style-src 'nonce-x'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; img-src 'self'" }, body: PAGE('x', { rp: 'laptop.example.ts.net', key: 'BA', alerts: false, done: false }) })
    if (pathname === '/app.webmanifest') return r.fulfill({ contentType: 'application/manifest+json', body: '{}' })
    return r.fulfill({ contentType: 'image/png', body: '' })
  })
  await page.goto(`${AT}/${hash}`)
  return seen
}
const fits = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)
const tab = (page: Page, name: RegExp) => page.getByRole('navigation', { name: 'AirLock' }).getByRole('button', { name })

for (const width of [320, 390]) {
  test(`buttons answer at once when the computer is slow, and no tap is lost, at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 })
    const live = structuredClone(LIVE)
    const { errors } = await open(page, live, [CALL], '#live')
    const shop = page.getByRole('region', { name: 'Claude Code in web-shop' }), billing = page.getByRole('region', { name: 'Codex in billing-api' })
    await expect(shop.getByRole('listitem')).toHaveCount(2)
    // From here on the computer takes far longer than a person waits.
    let slow = true
    for (const path of ['calls', 'live']) await page.route(`${AT}/${path}`, async (r) => { if (slow) await new Promise((ok) => setTimeout(ok, 4000)); await r.fallback().catch(() => {}) })
    const fast = { timeout: 400 }
    await shop.getByRole('button', { name: 'Show 1 more' }).click()
    await expect(shop.getByRole('listitem')).toHaveCount(3, fast)
    await shop.getByRole('button', { name: 'Show less' }).click()
    await expect(shop.getByRole('listitem')).toHaveCount(2, fast)
    await billing.getByRole('button', { name: 'Stop this agent' }).click()
    await billing.getByRole('button', { name: 'Go back' }).click()
    await expect(billing.getByRole('heading', { name: 'billing-api' })).toBeVisible(fast)
    slow = false
    // The page has news while the finger is still down.
    const more = shop.getByRole('button', { name: 'Show 1 more' })
    await more.scrollIntoViewIfNeeded()
    const at = (await more.boundingBox())!
    await page.mouse.move(at.x + at.width / 2, at.y + at.height / 2)
    await page.mouse.down()
    live.agents[0]!.ran = 99
    await page.waitForTimeout(4000)
    await page.mouse.up()
    await expect(shop.getByRole('listitem')).toHaveCount(3, fast)
    await expect(shop).toContainText('99 steps')
    await expect(shop.getByRole('listitem')).toHaveCount(3)
    expect(errors).toEqual([])
  })

  test(`sites can be trusted, turned down and taken back, at ${width}px`, async ({ page }, info) => {
    await page.setViewportSize({ width, height: 844 })
    const places = { days: 30, could: [{ id: 'x1', name: 'docs.your-company.com', project: 'web-shop', why: 'It stopped this project 6 times in the last 30 days.', again: false }, { id: 'x2', name: 'handbook.your-company.com', project: 'billing-api', why: 'You trust it now, and your agents use it. That ends on 2027-01-04.', again: true }], trusted: [{ id: 'api.your-company.com', name: 'api.your-company.com', projects: ['web-shop', 'docs', 'billing-api', 'tools'], until: now + 20 * 86_400_000 }] }
    const { errors, posts } = await open(page, LIVE, [])
    await page.route(`${AT}/sites`, (r) => r.fulfill({ json: places }))
    await page.reload()
    const door = page.getByRole('button', { name: 'See the 2 sites' })
    await expect(door).toBeVisible()
    await page.screenshot({ path: info.outputPath(`door-${width}.png`), fullPage: true })
    await door.click()
    await expect(page.getByRole('heading', { name: 'Sites you trust.' })).toBeVisible()
    await page.screenshot({ path: info.outputPath(`sites-${width}.png`), fullPage: true })
    expect(await fits(page)).toBe(true)
    const docs = page.getByRole('region', { name: 'docs.your-company.com in web-shop' })
    await docs.getByRole('button', { name: 'Trust for 30 days' }).click()
    await expect(docs.getByRole('heading', { name: 'Can a stranger write there?' })).toBeVisible()
    await page.screenshot({ path: info.outputPath(`stranger-${width}.png`) })
    expect(posts).toEqual([])
    await docs.getByRole('button', { name: 'Go back' }).click()
    await docs.getByRole('button', { name: 'Don\'t suggest' }).click()
    await expect.poll(() => posts).toEqual([['/never', { id: 'x1' }]])
    await page.getByRole('region', { name: 'You trust api.your-company.com' }).getByRole('button', { name: 'Stop trusting' }).click()
    await expect.poll(() => posts[1]).toEqual(['/untrust', { id: 'api.your-company.com' }])
    expect(errors).toEqual([])
  })

  test(`requests and questions can be cleared, one or all, at once, at ${width}px`, async ({ page }, info) => {
    await page.setViewportSize({ width, height: 844 })
    const old = { ...CALL, id: '4567abcd', mac: 'n', at: now - 58 * 60_000 }
    const calls: object[] = [CALL, old, { ...CALL, id: '89ababcd', mac: 'o' }]
    let asks: object[] = [{ id: 'q1', at: now, app: 'Claude Code', project: 'web-shop', folder: '/home/me/web-shop', outside: false }]
    const { errors, posts } = await open(page, LIVE, calls, '', () => asks)
    // The computer takes its time, and the page does not wait for it.
    let answer = { say: 'Cleared. Nothing was allowed.', done: true }
    await page.route(`${AT}/clear`, async (r) => {
      posts.push(['/clear', r.request().postDataJSON()])
      await new Promise((ok) => setTimeout(ok, 1500))
      await r.fulfill({ json: answer })
    })
    const fast = { timeout: 700 }
    const one = page.getByRole('button', { name: 'Clear this request without allowing it' })
    await page.screenshot({ path: info.outputPath(`clear-${width}.png`), fullPage: true })
    expect(await fits(page)).toBe(true)
    await one.nth(1).click()
    await expect(page.getByRole('heading', { name: '3 things need you.' })).toBeVisible(fast)
    await page.getByRole('button', { name: /^Clear this question from your phone/ }).click()
    await expect(page.getByRole('heading', { name: '2 things need you.' })).toBeVisible(fast)
    await expect(tab(page, /^Needs you/)).toContainText('2')
    await page.getByRole('button', { name: 'Clear all 2 without allowing any' }).click()
    await expect(page.getByRole('heading', { name: 'Nothing needs you.' })).toBeVisible(fast)
    expect(posts).toEqual([['/clear', { calls: [{ id: '4567abcd', mac: 'n' }] }], ['/clear', { calls: [], asks: ['q1'] }], ['/clear', { calls: [{ id: '0123abcd', mac: 'm' }, { id: '89ababcd', mac: 'o' }] }]])
    // An older look at the computer does not bring them back.
    await page.waitForTimeout(3500)
    await expect(page.getByRole('heading', { name: 'Nothing needs you.' })).toBeVisible()
    // The same command, refused again later, is a new request. When the computer does not clear it, it comes back and says so.
    asks = []
    calls.splice(0, 3, { ...CALL, at: Date.now() })
    await expect(one).toBeVisible({ timeout: 5000 })
    answer = { say: 'this request has changed. Look at it again', done: false }
    await one.click()
    await expect(one).toHaveCount(0, fast)
    await expect(one).toBeVisible({ timeout: 3000 })
    await expect(page.locator('#state')).toHaveText('this request has changed. Look at it again')
    expect(errors).toEqual([])
  })

  test(`the phone app shows what needs you, the agents and what happened, at ${width}px`, async ({ page }, info) => {
    await page.setViewportSize({ width, height: 844 })
    const shot = (name: string, fullPage = false) => page.screenshot({ path: info.outputPath(`${name}-${width}.png`), fullPage })
    const { errors, posts } = await open(page)
    await expect(page.getByRole('heading', { name: 'One thing needs you.' })).toBeVisible()
    await shot('asks')
    expect(await fits(page)).toBe(true)

    await tab(page, /^Live/).click()
    // The minutes go on while the tests run, and a slow computer needs some.
    await expect(page.getByText(/^Working for 1 h 1\d min$/)).toBeVisible()
    await expect(page.getByText('Finished after 12 min')).toBeVisible()
    await expect(page.getByRole('heading', { name: '3 agents on your computer.' })).toBeVisible()
    const shop = page.getByRole('region', { name: 'Claude Code in web-shop' })
    await expect(shop).toContainText('It read docs.example.com')
    await expect(shop.getByRole('listitem')).toHaveCount(2)
    await shop.getByRole('button', { name: 'Show 1 more' }).click()
    await expect(shop.getByRole('listitem')).toHaveCount(3)
    await shot('live', true)
    expect(await fits(page)).toBe(true)

    const billing = page.getByRole('region', { name: 'Codex in billing-api' })
    await billing.getByRole('button', { name: 'Stop this agent' }).click()
    await expect(billing.getByRole('heading', { name: 'Stop this agent?' })).toBeVisible()
    await shot('stop')
    await billing.getByRole('button', { name: 'Go back' }).click()
    expect(posts).toEqual([])
    await billing.getByRole('button', { name: 'Stop this agent' }).click()
    await billing.getByRole('button', { name: 'Yes, stop it' }).click()
    await expect(page.getByRole('heading', { name: 'Stopped. It waits for you.' })).toBeVisible()
    expect(posts).toEqual([['/halt', { id: 'b'.repeat(16) }]])

    await expect(page.locator('#moment')).toBeHidden()
    await tab(page, /^Away/).click()
    await expect(page.getByRole('heading', { name: 'While you were away.' })).toBeVisible()
    await expect(page.locator('.sums')).toContainText('61')
    await shot('away', true)
    expect(await fits(page)).toBe(true)
    await page.getByRole('button', { name: 'One thing needs you' }).click()
    await expect(page.getByRole('button', { name: 'Allow once' })).toBeVisible()
    expect(errors).toEqual([])
  })
}

test('the phone app is calm with nothing to show, and an alert opens the right page', async ({ page }, info) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const { errors } = await open(page, { since: now, agents: [], refused: [], ran: 0, failed: 0, stopped: 0, answers: [], answered: 0 }, [], '#away')
  await expect(page.getByText('Nothing has happened yet.')).toBeVisible()
  await page.screenshot({ path: info.outputPath('empty-away.png') })
  await tab(page, /^Live/).click()
  await expect(page.getByRole('heading', { name: 'No agents yet.' })).toBeVisible()
  await tab(page, /^Needs you/).click()
  await expect(page.getByRole('heading', { name: 'Nothing needs you. Enjoy your coffee.' })).toBeVisible()
  await page.screenshot({ path: info.outputPath('empty-asks.png'), fullPage: true })
  expect(errors).toEqual([])
})

test('a question looks like no request: choices and a send button, and nothing to allow', async ({ page }, info) => {
  await page.setViewportSize({ width: 320, height: 844 })
  const bad = '<img src=x onerror=alert(1)>'
  let asks: object[] = [{ id: 'q1', at: now - 60_000, app: 'Claude Code', project: 'web-shop', folder: '/home/me/web-shop', outside: true, asked: [{ question: `Which database should the tests use? ${bad}`, options: [{ label: 'SQLite in memory', about: 'Fast, and nothing to set up.' }, { label: 'Postgres in a container' }] }] }]
  const { errors, posts } = await open(page, { ...LIVE, agents: [{ ...agents[0], state: 'asking' }] }, [], '', () => asks)
  const card = page.getByRole('region', { name: 'Question from Claude Code in web-shop' })
  await expect(card.getByRole('heading', { name: 'Your agent has a question' })).toBeVisible()
  await expect(card).toContainText('Your agent wrote this:')
  await expect(card).toContainText('has read outside content')
  expect([await page.getByRole('button', { name: /allow|deny/i }).count(), await page.locator('#body img').count()]).toEqual([0, 0])
  const send = card.getByRole('button', { name: 'Send answer' })
  await expect(send).toBeDisabled()
  await card.getByText('Postgres in a container').click()
  await expect(send).toBeEnabled()
  // Drawn again meanwhile, the choice stays.
  asks = [...asks, { id: 'q2', at: now, app: 'Claude Code', project: 'docs', outside: false }]
  await expect(page.getByRole('heading', { name: '2 things need you.' })).toBeVisible({ timeout: 8000 })
  await expect(card.getByRole('radio', { name: 'Postgres in a container' })).toBeChecked()
  await expect(page.getByRole('region', { name: 'Question from Claude Code in docs' })).toContainText('It waits at your computer')
  await page.screenshot({ path: info.outputPath('question.png'), fullPage: true })
  expect(await fits(page)).toBe(true)
  await send.click()
  await expect.poll(() => posts).toEqual([['/pick', { id: 'q1', picks: [1] }]])
  // The tabs wait until the answer is through.
  await expect(page.getByRole('heading', { name: 'Answered. Back to work.' })).toBeVisible()
  await expect(page.locator('#moment')).toBeHidden()
  await tab(page, /^Live/).click()
  await expect(page.getByRole('region', { name: 'Claude Code in web-shop', exact: true }).getByText('Has a question')).toBeVisible()
  await page.getByRole('button', { name: 'See its question' }).click()
  // Answered at the computer.
  asks = []
  await expect(page.getByRole('heading', { name: 'Nothing needs you. Enjoy your coffee.' })).toBeVisible({ timeout: 8000 })
  expect(errors).toEqual([])
})

test('what an agent wrote stays text', async ({ page }) => {
  const bad = '<img src=x onerror=alert(1)>'
  const { errors } = await open(page, { ...LIVE, agents: [{ ...agents[1], project: bad, locked: [bad], steps: [step(0, bad, bad, 'ran')] }] }, [], '#live')
  await expect(page.getByRole('heading', { name: bad })).toBeVisible()
  expect([await page.locator('#body img').count(), errors]).toEqual([0, []])
})
