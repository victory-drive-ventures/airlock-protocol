// SPDX-License-Identifier: Apache-2.0
import { connectStep } from '../../src/lib/agent-steps.mjs'
import { expect, test } from '@playwright/test'
import data from '../../src/lib/agents.json' with { type: 'json' }
import services from '../../src/lib/services.json' with { type: 'json' }

for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
  test(`a visitor reaches each tool's setup in one click at ${viewport.width}px`, async ({ page }, info) => {
    const errors: string[] = []
    page.on('pageerror', (e) => errors.push(e.message))
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
    await page.setViewportSize(viewport)
    await page.goto('/')
    const strip = page.getByRole('group', { name: 'Set up AirLock in your agent' })
    await expect(strip.getByRole('button')).toHaveText(data.agents.map((a) => a.name))
    await expect(strip.locator('svg')).toHaveCount(data.agents.length)
    for (const a of data.agents) {
      await page.getByRole('button', { name: 'AirLock, home' }).click()
      await strip.getByRole('button', { name: a.name }).click()
      await expect(page.getByRole('heading', { name: `Set up ${a.name}` })).toBeInViewport()
      await expect(page).toHaveURL(new RegExp(`view=agents&tool=${a.id}$`))
      await expect(page.locator('pre').filter({ hasText: connectStep(a, data).code })).toBeVisible()
    }
    for (const [tab, heading] of [['AirReceipts', 'Your receipts'], ['Use cases', 'Give agents real work'], ['Guide', 'Short answers'], ['Docs', 'How AirLock works'], ['Connect', 'One command']]) {
      await page.getByRole('navigation').getByRole('button', { name: tab, exact: true }).click()
      await expect(page.getByRole('heading', { name: new RegExp(heading) })).toBeVisible()
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
      await page.screenshot({ path: info.outputPath(`${tab}.png`), fullPage: true })
    }
    expect(errors).toEqual([])
  })
}

test('a shared link opens the right tool, and copy copies the exact command', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.goto('/?view=agents&tool=codex')
  await expect(page.getByRole('heading', { name: 'Set up Codex' })).toBeInViewport()
  await expect(page.getByRole('heading', { level: 1 })).toHaveCount(0)
  await page.getByRole('button', { name: 'Copy: Connect it' }).click()
  // Windows returns CRLF from the clipboard.
  expect((await page.evaluate(() => navigator.clipboard.readText())).replace(/\r\n/g, '\n')).toBe(connectStep(data.agents[1], data).code)
})

test('choosing a tool by keyboard moves focus to its steps, and all text meets 4.5:1 contrast', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/?view=agents')
  await page.getByRole('group', { name: 'Your agent' }).getByRole('button', { name: /^Devin CLI/ }).focus()
  await page.keyboard.press('Enter')
  const title = page.getByRole('heading', { name: 'Set up Devin CLI' })
  await expect(title).toBeFocused()
  await expect(title).toBeInViewport()
  for (const view of ['agents', 'receipts', 'use-cases', 'guide', 'docs']) {
    await page.goto(`/?view=${view}`)
    await expect(page.locator('main h2')).toBeVisible()
    const low = await page.evaluate(() => {
      const canvas = document.createElement('canvas').getContext('2d', { willReadFrequently: true })!
      const rgba = (css: string) => {
        canvas.clearRect(0, 0, 1, 1)
        canvas.fillStyle = css
        canvas.fillRect(0, 0, 1, 1)
        return [...canvas.getImageData(0, 0, 1, 1).data]
      }
      const lum = (c: number[]) => [0.2126, 0.7152, 0.0722].reduce((s, k, i) => s + k * (c[i]! / 255 <= 0.04045 ? c[i]! / 255 / 12.92 : ((c[i]! / 255 + 0.055) / 1.055) ** 2.4), 0)
      const behind = (e: Element | null): number[] => {
        for (let n = e; n; n = n.parentElement) {
          const c = rgba(getComputedStyle(n).backgroundColor)
          if (c[3] === 255) return c
        }
        return [0, 5, 3, 255]
      }
      return [...document.querySelectorAll('main *')]
        .filter((e) => [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent!.trim()) && e.getClientRects().length)
        .map((e) => {
          const [a, b] = [lum(rgba(getComputedStyle(e).color)), lum(behind(e))].sort((x, y) => y - x) as [number, number]
          return [e.textContent!.slice(0, 40), (a + 0.05) / (b + 0.05)] as const
        })
        .filter(([, ratio]) => ratio < 4.5)
    })
    expect(low, view).toEqual([])
  }
})

test('one command sets up everything, and the page says how to check it and undo it', async ({ page, context }, info) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/?view=agents')
  const quick = page.getByRole('region', { name: 'Set up AirLock' })
  await expect(quick.getByRole('heading', { name: 'Set up AirLock' })).toBeInViewport()
  for (const [label, command] of [['Set up AirLock', data.setup], ['Is it on?', `${data.setup} --check`], ['Take it off again', `${data.setup} --remove`]]) {
    await quick.getByRole('button', { name: `Copy: ${label}`, exact: true }).click()
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(command)
  }
  const it = page.getByRole('region', { name: 'Beyond your device' })
  await it.getByRole('button', { name: /^For IT teams/ }).click()
  await it.getByRole('button', { name: 'Copy: Set up AirLock for everyone on a computer' }).click()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(`${data.npm} connect claude-code --managed --services github,slack`)
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
  await page.screenshot({ path: info.outputPath('setup-390.png'), fullPage: true })
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.screenshot({ path: info.outputPath('setup-1440.png') })
})

for (const width of [1440, 390])
  test(`an institution gets the install script first, and the server lock as a separate part, at ${width}px`, async ({ page }, info) => {
    const errors: string[] = []
    page.on('pageerror', (e) => errors.push(e.message))
    await page.setViewportSize({ width, height: 900 })
    await page.goto('/?view=experiences')
    await page.getByRole('radio', { name: /Security & IT teams/ }).click()
    await page.getByRole('button', { name: /Devices & rollout/ }).first().click()
    const script = page.locator('pre').filter({ hasText: 'connect claude-code --managed' })
    await expect(script).toBeVisible()
    await page.getByRole('textbox', { name: /Connected services/ }).fill('github, slack')
    await expect(script).toContainText("--services 'github,slack'")
    await page.getByRole('textbox', { name: /Connected services/ }).fill("github'")
    await expect(page.getByText('Service names may only contain')).toBeVisible()
    await page.getByRole('textbox', { name: /Connected services/ }).fill('')
    await page.getByRole('button', { name: 'Detection script' }).click()
    await expect(page.locator('pre').filter({ hasText: '50-airlock.json' })).toBeVisible()
    await page.screenshot({ path: info.outputPath(`rollout-${width}.png`), fullPage: true })
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
    await page.getByRole('button', { name: /^Which MCP servers may start/ }).click()
    await expect(page.locator('pre').filter({ hasText: 'airlock-mcp-proxy.mjs' })).toBeVisible()
    expect(errors).toEqual([])
  })

test('cloud is opt-in: closed at first, below the steps for this device, and the guide answers for Slack', async ({ page, context }, info) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/?view=agents')
  const area = page.getByRole('region', { name: 'Beyond your device' })
  const cloud = area.getByRole('button', { name: /^Claude Code in the cloud/ })
  await expect(area.getByRole('button')).toHaveCount(2)
  await expect(cloud).toHaveAttribute('aria-expanded', 'false')
  await expect(area.locator('pre')).toHaveCount(0)
  await cloud.click()
  await expect(area.getByText('not on your device')).toBeVisible()
  await area.getByRole('button', { name: 'Copy: Add AirLock to a repository' }).click()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(`${data.npm} connect claude-code --cloud`)
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
  await area.screenshot({ path: info.outputPath('opt-ins.png') })
  await page.goto('/?view=guide')
  await expect(page.getByText('It does not work in Slack.')).toBeVisible()
})

test('docs: the contents, a shared link and the guide all lead to the right section', async ({ page }) => {
  await page.goto('/?view=docs')
  const contents = page.getByRole('navigation', { name: 'Docs contents' })
  // allInnerTexts does not wait: before the page has rendered it returns nothing, and no link would be tested.
  await expect(contents.getByRole('button').first()).toBeVisible()
  for (const name of await contents.getByRole('button').allInnerTexts()) {
    await contents.getByRole('button', { name, exact: true }).click()
    const title = page.getByRole('heading', { level: 3, name, exact: true })
    await expect(title).toBeFocused()
    await expect(title).toBeInViewport()
  }
  await expect(page).toHaveURL(/view=docs&topic=limits$/)
  await page.goto('/?view=docs&topic=tools')
  await expect(page.getByText(`${services.services.filter((s) => !s.tested).length} of them haven’t been tested live yet`)).toBeVisible()
  await page.goto('/?view=docs&topic=receipts')
  await expect(page.getByRole('heading', { level: 3, name: 'Receipts' })).toBeInViewport()
  await page.getByRole('button', { name: 'Quick answers in the Guide' }).click()
  await expect(page).toHaveURL(/view=guide$/)
  await page.getByRole('button', { name: 'Read the full docs' }).click()
  await expect(page.locator('main h2')).toHaveText('How AirLock works, in detail.')
})

test('receipts: the home page leads to the shortcuts, and each one copies a command the package accepts', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.goto('/')
  const band = page.getByRole('region', { name: 'Every agent. One place.' })
  await expect(band.getByText('Example data')).toBeVisible()
  const [now, decided] = ['What they do now', 'What AirLock decided'].map((name) => band.getByRole('list', { name }).getByRole('listitem'))
  await expect(now!).toHaveCount(3)
  await band.getByRole('button', { name: 'Codex' }).click()
  await expect(now!).toHaveText([/billing-api.*Codex/])
  await expect(decided!).toHaveText([/Codex.*Allowed/])
  await band.getByRole('button', { name: 'All agents' }).click()
  await expect(decided!).toHaveCount(4)
  await expect(band.getByRole('list', { name: 'Right where you code' }).getByRole('listitem')).toHaveText([/^Terminal/, /^VS Code/, /^IntelliJ IDEA/])
  await band.getByRole('button', { name: /See AirReceipts/ }).click()
  await expect(page).toHaveURL(/view=receipts$/)
  await expect(page.getByRole('heading', { name: 'Shortcuts' })).toBeVisible()
  await expect(page).toHaveTitle('AirLock: AirReceipts')
  const copied: string[] = []
  for (const b of await page.getByRole('main').getByRole('button', { name: /^Copy: / }).all()) {
    await b.click()
    copied.push(await page.evaluate(() => navigator.clipboard.readText()))
  }
  const npm = data.npm
  expect(copied).toEqual([
    `${npm} receipts`,
    `${npm} receipts --every-morning`,
    `${npm} receipts --watch`,
    `${npm} receipts --daily`,
    'npm install -g @victorydriveventures/airlock-mcp',
    `${npm} receipt verify --ledger opfs`,
    `${npm} receipt backup --folder "<your folder>"`,
    `${npm} receipt replay 12`,
  ])
  await page.goto('/?view=guide')
  await page.getByRole('button', { name: 'See all receipt shortcuts' }).click()
  await expect(page.getByRole('heading', { name: /Your receipts/ })).toBeVisible()
  await page.goto('/?view=docs&topic=receipts')
  await page.getByRole('button', { name: 'See AirReceipts' }).click()
  await expect(page).toHaveURL(/view=receipts$/)
})

test('every use case leads somewhere', async ({ page }) => {
  await page.goto('/?view=use-cases')
  await page.getByRole('button', { name: /^Check an MCP server:/ }).click()
  await expect(page).toHaveURL(/view=connect$/)
  await expect(page.getByRole('navigation').getByRole('button', { name: 'Check MCP tools', exact: true })).toHaveAttribute('aria-current', 'page')
})

for (const width of [1440, 390])
  test(`real services can be searched and filtered at ${width}px`, async ({ page }) => {
    const errors: string[] = []
    page.on('pageerror', (e) => errors.push(e.message))
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
    await page.setViewportSize({ width, height: 900 })
    await page.goto('/?view=connect')
    const region = page.getByRole('region', { name: 'Real services' })
    await region.getByRole('searchbox', { name: 'Search services' }).fill('intune')
    await expect(region.locator('button[data-service]')).toHaveCount(1)
    await region.getByRole('searchbox', { name: 'Search services' }).fill('no such service')
    await expect(region.getByText('No service matches.')).toBeVisible()
    await region.getByRole('searchbox', { name: 'Search services' }).fill('')
    await region.getByRole('button', { name: 'Security', exact: true }).click()
    await expect(region.locator('button[data-service]')).toHaveCount(services.services.filter((s) => s.category === 'Security').length)
    await region.getByRole('button', { name: 'All', exact: true }).click()
    expect(errors).toEqual([])
  })

// In parts, so that each stays quick and they can run side by side.
const PARTS = 5
for (const width of [1440, 390])
  for (let part = 0; part < PARTS; part++)
  test(`every service opens with its commands and rules at ${width}px, part ${part + 1}`, async ({ page }, info) => {
    const errors: string[] = []
    page.on('pageerror', (e) => errors.push(e.message))
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
    await page.setViewportSize({ width, height: 900 })
    await page.goto('/?view=connect')
    const region = page.getByRole('region', { name: 'Real services' })
    for (const s of services.services.filter((_, i) => i % PARTS === part)) {
      await page.getByRole('region', { name: 'Real services' }).locator(`button[data-service="${s.id}"]`).click()
      await expect(region.getByText(`Not tested on a real ${s.name} account yet.`)).toHaveCount(s.tested ? 0 : 1)
      await expect(page.getByRole('heading', { name: `Connect ${s.name}` })).toBeInViewport()
      await expect(page.locator('pre').filter({ hasText: `service add ${s.id}` })).toBeVisible()
      await expect(region.getByRole('dialog').locator('pre').filter({ hasText: data.setup })).toBeVisible()
      await expect(page.locator('pre').filter({ hasText: s.connect })).toBeVisible()
      await page.getByText(`Changes something: ${s.tools.change.length}`).click()
      await expect(region.getByRole('dialog').getByText('Refused', { exact: true })).toHaveCount((s.tools.change.length && s.tools.outside.length ? 1 : 0) + (s.tools.blocked.length ? 1 : 0))
      await expect(page.locator('details[open] p')).toHaveText(s.tools.change.join(', ') || 'None.')
      if (s.id === 'figma') await page.screenshot({ path: info.outputPath('details.png') })
      await region.getByRole('button', { name: 'Close' }).click()
      await expect(page.getByRole('dialog')).toHaveCount(0)
    }
    expect(errors).toEqual([])
  })

for (const width of [1440, 390])
  test(`the directory shows logos, examples and one set of commands at ${width}px`, async ({ page }, info) => {
    const errors: string[] = []
    page.on('pageerror', (e) => errors.push(e.message))
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
    await page.setViewportSize({ width, height: 900 })
    await page.goto('/?view=connect')
    const region = page.getByRole('region', { name: 'Real services' })
    // Escape closes it, and focus goes back to the card.
    await region.locator('button[data-service="stripe"]').click()
    await page.keyboard.press('Escape')
    await expect(region.locator('button[data-service="stripe"]')).toBeFocused()
    await expect(region.getByText('Each company picks its own tools')).toBeVisible()
    // Every logo loads, from this site.
    for (const img of await region.locator('img:visible').all()) await img.scrollIntoViewIfNeeded()
    expect(await region.locator('img').evaluateAll((all) => all.filter((i) => !(i as HTMLImageElement).src || (i as HTMLImageElement).naturalWidth === 0).length)).toBe(0)
    // Tested services come first, and only they are used as examples.
    const tested = services.services.filter((s) => s.tested)
    const order = await region.locator('button[data-service]').evaluateAll((all) => all.map((b) => (b as HTMLElement).dataset.service))
    expect(new Set(order.slice(0, tested.length))).toEqual(new Set(tested.map((s) => s.id)))
    expect(order).toHaveLength(services.services.length)
    await expect(region.locator('dl > div').first()).toHaveText(`tested live${tested.length}`)
    const examples = await region.getByRole('button', { name: /^Example: / }).evaluateAll((all) => all.map((b) => b.getAttribute('aria-label')!.slice(9)))
    expect(examples.filter((n) => !tested.some((s) => s.name === n))).toEqual([])
    // Each example at the top ends in a refusal, decided by the real policy.
    for (const b of await region.getByRole('button', { name: /^Example: / }).all()) {
      await b.click()
      await expect(region.getByRole('group', { name: 'See it decide' }).getByRole('listitem').last()).toContainText('Refused')
      await expect(region.getByRole('group', { name: 'See it decide' }).getByText('Refused', { exact: true })).toHaveCount(1)
    }
    await region.getByRole('button', { name: 'Example: GitHub' }).click()
    await region.getByRole('button', { name: 'Add Exa' }).click()
    await region.getByRole('button', { name: 'Add BigQuery' }).click()
    await region.getByRole('button', { name: 'Show the commands' }).click()
    await expect(page.locator('pre').filter({ hasText: 'service add bigquery' })).toContainText('service add exa')
    await page.screenshot({ path: info.outputPath('kit.png') })
    await region.getByRole('button', { name: 'Close' }).click()
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
    await page.screenshot({ path: info.outputPath('services.png'), fullPage: true })
    await page.getByRole('button', { name: 'Examples', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Containment map' })).toBeVisible()
    // The examples are the services tested live, with their real tools and rules.
    expect(await page.locator('button[data-example]').evaluateAll((all) => all.map((b) => (b as HTMLElement).dataset.example))).toEqual(tested.map((s) => s.id))
    for (const id of ['github', 'stripe', 'gmail']) await expect(page.locator(`button[data-example="${id}"]`)).toHaveAttribute('aria-pressed', 'true')
    await expect(page.locator('pre').filter({ hasText: 'service add stripe' })).toContainText('service add github')
    const github = tested.find((s) => s.id === 'github')!
    const names = Object.values(github.tools).flat()
    const change = page.getByText(github.tools.change[0], { exact: true })
    const row = page.locator('div.grid').filter({ has: change }).last()
    await expect(row.getByText('Sealed')).toBeVisible()
    await page.getByRole('switch', { name: 'The agent has read outside content' }).click()
    await expect(row.getByText('Pass')).toBeVisible()
    await page.getByRole('button', { name: `Show all ${names.length} GitHub tools` }).click()
    await expect(page.getByText(names.at(-1)!, { exact: true })).toBeVisible()
    for (const s of tested) if (!['github', 'stripe', 'gmail'].includes(s.id)) await page.locator(`button[data-example="${s.id}"]`).click()
    await expect(page.getByText(`${tested.length} added`)).toBeVisible()
    await page.getByRole('button', { name: 'Issue certificates' }).click()
    await expect(page.getByRole('button', { name: 'Re-issue' })).toBeVisible()
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
    await page.screenshot({ path: info.outputPath('examples.png') })
    await page.getByRole('button', { name: 'Bring your own', exact: true }).click()
    await expect(page.getByText('Ask me before money moves above')).toBeVisible()
    expect(errors).toEqual([])
  })
