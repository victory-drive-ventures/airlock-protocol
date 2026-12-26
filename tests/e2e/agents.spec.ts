// SPDX-License-Identifier: Apache-2.0
import { connectStep } from '../../src/lib/agent-steps.mjs'
import { expect, test } from '@playwright/test'
import data from '../../src/lib/agents.json' with { type: 'json' }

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
      await expect(page.getByRole('heading', { name: `Set up ${a.name}` })).toBeVisible()
      await expect(page).toHaveURL(new RegExp(`view=agents&tool=${a.id}$`))
      await expect(page.locator('pre').filter({ hasText: connectStep(a, data).code })).toBeVisible()
    }
    for (const [tab, heading] of [['AirReceipts', 'Your receipts'], ['Use cases', 'Give agents real work'], ['Guide', 'Short answers'], ['Docs', 'How AirLock works'], ['Connect', 'Pick your tool']]) {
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

test('cloud and Slack are opt-in: closed at first, below the steps for this device', async ({ page, context }, info) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/?view=agents')
  const area = page.getByRole('region', { name: 'Beyond your device' })
  const [cloud, slack] = [area.getByRole('button', { name: /^Claude Code in the cloud/ }), area.getByRole('button', { name: /^Claude in Slack/ })]
  for (const b of [cloud, slack]) await expect(b).toHaveAttribute('aria-expanded', 'false')
  await expect(area.locator('pre')).toHaveCount(0)
  // Slack is not supported, so it says so without being opened, and offers no command.
  await expect(slack).toContainText('Not supported yet')
  await slack.click()
  await expect(area.getByText('There is nothing to turn on today.')).toBeVisible()
  await expect(area.locator('pre')).toHaveCount(0)
  await cloud.click()
  await expect(area.getByText('not on your device')).toBeVisible()
  await area.getByRole('button', { name: 'Copy: Add AirLock to a repository' }).click()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(`${data.npm} connect claude-code --cloud`)
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
  await area.screenshot({ path: info.outputPath('opt-ins.png') })
})

test('docs: the contents, a shared link and the guide all lead to the right section', async ({ page }) => {
  await page.goto('/?view=docs')
  const contents = page.getByRole('navigation', { name: 'Docs contents' })
  for (const name of await contents.getByRole('button').allInnerTexts()) {
    await contents.getByRole('button', { name, exact: true }).click()
    const title = page.getByRole('heading', { level: 3, name, exact: true })
    await expect(title).toBeFocused()
    await expect(title).toBeInViewport()
  }
  await expect(page).toHaveURL(/view=docs&topic=limits$/)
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
  const band = page.getByRole('region', { name: /See what your agents did/ })
  await expect(band.getByText('Example data')).toBeVisible()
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
    `${npm} receipts --watch`,
    `${npm} receipts --daybreak`,
    `schtasks /create /tn "AirReceipts" /sc daily /st 08:00 /tr "cmd /c npx -y @victorydriveventures/airlock-mcp receipts --daybreak"`,
    'npm install -g @victorydriveventures/airlock-mcp',
    `${npm} receipt verify --ledger opfs`,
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
