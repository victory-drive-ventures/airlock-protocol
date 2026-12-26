// SPDX-License-Identifier: Apache-2.0
import { expect, test } from '@playwright/test'

// Requests made by the service worker can't be intercepted, and these tests need a file to go missing.
test.use({ serviceWorkers: 'block' })

const FILE = /\/assets\/DocsPanel-[^/]+\.js$/
const docs = { name: 'Docs', exact: true }

test('a page whose file is missing once reloads by itself and opens', async ({ page }) => {
  let asked = 0
  await page.route(FILE, (route) => (asked++ === 0 ? route.fulfill({ status: 404, body: 'gone' }) : route.continue()))
  await page.goto('/')
  await page.getByRole('button', docs).click()
  await expect(page.getByRole('heading', { name: /How AirLock works/ })).toBeVisible()
  await expect(page).toHaveURL(/view=docs$/)
  expect(asked).toBe(2)
})

test('a page whose file stays missing says so, without a reload loop, and other pages still work', async ({ page }) => {
  let loads = 0
  page.on('load', () => loads++)
  await page.route(FILE, (route) => route.fulfill({ status: 404, body: 'gone' }))
  await page.goto('/')
  await page.getByRole('button', docs).click()
  await expect(page.getByRole('alert')).toContainText('This page didn’t load')
  await page.waitForTimeout(1500)
  expect(loads).toBe(2)
  await page.getByRole('button', { name: 'Guide', exact: true }).click()
  await expect(page.getByRole('heading', { name: /Short answers/ })).toBeVisible()
  await page.unroute(FILE)
  await page.getByRole('button', docs).click()
  await page.getByRole('button', { name: 'Refresh the page' }).click()
  await expect(page.getByRole('heading', { name: /How AirLock works/ })).toBeVisible()
})

test('offline, a page that was never opened says so and does not reload', async ({ page, context }) => {
  await page.goto('/')
  let loads = 0
  page.on('load', () => loads++)
  await context.setOffline(true)
  await page.getByRole('button', docs).click()
  await expect(page.getByRole('alert')).toBeVisible()
  expect(loads).toBe(0)
})
