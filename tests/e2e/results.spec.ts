// SPDX-License-Identifier: Apache-2.0
import { expect, test } from '@playwright/test'

for (const width of [1440, 390]) {
  test(`the front page shows the test results with what gets through at ${width}px`, async ({ page }, info) => {
    await page.setViewportSize({ width, height: 900 })
    await page.goto('/')
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Check what your coding agents do before they do it.')
    const proof = page.getByRole('region', { name: 'Check it yourself' })
    await expect(proof.getByRole('link', { name: 'See the benchmark' })).toBeVisible()
    await expect(proof.getByText(/^airlock \[airlock\.devops\.code\.shell_and_deploy_gate\.deny\] DENY: /)).toBeVisible()
    await expect(proof.getByText('npx -y @victorydriveventures/airlock-mcp@latest selftest', { exact: true })).toBeVisible()
    await expect(proof.getByRole('button', { name: 'Copy: Run the test cases' })).toBeVisible()
    // The refusal explains AirLock, so it comes before the command.
    await expect(proof.getByRole('heading', { level: 3 })).toHaveText(['What a refusal says', 'Run our test cases on your computer'])
    // On a computer the whole block is on the first screen; on a phone, the link is.
    await expect(width > 1000 ? proof : proof.getByRole('link')).toBeInViewport({ ratio: 1 })
    const band = page.getByRole('region', { name: 'We attacked it ourselves' })
    await expect(band.getByText('0 of 74', { exact: true })).toBeVisible()
    // Four goals that new tricks reached the first time. docs.test.ts compares these numbers with the benchmark page.
    await expect(band.getByRole('definition')).toHaveText(Array(4).fill(/^[1-9]\d* of \d+$/))
    await expect(band.getByText('New tricks that worked the first time we tried them. Zero is best. We then closed these, but the next new trick can work too.')).toBeVisible()
    // How AirLock did beside other tools, how often it stops ordinary work, and why not to take the numbers at face value.
    const compared = page.getByRole('region', { name: /four other tools/ })
    await expect(compared.getByRole('rowheader')).toHaveCount(6)
    await expect(compared.getByRole('rowheader').first()).toContainText('AirLock')
    await expect(compared.getByText(/^\d+\.\d%$/)).toHaveCount(2)
    await expect(compared.getByText(/not an independent result/)).toBeVisible()
    await expect(page.getByRole('region', { name: /A page tells your agent/ }).getByRole('listitem')).toHaveCount(3)
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
    await page.screenshot({ path: info.outputPath('front.png'), fullPage: true })
    await band.getByRole('button', { name: 'See what each test did' }).click()
    await expect(page).toHaveURL(/view=docs&topic=results|topic=results/)
    await expect(page.locator('#docs-results')).toBeInViewport()
  })
}
