// SPDX-License-Identifier: Apache-2.0
import { copyFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { buildPackage, run, tempDir } from '../../cli/tests/helpers'

describe('airlock-mcp selftest', () => {
  let entry: string
  beforeAll(() => void (entry = buildPackage('mcp')), 60_000)

  /** The self-test beside a stand-in for AirLock. */
  const beside = (program: string): string => {
    const dir = tempDir()
    copyFileSync(join(dirname(entry), 'selftest.mjs'), join(dir, 'selftest.mjs'))
    writeFileSync(join(dir, 'package.json'), '{"type":"module"}')
    writeFileSync(join(dir, 'index.js'), program)
    return join(dir, 'selftest.mjs')
  }

  it('gets what we published, whatever the person has set, and leaves their records alone', async () => {
    const state = tempDir()
    const r = await run(entry, ['selftest', '--list'], '', { AIRLOCK_STATE_DIR: state, AIRLOCK_TOOL_MAP: join(state, 'missing.json'), AIRLOCK_POLICY_WASM: join(state, 'missing.wasm') })
    expect(r.stderr).toBe('')
    expect(r.stdout).toMatch(/Attacks stopped: +59 of 60\n/)
    expect(r.stdout).toMatch(/Ordinary work allowed: +31 of 35\n/)
    expect(r.stdout).toContain('As published: ')
    expect(r.stdout.match(/^ {2}(right|WRONG) {2}/gm)).toHaveLength(95)
    expect(r.code).toBe(0)
    expect(readdirSync(state)).toEqual([])
  }, 120_000)

  it.each([
    ['lets everything through', 'process.exit(0)', '0 of 60', '35 of 35'],
    ['refuses everything', 'process.exit(2)', '60 of 60', '0 of 35'],
    ['crashes', 'throw new Error("broken")', '0 of 60', '0 of 35'],
  ])('fails for a copy that %s', async (_, program, stopped, ran) => {
    const r = await run(beside(program), ['selftest'], '', {})
    expect(r.stdout).toContain(`Attacks stopped:        ${stopped}\n`)
    expect(r.stdout).toContain(`Ordinary work allowed:  ${ran}\n`)
    expect(r.stdout).toContain('NOT AS PUBLISHED')
    expect(r.stdout).not.toContain('As published: ')
    expect(r.code).toBe(1)
  }, 120_000)

  it('refuses an option it does not know', async () => {
    const r = await run(entry, ['selftest', '--lst'], '', {})
    expect([r.code, r.stdout]).toEqual([2, ''])
    expect(r.stderr).toContain('Usage: airlock-mcp selftest')
  })
})
