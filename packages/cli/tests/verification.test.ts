// SPDX-License-Identifier: Apache-2.0
// The checker that shares no code with AirLock has to agree with it: on the examples, and on what this build writes.
import { spawnSync } from 'node:child_process'
import { join, resolve } from 'node:path'
import { expect, it } from 'vitest'
import { buildPackage, run, tempDir } from './helpers'

const check = (...args: string[]) => spawnSync(process.execPath, [resolve('verification/check.mjs'), ...args], { encoding: 'utf8', windowsHide: true })

it('judges every example as its page says', () => {
  const r = check()
  expect([r.status, r.stderr]).toEqual([0, expect.not.stringContaining('Error')])
  expect(r.stdout).toContain('All as expected.')
  expect([r.stdout.match(/refused: /g)?.length, r.stdout.match(/^ok {7}CAN'T SEE/gm)?.length]).toEqual([14, 2])
})

it('accepts the records that this build makes', async () => {
  const entry = buildPackage('cli'), state = tempDir(), env = { AIRLOCK_STATE_DIR: state }
  for (let i = 0; i < 2; i++) {
    await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 's', tool_name: 'Read', tool_use_id: `t${i}`, tool_input: { file_path: 'a' } }), env)
    expect((await run(entry, ['receipt', 'seal', '--ledger', 'opfs'], '', env)).code).toBe(0)
  }
  const r = check('--state', join(state))
  expect([r.status, r.stdout]).toEqual([0, expect.stringMatching(/^ok +2 receipts, 2 seals/)])
}, 60_000)
