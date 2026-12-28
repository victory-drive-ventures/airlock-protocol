// SPDX-License-Identifier: Apache-2.0
// The checker that shares no code with AirLock has to agree with it: on the examples, and on what this build writes.
import { spawn, spawnSync } from 'node:child_process'
import { copyFileSync, cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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

const script = (file: string, ...args: string[]) => spawnSync(process.execPath, [file, ...args], { encoding: 'utf8', windowsHide: true })

it('asks the shipped policy the same questions, from a copy of the folder alone', () => {
  expect(readFileSync('verification/fixtures/policy.wasm').equals(readFileSync('public/policy.wasm'))).toBe(true)
  const alone = join(tempDir(), 'verification')
  cpSync('verification', alone, { recursive: true })
  expect(script(join(alone, 'policy.mjs')).stdout).toMatch(/^same [\s\S]*All 34 as expected\.\n$/)
  expect(script(join(alone, 'check.mjs')).stdout).toContain('All as expected.')
  const text = readFileSync('public/policy.wasm').toString('latin1')
  writeFileSync(join(alone, 'other.wasm'), Buffer.from(text.replaceAll('INTERNAL_VERIFIED', 'INTERNAL_VERIFIEX'), 'latin1'))
  const other = script(join(alone, 'policy.mjs'), '--policy', join(alone, 'other.wasm'))
  expect([other.status, other.stdout]).toEqual([1, expect.stringMatching(/^ANOTHER [\s\S]*WRONG\n$/)])
})

it('puts a misbehaving server behind this build', () => {
  const r = script('verification/relay.mjs', buildPackage('mcp'))
  expect([r.status, r.stdout]).toEqual([0, expect.stringContaining('All 23 as expected.')])
}, 90_000)

it('the policy proxy ends, and ends its server, when the client leaves', async () => {
  // Beside the policy, inside the repository, so that it finds opa-wasm.
  const dir = mkdtempSync(resolve('node_modules/.proxy-'))
  try {
    copyFileSync('scripts/airlock-mcp-proxy.mjs', join(dir, 'proxy.mjs'))
    copyFileSync('public/policy.wasm', join(dir, 'policy.wasm'))
    writeFileSync(join(dir, 'server.cjs'), "process.stdin.resume().on('end', () => require('fs').writeFileSync(__dirname + '/ended', ''))")
    const p = spawn(process.execPath, [join(dir, 'proxy.mjs'), '--', process.execPath, join(dir, 'server.cjs')], { stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true })
    p.stdin.end()
    expect(await new Promise((done) => p.on('close', done))).toBe(0)
    expect(readFileSync(join(dir, 'ended'), 'utf8')).toBe('')
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 })
  }
}, 30_000)
