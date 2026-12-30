// SPDX-License-Identifier: Apache-2.0
// Only a person may approve: not a terminal that an agent opened, and not a program that takes the list of passkeys away.
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeAll, expect, it, vi } from 'vitest'
import { runApprove } from '../src/approve'
import { agentAround, around, terminal } from '../src/person'
import { atDesk } from './desk'
import { buildPackage, run, tempDir } from './helpers'

vi.setConfig({ testTimeout: 60_000 })
let entry = ''
beforeAll(() => void (entry = buildPackage('cli')), 60_000)
afterEach(() => vi.unstubAllEnvs())
const RISKY = { command: 'rm -rf ~' }
const gate = (dir: string, tool_input: object = RISKY) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 's', tool_name: 'Bash', tool_input }), { AIRLOCK_STATE_DIR: dir, AIRLOCK_TOOL_MAP: '' })
const codeOf = (text: string) => /approve ([0-9a-f]{8})/.exec(text)![1]!

it('makes a passkey on the first yes, and nothing counts without one', async () => {
  const dir = tempDir()
  const id = codeOf((await gate(dir)).stderr)
  // What a program would write in place of the person.
  const said = await atDesk(dir, () => runApprove([id]), false)
  expect([said, existsSync(join(dir, 'grants'))]).toEqual([{ code: 1, pages: 1 }, false])
  // One page to make it, and one to say yes. After that, one.
  expect(await atDesk(dir, () => runApprove([id]))).toEqual({ code: 0, pages: 2 })
  expect((await gate(dir)).code).toBe(0)
  const again = codeOf((await gate(dir)).stderr)
  expect(await atDesk(dir, () => runApprove([again]))).toEqual({ code: 0, pages: 1 })
})

it.each([
  ['gone', (f: string) => rmSync(f)],
  ['emptied', (f: string) => writeFileSync(f, '[]')],
  ['another one', (f: string) => writeFileSync(f, readFileSync(f, 'utf8').replace(/"x": "."/, '"x": "_').replace('this-computer', 'mine'))],
])('approves nothing when the list of passkeys is %s', async (_, change) => {
  const dir = tempDir()
  await atDesk(dir, async () => runApprove([codeOf((await gate(dir)).stderr)]))
  expect((await gate(dir)).code).toBe(0)
  const file = join(dir, 'passkeys.json'), good = readFileSync(file, 'utf8')
  change(file)
  const refused = await gate(dir)
  expect([refused.code, refused.stderr]).toEqual([2, expect.stringContaining('list of passkeys is gone')])
  // Ordinary work goes on.
  expect((await gate(dir, { command: 'npm test' })).code).toBe(0)
  writeFileSync(file, good)
  expect((await gate(dir)).stderr).toContain('approve ')
  // A list from a version that kept no note of it counts, and is noted now.
  rmSync(join(dir, 'passkeys-seen.json'))
  expect((await gate(dir)).stderr).toContain('approve ')
  expect(existsSync(join(dir, 'passkeys-seen.json'))).toBe(true)
  writeFileSync(join(dir, 'passkeys-seen.json'), '{')
  expect((await gate(dir)).stderr).toContain('list of passkeys is gone')
})

it('refuses a terminal that an agent opened', () => {
  const tty = [process.stdin.isTTY, process.stdout.isTTY], agent = around.agent
  try {
    process.stdin.isTTY = process.stdout.isTTY = true
    expect(terminal()).toBe(true)
    around.agent = agentAround
    vi.stubEnv('CLAUDECODE', '1')
    expect(() => terminal()).toThrow(/an agent started this terminal \(CLAUDECODE is set\)/)
  } finally {
    ;[process.stdin.isTTY, process.stdout.isTTY] = tty as [boolean, boolean]
    around.agent = agent
  }
})

it.runIf(process.platform === 'linux' && spawnSync('script', ['--version']).status === 0)('also sees the agent above a program that took its own marks away', () => {
  const dir = tempDir()
  // `script` opens a terminal, as a program of the agent could.
  const inTerminal = (mark: string) => spawnSync('script', ['-qec', `env -u CLAUDECODE '${process.execPath}' '${entry}' passkey add x; true`, '/dev/null'], { env: { PATH: process.env.PATH, HOME: dir, AIRLOCK_STATE_DIR: dir, ...(mark && { CLAUDECODE: mark }) }, encoding: 'utf8', timeout: 8000 }).stdout
  expect(inTerminal('1')).toContain('an agent started this terminal (CLAUDECODE is set)')
  expect(existsSync(join(dir, 'passkeys.json'))).toBe(false)
})
