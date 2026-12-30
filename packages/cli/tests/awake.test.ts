// SPDX-License-Identifier: Apache-2.0
import { spawnSync } from 'node:child_process'
import { expect, it } from 'vitest'
import { awake, keeper, sleeps } from '../src/awake'

it('has a program of the system for each system, and none where there is none', () => {
  expect(keeper('darwin', () => true)![0]).toBe('/usr/bin/caffeinate')
  expect(keeper('linux', () => true)![0]).toBe('/usr/bin/systemd-inhibit')
  expect(keeper('win32', () => true)![0]).toMatch(/powershell\.exe$/)
  for (const p of ['darwin', 'linux', 'win32']) expect(keeper(p, () => false)).toBeUndefined()
})

it('starts what this computer has, and ends it again', async () => {
  const program = keeper()
  if (!program || (process.platform === 'linux' && spawnSync(program[0], ['--what=idle', 'true']).status !== 0)) return
  const stop = await awake.start(program)
  expect(stop).toBeTypeOf('function')
  stop!()
}, 30_000)

it('says no when the program does not work', async () => {
  expect(await awake.start([process.execPath, ['-e', 'process.exit(1)']])).toBeUndefined()
  expect(await awake.start(['/no/such/program', []])).toBeUndefined()
})

it('notices that the computer slept, and not that a step took a little longer', () => {
  const look = sleeps(2000), now = Date.now()
  expect([look(now + 2000), look(now + 30_000), look(now + 630_000)]).toEqual([undefined, undefined, { from: now + 30_000, to: now + 630_000 }])
})
