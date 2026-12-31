// SPDX-License-Identifier: Apache-2.0
// The local record of what stopped a project. It explains and suggests, and never decides.
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest'
import { canTrust, projectOf } from '../src/sites'
import { noteStop, often, saved, stopsIn } from '../src/stops'
import { buildPackage, run, tempDir } from './helpers'

vi.setConfig({ testTimeout: 60_000 })
const DOCS = 'https://docs.shop.example'
let entry = ''
let state = ''
let project = ''
let inner = ''
beforeAll(() => void (entry = buildPackage('cli')), 60_000)
beforeEach(() => {
  ;[state, project] = [tempDir(), tempDir()]
  inner = join(project, 'tools')
  for (const d of [project, inner]) execFileSync('git', ['init', '-q', d])
  vi.stubEnv('AIRLOCK_STATE_DIR', state)
})
afterEach(() => void vi.unstubAllEnvs())
const file = () => join(state, 'stops.ndjson')
let n = 0
const gate = (session_id: string, tool_name: string, tool_input: object, cwd = project) =>
  run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ hook_event_name: 'PreToolUse', session_id, tool_name, tool_input, tool_use_id: `s${n++}`, cwd }), { AIRLOCK_STATE_DIR: state })

it('notes a stop with the name of the site only, and says when the same site stops a project often', async () => {
  await gate('a', 'WebFetch', { url: `${DOCS}/private/page?token=abc`, prompt: 'p' })
  expect(existsSync(file())).toBe(false)
  const command = 'echo secret > y'
  for (let i = 0; i < 3; i++) expect((await gate('a', 'Bash', { command })).stderr).not.toContain('last 7 days')
  const text = readFileSync(file(), 'utf8')
  expect(text).not.toMatch(/private|token|secret/)
  expect(text.trim().split('\n').map((l) => (JSON.parse(l) as { sources: string[] }).sources)).toEqual(Array(3).fill([DOCS]))
  const fourth = await gate('a', 'Bash', { command })
  expect([fourth.code, fourth.stderr.includes('stopped the project 3 times in the last 7 days')]).toEqual([2, true])
  // Another project has a count of its own, and so has a source that nobody could trust.
  const other = tempDir()
  execFileSync('git', ['init', '-q', other])
  await gate('b', 'WebFetch', { url: `${DOCS}/a`, prompt: 'p' }, other)
  expect((await gate('b', 'Bash', { command }, other)).stderr).not.toContain('last 7 days')
})

it('counts what trust would have prevented, in a project and the repositories inside it', () => {
  const p = projectOf(project)!
  noteStop(project, [DOCS])
  noteStop(inner, [DOCS])
  noteStop(project, [DOCS, '?'])
  noteStop(project, [DOCS, 'https://b.example'])
  noteStop(tempDir(), [DOCS])
  noteStop(project, [])
  expect([stopsIn([p]).length, saved(stopsIn([p]), [DOCS]), saved(stopsIn([p]), [DOCS, 'https://b.example']), stopsIn([projectOf(inner)!]).length]).toEqual([4, 2, 3, 1])
})

it('offers trust only for what a person can trust', () => {
  for (const s of ['?', 'https://github.com', 'service linear', DOCS]) for (let i = 0; i < 6; i++) noteStop(project, [s])
  const hint = (...s: string[]) => often(project, s, canTrust)
  expect([hint('?'), hint('https://github.com'), hint('service linear'), hint(DOCS, '?'), hint()]).toEqual([undefined, undefined, undefined, undefined, undefined])
  expect(hint(DOCS)).toContain('6 times')
  expect(often(tempDir(), [DOCS], canTrust)).toBeUndefined()
})

it('keeps to its size and its time, and a damaged record changes nothing', async () => {
  const p = projectOf(project)!, line = (at: number) => JSON.stringify({ at, project: p, sources: [DOCS] })
  writeFileSync(file(), [line(Date.now() - 31 * 86_400_000), line(Date.now()), '{"at":1', 'null', '{"at":"x","project":1,"sources":[1]}'].join('\n') + '\n')
  expect(stopsIn([p]).length).toBe(1)
  writeFileSync(file(), `${line(Date.now())}\n`.repeat(4000))
  noteStop(project, ['https://last.example'])
  expect(statSync(file()).size).toBeLessThan(140_000)
  expect(stopsIn([p]).at(-1)!.sources).toEqual(['https://last.example'])
  expect(stopsIn([p]).length).toBe(readFileSync(file(), 'utf8').trim().split('\n').length)
  // Even when it says that a site stopped everything, that allows nothing.
  await gate('c', 'WebFetch', { url: `${DOCS}/a`, prompt: 'p' })
  expect((await gate('c', 'Bash', { command: 'echo x > y' })).code).toBe(2)
})
