// SPDX-License-Identifier: Apache-2.0
// Copies of the databases in a project, made before commands, for a person who switched that on.
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest'
import { keepDatabases, tooMany } from '../src/databases'
import { runSaved } from '../src/saved'
import { buildPackage, run, tempDir } from './helpers'

const said = vi.hoisted(() => ({ text: '' }))
vi.mock('../src/io', async (real) => ({ ...(await real<typeof import('../src/io')>()), out: (t: string) => void (said.text += t), err: (t: string) => void (said.text += t) }))
vi.setConfig({ testTimeout: 60_000 })
const HEAD = 'SQLite format 3\0'
let [entry, state, project] = ['', '', '']
const tty = [process.stdin.isTTY, process.stdout.isTTY]
const put = (f: string, text: string) => writeFileSync(join(project, f), text)
const get = (f: string) => readFileSync(join(project, f), 'utf8')
const saved = () => (existsSync(join(state, 'saved')) ? readdirSync(join(state, 'saved')) : [])
const copy = (id = saved()[0]!) => JSON.parse(readFileSync(join(state, 'saved', id, 'copy.json'), 'utf8')) as { files: string[]; left: string[] }
const on = () => runSaved(['databases', 'on'])
beforeAll(() => void (entry = buildPackage('cli')), 60_000)
beforeEach(() => {
  ;[state, project, said.text] = [tempDir(), join(tempDir(), 'app'), '']
  mkdirSync(join(project, 'data'), { recursive: true })
  vi.stubEnv('AIRLOCK_STATE_DIR', state)
  process.stdin.isTTY = process.stdout.isTTY = true
  execFileSync('git', ['init', '-q', project])
  put('.gitignore', '*.db\n')
  put('data/shop.db', `${HEAD}orders`)
})
afterEach(() => {
  vi.unstubAllEnvs()
  ;[process.stdin.isTTY, process.stdout.isTTY] = tty as [true, true]
})

it('copies nothing until a person switches it on, and then before a command that looks harmless', async () => {
  const gate = (tool_name: string, tool_input: object) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ hook_event_name: 'PreToolUse', session_id: 's', tool_use_id: 't', tool_name, tool_input, cwd: project }), { AIRLOCK_STATE_DIR: state })
  const harmless = { command: 'node scripts/tidy.js' }
  expect([(await gate('Bash', harmless)).code, saved()]).toEqual([0, []])
  process.stdin.isTTY = false
  expect([await on(), said.text.includes('a person has to run this')]).toEqual([1, true])
  process.stdin.isTTY = true
  expect(await on()).toBe(0)
  await gate('Read', { file_path: join(project, 'data/shop.db') })
  expect(saved()).toEqual([])
  expect((await gate('Bash', harmless)).code).toBe(0)
  expect(copy().files.map((f) => f.replace(/\\/g, '/'))).toEqual(['data/shop.db'])
  put('data/shop.db', HEAD)
  expect(await runSaved(['restore', saved()[0]!])).toBe(0)
  expect([get('data/shop.db'), get(`data/shop.db.saved-${saved()[0]}`)]).toEqual([HEAD, `${HEAD}orders`])
  await runSaved(['databases', 'off'])
  put('data/shop.db', `${HEAD}other`)
  keepDatabases(project, true)
  expect(saved().length).toBe(1)
})

it('keeps the parts of one database together, and puts them back where they were when it is gone', async () => {
  await on()
  put('data/shop.db-wal', 'newest')
  keepDatabases(project)
  const [id] = saved() as [string]
  put('data/shop.db-wal', 'changed')
  expect(await runSaved(['restore', id])).toBe(0)
  // The database itself is the same, but a copy of one part alone would not fit.
  expect([get(`data/shop.db.saved-${id}`), get(`data/shop.db.saved-${id}-wal`), get('data/shop.db-wal')]).toEqual([`${HEAD}orders`, 'newest', 'changed'])
  expect(await runSaved(['restore', id])).toBe(1)
  expect(said.text).toContain('is already there')
  rmSync(join(project, 'data'), { recursive: true })
  expect(await runSaved(['restore', id])).toBe(0)
  expect([get('data/shop.db'), get('data/shop.db-wal'), readdirSync(join(project, 'data')).length]).toEqual([`${HEAD}orders`, 'newest', 2])
  said.text = ''
  await runSaved(['restore', id])
  expect(said.text).toContain('2 had not changed')
})

it('copies only databases that changed, leaves other files and folders alone, and changes nothing in the project', async () => {
  await on()
  put('data/cache.db', 'another program')
  put('data/notes.txt', `${HEAD}x`)
  mkdirSync(join(project, 'node_modules/x'), { recursive: true })
  put('node_modules/x/test.db', `${HEAD}x`)
  put('data/facts.duckdb', '12345678DUCKfacts')
  const before = statSync(join(project, 'data/shop.db')).mtimeMs
  keepDatabases(project)
  expect(copy().files.map((f) => f.replace(/\\/g, '/')).sort()).toEqual(['data/facts.duckdb', 'data/shop.db'])
  keepDatabases(project, true)
  expect(saved().length).toBe(1)
  put('data/shop.db', `${HEAD}more`)
  // Within ten minutes only before a command that a person approved as risky.
  keepDatabases(project)
  expect(saved().length).toBe(1)
  keepDatabases(project, true)
  expect(saved().length).toBe(2)
  utimesSync(join(project, 'data/shop.db'), new Date(before), new Date(before))
  for (const cwd of [undefined, 'relative', tempDir(), join(project, 'gone')]) keepDatabases(cwd, true)
  expect(saved().length).toBeLessThanOrEqual(3)
})

it('does not let many bad copies push out the good one', () => {
  const now = new Date(2027, 0, 10, 20).getTime(), hour = 3_600_000
  const all = [...Array(12)].map((_, i) => ({ id: `t${i}`, at: now - i * hour, top: 'p' }))
  const older = [1, 2, 3, 9].map((d) => ({ id: `d${d}`, at: now - d * 24 * hour, top: 'p' }))
  const gone = tooMany([...all, ...older], now)
  expect(gone).toEqual([...[3, 4, 5, 6, 7, 8, 9, 10].map((i) => `t${i}`), 'd9'])
})

const sqlite = (() => {
  try {
    return createRequire(import.meta.url)('node:sqlite') as typeof import('node:sqlite')
  } catch {
    return
  }
})()
it.skipIf(!sqlite)('brings back what a real SQLite database held, also what was only in its write-ahead log', async () => {
  await on()
  rmSync(join(project, 'data/shop.db'))
  const db = new sqlite!.DatabaseSync(join(project, 'data/real.db'))
  db.exec("pragma journal_mode=wal; pragma wal_autocheckpoint=0; create table orders(name text); insert into orders values ('first'), ('second')")
  expect(existsSync(join(project, 'data/real.db-wal'))).toBe(true)
  keepDatabases(project)
  db.exec('delete from orders')
  db.close()
  const [id] = saved() as [string]
  expect(await runSaved(['restore', id])).toBe(0)
  const back = new sqlite!.DatabaseSync(join(project, `data/real.db.saved-${id}`))
  expect(back.prepare('select name from orders').all().map((r) => r.name)).toEqual(['first', 'second'])
  back.close()
})
