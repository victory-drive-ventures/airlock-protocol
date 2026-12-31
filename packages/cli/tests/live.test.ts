// SPDX-License-Identifier: Apache-2.0
import { existsSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { brief, dropOldLive, endLive, keepLive, mask, noteStep, noteTurn, reader, recording, startLive } from '../src/live'
import { addSources, addTaint, markCall, stopSession } from '../src/state'
import { tempDir } from './helpers'

const had = process.env.AIRLOCK_STATE_DIR
let dir = ''
beforeEach(() => void (process.env.AIRLOCK_STATE_DIR = dir = tempDir()))
afterEach(() => void (had === undefined ? delete process.env.AIRLOCK_STATE_DIR : (process.env.AIRLOCK_STATE_DIR = had)))
const [A, B] = ['a'.repeat(64), 'b'.repeat(64)]
const note = (session: string, command: string, more: { key?: string; app?: string; ok?: boolean; cwd?: string } = {}) =>
  noteStep({ session, tool: 'Bash', args: { command }, cwd: more.cwd ?? '/home/me/shop', app: more.app ?? 'claude-code', key: more.key }, more.ok ?? true, 'why not', Math.random().toString(16).slice(2))
const nobody = () => false
const old = (minutes: number) => utimesSync(join(dir, 'live', 'on'), new Date(Date.now() - minutes * 60_000), new Date(Date.now() - minutes * 60_000))

describe('what the phone sees of each agent', () => {
  it('hides what looks like a password or a key', () => {
    const hex = '0123456789abcdef'.repeat(2)
    const pem = (kind: string) => `-----BEGIN ${kind}PRIVATE KEY-----`
    for (const [text, secret] of [
      ['curl -H "Authorization: Bearer abc.def-123456"', 'abc.def'],
      ['curl -u me:hunter2 https://x.example', 'hunter2'],
      ['curl https://me:hunter2@x.example/a', 'hunter2'],
      ['git clone https://ghp_abcdefghijklmnop1234@github.com/a/b', 'ghp_abc'],
      ['DB_PASSWORD=hunter2 npm start', 'hunter2'],
      ["export API_KEY='hunter 2'", 'hunter'],
      ['$env:NPM_TOKEN = "hunter2"', 'hunter2'],
      ['login --token hunter2', 'hunter2'],
      ['x --password=hunter2', 'hunter2'],
      ['mysql -u root -phunter2 shop', 'hunter2'],
      ['echo \'{"client_secret": "hunter2"}\'', 'hunter2'],
      ['curl -H "X-Api-Key: hunter2"', 'hunter2'],
      [`echo sk-ant-api03-${'abcdefghijkl'}`, 'api03'],
      [`echo AKIA${'IOSFODNN7EXAMPLE'}`, 'IOSFOD'],
      [`echo ${hex}`, hex],
      ['echo aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE', 'aB3dE5'],
      [`echo "${pem('')}\nhunter2\n-----END PRIVATE KEY-----"`, 'hunter2'],
      [`echo "${pem('RSA ')}\nhunter2`, 'hunter2'],
    ] as const) expect(mask(text), text).toSatisfy((t: string) => !t.includes(secret) && t.includes('[hidden]'))
    for (const text of ['npm test -- --run checkout', 'git log --author=me -p src/token.ts', 'cat src/components/experience/DeveloperExperience.tsx', 'terraform destroy', 'mkdir -p a/b/c', 'git checkout 1b15609']) expect(mask(text)).toBe(text)
  })

  it('takes no time over a huge text', () => {
    const t0 = performance.now()
    for (const c of ['a', 'A1b', '-', ' -u', 'token ', '://']) mask(c.repeat(1_000_000))
    expect(performance.now() - t0).toBeLessThan(3000)
  })

  it('names the command, file or address, and never what a file holds', () => {
    expect(brief('Bash', { command: 'npm test', description: 'x' })).toEqual({ what: 'Run a command', text: 'npm test' })
    expect(brief('Write', { file_path: '/home/me/shop/a.ts', content: 'hunter2' }, '/home/me/shop')).toEqual({ what: 'Write a file', text: 'a.ts' })
    expect(brief('Edit', { file_path: '/home/me/shopping/a.ts', new_string: 'x' }, '/home/me/shop').text).toBe('/home/me/shopping/a.ts')
    expect(brief('WebFetch', { url: 'https://me:pw@x.example/a?key=hunter2#b', prompt: 'p' })).toEqual({ what: 'Open a web page', text: 'https://x.example/a' })
    expect(brief('mcp__mail__send', { path: 'hunter2', text: 'hunter2' })).toEqual({ what: 'Use send in mail', text: '' })
    expect([brief('Glob', null), brief('Task', { prompt: 'hunter2' }), brief('Bash', { command: 'a\u202eb\nc' }).text]).toEqual([{ what: 'Look for files', text: '' }, { what: 'Start a helper', text: '' }, 'a<U+202E>b c'])
    expect(brief('Bash', { command: 'x '.repeat(5000) }).text.length).toBeLessThan(300)
  })

  it('notes nothing unless the page runs, and leaves nothing behind', async () => {
    note(A, 'ls')
    expect([recording(), existsSync(join(dir, 'live'))]).toEqual([false, false])
    startLive()
    note(A, 'ls')
    expect((await reader().read(nobody)).agents).toHaveLength(1)
    // The page has gone without a word, or the computer slept.
    old(2)
    note(B, 'ls')
    expect([recording(), (await reader().read(nobody)).agents.length]).toEqual([false, 1])
    dropOldLive()
    keepLive()
    expect([recording(), (await reader().read(nobody)).agents.length]).toEqual([true, 1])
    old(25 * 60)
    dropOldLive()
    expect(existsSync(join(dir, 'live'))).toBe(false)
    startLive()
    note(A, 'ls')
    startLive()
    expect((await reader().read(nobody)).agents).toEqual([])
    endLive()
    note(A, 'ls')
    expect(existsSync(join(dir, 'live'))).toBe(false)
  })

  it('says what each agent is doing', async () => {
    startLive()
    const one = async (waits = nobody) => (await reader().read(waits)).agents[0]!
    note(A, 'npm test', { key: 'k1' })
    expect(await one()).toMatchObject({ id: 'a'.repeat(16), app: 'claude-code', project: 'shop', state: 'working', ran: 0, steps: [{ how: 'running', text: 'npm test' }] })
    markCall('k1', 'ran', '5')
    // Two copies of the hook judge one call.
    note(A, 'npm test', { key: 'k1' })
    note(A, 'false', { key: 'k2' })
    markCall('k2', 'failed')
    note(A, 'terraform destroy', { ok: false })
    expect(await one()).toMatchObject({ state: 'working', ran: 2, failed: 1, refused: 1 })
    expect((await one(() => true)).state).toBe('waiting')
    noteTurn(A, true)
    const r = reader()
    expect([(await one()).state, [...r.finished().keys()]]).toEqual(['finished', [A]])
    await new Promise((ok) => setTimeout(ok, 5))
    noteTurn(A, false)
    expect([(await one()).state, r.finished().size]).toEqual(['working', 0])
    addSources(A, ['https://docs.example.com'])
    addTaint(A, ['UNTRUSTED_EXTERNAL'])
    expect((await one()).locked).toEqual(['docs.example.com'])
    stopSession(A, '0123abcd')
    expect((await one()).state).toBe('stopped')
    // A session that made no step is not on the page.
    noteTurn(B, true)
    const all = await reader().read(nobody)
    expect([all.agents.length, all.ran, all.stopped, all.refused[0]]).toEqual([1, 2, 1, expect.objectContaining({ text: 'terraform destroy', why: 'why not', project: 'shop' })])
    expect([r.find('a'.repeat(16)), r.find('../..'), r.find(undefined), r.find('b'.repeat(16))]).toEqual([A, undefined, undefined, undefined])
  })

  it('says since when an agent has been at it', async () => {
    startLive()
    const [min, at] = [60_000, Date.now()]
    const folder = join(dir, 'live', A)
    note(A, 'ls')
    for (const f of readdirSync(folder)) rmSync(join(folder, f))
    const step = (ago: number) => writeFileSync(join(folder, `${ago}.step`), JSON.stringify({ at: at - ago * min, what: 'Run a command', text: 'x', ok: true, folder: '/home/me/shop' }))
    const turn = (name: 'ended' | 'prompted', ago: number) => writeFileSync(join(folder, name), String(at - ago * min))
    const since = async () => { const s = (await reader().read(nobody)).agents[0]!.since; return s === undefined ? undefined : Math.round((at - s) / min) }
    // No message seen yet: its first step.
    step(50)
    step(40)
    expect(await since()).toBe(50)
    // The turn ended, and AirLock never saw how it began.
    turn('ended', 39)
    expect(await since()).toBeUndefined()
    // The person's message, and the steps after it.
    turn('prompted', 20)
    step(19)
    step(0)
    expect(await since()).toBe(20)
    turn('ended', 0)
    expect(await since()).toBe(20)
    // An app that does not say when a turn ends: a long pause does.
    for (const f of ['ended', 'prompted']) rmSync(join(folder, f))
    step(300)
    expect(await since()).toBe(50)
  })

  it('reads Windows folders, and counts steps of apps that report no result', async () => {
    startLive()
    note(A, 'dir', { cwd: 'C:\\Users\\me\\shop', app: 'copilot' })
    expect((await reader().read(nobody)).agents[0]).toMatchObject({ project: 'shop', ran: 1, steps: [{ how: 'allowed' }] })
  })

  it('keeps no secret in its files', () => {
    startLive()
    note(A, 'DB_PASSWORD=hunter2 npm start')
    const folder = join(dir, 'live', A)
    expect(readdirSync(folder).map((f) => readFileSync(join(folder, f), 'utf8')).join()).toSatisfy((t: string) => t.includes('npm start') && !t.includes('hunter2'))
  })
})
