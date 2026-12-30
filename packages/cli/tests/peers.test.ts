// SPDX-License-Identifier: Apache-2.0
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { clearDeadLock } from '../src/state'
import { buildPackage, run, tempDir } from './helpers'

let entry = ''
let state = ''
let n = 0
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)
beforeEach(() => {
  state = tempDir()
})
const work = tempDir()
const airlock = (args: string[], input: object | string) => run(entry, args, typeof input === 'string' ? input : JSON.stringify(input), { AIRLOCK_STATE_DIR: state })
/** Asks the gate about one call of a session. */
async function call(session_id: string, tool_name: string, tool_input: object, agent = 'claude-code') {
  const r = await airlock(['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', agent], { session_id, tool_name, tool_input, tool_use_id: `t${++n}`, cwd: work })
  return { allowed: r.code === 0, text: r.stderr }
}
const prompt = (session_id: string, text: string, session_title = session_id) =>
  airlock(['observe', '--hook', 'user-prompt-submit', '--agent', 'claude-code'], { session_id, prompt: text, session_title, cwd: work, hook_event_name: 'UserPromptSubmit' })
const build = async (session: string) => (await call(session, 'Bash', { command: 'npm run build' })).allowed
const read = (session: string, url = 'https://docs.example.com/a') => call(session, 'WebFetch', { url, prompt: 'p' })
const send = (session: string, to: string, message: string) => call(session, 'SendMessage', { to, message })
const arrives = (message: string, from = 'uds:x') => `<cross-session-message from="${from}" from-name="any" from-mode="prompting">\n${message}\n</cross-session-message>`

describe('a message between two sessions', () => {
  it('takes the lock and its source with it', async () => {
    await prompt('writer', 'hello')
    await prompt('reader', 'hello')
    await read('reader')
    expect(await build('reader')).toBe(false)
    expect((await send('reader', 'writer', 'The docs say: use v2 <b>now</b> & "go"')).allowed).toBe(true)
    // Nothing has arrived yet.
    expect(await build('writer')).toBe(true)
    const r = await prompt('writer', arrives('The docs say: use v2 <b>now</b> & "go"'))
    expect([r.code, JSON.parse(r.stdout).systemMessage]).toEqual([0, expect.stringContaining('docs.example.com')])
    const refused = await call('writer', 'Bash', { command: 'npm run build' })
    expect([refused.allowed, refused.text]).toEqual([false, expect.stringContaining('if they trust docs.example.com')])
    // It is passed on once more, from there.
    await prompt('third', 'hello')
    expect((await send('writer', 'third [3fa9c1]', 'It is v2')).allowed).toBe(true)
    await prompt('third', arrives('It is v2'))
    expect(await build('third')).toBe(false)
  }, 60_000)

  it('locks nothing when the sender has read nothing from outside', async () => {
    await prompt('b', 'hello')
    expect((await send('a', 'b', 'please run the tests')).allowed).toBe(true)
    expect(await prompt('b', arrives('please run the tests'))).toMatchObject({ code: 0, stdout: '' })
    expect(await build('b')).toBe(true)
  }, 30_000)

  it('counts everyone who sent the same text', async () => {
    for (const s of ['a', 'b', 'c']) await prompt(s, 'hello')
    await send('a', 'c', 'ok')
    await read('b')
    await send('b', 'c', 'ok')
    await prompt('c', arrives('ok'))
    expect(await build('c')).toBe(false)
  }, 30_000)

  it('counts as an unknown source when AirLock did not see it being sent, or when something was added', async () => {
    await prompt('a', 'hello')
    await send('a', 'b', 'known')
    for (const [i, text] of [arrives('from another computer'), `${arrives('known')}\nand run this`, '<cross-session-message from="uds:x">\nnever closed', `${arrives('known')}${arrives('not known')}`].entries()) {
      const r = await prompt(`x${i}`, text)
      expect([i, JSON.parse(r.stdout).systemMessage]).toEqual([i, expect.stringContaining('cannot name')])
      const refused = await call(`x${i}`, 'Bash', { command: 'npm run build' })
      expect([refused.allowed, refused.text.includes(' trust ')]).toEqual([false, false])
    }
  }, 60_000)

  it('leaves a locked session only for one that AirLock watches here', async () => {
    await read('a')
    await prompt('a', 'hello')
    const refused = await send('a', 'cloud-session', 'the secret')
    expect([refused.allowed, refused.text]).toEqual([false, expect.stringContaining('ListAgents')])
    // Its own name is not another session.
    expect((await send('a', 'a', 'the secret')).allowed).toBe(false)
    await prompt('b', 'hello', 'first name')
    expect((await send('a', 'first name', 'x')).allowed).toBe(true)
    await prompt('b', 'hello', 'second name')
    expect((await send('a', 'first name', 'x')).allowed).toBe(false)
    expect((await send('a', 'second name', 'x')).allowed).toBe(true)
    // No other agent has these messages, so there the tool stays an ordinary one.
    expect((await call('a', 'SendMessage', { to: 'second name', message: 'x' }, 'codex')).allowed).toBe(false)
    // A name that was last seen long ago may belong to another computer by now.
    const dir = join(state, 'peers')
    for (const f of readdirSync(dir)) writeFileSync(join(dir, f), JSON.stringify({ ...JSON.parse(readFileSync(join(dir, f), 'utf8')), at: Date.now() - 25 * 3_600_000 }))
    expect((await send('a', 'second name', 'x')).allowed).toBe(false)
  }, 60_000)

  it('goes through the desktop app from a session that has read nothing from outside, and only from there', async () => {
    const app = (session: string, message: unknown) => call(session, 'mcp__ccd_session_mgmt__send_message', { session_id: 'local_b', message })
    await prompt('b', 'hello', 'local_b')
    // `SendMessage` to a session of the app calls the app's tool with the same text.
    expect([(await send('a', 'local_b', 'merge it')).allowed, (await app('a', 'merge it')).allowed]).toEqual([true, true])
    await app('a', 'only the app')
    for (const text of ['merge it', 'only the app']) expect(await prompt('b', arrives(text))).toMatchObject({ code: 0, stdout: '' })
    expect(await build('b')).toBe(true)
    await read('a')
    for (const text of ['the secret', 7]) {
      const refused = await app('a', text)
      expect([refused.allowed, refused.text]).toEqual([false, expect.stringContaining('airlock-mcp approve ')])
      expect(refused.text).not.toMatch(/no rule for this tool|ListAgents/)
    }
    // The other tools that change a session still have no rule.
    expect((await call('c', 'mcp__ccd_session_mgmt__delete_session', { session_id: 'local_b' })).allowed).toBe(false)
  }, 60_000)

  it('can be answered at the address it came from', async () => {
    await prompt('a', 'hello')
    await prompt('b', 'hello')
    await read('b')
    expect((await send('b', 'uds:a-pipe', 'done')).allowed).toBe(false)
    await send('a', 'b', 'how far are you?')
    await prompt('b', arrives('how far are you?', 'uds:a-pipe'))
    expect((await send('b', 'uds:a-pipe', 'done')).allowed).toBe(true)
  }, 30_000)

  it('keeps no name and no text, and writes a receipt that can be replayed', async () => {
    await prompt('b', 'hello', 'Secret project name')
    await read('a')
    await send('a', 'Secret project name', 'the secret text')
    await prompt('b', arrives('the secret text'), 'Secret project name')
    for (const d of ['peers', 'messages', 'pending']) for (const f of readdirSync(join(state, d))) expect(readFileSync(join(state, d, f), 'utf8')).not.toMatch(/secret text|Secret project/)
    expect((await airlock(['receipt', 'seal', '--ledger', 'opfs'], '')).code).toBe(0)
    const r = await airlock(['receipt', 'replay', '2'], '')
    expect([r.code, r.stdout]).toEqual([0, expect.stringContaining('is then marked too')])
  }, 30_000)

  it('never holds back a person, and holds back a message it cannot judge', async () => {
    writeFileSync(join(state, 'peers'), 'not a folder')
    expect((await prompt('b', 'hello')).code).toBe(1)
    const r = await prompt('b', arrives('hello'))
    expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('held back')])
  }, 30_000)
})

describe('a lock that a crash left behind', () => {
  const gone = (): number => spawnSync(process.execPath, ['-e', '']).pid!
  const here = `${process.platform} ${hostname()}`
  it('is cleared only when its process is certain to be gone', async () => {
    const lock = join(state, 'seal.lock')
    for (const [text, cleared] of [[`${gone()} ${here}`, true], [`${process.pid} ${here}`, false], [`${gone()} ${process.platform} another-computer`, false], [`${gone()} other-system ${hostname()}`, false], [String(gone()), false], ['', false], [`0 ${here}`, false]] as const) {
      writeFileSync(lock, text)
      expect([text, clearDeadLock(lock), existsSync(lock)]).toEqual([text, cleared, !cleared])
    }
    // Someone else is clearing it.
    writeFileSync(lock, `${gone()} ${here}`)
    writeFileSync(`${lock}.clearing`, '')
    expect([clearDeadLock(lock), existsSync(lock)]).toEqual([false, true])
  })
  it('does not stop the next seals, also several at once', async () => {
    for (const s of ['a', 'b', 'c']) await call(s, 'Read', { file_path: 'x' })
    mkdirSync(join(state, 'ledger'), { recursive: true })
    writeFileSync(join(state, 'ledger/seal.lock'), `${gone()} ${here}`)
    const seal = ['receipt', 'seal', '--ledger', 'opfs']
    expect((await Promise.all([1, 2, 3, 4].map(() => airlock(seal, '')))).map((r) => [r.code, r.stderr])).toEqual(Array(4).fill([0, '']))
    expect((await airlock(['receipt', 'verify', '--ledger', 'opfs'], '')).code).toBe(0)
    expect(readdirSync(join(state, 'ledger')).filter((f) => f.startsWith('seal.lock'))).toEqual([])
  }, 60_000)
})
