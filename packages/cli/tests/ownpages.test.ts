// SPDX-License-Identifier: Apache-2.0
// The pages of github.com that only a repository's owner writes, fetched or opened in a browser. What strangers can write still locks.
import { execFileSync } from 'node:child_process'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { webPage } from '../src/ownrepo'
import { writePages } from '../src/state'
import { openPages, sourcesOf } from '../src/trust'
import { buildPackage, run, tempDir } from './helpers'

vi.setConfig({ testTimeout: 60_000 })
const WEB = 'https://github.com/me/app'
const NAVIGATE = 'mcp__claude-in-chrome__navigate'
const tabs = (url: string) => [{ type: 'text', text: 'x' }, { type: 'text', text: `\n\nTab Context:\n- Executed on tabId: 1\n- Available tabs:\n  • tabId 1: "x" ("${url}")` }]
let entry = ''
let state = ''
let project = ''
let other = ''
let n = 0
beforeAll(() => {
  entry = buildPackage('cli')
  ;[state, project, other] = [tempDir(), tempDir(), tempDir()]
  execFileSync('git', ['init', '-q', project])
  execFileSync('git', ['-C', project, 'remote', 'add', 'origin', 'https://github.com/me/app.git'])
}, 60_000)
const send = (event: string, args: string[], session_id: string, id: string, tool_name: string, tool_input: object, cwd: string, more = {}) =>
  run(entry, args, JSON.stringify({ hook_event_name: event, session_id, tool_name, tool_input, tool_use_id: id, cwd, ...more }), { AIRLOCK_STATE_DIR: state })
const ask = async (s: string, tool: string, input: object, cwd = project, id = `w${n++}`) =>
  (await send('PreToolUse', ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], s, id, tool, input, cwd)).code === 0
const change = (s: string, cwd = project) => ask(s, 'Bash', { command: 'echo x > y' }, cwd)

describe.concurrent('a page of the project\'s own repository', () => {
  it.each(['', '/releases', '/releases/tag/v1.0', '/commits/main', '/blob/main/docs/a.md', '/tree/main/src', '/upload/main'])('does not lock when only its owner writes it: %s', async (page) => {
    const [f, b, id, url] = [`f${n++}`, `b${n++}`, `n${n++}`, WEB + page]
    expect(await ask(f, 'WebFetch', { url, prompt: 'p' })).toBe(true)
    expect(await change(f)).toBe(true)
    expect(openPages(NAVIGATE, tabs(url))).toEqual(['github me'])
    expect(await ask(b, NAVIGATE, { url, tabId: 1 }, project, id)).toBe(true)
    await send('PostToolUse', ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], b, id, NAVIGATE, { url, tabId: 1 }, project, { tool_response: tabs(url) })
    // In a folder that is not this project, the same session is locked.
    expect([await change(b), await change(b, other)]).toEqual([true, false])
  })

  it.each(['/issues', '/issues/1', '/pull/1', '/pulls', '/actions', '/actions/runs/5', '/branches', '/discussions', '/wiki', `/commit/${'a'.repeat(40)}`, `/blob/${'a'.repeat(40)}/a`, '/tree/feature/a', '/releases?q=x', '/blob/main/a%2e', '/blob/main/../../../../you/x'])('locks when strangers can write it: %s', async (page) => {
    const s = `f${n++}`
    await ask(s, 'WebFetch', { url: WEB + page, prompt: 'p' })
    expect(await change(s)).toBe(false)
    expect(openPages(NAVIGATE, tabs(WEB + page))).toEqual(['https://github.com'])
  })

  it('locks after a click from there to an issue', async () => {
    const [s, id] = [`b${n++}`, `c${n++}`], click = { action: 'left_click', coordinate: [1, 1], tabId: 1 }
    const observe = (i: string, tool: string, input: object, url: string) => send('PostToolUse', ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], s, i, tool, input, project, { tool_response: tabs(url) })
    await ask(s, NAVIGATE, { url: WEB, tabId: 1 }, project, id)
    await observe(id, NAVIGATE, { url: WEB, tabId: 1 }, WEB)
    await ask(s, 'mcp__claude-in-chrome__computer', click, project, `${id}x`)
    // Until the browser has answered, nobody knows where the click led.
    expect(await change(s)).toBe(false)
    await observe(`${id}x`, 'mcp__claude-in-chrome__computer', click, `${WEB}/issues/1`)
    expect(await change(s)).toBe(false)
  })
})

it('is not GitHub itself, a page without a repository, or a name that only looks like it', () => {
  for (const u of ['https://github.com/orgs/me', 'https://github.com/topics/app', 'https://github.com/me', 'http://github.com/me/app', 'https://github.com.evil.example/me/app', 'https://gist.github.com/me/app', 'https://github.com@evil.example/me/app']) expect(webPage(u), u).toBeUndefined()
  expect(webPage('https://github.com/You/app')).toEqual({ owner: 'you', name: 'app' })
})

it('counts as all of GitHub for a script in the page, which can ask for the other pages', () => {
  vi.stubEnv('AIRLOCK_STATE_DIR', tempDir())
  writePages('page', 'mcp__playwright__', ['github me'])
  expect(sourcesOf('page', { tool: 'mcp__playwright__browser_run_code_unsafe', args: { code: 'async (page) => await page.title()' } })).toEqual(['https://github.com'])
  vi.unstubAllEnvs()
})
