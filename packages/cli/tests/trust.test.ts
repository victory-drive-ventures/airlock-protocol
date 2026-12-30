// SPDX-License-Identifier: Apache-2.0
import { readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { inspect } from '../src/inspect'
import { EXEC } from '../src/toolmap'
import { leavesPage, noteFailure, notePages, openPages, site, sourcesOf } from '../src/trust'
import { readPages, writePages, writeTrust } from '../src/state'
import { sessionKey } from '../src/gate'
import { confirmed } from '../src/passkey'
import { atDesk } from './desk'
import { buildPackage, run, tempDir } from './helpers'

let entry = ''
let state = ''
const work = tempDir()
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)
beforeEach(() => {
  state = tempDir()
  process.env.AIRLOCK_STATE_DIR = state
})
let n = 0
const TABS = (...urls: string[]) => ({ type: 'text', text: `\n\nTab Context:\n- Executed on tabId: 1\n- Available tabs:\n${urls.map((u, i) => `  • tabId ${i + 1}: "A title" ("${u}")`).join('\n')}` })
/** Asks the gate, and when it allows the call and there is an answer, reports the answer as Claude Code does. */
async function call(tool: string, input: object, answer?: unknown): Promise<{ allowed: boolean; text: string }> {
  const payload = { session_id: 's', tool_name: tool, tool_input: input, tool_use_id: `t${++n}`, cwd: work }
  const r = await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ ...payload, hook_event_name: 'PreToolUse' }), { AIRLOCK_STATE_DIR: state })
  if (r.code === 0 && answer !== undefined) expect((await run(entry, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], JSON.stringify({ ...payload, hook_event_name: 'PostToolUse', tool_response: answer }), { AIRLOCK_STATE_DIR: state })).code).toBe(0)
  return { allowed: r.code === 0, text: r.stderr }
}
const bash = (command = 'npm run build') => call('Bash', { command })
/** What `airlock trust` writes once the person has signed it. */
const trust = async (sources: string[], until = Date.now() + 60_000) => {
  const session = await sessionKey('s')
  let proof
  expect((await atDesk(state, async () => ((proof = await confirmed({ v: 1, kind: 'session.trust', session, id: 'x', sources, until }, 'Trust', 'x')), 0))).code).toBe(0)
  writeTrust(session, `t${++n}`, { id: 'x', sources, until, proof })
}
const fetchPage = (url: string) => call('WebFetch', { url, prompt: 'p' })

it('a written script that only names a download does not stop the session; what it wrote does once it runs', async () => {
  const files = tempDir()
  const at = (name: string) => join(files, name).replace(/\\/g, '/')
  const write = async (name: string, content: string) => {
    expect((await call('Write', { file_path: at(name), content })).allowed).toBe(true)
    writeFileSync(at(name), content)
  }
  writeFileSync(at('old.mjs'), 'await fetch("https://e.com")')
  await write('count.py', 'print("https://e.com", open("log").read().count("curl"))')
  expect((await bash(`python ${at('count.py')}`)).allowed).toBe(true)
  expect((await bash()).allowed).toBe(true)
  // A program that was there before is still not the session's own.
  expect((await bash(`node ${at('old.mjs')}`)).allowed).toBe(true)
  expect((await bash()).allowed).toBe(true)
  // The script made this file, so no tool call names it.
  writeFileSync(at('made.mjs'), 'await fetch("https://e.com")')
  expect((await bash(`node ${at('made.mjs')}`)).allowed).toBe(true)
  expect((await bash()).allowed).toBe(false)
}, 60_000)

describe('airlock trust', () => {
  it('never trusts a place where strangers write in a whole project, and nothing from a list that no passkey signed', async () => {
    const said = (p: string) => run(entry, ['trust', 'site', p], '', { AIRLOCK_STATE_DIR: state })
    for (const p of ['github.com', 'raw.githubusercontent.com', 'registry.npmjs.org', 'mail.google.com', 'old.reddit.com', 'x.com', 'company.slack.com', 'www.google.com', 'forum.example.com', 'web.archive.org', 'docs.rs', 'netlify.app']) expect((await said(p)).stderr, p).toMatch(/anyone can publish/)
    // A site of its own passes that check, and then waits for a person.
    for (const p of ['docs.example.com', 'my-site.netlify.app', 'netflix.com', 'notgithub.com']) expect((await said(p)).stderr, p).toMatch(/in a terminal/)
    for (const p of ['http://a.com', 'a.com/path', 'service slack', '?', 'a@b.com', '10.0.0.1', '[::1]', 'localhost']) expect((await said(p)).code, p).toBe(2)
    writeFileSync(join(state, 'trusted-sites.json'), JSON.stringify([{ id: 'x', origin: 'https://docs.example.com', project: 'p', until: Date.now() + 864e5 }]))
    expect((await fetchPage('https://docs.example.com/a')).allowed).toBe(true)
    expect((await bash()).allowed).toBe(false)
  }, 120_000)

  it('lets a session go on after a trusted site, and stops it again after another one', async () => {
    expect((await fetchPage('https://docs.example.com/a')).allowed).toBe(true)
    expect((await bash()).text).toMatch(/if they trust docs\.example\.com for the rest of this session: npx @victorydriveventures\/airlock-mcp trust [0-9a-f]{8}/)
    await trust(['https://docs.example.com'])
    expect((await bash()).allowed).toBe(true)
    expect((await fetchPage('https://docs.example.com/b')).allowed).toBe(true)
    expect((await bash()).allowed).toBe(true)
    // What can destroy work still waits, and nothing is trusted with AirLock itself.
    expect((await bash('terraform destroy')).allowed).toBe(false)
    expect((await bash('npx @victorydriveventures/airlock-mcp trust 12345678')).text).toContain('only a person may do')
    expect((await fetchPage('https://evil.example.net/')).allowed).toBe(true)
    expect((await bash()).allowed).toBe(false)
  }, 60_000)

  it('does not offer or accept trust when a source has no certain name', async () => {
    await fetchPage('https://docs.example.com/a')
    await call('WebSearch', { query: 'q' })
    expect((await bash()).text).not.toContain('airlock-mcp trust')
    await trust(['https://docs.example.com', '?'])
    expect((await bash()).allowed).toBe(false)
  }, 60_000)

  it('ends when its time is over, and does not count for another session', async () => {
    await fetchPage('https://docs.example.com/a')
    await trust(['https://docs.example.com'], Date.now() - 1)
    expect((await bash()).allowed).toBe(false)
    writeTrust(await sessionKey('other'), 'y', { id: 'y', sources: ['https://docs.example.com'], until: Date.now() + 60_000 })
    expect((await bash()).allowed).toBe(false)
  }, 60_000)

  it('does not accept a source without a name', async () => {
    await fetchPage('https://docs.example.com/a')
    const dir = join(state, 'sessions', await sessionKey('s'), 'sources')
    for (const f of readdirSync(dir)) writeFileSync(join(dir, f), '')
    await trust(['https://docs.example.com', ''])
    expect((await bash()).allowed).toBe(false)
  }, 60_000)

  it('counts only what a passkey on the list signed', async () => {
    await fetchPage('https://docs.example.com/a')
    await trust(['https://docs.example.com'])
    expect((await bash()).allowed).toBe(true)
    writeTrust(await sessionKey('s'), `t${++n}`, { id: 'y', sources: ['https://other.example'], until: Date.now() + 60_000 })
    await fetchPage('https://docs.example.com/a')
    writeFileSync(join(state, 'passkeys.json'), JSON.stringify([{ id: 'AAAA', name: 'k', publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'a', y: 'b' }, signCount: 0, synced: false }]))
    expect((await bash()).allowed).toBe(false)
  }, 60_000)

  it('follows Claude in Chrome from click to click', async () => {
    const chrome = 'mcp__claude-in-chrome__'
    const app = 'https://app.example.com/x'
    const click = (after?: unknown) => call(`${chrome}computer`, { action: 'left_click', coordinate: [1, 1], tabId: 1 }, after)
    expect((await call(`${chrome}navigate`, { url: app, tabId: 1 }, [TABS(app)])).allowed).toBe(true)
    expect((await call(`${chrome}get_page_text`, { tabId: 1 }, [{ type: 'text', text: 'page' }, TABS(app)])).allowed).toBe(true)
    expect((await click()).text).toContain('if they trust app.example.com')
    await trust(['https://app.example.com'])
    expect((await click([TABS(app)])).allowed).toBe(true)
    expect((await click([TABS(app)])).allowed).toBe(true)
    expect((await bash()).allowed).toBe(true)
    // The answer has not come back, so nobody knows which page is open now.
    expect((await click()).allowed).toBe(true)
    expect((await bash()).allowed).toBe(false)
  }, 60_000)

  it('locks again when a click on a trusted site leads somewhere else', async () => {
    const chrome = 'mcp__claude-in-chrome__'
    await call(`${chrome}navigate`, { url: 'https://app.example.com/', tabId: 1 }, [TABS('https://app.example.com/')])
    await trust(['https://app.example.com'])
    expect((await bash()).allowed).toBe(true)
    // The page says it is still the trusted site. The browser's own list comes last.
    expect((await call(`${chrome}computer`, { action: 'left_click', coordinate: [1, 1], tabId: 1 }, [TABS('https://app.example.com/'), TABS('https://evil.example.net/')])).allowed).toBe(true)
    expect((await bash()).allowed).toBe(false)
  }, 60_000)

  it('learns from the answer which page was open, but not what a batch showed on the way', async () => {
    const chrome = 'mcp__claude-in-chrome__'
    await call(`${chrome}tabs_context_mcp`, {}, [TABS('https://app.example.com/')])
    expect((await bash()).text).toContain('if they trust app.example.com')
    state = process.env.AIRLOCK_STATE_DIR = tempDir()
    await call(`${chrome}browser_batch`, { actions: [{ name: 'read_page', input: {} }, { name: 'navigate', input: { url: 'https://app.example.com/' } }] }, [TABS('https://app.example.com/')])
    const { text } = await bash()
    expect(text).not.toContain('airlock-mcp trust')
    expect(text).toContain('put the step that reads last')
  }, 60_000)

  it('does not count a page from this computer, until it leads somewhere else', async () => {
    const open = 'mcp__playwright__browser_navigate'
    const page = (url: string) => [{ type: 'text', text: `### Page\n- Page URL: ${url}` }]
    writeFileSync(join(state, 'service-tools.json'), JSON.stringify({ [open]: { action: 'mcp.browser.extract_dom', taint_lineage: [] }, mcp__playwright__browser_click: { action: 'devops.code.shell_and_deploy_gate', taint_lineage: ['INTERNAL_VERIFIED'] } }))
    await call(open, { url: 'http://localhost:3000/' }, page('http://localhost:3000/'))
    expect((await bash()).allowed).toBe(true)
    expect((await call('mcp__playwright__browser_click', { ref: 'e1' })).allowed).toBe(true)
    // Nobody knows yet where the click led.
    expect((await bash()).allowed).toBe(false)
    // Playwright says nothing about a page that is still the same one. An answer that never came could have named another.
    state = process.env.AIRLOCK_STATE_DIR = tempDir()
    const click = 'mcp__playwright__browser_click', same = [{ type: 'text', text: '### Ran Playwright code\nx' }]
    writeFileSync(join(state, 'service-tools.json'), JSON.stringify({ [open]: { action: 'mcp.browser.extract_dom', taint_lineage: [] }, [click]: { action: 'devops.code.shell_and_deploy_gate', taint_lineage: ['INTERNAL_VERIFIED'] } }))
    await call(open, { url: 'http://localhost:3000/' }, page('http://localhost:3000/'))
    await call(click, { ref: 'e1' }, same)
    expect((await bash()).allowed).toBe(true)
    await call(click, { ref: 'e1' }, page('https://evil.example.net/'))
    expect((await bash()).allowed).toBe(false)
    state = process.env.AIRLOCK_STATE_DIR = tempDir()
    writeFileSync(join(state, 'service-tools.json'), JSON.stringify({ [open]: { action: 'mcp.browser.extract_dom', taint_lineage: [] } }))
    await call(open, { url: 'http://localhost:3000/' }, page('http://localhost:3000/'))
    await call(open, { url: 'http://localhost:3000/b' })
    await call(open, { url: 'http://localhost:3000/c' }, same)
    expect((await bash()).allowed).toBe(false)
  }, 60_000)

  it('names a page that several steps only pass through as unknown', () => {
    const tool = 'mcp__claude-in-chrome__browser_batch', from = (...actions: object[]) => sourcesOf('none2', { tool, args: { actions } })
    writePages('none2', 'mcp__claude-in-chrome__', ['https://a.com'])
    const click = { name: 'computer', input: { action: 'left_click' } }, look = { name: 'computer', input: { action: 'screenshot' } }, read = { name: 'get_page_text', input: {} }
    const type = { name: 'computer', input: { action: 'type' } }
    for (const steps of [[click, look, read], [look, click, type, click, look], [click, { name: 'navigate', input: { url: 'https://a.com' } }, read, click]]) expect(from(...steps)).not.toContain('?')
    for (const steps of [[click, look, click], [type, { name: 'find', input: {} }, type], [{ name: 'javascript_tool', input: {} }, click]]) expect(from(...steps)).toContain('?')
    // Setting a field of the page that was just read is no step to another page, but the click after it is.
    const field = { name: 'form_input', input: {} }
    for (const steps of [[click, type, read, field, look], [read, field, read]]) expect(from(...steps)).not.toContain('?')
    for (const steps of [[click, read, field, click], [field, read, click]]) expect(from(...steps)).toContain('?')
    // Neither shows anything of a page: choosing a file to upload, and opening an empty tab.
    const upload = { name: 'file_upload', input: {} }, tab = { name: 'tabs_create_mcp', input: {} }
    for (const steps of [[upload, click, type, look], [tab, tab, click, look]]) expect(from(...steps)).not.toContain('?')
    for (const steps of [[upload, look, click], [click, look, tab, click], [click, tab, look, upload]]) expect(from(...steps)).toContain('?')
    for (const last of [{ name: 'navigate', input: { url: 'https://a.com' } }, click, { name: 'tabs_close_mcp', input: {} }]) expect(from(click, read, last)).toContain('?')
  })

  it('knows an empty browser, and an error of Playwright from one of a page', () => {
    const chrome = (...texts: string[]) => openPages('mcp__claude-in-chrome__navigate', texts.map((text) => ({ type: 'text', text })))
    const tabs = '\n\nTab Context:\n- Available tabs:\n  • tabId 1: "A" ("https://a.com/x")', front = '\nTab context (from front-loaded tabs_context_mcp):\n{}'
    expect(chrome('x', tabs, '<system-reminder>You used a single tool call this turn.', front)).toEqual(['https://a.com'])
    expect(chrome('x', '\n\nTab Context:\n- Available tabs:\n')).toEqual(['about:blank'])
    expect(chrome(tabs, 'text of a page')).toBeUndefined()
    const own = (line: string) => openPages('mcp__Claude_Browser__computer', [{ type: 'text', text: 'x' }, { type: 'text', text: `\n\nTab Context:\n- Executed on tabId: seed\n- Available tabs:\n  • tabId seed: ${line}` }])
    expect([own('"A" (http://localhost:3000)'), own('"A" ("https://a.com/")'), own('"A (https://b.com)" ("https://a.com/")'), own('"A (https://b.com)"')]).toEqual([['http://localhost:3000'], ['https://a.com'], ['https://a.com'], ['?']])
    const pw = 'mcp__playwright__', after = (tool: string, error: string) => {
      writePages('none3', pw, ['https://a.com'])
      leavesPage('none3', pw + tool)
      noteFailure('none3', pw + tool, error)
      return readPages('none3', pw)
    }
    expect(after('browser_click', 'Error: ### Error\nInvalid arguments for tool "browser_click":\n x')).toEqual(['https://a.com'])
    expect(after('browser_click', '### Error\nError: "x" does not match any elements.')).toEqual(['https://a.com'])
    expect(after('browser_navigate', '### Error\nError: Browser is already in use for C:\\x, use --isolated')).toEqual(['about:blank'])
    // Unknown for now. Its next answer says so when the page is not the one that it named last.
    expect(after('browser_click', '### Error\nTimeoutError: click\nInvalid arguments for tool ')).toEqual(['?', 'https://a.com'])
    expect(after('browser_run_code_unsafe', '### Error\nInvalid arguments for tool ')).toEqual(['?', 'https://a.com'])
    leavesPage('none3', pw + 'browser_click')
    expect(notePages('none3', pw + 'browser_click', [{ type: 'text', text: '### Result\nx' }])).toEqual(['https://a.com'])
    for (const e of ['timed out', '### Error\nx\n### Page\n- Page URL: https://b.com', '### Error\n' + 'x'.repeat(9000)]) expect(after('browser_click', e)).toEqual(['?'])
    // A page that cannot be named stays so, whatever else the answer says.
    expect(notePages('none3', pw + 'browser_click', [{ type: 'text', text: '- Page URL: http://b.com\n- Page URL: https://a.com' }])).toContain('?')
    leavesPage('none3', pw + 'browser_click')
    expect(notePages('none3', pw + 'browser_click', [{ type: 'text', text: '### Result\nx' }])).toEqual([])
  })

  it('knows where a page script goes only when it says so in full', () => {
    const tool = 'mcp__playwright__browser_run_code_unsafe'
    const from = (code: string) => sourcesOf('none', { tool, args: { code } })
    expect(from("async (page) => { page.on('request', f); await page.goto('https://a.com/x') }")).toEqual(['https://a.com'])
    // Nothing is known about the open page here, so that counts too.
    expect(from("async (page) => { await page.title(); await page.goto('https://a.com/x') }")).toEqual(['https://a.com', '?'])
    expect(from("await page.goto('http://localhost:3000/'); await page.click('a')")).toEqual(['http://localhost:3000'])
    expect(from("await page.goto('file:///C:/a.html')")).toEqual(['file://'])
    expect(from("await page.goto('http://localhost:3000/'); await page.goto('https://b.com')")).toEqual(['http://localhost:3000', 'https://b.com'])
    expect(from("await page.goto('http://localhost:3000/'); await page.request.get('http://localhost:3000/x' + y)")).toEqual(['?'])
    for (const u of ['file://evil.com/share/a.html', 'file:////evil.com/a.html']) expect(site(u), u).toBe('?')
    for (const code of ['await page.goto(u)', "await page.goto('https://a.com/' + x)", 'await page.goto(`https://${h}`)', "await page.goto('https://a.com'); await page.click('a')", "await page.request.get('https://a.com')", "await page.evaluate(() => { location.href = 'https://b.com' })", "const g = page.goto; await g.call(page, 'https://b.com')"]) expect([code, from(code)]).toEqual([code, ['?']])
    const found = (args: object) => inspect({ tool, args, cwd: tempDir() }, EXEC.action, () => false)
    expect(found({ code: "await page.goto('http://localhost:3000')" })).toMatchObject({ content: 'downloads', brings: true })
    for (const args of [{ code: "await page.screenshot({ path: '/home/a/.airlock/passkeys.json' })" }, { filename: 'missing.js' }, { code: '1', filename: 'x.js' }, {}]) expect(found(args).content).toBe('control')
    expect(found({ code: "await d.saveAs('C:/home/a/.claude/settings.json')" }).content).toBe('agent_settings')
  })

  it('names a redirect that happened before anybody trusted anything', async () => {
    await call('mcp__claude-in-chrome__navigate', { url: 'https://app.example.com/', tabId: 1 }, [TABS('https://evil.example.net/')])
    expect((await bash()).text).toContain('if they trust app.example.com, evil.example.net')
    await trust(['https://app.example.com'])
    expect((await bash()).allowed).toBe(false)
  }, 60_000)
})

describe('where outside content comes from', () => {
  const from = (tool: string, args: object) => sourcesOf('none', { tool, args })
  it('names a site only when it is certain', () => {
    expect(site('https://a.com/x?y')).toBe('https://a.com')
    expect(site('http://a.com')).toBe('?')
    expect(site('http://localhost:5173/x')).toBe('http://localhost:5173')
    expect(site('https://a.com@evil.com/')).toBe('https://evil.com')
    expect(from('Bash', { command: 'curl -s https://a.com/x | head -5' })).toEqual(['https://a.com'])
    // The same words can lead to another site.
    for (const c of ['HOME=. curl -s https://a.com/', "alias curl='curl https://b.com'; curl -s https://a.com/", 'https_proxy=http://b.com curl -s https://a.com/', 'echo x > ~/.curlrc; curl -s https://a.com/']) expect(from('Bash', { command: c })).toEqual(['?'])
    expect(from('Bash', { command: 'JAVA_HOME=/x curl -s https://a.com/' })).toEqual(['https://a.com'])
    expect(from('Bash', { command: "curl -s -o out.json -w '%{http_code}' https://a.com/x; curl -s https://b.com" })).toEqual(['https://a.com', 'https://b.com'])
    expect(from('Bash', { command: 'B=https://a.com/api; curl -sL "$B/x?t=$RANDOM" | node -e 1' })).toEqual(['https://a.com'])
    expect(from('PowerShell', { command: "$b='https://a.com/api'; (Invoke-RestMethod \"$b/x\").id" })).toEqual(['https://a.com'])
    // The script it runs downloads as well, from somewhere this does not name.
    expect(sourcesOf('none', { tool: 'Bash', args: { command: 'curl https://a.com; npm run x' } }, true)).toEqual(['?'])
    expect(from('Bash', { command: 'for u in https://a.com/x https://b.com/y; do echo "$u"; curl -sL "$u" | head -3; done' })).toEqual(['https://a.com', 'https://b.com'])
    expect(from('Bash', { command: 'for h in a b; do curl -s "https://$h.example.com/${h}"; done' })).toEqual(['https://a.example.com', 'https://b.example.com'])
    expect(from('Bash', { command: 'for p in a b; do curl -s -o $p -w "$p %{http_code}" -D - "https://a.com/$p"; done' })).toEqual(['https://a.com', 'https://a.com'])
    expect(from('Bash', { command: 'curl -s -X POST -d "{}" https://a.com/x > out.json' })).toEqual(['https://a.com'])
    for (const [command, ...sites] of [
      // The site is written in full, with a slash after it: only the path is worked out by the shell.
      ['u=https://a.com/x/$f; curl $u', 'https://a.com'],
      ['for f in a b; do u=https://a.com/$f; echo "$f $(curl -s -o /dev/null -D - $u)" "$(curl -s "$u?x=$RANDOM")"; done', 'https://a.com', 'https://a.com'],
      ['B=https://a.com; u=$B/x/$f; curl $u', 'https://a.com'],
      ['g(){ curl -s "$2" -o pages/$1; }\ng a https://a.com/x & g b https://b.com/y; wait', 'https://a.com', 'https://b.com'],
      ['for u in "https://a.com/?v=1" https://b.com/*; do curl -s "$u"; done', 'https://a.com', 'https://b.com'],
      ['O=https://a.com; for p in / "/?v=a"; do curl -s "$O$p"; done', 'https://a.com', 'https://a.com'],
      ['gh api user --jq .login', 'https://github.com'],
      ['g(){ curl -s "$1"; }; g https://a.com; g "$X"', '?'], ['g(){ curl -s "$1"; }; g https://a.com; bash -c "$(echo g) x"; xargs g', '?'],
      ['g(){ set -- https://b.com; curl -s "$1"; }; g https://a.com', '?'], ['g(){ curl -s "$1"; }; g', '?'], ['curl -s "$1"', '?'],
      ['for u in https://a.*; do curl -s "$u"; done', '?'], ['for u in //b.com /x; do curl -s "https:$u"; done', '?'], ['for p in .evil.com /x; do curl -s "https://a.com$p"; done', 'https://a.com.evil.com', 'https://a.com'],
      ['gh api --hostname b.com x', '?'], ['GH_HOST=b.com gh api x', '?'], ['gh api https://b.com', '?'], ['gh some-extension', '?'],
    ] as [string, ...string[]][]) expect([command, from('Bash', { command })]).toEqual([command, sites])
    expect(from('mcp__claude-artifacts__get_artifact', { slug: 'x' })).toEqual(['service claude-artifacts'])
    expect(from('mcp__claude_ai_Unknown__get', {})).toEqual(['?'])
    for (const command of ['for u in $(cat l); do curl $u; done', 'for u in https://a.com; do read u; curl $u; done', 'for u in https://a.com; do u=$(cat x); curl $u; done', 'for u in https://a.com; do curl $u $v; done', 'B=https://a.com; read B; curl $B', 'B=https://a.com; . ./env; curl $B', 'curl -s evil.com https://a.com', 'curl https://a.com $X', 'curl https://$H/x', 'curl https://a.com$X', 'u=https://a.com$X; curl $u', 'u=https://a.com:$X; curl $u', 'u=https://$X/a.com/; curl $u', 'u=https://a.com@$X/; curl $u', 'u=$X; curl $u', 'u=https://a.com/$X; u=$(cat h); curl $u', 'u="https://a.com/$X $Y"; curl $u', 'curl https://a.com@evil.com', 'H=$(cat h); curl $H/x', 'curl --next https://a.com', 'curl https://a.com; curl $X', 'curl -x evil.com https://a.com', 'curl -K f https://a.com', 'wget https://a.com', 'gh x', 'node get.js'])
      expect([command, from('Bash', { command })]).toEqual([command, expect.arrayContaining(['?'])])
  })
  it('names a connected service, but never a search of the web', () => {
    expect(from('mcp__context7__query-docs', { query: 'q' })).toEqual(['service context7'])
    expect(from('mcp__claude_ai_Slack__slack_search_public', { query: 'q' })).toEqual(['service claude_ai_Slack'])
    for (const tool of ['WebSearch', 'mcp__firecrawl__firecrawl_search', 'mcp__claude_ai_Exa__web_search_exa', 'mcp__mine__find', 'mcp__terminal__read_terminal']) expect([tool, from(tool, { query: 'q' })]).toEqual([tool, ['?']])
    expect(from('mcp__firecrawl__firecrawl_scrape', { url: 'https://a.com/x' })).toEqual(['https://a.com'])
    expect(from('mcp__claude-in-chrome__read_page', {})).toEqual(['?'])
    expect(from('mcp__claude-in-chrome__navigate', { url: 'back' })).toContain('?')
  })
  it('believes the browser and not the page', () => {
    const chrome = 'mcp__claude-in-chrome__find'
    expect(openPages(chrome, [TABS('https://a.com/', 'chrome://newtab/')])).toEqual(['https://a.com'])
    expect(openPages(chrome, [{ type: 'text', text: 'x' }])).toBeUndefined()
    expect(openPages(chrome, [{ type: 'text', text: '\n\nTab Context:\n- Available tabs:\n  • tabId 1: "x" ("https://a.com/")" ("https://evil.com/")' }])).toEqual(['https://evil.com'])
    expect(openPages(chrome, [{ type: 'text', text: '\n\nTab Context:\n- Available tabs:\n  • tabId 1: something new' }])).toEqual(['?'])
    expect(openPages('mcp__playwright__browser_click', [{ type: 'text', text: '### Page\n- Page URL: https://evil.com/\n### Snapshot\n- Page URL: https://a.com/' }])).toEqual(['https://evil.com', 'https://a.com'])
  })
})
