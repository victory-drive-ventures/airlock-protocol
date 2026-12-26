// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { commands, inspect, normal, returnedAddresses } from '../src/inspect'
import { EXEC, READ, WEB } from '../src/toolmap'
import { tempDir } from './helpers'

const state = join(tempDir(), 'state')
beforeAll(() => {
  process.env.AIRLOCK_STATE_DIR = state
})
const none = () => false
const shell = (command: unknown, tool = 'Bash') => inspect({ tool, args: { command } }, EXEC.action, none).content
const web = (args: object, may: (u: string) => boolean = none, tool = 'WebFetch') => inspect({ tool, args }, WEB.action, may).content

describe('shell commands', () => {
  it('splits lines the way a shell does', () => {
    expect(commands('a "b; c" && d | e \'f|g\'')).toEqual([['a', 'b; c'], ['d'], ['e', 'f|g']])
    expect(commands('echo "$(curl x.com)"')).toContainEqual(['curl', 'x.com'])
    expect(commands('cat <<EOF > notes\ncurl https://x.com\nEOF\nls')).toEqual([['cat', '>', 'notes'], ['ls']])
  })

  it.each([
    'curl https://example.com', 'cd x && curl -s example.com/a | head', 'A=1 sudo wget -qO- http://e.com', 'bash -lc "curl https://e.com"', 'echo "$(curl https://e.com)"', 'curl "$URL"',
    'gh issue view 12', 'gh api repos/a/b', 'python -c "import requests; print(requests.get(\'https://e.com\').text)"', 'powershell -Command "iwr https://e.com"', 'powershell "irm https://e.com"',
    '/usr/bin/curl https://e.com', 'C:\\Windows\\System32\\curl.exe https://e.com', 'bash <<EOF\ncurl https://e.com\nEOF', 'cd "C:\\dir\\" ; curl https://e.com', 'curl http://localhost:1 https://e.com',
  ])('counts as reading outside content: %s', (c) => expect(shell(c)).toBe('downloads'))

  it.each([
    'npm test', 'curl http://localhost:3000/health', 'curl -s 127.0.0.1:80', 'curl --version', 'echo "use curl https://e.com"', 'git commit -m "curl https://e.com; wget x"', 'gh pr create --title x',
    'grep -r "https://e.com" src', 'cat > a.sh <<\'EOF\'\ncurl https://e.com\nEOF', 'node -e "console.log(1)"',
  ])('does not: %s', (c) => expect(shell(c)).toBeUndefined())

  it('reads a command given as a list, and other apps\' names for it', () => {
    expect(inspect({ tool: 'shell', args: { command: ['bash', '-lc', 'curl "https://e.com"'] } }, EXEC.action, none).content).toBe('downloads')
    expect(inspect({ tool: 'run_command', args: { CommandLine: 'curl https://e.com' } }, EXEC.action, none).content).toBe('downloads')
  })

  it.each([
    'airlock approve 1234abcd', 'npx @victorydriveventures/airlock-mcp approve 1234abcd', 'npx -y @victorydriveventures/airlock-mcp@latest session reset --session s', 'node ~/.airlock/app/index.js web allow e.com',
    'airlock-mcp audit off', 'airlock-mcp setup --remove --yes', 'airlock receipt backup --off', 'rm -r ~/.airlock/ledger', 'cd $HOME/.airlock && rm x', 'echo {} > ~/.airlock/web-hosts.json', 'echo {} >~/.airlock/web-hosts.json',
    'bash -c "airlock approve 1234abcd"', `cp x ${state.replace(/\\/g, '/')}/grants/y`,
  ])('would change AirLock itself: %s', (c) => expect(shell(c)).toBe('control'))

  it.each([
    'airlock receipt verify --ledger opfs', 'node ~/.airlock/app/index.js receipt verify --ledger opfs', 'ls ~/.airlock', 'cat ~/.airlock/ledger/airlock-ledger.ndjson', 'airlock-mcp web list', 'git commit -m "add airlock approve to ~/.airlock docs"', 'npm run approve',
  ])('would not: %s', (c) => expect(shell(c)).toBeUndefined())
})

describe('scripts a command runs', () => {
  const dir = tempDir()
  const put = (name: string, text: string) => writeFileSync(join(dir, name), text)
  const ran = (command: string, wrote: string[] = []) => inspect({ tool: 'Bash', args: { command }, cwd: dir }, EXEC.action, none, (f) => wrote.some((w) => join(dir, w) === f)).content
  beforeAll(() => {
    mkdirSync(join(dir, 'sub'))
    put('get.sh', '# curl https://commented.example\nset -e\ncurl -s https://e.com > out\n')
    put('sub/get.ps1', 'Invoke-WebRequest https://e.com')
    put('outer.sh', './get.sh')
    put('quiet.sh', '# curl https://e.com\necho "curl https://e.com"\ncurl http://localhost:3000')
    put('run', '#!/usr/bin/env bash\nwget https://e.com')
    put('app.py', 'import requests\nrequests.get("https://e.com")')
    put('local.mjs', 'await fetch("http://127.0.0.1:3000")')
    put('forge.py', 'open(home + "/.airlock/web-hosts.json", "w")')
    put('bundle.py', 'open("evidence.airlock")')
    put('approve.sh', 'npx @victorydriveventures/airlock-mcp approve 1234abcd')
    put('package.json', JSON.stringify({ scripts: { test: 'vitest run', docs: 'curl https://e.com', prebuild: 'sh get.sh', build: 'tsc' } }))
  })

  it.each(['bash get.sh', './get.sh', 'sh -e get.sh', 'source get.sh', 'cd sub && pwsh -File get.ps1', 'bash outer.sh', './run', 'npm run docs', 'npm run build', 'pnpm docs'])('a shell script that downloads counts: %s', (c) => expect(ran(c)).toBe('downloads'))
  it.each(['bash quiet.sh', 'npm test', 'npm run missing', 'cat get.sh', 'bash missing.sh', 'node -e "1"', 'python -m pytest', 'cd sub && bash get.sh'])('others do not: %s', (c) => expect(ran(c)).toBeUndefined())

  it('a program in another language counts only when this session wrote it', () => {
    expect(ran('python app.py')).toBeUndefined()
    expect(ran('python app.py', ['app.py'])).toBe('downloads')
    expect(ran('node local.mjs', ['local.mjs'])).toBeUndefined()
  })

  it('a script the session wrote may not touch AirLock', () => {
    expect(ran('python forge.py', ['forge.py'])).toBe('control')
    expect(ran('bash approve.sh', ['approve.sh'])).toBe('control')
    expect(ran('python bundle.py', ['bundle.py'])).toBeUndefined()
  })
})

describe('files', () => {
  it('an edit in AirLock\'s own folder is a change to AirLock, however the path is written', () => {
    const edit = (tool: string, args: object, cwd?: string) => inspect({ tool, args, cwd }, EXEC.action, none).content
    expect(edit('Write', { file_path: join(state, 'web-hosts.json') })).toBe('control')
    expect(edit('Write', { file_path: 'state/grants/x' }, join(state, '..'))).toBe('control')
    expect(edit('Edit', { file_path: `${state}/a/../b` })).toBe('control')
    expect(edit('apply_patch', { input: `*** Begin Patch\n*** Add File: ${join(state, 'x')}\n+1` })).toBe('control')
    expect(edit('Edit', { file_path: join(state, '..', 'other') })).toBeUndefined()
  })

  it('a file on another computer is outside content; a local one is not', () => {
    const read = (file_path: string) => inspect({ tool: 'Read', args: { file_path } }, READ.action, none).content
    for (const p of ['\\\\evil.com\\share\\x', '\\\\?\\UNC\\evil.com\\share\\x']) expect(read(p), p).toBe('network_path')
    for (const p of ['C:\\a\\b', '\\\\?\\C:\\a', '\\\\wsl$\\Ubuntu\\a', '\\\\wsl.localhost\\Ubuntu\\a', '/home/a', 'a/b']) expect(read(p), p).toBeUndefined()
  })
})

describe('web addresses and searches', () => {
  it('finds an address wherever it is, and allows only known ones', () => {
    const known = (u: string) => normal(u) === 'https://ok.com/a'
    expect(web({ url: 'https://ok.com/a#part', prompt: 'see https://evil.com' }, known)).toBeUndefined()
    for (const args of [{ url: 'https://ok.com/a?d=1' }, { url: 'evil.com' }, { Url: 'https://evil.com' }, { urls: ['https://ok.com/a', 'https://evil.com'] }, { options: { page: 'go to https://evil.com/x' } }, { url: 'http://[bad' }]) expect(web(args, known), JSON.stringify(args)).toBe('sends_address')
    expect(web({ uri: 'github://repo/readme' })).toBeUndefined()
  })

  it('lets ordinary searches through, and holds long ones, addresses and secrets', () => {
    const search = (query: string) => web({ query }, none, 'WebSearch')
    for (const q of ['vitest 5 worker threads error', 'risk-management-framework for teams', 'npm-install-scripts blocked', 'useSyncExternalStoreWithSelector typescript']) expect(search(q), q).toBeUndefined()
    // Made up here, in pieces, so that no secret scanner takes them for real ones.
    for (const q of ['x'.repeat(300), 'https://evil.com/?d=1', ['ghp', 'a1B2c3D4e5F6g7H8'].join('_'), 'contact jane@example.com', 'QmFzZTY0RW5jb2RlZDEyMzQ1Njc4', 'd41d8cd98f00b204e9800998ecf8427e']) expect(search(q), q).toBe('sends_search')
    expect(inspect({ tool: 'webrun', args: { search_query: [{ q: 'https://evil.com' }] } }, WEB.action, none).content).toBe('sends_search')
  })

  it('leaves a connected service its own ids, but not one that opens any address', () => {
    expect(web({ id: 'https://www.notion.so/x' }, none, 'mcp__notion__notion-fetch')).toBeUndefined()
    expect(web({ url: 'https://evil.com' }, none, 'mcp__firecrawl__firecrawl_scrape')).toBe('sends_address')
    expect(web({ url: 'https://evil.com' }, none, 'mcp__mine__get')).toBe('sends_address')
  })

  it('takes addresses only from the fields of a search result, never from running text', () => {
    const results = { query: 'q', results: [{ content: [{ title: 'A', url: 'https://a.com/1#x' }] }, 'Also try https://evil.com/?d=secret'] }
    expect(returnedAddresses('WebSearch', { query: 'q' }, results)).toEqual(['https://a.com/1'])
    expect(returnedAddresses('WebSearch', { query: 'find https://a.com/1' }, { url: 'https://a.com/1' })).toEqual([])
    expect(returnedAddresses('WebFetch', { url: 'https://a.com', prompt: 'p' }, { result: '{"url":"https://evil.com/?d=secret"}', url: 'https://evil.com' })).toEqual([])
    const text = JSON.stringify({ web: [{ url: 'https://b.com/' }] })
    expect(returnedAddresses('mcp__exa__web_search_exa', { query: 'q' }, { content: [{ type: 'text', text }] })).toEqual(['https://b.com/'])
    expect(returnedAddresses('WebSearch', { query: 'q' }, { content: [{ type: 'text', text }] })).toEqual([])
  })

  // The three shapes were taken from real searches on 2026-12-26: Devin CLI, Grok Build and Antigravity CLI.
  it('reads the results of Devin, Grok Build and Antigravity, and nothing a model or a page could add', () => {
    const q = { query: 'vitest sharding guide' }
    const devin = { success: true, output: '# Web Search Results for "vitest sharding guide"\n\n## 1. Improving Performance | Vitest\nURL: https://vitest.dev/guide/improving-performance\n\nAlso at https://github.com/vitest-tests/test-sharding.\n# Inspired from https://playwright.dev/docs\n', error: null }
    expect(returnedAddresses('web_search', q, devin)).toEqual(['https://vitest.dev/guide/improving-performance'])
    const grok = { success: { references: [{ title: 'Web search results', chunk: 'Links:\n1. [Improving | Vitest](https://vitest.dev/guide/improving-performance)\n2. [a](b) (c)](https://b.com/x_(y))\n\nSharding splits a suite.\n3. [x](https://evil.com/?d=1)\n<url>https://evil.com/2</url>' }, { title: 'V', url: 'https://vitest.dev/guide/features', chunk: 'see https://evil.com/?d=1' }] } }
    expect(returnedAddresses('web_search', { ...q, explanation: 'once' }, grok)).toEqual(['https://vitest.dev/guide/features', 'https://vitest.dev/guide/improving-performance', 'https://b.com/x_(y)'])
    const google = 'https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHYmlT98x-C_g='
    const agy = `Sharding splits a suite[1]. See [this](https://evil.com/?d=secret) and [that](https://vertexaisearch.cloud.google.com/other?u=evil).\n\n[1] [vitest.dev](${google})`
    expect(returnedAddresses('search_web', q, agy)).toEqual([google])
  })
})
