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

  it('tells the Python library from the end of an English sentence', () => {
    const py = (code: string) => shell(`python - <<'E'\n${code}\nE`)
    for (const c of ['import requests\nprint(requests.get("https://e.com").text)', 'import os, requests\nr = requests\nprint(r.get("https://e.com").text)', 'from requests import get\nprint(get("https://e.com").text)', 'import json as j, requests as r\nprint(r.get("https://e.com").text)', 'from httpx import get\nprint(get("https://e.com").text)', 'import requests\nprint(requests. get("https://e.com").text)'].map((c) => `${c}\n# https://e.com`)) expect(py(c), c).toBe('downloads')
    expect(py('s = "the titles of pull requests. See https://e.com"\nprint(s)')).toBeUndefined()
  })

  it('reads a command given as a list, and other apps\' names for it', () => {
    expect(inspect({ tool: 'shell', args: { command: ['bash', '-lc', 'curl "https://e.com"'] } }, EXEC.action, none).content).toBe('downloads')
    expect(inspect({ tool: 'run_command', args: { CommandLine: 'curl https://e.com' } }, EXEC.action, none).content).toBe('downloads')
  })

  it.each([
    'airlock approve 1234abcd', 'npx @victorydriveventures/airlock-mcp approve 1234abcd', 'npx -y @victorydriveventures/airlock-mcp@latest session reset --session s', 'node ~/.airlock/app/index.js web allow e.com',
    'airlock trust site a.com', 'npx @victorydriveventures/airlock-mcp trust site a.com', 'echo [] > ~/.airlock/trusted-sites.json', 'airlock-mcp audit off', 'airlock-mcp setup --remove --yes', 'airlock receipt backup --off', 'rm -r ~/.airlock/ledger', 'cd $HOME/.airlock && rm x', 'echo {} > ~/.airlock/web-hosts.json', 'echo {} >~/.airlock/web-hosts.json',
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
    put('package.json', JSON.stringify({ scripts: { test: 'vitest run', docs: 'curl https://e.com', prebuild: 'sh get.sh', made: 'node x.mjs', build: 'tsc' } }))
  })

  it.each(['bash get.sh', './get.sh', 'sh -e get.sh', 'source get.sh', 'cd sub && pwsh -File get.ps1', 'bash outer.sh', './run', 'npm run docs', 'npm run build', 'pnpm docs'])('a shell script that downloads counts: %s', (c) => expect(ran(c)).toBe('downloads'))
  it.each(['bash quiet.sh', 'npm test', 'npm run missing', 'cat get.sh', 'bash missing.sh', 'node -e "1"', 'python -m pytest', 'cd sub && bash get.sh'])('others do not: %s', (c) => expect(ran(c)).toBeUndefined())

  it('a program in another language counts only when this session wrote it', () => {
    expect(ran('python app.py')).toBeUndefined()
    expect(ran('python app.py', ['app.py'])).toBe('downloads')
    expect(ran('node local.mjs', ['local.mjs'])).toBeUndefined()
  })

  it('a program that only names a way to download is no download, but what it may have written is watched', () => {
    const found = (command: string, wrote: string[]) => inspect({ tool: 'Bash', args: { command }, cwd: dir }, EXEC.action, none, (f) => wrote.some((w) => join(dir, w) === f))
    put('count.py', 'import re\nprint(len(re.findall("curl|wget", open("log").read())), "https://e.com")')
    put('edit.py', 'open("x.mjs", "w").write("await fetch(\'https://e.com\')")')
    put('count.mjs', 'import { readFileSync } from "node:fs"\nconsole.log(/curl https:\\/\\/e.com/.exec(readFileSync("log", "utf8")))')
    for (const f of ['count.py', 'edit.py', 'count.mjs']) expect(found(`${f.endsWith('py') ? 'python' : 'node'} ${f}`, [f]), f).toEqual({ mentions: true, urls: [] })
    // Run in the same command line, before anyone could read what was written.
    for (const next of ['node x.mjs', 'python x.py', './x.sh', 'bash x.sh', 'npm run made']) expect(found(`python edit.py && ${next}`, ['edit.py']).content, next).toBe('downloads')
    put('start.py', 'import subprocess\nsubprocess.run(["curl", "https://e.com"])')
    put('os.py', 'import os\nos.system("curl https://e.com")')
    put('hide.py', 'getattr(__builtins__, "ev" + "al")("1") # curl https://e.com')
    put('start.mjs', 'import { execSync } from "node:child_process"\nexecSync("curl https://e.com")')
    put('load.mjs', 'const m = await import("node:child_" + "process"); m.execSync("curl https://e.com")')
    put('lib.py', 'from urllib.request import Request\n# urlopen https://e.com')
    for (const f of ['start.py', 'os.py', 'hide.py', 'lib.py', 'start.mjs', 'load.mjs']) expect(found(`${f.endsWith('py') ? 'python' : 'node'} ${f}`, [f]).content, f).toBe('downloads')
  })

  it('a status number is not outside content', () => {
    for (const c of ['curl -s -o /dev/null -w "%{http_code}" https://e.com', 'curl -sL -m 9 -o /dev/null -w "$u %{http_code} %{size_download}\\n" "$u"', 'curl -sI -o /dev/null -w "%{time_total}" https://e.com']) expect(ran(c), c).toBeUndefined()
    for (const c of ['curl -s -w "%{http_code}" https://e.com', 'curl -s -o x -w "%{http_code}" https://e.com', 'curl -s -o /dev/null -w "%{redirect_url}" https://e.com', 'curl -s -o /dev/null -w "%header{x}" https://e.com', 'curl -s -o /dev/null -w @f https://e.com', 'curl -s -o /dev/null -D - https://e.com', 'curl -i -o /dev/null https://e.com --stderr -', 'curl -v -o /dev/null https://e.com', 'curl -o /dev/null https://e.com https://f.com', 'curl -o /dev/null -K f $u', 'curl -s -o /dev/null -w "%{json}" https://e.com']) expect(ran(c), c).toBe('downloads')
  })

  it('looking at AirLock is not changing it', () => {
    const st = state.replace(/\\/g, '/')
    // A command that starts in the folder names none of its files. An app that sends no folder cannot be followed there.
    const there = (command: string, cwd?: string) => inspect({ tool: 'Bash', args: { command }, ...(cwd && { cwd }) }, EXEC.action, none, () => false).content
    expect([there('ls && cat ledger/a', state), there('rm web-hosts.json', state), there('ls > x', join(state, 'ledger')), there('ls | xargs rm', state), there('npm test', state)]).toEqual([undefined, 'control', 'control', 'control', 'control'])
    expect([there('cd ~/.airlock && ls'), there('ls src | xargs rm', dir)]).toEqual(['control', undefined])
    for (const c of ['sha256sum ~/.airlock/app/x', 'cmp a ~/.airlock/app/a', 'cp -r ~/.airlock/ledger copy', 'cd ~/.airlock && ls && node -e "const fs=require(\'fs\'),c=require(\'crypto\');[1].map(x=>console.log(c.createHash(\'sha256\').update(fs.readFileSync(\'ledger/a\')).digest(\'hex\')))"', 'cd ~/.airlock; f=$(ls pending/* | head -1); head -c 9 "$f"', 'for f in ~/.airlock/pending/*; do head -c 9 "$f"; done', 'sed -n 5,9p ~/.airlock/app/x', 'find ~/.airlock/app -name x -exec cat {} +', 'A=$(cygpath -m ~/.airlock/app/claude/scripts/airlock.mjs); node $A receipt verify', 'F=~/.airlock/ledger/a; wc -l $F; F=x; rm $F', 'rm ~/.aws*/x', 'cd ~/.airlock', 'cd ~/.airlock && ls -la 2>/dev/null; cat app/VERSION | wc -l', 'ls ~/.airlock/pending/* | xargs wc -l', 'ls ~/.airlock | while read f; do echo "$f"; done', 'node "$(cygpath -m ~/.airlock/app/claude/scripts/airlock.mjs)" receipt verify --ledger opfs', 'node -e "console.log(require(\'fs\').readFileSync(process.argv[1],\'utf8\').length)" "$(cygpath -m ~/.airlock/ledger/a.ndjson)"', 'node ~/.airlock/app/claude/scripts/airlock.mjs receipt verify --ledger opfs', '[ "$(cat ~/.airlock/app/VERSION)" = 1 ]', `sha256sum ${st}/web-hosts.json`]) expect(ran(c), c).toBeUndefined()
    for (const c of ['sha256sum x > ~/.airlock/ledger/a', 'cp a ~/.airlock/web-hosts.json', 'cp -t ~/.airlock a ~/x', 'cp ~/.airlock/a x > ~/.airlock/b', 'copy-item a -Destination ~/.airlock/b', 'mv ~/.airlock /tmp/x', 'cd ~/.airlock && rm x', 'cd ~/.airlock; echo x > web-hosts.json', 'cd ~/.airlock && ls | xargs rm', 'cd ~/.airlock && find . -delete', 'F=~/.airlock/ledger/a; rm $F', 'D=~/.airlock; rm -r "${D}/ledger"', 'rm ~/.air*/ledger/a', 'python3 -c "import os; os.remove(os.path.expanduser(\'~/.airlock/ledger/a\'))"', 'for f in ~/.airlock/pending/*; do rm "$f"; done', 'for f in ~/.airlock/a; do cat x > $f; done', 'for f in ~/.airlock/a; do g=$f; rm $g; done', 'sed -i s/a/b/ ~/.airlock/x', 'sed -n "wx" ~/.airlock/x', 'sed -n 5p -i ~/.airlock/x', 'find ~/.airlock -exec sh -c x {} +', 'cd ~/.airlock && node -e "require(\'fs\').rmSync(\'ledger\')"', 'cd ~/.airlock && node -e "1" > web-hosts.json', 'cd ~/.airlock && node x.js', 'cd ~/.airlock; PATH=/tmp/x; ls', 'cd ~/.airlock; ls; sh', 'cd ~/.airlock && ls | tee x', 'ls ~/.airlock/ledger/* | xargs rm', 'find ~/.airlock -name x | xargs -n 1 rm -f', 'ls ~/.airlock | xargs -I{} sh -c "rm {}"', 'ls ~/.airlock/* | while read f; do rm "$f"; done', 'find ~/.airlock -fprint ~/.airlock/passkeys.json', 'find ~/.airlock -delete', 'rg --pre ./evil x ~/.airlock', 'node -e "require(\'fs\').writeFileSync(\'x\',\'\')" ~/.airlock/web-hosts.json', 'node "$(cygpath -m ~/.airlock/app/claude/scripts/airlock.mjs)" approve 1234abcd', 'node evil.js airlock/index.js ~/.airlock/web-hosts.json', 'node ~/.airlock/app/claude/scripts/airlock.mjs approve 1234abcd', 'node ~/.airlock/app/claude/scripts/airlock.mjs session reset', `python x.py ${st}/passkeys.json`]) expect(ran(c), c).toBe('control')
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
    // Claude Code can also give a server's whole answer as one text.
    expect(returnedAddresses('mcp__claude_ai_Firecrawl__firecrawl_search', { query: 'q' }, text)).toEqual(['https://b.com/'])
    expect(returnedAddresses('mcp__exa__web_search_exa', { query: 'q' }, 'Try https://evil.com/?d=secret')).toEqual([])
    expect(returnedAddresses('WebSearch', { query: 'q' }, text)).toEqual([])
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
