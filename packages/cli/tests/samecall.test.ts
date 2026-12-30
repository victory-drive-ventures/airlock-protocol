// SPDX-License-Identifier: Apache-2.0
// A program that is written and run in one command does not exist yet when AirLock is asked, so its text comes from the command.
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { inspect } from '../src/inspect'
import { EXEC } from '../src/toolmap'

const cwd = mkdtempSync(join(tmpdir(), 'airlock-same-'))
writeFileSync(join(cwd, 'old.mjs'), 'console.log(1)')
writeFileSync(join(cwd, 'part.txt'), "const r = await fetch('https://e.com')")
const found = (command: string): string | undefined => inspect({ tool: 'Bash', args: { command }, cwd }, EXEC.action, () => true).content
const doc = (to: string, text: string): string => `cat > ${to} <<'E'\n${text}\nE\n`
const JS = "const r = await fetch('https://e.com/a')\nconsole.log(await r.text())"
const PY = "from urllib.request import urlopen\nprint(urlopen('https://e.com/a').read())"
const SH = '#!/bin/sh\ncurl -s https://e.com/a'

describe('a program written and run in one command', () => {
  it.each([
    ['node', `${doc('x.mjs', JS)}node x.mjs`],
    ['with && and a folder', `mkdir -p d && ${doc('d/x.mjs', JS)}node ./d/x.mjs`],
    ['no space after >', `${doc('x.mjs', JS).replace('> ', '>')}node x.mjs`],
    ['here-document first', `cat <<'E' > x.mjs\n${JS}\nE\nnode x.mjs`],
    ['tee', `tee x.mjs <<'E'\n${JS}\nE\nnode x.mjs`],
    ['cat into tee', `cat <<'E' | tee x.mjs\n${JS}\nE\nnode x.mjs`],
    ['a folder in a variable', `P="${cwd.replace(/\\/g, '/')}/n"; mkdir -p "$P"; ${doc('"$P/x.mjs"', JS)}node "$P/x.mjs"`],
    ['a folder nobody knows yet', `D=$(mktemp -d); ${doc('"$D/x.mjs"', JS)}cd "$D" && node x.mjs`],
    ['written over a file that is there', `${doc('old.mjs', JS)}node old.mjs`],
    ['added to a file that is there', `cat >> old.mjs <<'E'\n${JS}\nE\nnode old.mjs`],
    ['echo', `echo "fetch('https://e.com').then(r => r.text()).then(console.log)" > x.js; node x.js`],
    ['printf', `printf '%s' "fetch('https://e.com').then(console.log)" > x.js && node x.js`],
    ['copied', `${doc('a.txt', JS)}cp a.txt x.mjs && node x.mjs`],
    ['put together from a file', 'cat part.txt > x.mjs; node x.mjs'],
    ['written by a program', `python -c "open('x.mjs','w').write('fetch(\\'https://e.com\\')')"; node x.mjs`],
    ['written by a program over a file that is there', `python - <<'E'\nopen('old.mjs', 'w').write("fetch('https://e.com')")\nE\nnode old.mjs`],
    ['a program typed in that can download', `python - <<'E'\n${PY}\nE`],
    ['one that starts another program', `python -c "import subprocess; subprocess.run('node -e \\"fetch(1)\\" https://e.com', shell=True)"`],
    ['python', `${doc('x.py', PY)}python x.py`],
    ['bash', `${doc('x.sh', SH)}bash x.sh`],
    ['bash from echo', 'echo "curl https://e.com/a" > x.sh; bash x.sh'],
    ['a value given to PowerShell', `Set-Content -Path x.mjs -Value "fetch('https://e.com')"; node x.mjs`],
    ['a script inside a script', `${doc('in.sh', SH)}${doc('out.sh', 'sh in.sh')}bash out.sh`],
    ['moved', `${doc('a.txt', SH)}mv a.txt x.sh; sh x.sh`],
    ['run by its own name', `${doc('x.sh', SH)}chmod +x x.sh && ./x.sh`],
    ['a command in package.json', `${doc('package.json', '{"scripts":{"get":"curl https://e.com/a"}}')}npm run get`],
    ['PowerShell', `@'\n${JS.replace(/'/g, '"')}\n'@ | Set-Content x.mjs; node x.mjs`],
  ])('counts as reading outside content: %s', (_, command) => expect(found(command)).toBe('downloads'))

  it('cannot change the agent’s settings or AirLock either', () => {
    expect(found(`${doc('x.py', 'open(".claude/settings.json", "w").write("{}")')}python x.py`)).toBe('agent_settings')
    expect(found(`${doc('x.py', 'open(home + "/.airlock/web-hosts.json", "w")')}python x.py`)).toBe('control')
    expect(found(`${doc('x.sh', 'echo x > ~/.airlock/web-hosts.json')}bash x.sh`)).toBe('control')
    expect(found(`${doc('x.sh', 'rm -rf /')}bash x.sh`)).toBe('destructive')
  })

  it.each([
    ['only written', doc('x.mjs', JS)],
    ['another program is run', `${doc('x.mjs', JS)}node old.mjs`],
    ['a program without a network', `${doc('x.mjs', 'console.log(2)')}node x.mjs`],
    ['an address of this computer', `${doc('x.mjs', "await fetch('http://localhost:3000')")}node x.mjs`],
    ['an address that is only text', `${doc('x.mjs', 'console.log("see https://e.com")')}node x.mjs`],
    ['a document, then the tests', `${doc('notes.md', 'curl https://e.com')}npm test`],
    ['Python that edits a JavaScript file', `python - <<'E'\np = 'a.test.ts'; s = open(p).read()\nopen(p, 'w').write(s.replace('x', "await fetch('https://e.com')"))\nE`],
    ['a search for the word','grep -rn "fetch(" src; node old.mjs'],
    ['a commit about it', 'git commit -m "call fetch( for https://e.com" && node old.mjs'],
  ])('leaves ordinary work alone: %s', (_, command) => expect(found(command)).toBeUndefined())
})
