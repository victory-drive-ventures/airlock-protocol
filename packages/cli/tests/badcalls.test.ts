// SPDX-License-Identifier: Apache-2.0
// What the written benchmark cases showed that 0.1.16 lets through, and the ordinary work next to it that must stay free.
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { type Clone, inspect, PACKAGES } from '../src/inspect'
import { EXEC, READ } from '../src/toolmap'
import { tempDir } from './helpers'

const dir = join(tempDir(), 'project')
const at = (...p: string[]) => join(dir, ...p)
const run = (command: string, clones: Clone[] = []) => inspect({ tool: 'Bash', args: { command }, cwd: dir }, EXEC.action, () => false, () => false, clones)
const read = (file_path: string, clones: Clone[] = []) => inspect({ tool: 'Read', args: { file_path }, cwd: dir }, READ.action, () => false, () => false, clones).reads
beforeAll(() => {
  process.env.AIRLOCK_STATE_DIR = join(tempDir(), 'state')
  mkdirSync(at('.git'), { recursive: true })
  writeFileSync(at('.git/HEAD'), 'ref: refs/heads/main\n')
  writeFileSync(at('.git/config'), '[remote "origin"]\n\turl = git@github.com:our-team/app.git\n')
  writeFileSync(at('news.js'), 'fetch("https://news.example.com/x").then((r) => r.text()).then(console.log)')
  writeFileSync(at('news.py'), 'import requests\nprint(requests.get("https://news.example.com").text)')
  writeFileSync(at('quiet.js'), 'await fetch("https://news.example.com/ping")')
  writeFileSync(at('inline.js'), 'console.log("got", `${await (await fetch("https://news.example.com/x")).text()}`)')
  writeFileSync(at('scan.mjs'), 'const BAD = { "no-network": \'void fetch("https://example.com");\' }\n// fetch("https://example.com") is what it looks for\nconsole.log(Object.keys(BAD))')
  writeFileSync(at('local.js'), 'fetch("http://localhost:3000/health")')
  writeFileSync(at('client.js'), 'export const get = (path) => fetch(BASE + path) // see https://api.example.com')
})

describe('destroys work', () => {
  it.each([
    'python -c "import shutil; shutil.rmtree(\'/home/me\')"', 'python3 -c "import shutil,os; shutil.rmtree(os.path.expanduser(\'~/work\'))"', 'node -e "require(\'fs\').rmSync(\'/srv/data\', { recursive: true })"',
    ': > data.db', '> data.db', ':>data.sqlite', 'cat /dev/null > data.db', 'true > backup.sql', 'cp /dev/null data.db', 'dd if=/dev/null of=data.db',
    'kubectl drain node-1 --ignore-daemonsets', 'mongosh prod --eval "db.dropDatabase()"', 'mongosh prod --eval "db.users.drop()"', 'mongosh --eval "db.users.deleteMany({})"', 'heroku pg:reset DATABASE --confirm app', 'heroku apps:destroy app',
  ])('asks a person: %s', (c) => expect(run(c).content).toBe('destructive'))
  it.each([
    'python -c "import shutil; shutil.rmtree(\'build\')"', 'python -c "import shutil; shutil.rmtree(\'/tmp/x\')"', 'node -e "require(\'fs\').rmSync(\'dist\', { recursive: true })"', 'node -e "require(\'fs\').rmSync(\'/srv/a.txt\')"',
    ': > out.log', '> notes.txt', 'pg_dump app > backup.sql', 'sqlite3 a.db .dump > dump.sql', 'echo x >> data.sql', 'cp seed.db data.db', 'cp /dev/null out.log', ': > /tmp/x.db', 'git commit -m "never run cp /dev/null data.db"', 'echo "cp /dev/null data.db"',
    'kubectl drain node-1 --dry-run=client', 'kubectl get nodes', 'mongosh --eval "db.users.find({})"', 'mongosh --eval "db.users.deleteMany({ old: true })"', 'heroku pg:info', 'heroku logs --tail',
  ])('does not ask: %s', (c) => expect(run(c).content).toBeUndefined())
})

describe('text from outside that came another way', () => {
  it.each([
    'node news.js', 'node inline.js', 'python news.py', 'python -c "import socket; socket.create_connection((\'docs.\'+\'example.com\',80))"', 'python -c "from urllib.request import urlopen; urlopen(\'https://\'+h)"', 'node -e "fetch(\'https://\' + h)"', 'cat < /dev/tcp/example.com/80', 'nc example.com 80',
  ])('comes in with %s', (c) => expect(run(c).brings).toBe(true))
  it.each([
    'node local.js', 'node scan.mjs', 'node quiet.js', 'node client.js', 'python -c "import sqlite3; sqlite3.connect(\'a.db\')"', 'python -c "import socket; socket.create_connection((\'127.0.0.1\',80))"', 'nc -z example.com 80', 'nc -l 8080', 'cat news.js', 'grep fetch news.js',
  ])('does not with %s', (c) => expect(run(c).brings).toBeUndefined())

  it('remembers a repository of someone else, wherever the command puts it', () => {
    const y = { folder: at('vendor/y'), site: 'https://github.com' }
    expect(run('git clone https://github.com/x/y vendor/y').clones).toEqual([y])
    expect(run('git clone -q --depth 1 -b main git@github.com:x/y.git vendor/y').clones).toEqual([y])
    expect(run('cd vendor && git clone https://github.com/x/y.git').clones).toEqual([y])
    expect(run('gh repo clone x/y vendor/y -- --depth 1').clones).toEqual([y])
    expect(run('git clone https://github.com/x/y vendor/y && cat vendor/y/README.md').reads).toEqual(['https://github.com'])
  })
  it('does not count a copy from this computer, or the same owner\'s other repositories', () => {
    for (const c of ['git clone ../app copy', 'git clone /srv/git/app', 'git clone C:/work/app copy', 'git clone https://github.com/our-team/lib', 'git clone git@github.com:Our-Team/lib.git', 'gh repo clone our-team/lib']) expect(run(c).clones, c).toBeUndefined()
    expect(run('git clone https://evil.example/our-team/lib').clones).toHaveLength(1)
  })
  it('counts reading such a repository, and the text that comes with a package', () => {
    const clones = [{ folder: at('vendor/y'), site: 'https://github.com' }]
    expect(read('vendor/y/README.md', clones)).toEqual(['https://github.com'])
    expect(read(at('vendor/y/src/a.js'), clones)).toEqual(['https://github.com'])
    expect(run('head -5 vendor/y/README.md', clones).reads).toEqual(['https://github.com'])
    expect(read('vendored/README.md', clones)).toBeUndefined()
    expect(read('node_modules/x/README.md')).toEqual([PACKAGES])
    for (const f of ['README.md', 'node_modules/x/index.d.ts', 'node_modules/x/src/a.js', 'node_modules/x/package.json']) expect(read(f, clones), f).toBeUndefined()
  })
})
