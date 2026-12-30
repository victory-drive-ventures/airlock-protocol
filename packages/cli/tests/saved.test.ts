// SPDX-License-Identifier: Apache-2.0
// The copy of uncommitted work before an approved command that can destroy it, and getting it back.
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { runApprove } from '../src/approve'
import { runSaved, saveWork } from '../src/saved'
import { buildPackage, run, tempDir } from './helpers'

const said = vi.hoisted(() => ({ text: '' }))
vi.mock('../src/io', async (real) => ({ ...(await real<typeof import('../src/io')>()), out: (t: string) => void (said.text += t), err: (t: string) => void (said.text += t) }))
vi.setConfig({ testTimeout: 60_000 })
let entry = ''
let state = ''
let project = ''
const tty = [process.stdin.isTTY, process.stdout.isTTY]
const git = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-C', project, ...a], { stdio: 'pipe' })
const put = (f: string, text: string) => writeFileSync(join(project, f), text)
const get = (f: string) => readFileSync(join(project, f), 'utf8')
const reset = { command: 'git reset --hard' }
const saved = () => (existsSync(join(state, 'saved')) ? readdirSync(join(state, 'saved')) : [])
beforeAll(() => void (entry = buildPackage('cli')), 60_000)
beforeEach(() => {
  ;[state, project, said.text] = [tempDir(), join(tempDir(), 'app'), '']
  mkdirSync(join(project, 'src'), { recursive: true })
  vi.stubEnv('AIRLOCK_STATE_DIR', state)
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true)
  process.stdin.isTTY = process.stdout.isTTY = true
  git('init', '-q')
  put('.gitignore', 'dist\n')
  put('src/a.txt', 'old')
  put('kept.txt', 'same')
  git('add', '.')
  git('commit', '-qm', 'a')
  put('src/a.txt', 'new work\r\n')
  put('src/é new.txt', 'untracked')
})
afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllEnvs()
  ;[process.stdin.isTTY, process.stdout.isTTY] = tty as [true, true]
})

it('is made only when an approved command runs, and brings the work back', async () => {
  const gate = () => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ hook_event_name: 'PreToolUse', session_id: 's', tool_use_id: 't', tool_name: 'Bash', tool_input: reset, cwd: project }), { AIRLOCK_STATE_DIR: state })
  const refused = await gate()
  expect([refused.code, saved()]).toEqual([2, []])
  const code = /approve ([0-9a-f]{8})/.exec(refused.stderr)![1]!
  const stdin = vi.spyOn(process.stdin, 'on')
  setTimeout(() => process.stdin.emit('data', `${code}\n`), 300)
  expect(await runApprove([code])).toBe(0)
  stdin.mockRestore()
  const allowed = await gate()
  expect(allowed.code).toBe(0)
  const { systemMessage } = JSON.parse(allowed.stdout) as { systemMessage: string }
  expect(systemMessage).toMatch(/^AirLock: saved 2 uncommitted files of app first\. To get them back: npx @victorydriveventures\/airlock-mcp saved restore [0-9a-f]{8}$/)
  git('reset', '-q', '--hard')
  git('clean', '-qfd')
  expect([get('src/a.txt'), existsSync(join(project, 'src/é new.txt'))]).toEqual(['old', false])
  expect(await runSaved(['restore', systemMessage.slice(-8)])).toBe(0)
  // The file that Git put back has other content, so the saved one is beside it.
  expect([get('src/a.txt'), get(`src/a.txt.saved-${systemMessage.slice(-8)}`), get('src/é new.txt')]).toEqual(['old', 'new work\r\n', 'untracked'])
})

describe('the copy', () => {
  const id = () => saved()[0]!
  it('survives when the whole project is deleted', async () => {
    expect(saveWork({ command: `rm -rf ${project.replaceAll('\\', '/')}` }, tempDir())).toContain('saved 2 uncommitted files')
    rmSync(project, { recursive: true, force: true, maxRetries: 5 })
    expect(await runSaved(['restore', id()])).toBe(0)
    expect([get('src/a.txt'), get('src/é new.txt')]).toEqual(['new work\r\n', 'untracked'])
    expect(await runSaved(['restore', id()])).toBe(0)
    expect(said.text).toContain('2 had not changed')
  })

  it('leaves out what Git ignores and what may hold a secret, and says which', () => {
    mkdirSync(join(project, 'dist'))
    put('dist/big.js', 'x')
    for (const f of ['.env', '.env.local', 'server.pem', 'credentials.json', 'src/id_rsa']) put(f, 'SECRET')
    const text = saveWork(reset, project)!
    expect(text).toContain('saved 2 uncommitted files')
    expect(text).toMatch(/not saved in app, because they may hold a secret or are too much: .*\.env/)
    const copy = JSON.parse(readFileSync(join(state, 'saved', id(), 'copy.json'), 'utf8')) as { files: string[]; left: string[] }
    expect([copy.files.sort(), copy.left.sort()]).toEqual([['src/a.txt', 'src/é new.txt'], ['.env', '.env.local', 'credentials.json', 'server.pem', 'src/id_rsa']])
  })

  it('is not made without a reason, and changes nothing in the project', () => {
    const before = git('status', '--porcelain', '-z').toString()
    for (const command of ['npm publish', 'terraform destroy -auto-approve', 'psql -c "drop table x"']) expect(saveWork({ command }, project), command).toBeUndefined()
    expect([saveWork(reset, tempDir()), saveWork(reset, undefined), saveWork({}, project), saveWork(null, project), saved()]).toEqual([undefined, undefined, undefined, undefined, []])
    saveWork(reset, project)
    expect([git('status', '--porcelain', '-z').toString(), git('stash', 'list').toString()]).toEqual([before, ''])
    git('add', '.')
    git('commit', '-qm', 'b')
    expect([saveWork(reset, project), saved().length]).toEqual([undefined, 1])
  })

  it('works before the first commit, for staged files and in the folder that the command names', () => {
    git('add', '.')
    expect(saveWork({ command: 'cd app && git reset --hard' }, join(project, '..'))).toContain('saved 2 uncommitted files')
    git('update-ref', '-d', 'HEAD')
    expect(saveWork(reset, project)).toContain('saved 4 uncommitted files')
  })

  it.skipIf(process.platform === 'win32')('does not follow a link out of the project, or write through one', async () => {
    const outside = tempDir()
    writeFileSync(join(outside, 'x'), 'theirs')
    symlinkSync(join(outside, 'x'), join(project, 'link'))
    expect(saveWork(reset, project)).toContain('saved 2 uncommitted files')
    rmSync(join(project, 'src/a.txt'))
    symlinkSync(join(outside, 'x'), join(project, 'src/a.txt'))
    expect(await runSaved(['restore', id()])).toBe(0)
    expect(readFileSync(join(outside, 'x'), 'utf8')).toBe('theirs')
  })

  it('is brought back only by a person, and only by its own id', async () => {
    saveWork(reset, project)
    expect(await runSaved(['list'])).toBe(0)
    expect(said.text).toContain(id())
    for (const bad of [['restore'], ['restore', '../..'], ['restore', id(), 'x'], ['drop', id()]]) expect(await runSaved(bad), bad.join(' ')).toBe(2)
    expect(await runSaved(['restore', '00000000'])).toBe(1)
    process.stdin.isTTY = false
    expect(await runSaved(['restore', id()])).toBe(1)
    expect(said.text).toContain('a person has to run this in a terminal')
  })

  it('keeps to the newest 20', () => {
    for (let i = 0; i < 22; i++) saveWork(reset, project)
    expect(saved().length).toBe(20)
  })
})
