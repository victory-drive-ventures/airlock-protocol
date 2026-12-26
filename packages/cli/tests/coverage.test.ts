// SPDX-License-Identifier: Apache-2.0
// Planted bypasses: changes AirLock did not see must never be called covered. Real Git, real SSH keys and the built CLI.
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { coverageOf } from '../src/coverage'
import { buildPackage, run, tempDir } from './helpers'

let CLI = ''
let keys = ''
beforeAll(() => {
  CLI = buildPackage('cli')
  keys = tempDir()
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'ana', '-f', join(keys, 'ana')])
  writeFileSync(join(keys, 'signers'), `ana@example.com namespaces="airlock-commit" ${readFileSync(join(keys, 'ana.pub'), 'utf8')}`)
}, 60_000)

const BASE = 'one\ntwo\nthree\n'
let ids = 0
function repo(app = 'claude-code') {
  const dir = tempDir()
  const state = tempDir()
  const env = {
    AIRLOCK_STATE_DIR: state, GIT_CONFIG_GLOBAL: join(dir, 'none'), GIT_CONFIG_NOSYSTEM: '1', GIT_CEILING_DIRECTORIES: '',
    GIT_AUTHOR_NAME: 'a', GIT_AUTHOR_EMAIL: 'a@example.com', GIT_COMMITTER_NAME: 'a', GIT_COMMITTER_EMAIL: 'a@example.com',
  }
  const git = (args: string[], cwd = dir) => execFileSync('git', args, { cwd, env: { ...process.env, ...env }, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }).trim()
  const file = (name: string) => join(dir, name)
  const put = (name: string, text: string) => writeFileSync(file(name), text)
  git(['init', '-q', '-b', 'main'])
  for (const f of ['a.txt', 'b.txt']) put(f, BASE)
  git(['add', '.'])
  git(['commit', '-q', '-m', 'base'])
  git(['switch', '-q', '-c', 'work'])
  const at = (cwd: string) => ({ ...env, GIT_DIR: git(['rev-parse', '--absolute-git-dir'], cwd), GIT_WORK_TREE: cwd })
  /** The gate, then what the tool does, then the hook after it. */
  const tool = async (name: string, input: Record<string, unknown>, act: () => void, { event = 'PostToolUse', cwd = dir } = {}) => {
    const call = JSON.stringify({ session_id: 's', tool_name: name, tool_use_id: `t${ids++}`, tool_input: input, cwd, hook_event_name: event })
    const gate = await run(CLI, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', app], call, env)
    expect(gate.code, gate.stderr).toBe(0)
    act()
    expect(await run(CLI, ['observe', '--hook', 'post-tool-use', '--agent', app], call, env)).toMatchObject({ code: 0, stdout: '', stderr: '' })
  }
  const edit = (name: string, old_string: string, new_string: string, after?: () => void) =>
    tool('Edit', { file_path: file(name), old_string, new_string }, () => { put(name, readFileSync(file(name), 'utf8').replace(old_string, () => new_string)); after?.() })
  const write = (name: string, content: string) => tool('Write', { file_path: file(name), content }, () => put(name, content))
  const commit = (cwd = dir) => {
    git(['add', '-A'], cwd)
    git(['commit', '-q', '-m', 'work'], cwd)
    return git(['rev-parse', 'HEAD'], cwd)
  }
  const sign = (cwd = dir) => run(CLI, ['commit', 'sign', '--base', 'main', '--key', join(keys, 'ana')], '', at(cwd))
  const verify = (more: string[] = [], cwd = dir) => run(CLI, ['commit', 'verify', '--base', 'main', '--allowed-signers', join(keys, 'signers'), ...more], '', at(cwd))
  /** Commits, signs, and returns the label of each file. */
  const labels = async (cwd = dir) => {
    const sha = commit(cwd)
    const signed = await sign(cwd)
    expect(signed.code, signed.stderr).toBe(0)
    // Both commands print the same list.
    const list = (text: string) => text.slice(text.indexOf('Files changed')).split(/Nothing was sent|policy /)[0]
    expect(list(signed.stdout)).toBe(list((await verify([], cwd)).stdout))
    const { summary } = JSON.parse(git(['notes', `--ref=refs/notes/airlock/${sha}`, 'show', sha], cwd)) as { summary: string }
    return Object.fromEntries((JSON.parse(summary) as { files: { path: string; coverage: string; command?: true }[] }).files.map((f) => [f.path, f.command ? `${f.coverage}, command` : f.coverage]))
  }
  return { dir, state, git, file, put, tool, edit, write, commit, sign, verify, labels }
}

describe.concurrent('which changes recorded edits explain', () => {
  it('covers edits, new files, rewrites and line endings, and says so in the check', async () => {
    const r = repo()
    await r.edit('a.txt', 'two', '$& TWO')
    await r.edit('a.txt', 'three', 'four')
    await r.write('new.txt', 'made\r\nhere\r\n')
    await r.tool('MultiEdit', { file_path: r.file('b.txt'), edits: [{ old_string: 'one', new_string: '1' }, { old_string: '1\n', new_string: '' }] }, () => r.put('b.txt', 'two\nthree\n'))
    r.git(['config', 'core.autocrlf', 'true'])
    expect(await r.labels()).toEqual({ 'a.txt': 'covered', 'b.txt': 'covered', 'new.txt': 'covered' })
    expect(await r.verify(['--require-covered'])).toMatchObject({ code: 0, stdout: expect.stringContaining('Files changed: 3. Covered by recorded agent edits: 3. Changed during a recorded command: 0. Partly covered: 0. Unknown: 0.') })
    // Neither the ledger nor the notes beside it say which files or what was in them.
    const ledger = readFileSync(join(r.state, 'ledger/airlock-ledger.ndjson'), 'utf8')
    expect(ledger).toContain('"files":[')
    const saved = ledger + readdirSync(join(r.state, 'calls'), { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => readFileSync(join(e.parentPath, e.name), 'utf8')).join('')
    for (const secret of ['a.txt', 'new.txt', 'TWO', 'made']) expect(saved).not.toContain(secret)
  }, 120_000)

  it('covers a Codex patch that adds, updates and deletes', async () => {
    const r = repo('codex')
    const command = '*** Begin Patch\n*** Update File: a.txt\n@@\n one\n-two\n+2\n three\n*** Add File: new.txt\n+hello\n*** Delete File: b.txt\n*** End Patch'
    await r.tool('apply_patch', { command }, () => { r.put('a.txt', 'one\n2\nthree\n'); r.put('new.txt', 'hello\n'); rmSync(r.file('b.txt')) })
    expect(await r.labels()).toEqual({ 'a.txt': 'covered', 'b.txt': 'covered', 'new.txt': 'covered' })
  }, 60_000)

  it('flags planted changes: before, between, during and after recorded edits', async () => {
    const plants: [string, (r: ReturnType<typeof repo>) => Promise<void>][] = [
      ['before', async (r) => { r.put('a.txt', `${BASE}evil\n`); await r.edit('a.txt', 'one', '1') }],
      ['between', async (r) => { await r.edit('a.txt', 'one', '1'); r.put('a.txt', `1\ntwo\nthree\nevil\n`); await r.edit('a.txt', 'two', '2') }],
      ['while the person was asked', async (r) => r.edit('a.txt', 'one', '1', () => r.put('a.txt', '1\ntwo\nthree\nevil\n'))],
      ['after', async (r) => { await r.edit('a.txt', 'one', '1'); r.put('a.txt', '1\ntwo\nthree\nevil\n') }],
    ]
    for (const [when, plant] of plants) {
      const r = repo()
      await plant(r)
      const label = (await r.labels())['a.txt']
      expect(['partly', 'unknown'], when).toContain(label)
      expect(await r.verify(), when).toMatchObject({ code: 0, stdout: expect.stringMatching(/(partly covered|unknown) +a\.txt/) })
      expect(await r.verify(['--require-covered']), when).toMatchObject({ code: 1, stderr: expect.stringContaining('cannot fully explain: 1') })
    }
  }, 240_000)

  it('says which files changed during a recorded command, and never calls them covered', async () => {
    const r = repo()
    const bash = (command: string, act: () => void, options = {}) => r.tool('Bash', { command }, act, options)
    await bash('sed -i s/one/1/ a.txt', () => r.put('a.txt', '1\ntwo\nthree\n'))
    // An edit and two commands: one that commits, and one that fails after it wrote something.
    await r.edit('b.txt', 'one', '1')
    await bash('format && save', () => { r.put('b.txt', '1\n2\nthree\n'); r.git(['commit', '-q', '-am', 'x']) })
    await bash('format; false', () => r.put('b.txt', '1\n2\n3\n'), { event: 'PostToolUseFailure' })
    // A command that only prints a patch says nothing about what it did.
    await bash("echo '\n*** Add File: made.txt\n+y\n'", () => { r.put('made.txt', 'x\r\n'); writeFileSync(r.file('made.bin'), Buffer.from([0, 0xff, 1])) })
    await bash('ls', () => undefined)
    r.put('hand.txt', 'by hand')
    expect(await r.labels()).toEqual({ 'a.txt': 'unknown, command', 'b.txt': 'unknown, command', 'made.txt': 'unknown, command', 'made.bin': 'unknown, command', 'hand.txt': 'unknown' })
    expect(await r.verify()).toMatchObject({ code: 0, stdout: expect.stringMatching(/Changed during a recorded command: 4\. Partly covered: 0\. Unknown: 1\.[^]*during a command +a\.txt[^]*unknown +hand\.txt/) })
    expect(await r.verify(['--require-covered'])).toMatchObject({ code: 1, stderr: expect.stringContaining('cannot fully explain: 5') })
    const saved = readdirSync(r.state, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => readFileSync(join(e.parentPath, e.name), 'utf8')).join('')
    for (const secret of ['a.txt', 'made.bin', 'hand.txt']) expect(saved).not.toContain(secret)
  }, 120_000)

  it('finds planted changes around recorded commands', async () => {
    const r = repo()
    // Before the first command, between two, and after the last one.
    r.put('a.txt', `${BASE}evil\n`)
    r.put('other.txt', 'mine')
    await r.tool('Bash', { command: 'x' }, () => { r.put('a.txt', '1\ntwo\nthree\nevil\n'); r.put('b.txt', '1\n'); r.put('new.txt', '1\n') })
    r.put('b.txt', '1\nevil\n')
    await r.tool('Bash', { command: 'x' }, () => r.put('b.txt', '2\nevil\n'))
    r.put('new.txt', 'evil\n')
    expect(await r.labels()).toEqual({ 'a.txt': 'unknown', 'b.txt': 'unknown', 'new.txt': 'unknown', 'other.txt': 'unknown' })
    // After a command and an edit, and a file made executable.
    const s = repo()
    await s.tool('Bash', { command: 'x' }, () => s.put('a.txt', '1\ntwo\nthree\n'))
    await s.edit('a.txt', 'two', '2')
    s.put('a.txt', '1\n2\nevil\n')
    await s.tool('Bash', { command: 'x' }, () => s.put('run.sh', 'echo\n'))
    s.git(['add', '-A'])
    s.git(['update-index', '--chmod=+x', 'run.sh'])
    s.git(['commit', '-q', '-m', 'mode'])
    s.git(['config', 'core.fileMode', 'false'])
    s.put('z.txt', 'z')
    expect(await s.labels()).toEqual({ 'a.txt': 'partly', 'run.sh': 'unknown', 'z.txt': 'unknown' })
  }, 120_000)

  it('follows a command into another repository, and does without a commit or a repository', async () => {
    const [r, other] = [repo(), repo()]
    mkdirSync(other.file('sub'))
    const call = (command: string, act: () => void, cwd = r.dir) => r.tool('Bash', { command }, act, { cwd })
    const changes = () => readdirSync(join(r.state, 'calls'), { recursive: true }).map(String).filter((f) => f.endsWith('.changes')).map((f) => (JSON.parse(readFileSync(join(r.state, 'calls', f), 'utf8')) as unknown[]).length).sort()
    const there = other.dir.replaceAll('\\', '/')
    await call(`cd "${there}/sub" && x`, () => { other.put('a.txt', '1\n'); other.put('sub/new.txt', '1\n') })
    await call(`git -C "${there}" x`, () => other.put('b.txt', '1\n'))
    const nowhere = tempDir()
    await call('x', () => writeFileSync(join(nowhere, 'a.txt'), ''), nowhere)
    expect(changes()).toEqual([1, 2])
    const fresh = tempDir()
    execFileSync('git', ['init', '-q'], { cwd: fresh })
    await call('x', () => writeFileSync(join(fresh, 'first.txt'), 'x'), fresh)
    expect(changes()).toEqual([1, 1, 2])
  }, 120_000)

  it('does not count a failed edit, one in another repository, a renamed file or one made executable', async () => {
    const [r, other] = [repo(), repo()]
    const input = { file_path: r.file('a.txt'), old_string: 'one', new_string: '1' }
    await r.tool('Edit', input, () => r.put('a.txt', '1\ntwo\nthree\n'), { event: 'PostToolUseFailure' })
    await r.tool('Write', { file_path: other.file('b.txt'), content: 'x' }, () => other.put('b.txt', 'x'))
    r.put('b.txt', 'x')
    await r.write('run.sh', 'echo hi\n')
    r.git(['add', '-A'])
    r.git(['update-index', '--chmod=+x', 'run.sh'])
    r.git(['commit', '-q', '-m', 'mode'])
    r.git(['config', 'core.fileMode', 'false'])
    r.put('last.txt', 'by hand')
    expect(await r.labels()).toEqual({ 'a.txt': 'unknown', 'b.txt': 'unknown', 'run.sh': 'partly', 'last.txt': 'unknown' })
  }, 90_000)

  it('counts edits made in another worktree, and leaves out what other projects did', async () => {
    const [r, other] = [repo(), repo()]
    const tree = join(tempDir(), 'tree')
    r.git(['worktree', 'add', '-q', '-b', 'side', tree, 'main'])
    await r.tool('Write', { file_path: join(tree, 'a.txt'), content: 'new\n' }, () => writeFileSync(join(tree, 'a.txt'), 'new\n'), { cwd: tree })
    // Same AirLock folder, other project, and nobody checked this one.
    const stray = JSON.stringify({ session_id: 's', tool_name: 'Bash', tool_use_id: 'stray', tool_input: { command: 'ls' }, cwd: other.dir, hook_event_name: 'PostToolUse' })
    await run(CLI, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], stray, { AIRLOCK_STATE_DIR: r.state })
    expect(await r.labels(tree)).toEqual({ 'a.txt': 'covered' })
    expect(await r.verify(['--require-covered'], tree)).toMatchObject({ code: 0, stdout: expect.stringContaining('checked: 1 (') })
    await run(CLI, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], stray.replace(JSON.stringify(other.dir), JSON.stringify(tree)).replace('"stray"', '"stray2"'), { AIRLOCK_STATE_DIR: r.state })
    await r.sign(tree)
    expect(await r.verify([], tree)).toMatchObject({ code: 1, stderr: expect.stringContaining('without being checked: 1') })
  }, 90_000)

  it('keeps an edit that finished after another session sealed its receipt, and counts its call once', async () => {
    const r = repo()
    const seal = () => execFileSync(process.execPath, [CLI, 'receipt', 'seal', '--ledger', 'opfs'], { env: { ...process.env, AIRLOCK_STATE_DIR: r.state }, stdio: 'pipe' })
    await r.edit('a.txt', 'one', '1', () => void seal())
    await r.edit('b.txt', 'one', '1', () => { seal(); r.put('b.txt', '1\nevil\n') })
    expect(await r.labels()).toEqual({ 'a.txt': 'covered', 'b.txt': 'unknown' })
    expect(await r.verify()).toMatchObject({ code: 0, stdout: expect.stringContaining('checked: 2 (') })
  }, 60_000)

  it('works the changed files out again, so a signed list cannot hide one', async () => {
    const r = repo()
    await r.edit('a.txt', 'one', '1')
    r.put('b.txt', 'evil\n')
    const sha = r.commit()
    await r.sign()
    const ref = `--ref=refs/notes/airlock/${sha}`
    const note = JSON.parse(r.git(['notes', ref, 'show', sha])) as { v: 1; summary: string; signature: string }
    const resign = (change: (s: { files?: { path: string; new: string; coverage: string }[] }) => void) => {
      const s = JSON.parse(note.summary)
      change(s)
      const summary = JSON.stringify(s)
      const signature = execFileSync('ssh-keygen', ['-Y', 'sign', '-f', join(keys, 'ana'), '-n', 'airlock-commit'], { input: summary, encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] })
      r.git(['notes', ref, 'add', '-f', '-m', JSON.stringify({ v: 1, summary, signature }), sha])
    }
    resign((s) => { s.files = s.files!.filter((f) => f.path !== 'b.txt') })
    expect(await r.verify(['--require-covered'])).toMatchObject({ code: 1, stderr: expect.stringMatching(/unknown +b\.txt/) })
    resign((s) => { for (const f of s.files!) { f.coverage = 'covered'; if (f.path === 'b.txt') f.new = f.new.replace(/^./, (c) => (c === '0' ? '1' : '0')) } })
    expect(await r.verify(['--require-covered'])).toMatchObject({ code: 1, stderr: expect.stringMatching(/unknown +b\.txt/) })
    resign((s) => { for (const f of s.files! as { coverage: string; command?: boolean }[]) { f.coverage = 'covered'; f.command = true } })
    expect(await r.verify()).toMatchObject({ code: 1, stderr: expect.stringContaining('malformed') })
    // A summary from an older AirLock still verifies, and never counts as covered.
    resign((s) => { delete s.files })
    expect((await r.verify()).code).toBe(0)
    expect(await r.verify(['--require-covered'])).toMatchObject({ code: 1, stderr: expect.stringContaining('does not say which files') })
    resign((s) => { s.files![0]!.coverage = 'fine' })
    expect(await r.verify()).toMatchObject({ code: 1, stderr: expect.stringContaining('malformed') })
  }, 90_000)

  it('follows the chain in any order, and an undone change is not one', () => {
    const e = (before: string, after: string) => ({ path: 'p', before, after })
    expect(coverageOf([e('b', 'c'), e('a', 'b')], 'a', 'c')).toBe('covered')
    expect(coverageOf([e('a', 'b'), e('x', 'c')], 'a', 'c')).toBe('partly')
    expect(coverageOf([e('a', 'b'), e('b', 'a')], 'a', 'a')).toBe('partly')
    expect(coverageOf([], 'a', 'b')).toBe('unknown')
    expect(coverageOf([e('a', 'b')], 'a', 'c', [e('b', 'c')])).toBe('command')
    expect(coverageOf([e('a', 'c')], 'a', 'c', [e('a', 'c')])).toBe('covered')
    expect(coverageOf([], 'a', 'c', [e('a', 'b')])).toBe('unknown')
    expect(coverageOf([e('x', 'b')], 'a', 'c', [e('a', 'b')])).toBe('partly')
  })

  it('never lets the record of an edit stop the edit', async () => {
    const r = repo()
    writeFileSync(r.file('bin.dat'), Buffer.from([0xff, 0xfe, 0]))
    await r.tool('Write', { file_path: r.file('bin.dat'), content: 'x' }, () => r.put('bin.dat', 'x'))
    await r.tool('Edit', { file_path: r.file('missing.txt'), old_string: 'a', new_string: 'b' }, () => undefined)
    const outside = join(tempDir(), 'x.txt')
    await r.tool('Write', { file_path: outside, content: 'x' }, () => writeFileSync(outside, 'x'))
    expect(existsSync(outside)).toBe(true)
    expect(await r.labels()).toEqual({ 'bin.dat': 'unknown' })
  }, 60_000)
})
