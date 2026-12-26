// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { readOnly } from '../src/readonly'
import { buildPackage, run, tempDir } from './helpers'

// These start programs, which takes longer on a busy computer.
vi.setConfig({ testTimeout: 60_000 })

const repo = tempDir()
const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, stdio: 'pipe' })
const reads = (command: unknown, more: object = {}, tool = 'Bash', cwd: unknown = repo) => readOnly({ tool, args: { command, ...more }, cwd })
beforeAll(() => {
  git('init', '-q')
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'src/a.txt'), 'one\n')
  git('add', '-A')
})

describe('commands that only read', () => {
  it.each([
    'git status', 'git status -sb', 'git log --oneline -20', 'git log -n 5 --format="%h %an %s"', "git log --since='2 days ago' --author=ann -- src", 'git diff', 'git diff --stat HEAD~1', 'git diff --cached -- src/a.txt', 'git show HEAD:src/a.txt',
    'git --no-pager diff main...work', 'git blame -L 1 src/a.txt', 'git branch -a', 'git branch --show-current', 'git remote -v', 'git stash list', 'git rev-parse --show-toplevel', 'git ls-files', 'cd src && git status', 'git -C src log -p',
    'git log --oneline | head -20', 'git status; git diff --stat', 'ls -la src', 'cat src/a.txt 2>/dev/null', 'grep -rn "one|two" src | wc -l', 'pwd', 'git diff 2>&1 | tail -5',
  ])('%s', (c) => expect(reads(c)).toBe(true))

  it.each([
    // Writes, or starts something, through an option.
    'git diff --output=x', 'git diff --outpu=x', 'git log --output x', 'git -c diff.external=x diff', 'git --exec-path=. status', 'git -p log', 'git diff --ext-diff', 'git log --textconv', 'git grep -Ovi x', 'git branch new', 'git branch -D old', 'git branch --list -D old', 'git remote add x y',
    'git remote show origin', 'git stash', 'git stash pop', 'git tag v1', 'git fetch', 'git pull', 'git checkout .', 'git ls-remote', 'git config core.pager x', 'git log --show-signature', 'git status --help',
    // Something a shell replaces, or that shells read differently.
    'git log $(id)', 'git log `id`', 'git log "$(id)"', 'git log $X', 'git log > x', 'git log >> x', 'git log 2>x', 'git diff <(id)', 'git log & id', 'git log\nid', 'git log *', 'git log src/?.txt', 'git log {a,--output=x}', 'git log HEAD,--output=x', 'git log ~/x', 'git log =id', 'git log @x',
    'git log --% x', 'git log "a"--output=x', 'git log "a\\" --output=x "b"', "git log 'a\" --output=x \"b'", "git log 'a & id'", 'git log \u201ca\u201d', 'git log # x', 'git log !!', 'A=1 git log', '"git" log', './git log', 'sudo git log', 'env git log', '(git log)', 'git log |', '| git log', '',
    // Not on the short list, or not only reading.
    'npm test', 'git log | sh', 'git log | xargs rm', 'cat a | tee b', 'find . -name x', 'sort -o x y', 'sed -n 1p x', 'awk 1 x', 'rg --pre id x', 'tail -f x', 'echo hi', 'cd nowhere; git status', 'cd - && git log', 'cd && git log',
    // Another computer.
    'cat //evil.example/share/x', 'git diff //evil.example/a b', 'ls //evil.example/s', 'git -C //evil.example/s log', 'cat "/??/UNC/evil.example/s/x"',
  ])('refuses: %s', (c) => expect(reads(c)).toBe(false))

  it('refuses arguments it does not know, tools that type into a program, and a folder that is not named', () => {
    expect(reads('git log', { description: 'x', timeout: 5000 })).toBe(true)
    for (const more of [{ shell: './x' }, { env: { GIT_PAGER: 'x' } }, { shellId: '1' }, { cmd: 'id' }, { dangerouslyDisableSandbox: true }]) expect(reads('git log', more)).toBe(false)
    for (const tool of ['write_to_process', 'write_bash', 'send_command_input', 'Edit', 'mcp__x__exec']) expect(reads('git log', {}, tool)).toBe(false)
    expect(reads(['git', 'log'])).toBe(false)
    expect(reads('git log', {}, 'Bash', null)).toBe(false)
    expect(reads('git log', {}, 'Bash', 'src')).toBe(false)
    expect(reads('git log', {}, 'Bash', tempDir())).toBe(false)
  })
})

describe('a repository that makes Git start a program', () => {
  it.each(['core.fsmonitor', 'core.pager', 'core.sshCommand', 'diff.external', 'diff.x.textconv', 'diff.x.command', 'filter.y.clean', 'filter.y.process', 'pager.log', 'gpg.program', 'gpg.ssh.program', 'remote.origin.promisor', 'extensions.partialClone'])('%s', (key) => {
    const [first, ...rest] = key.split('.')
    const last = rest.pop()
    git('config', key, './x')
    expect(reads('git status')).toBe(false)
    expect(reads('cd src && git diff')).toBe(false)
    expect(reads('ls')).toBe(true)
    git('config', '--unset', key)
    // The same setting from a file that the repository includes.
    writeFileSync(join(repo, '.git/more'), `[${first}${rest.length ? ` "${rest.join('.')}"` : ''}]\n\t${last} = ./x\n`)
    git('config', 'include.path', 'more')
    expect(reads('git status')).toBe(false)
    git('config', '--unset', 'include.path')
    expect(reads('git status')).toBe(true)
  })

  it('a hook, a program named git, a submodule, and a repository inside this one', () => {
    writeFileSync(join(repo, '.git/hooks/post-index-change'), '#!/bin/sh\n')
    expect(reads('git status')).toBe(false)
    rmSync(join(repo, '.git/hooks/post-index-change'))
    writeFileSync(join(repo, 'src/git.exe'), '')
    expect(reads('cd src; git status')).toBe(false)
    rmSync(join(repo, 'src/git.exe'))
    // A bare repository that came along as ordinary files.
    const bare = join(repo, 'src/bare')
    execFileSync('git', ['init', '-q', '--bare', bare])
    expect(reads('git -C src/bare status')).toBe(true)
    execFileSync('git', ['config', '-f', join(bare, 'config'), 'core.fsmonitor', './x'])
    expect(reads('git -C src/bare status')).toBe(false)
    expect(reads('cd src/bare && git log')).toBe(false)
    git('update-index', '--add', '--cacheinfo', `160000,${'1'.repeat(40)},sub`)
    expect(reads('git status')).toBe(false)
    git('update-index', '--force-remove', 'sub')
    expect(reads('git status')).toBe(true)
  })
})

it('runs them after outside content, says so in the receipt, and still refuses the rest', async () => {
  const entry = buildPackage('cli')
  const env = { AIRLOCK_STATE_DIR: tempDir() }
  const gate = async (tool_name: string, tool_input: object) => (await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 's', tool_name, tool_input, cwd: repo }), env)).code
  expect(await gate('Bash', { command: 'git status' })).toBe(0)
  expect(await gate('WebFetch', { url: 'https://example.com', prompt: 'x' })).toBe(0)
  expect(await gate('Bash', { command: 'git status' })).toBe(0)
  expect(await gate('Bash', { command: 'git status && npm test' })).toBe(2)
  expect(await gate('Bash', { command: 'npm test' })).toBe(2)
  expect(await run(entry, ['receipt', 'seal', '--ledger', 'opfs'], '', env)).toMatchObject({ code: 0, stderr: '' })
  const [first, third, fourth] = await Promise.all(['1', '3', '4'].map((n) => run(entry, ['receipt', 'replay', n], '', env)))
  expect(first!.stdout).not.toContain('the command only reads')
  expect(third!.stdout).toContain('the command only reads')
  for (const r of [first!, third!, fourth!]) expect(r).toMatchObject({ code: 0, stdout: expect.stringContaining('the same result') })
}, 60_000)
