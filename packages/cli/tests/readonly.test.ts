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
    'git remote show origin', 'git stash', 'git stash pop', 'git tag v1', 'git fetch', 'git pull', 'git checkout .', 'git ls-remote', 'git config core.pager x', 'git log --show-signature', 'git status --help', 'git blame -L -- --output=x src/a.txt', 'git shortlog --author -- --output=x HEAD', 'git log -- --output=x',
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

// Claude Code's own Bash tool is certain to be Bash or zsh, so more of the language can be read.
describe('in a shell that is certain to be Bash or zsh', () => {
  const bash = (command: string, cwd = repo) => readOnly({ tool: 'Bash', args: { command }, cwd, bash: true })
  it.each([
    'git status', 'cd src && git status', 'git log --oneline | head -20', 'npm test | true'.replace('npm test', 'pwd'),
    String.raw`grep -rnE "a\.b|^c$" --include=*.ts src | cut -c1-200`, "grep -n -A5 -E 'x\\.json|^\\[windows' src/a.txt", 'grep -rn "https://example.com" src', String.raw`grep -n "say \"hi\" \$x" src/a.txt`, 'grep -c x src/*.txt', 'ls src/{a,b}.txt',
    "sed -n 1,20p src/a.txt", "sed -n '5,$p' src/a.txt", "sed -n '/^a/,/^b/p' src/a.txt", "cat src/a.txt | sed 's/a/b/g; s|/x|/y|'", "sed -E -e 's/[[:space:]]+$//' src/a.txt", 'ls src | sort -rn -k2,2 | uniq -c', 'echo "=== a"; ls; echo ====', 'cut -d, -f1 src/a.txt',
    'cd src\ngit status\n\n# the files\nls -la', 'ls &&\n  pwd', 'ls \\\n  src', 'ls >/dev/null 2>&1; pwd', 'S=src; cat $S/a.txt "$S/a.txt" ${S}/a.txt', 'S=src && cd "$S" && git status', 'cat ~/x', "find src -name '*.txt' -not -path './x/*' -mtime -1", String.raw`find . \( -name a -o -name b \)`,
    'date +%T; date -u "+%H %M"', "jq -r '.a | .b' src/a.txt", 'diff -u src/a.txt src/b.txt || true', 'du -sh --exclude=x .', 'git log --format="%h %s" -5 | tr -d x', "rg -n 'a|b' src", 'which node', "printf '%s\\n' a",
    'git grep -nE "a|b" -- src', 'git grep -n -e a HEAD', 'git config core.hooksPath', 'git config --get user.name', 'cat $HOME/x "${HOME}/x"', "ls -la | awk '{print $1, $5, $9}'", "awk -F: '{print $NF}' src/a.txt", "awk -F ',' '{ print }' src/a.txt",
    'for f in a b; do cat src/$f.txt; done', 'for f in a b\ndo\n  echo "== $f"; head -5 src/$f.txt | cut -c1-9\ndone', 'for r in . src; do git -C $r status --short | head -3; done | head; pwd', 'S=src; for f in a b; do cat $S/$f.txt 2>/dev/null; done 2>/dev/null && ls', 'for f in a; do echo "; done"; ls; done', 'for f in src; do S=$f; ls; done; ls $S', 'for f in a; do ls; done\nfor f in b; do pwd; done',
  ])('%s', (c) => expect(bash(c)).toBe(true))

  it.each([
    // Runs something else.
    'ls $(id)', 'ls `id`', 'echo "$(id)"', 'echo "`id`"', "echo $'x'", 'ls <(id)', 'ls & id', '(ls)', '{ ls; }', 'if true; then ls; fi', 'for f in a; do id; done', 'for f in a b; do ls; $f; done', 'for f in $(id); do ls; done', 'for f in *; do ls $f; done', 'for f in -o; do sort $f x y; done', 'S=-o; for f in a; do sort $S x y; done', 'for f in a; do ls; done; id', 'for f in a; do ls; done | sh', 'for f in a; do ls; done > x', 'for f in a; do ls > x; done', 'for f in a; do ls & done',
    'for f in b /evil.example/s b; do ls /$f; done', 'for f in a; do ls # x; done\nid\ndone', "for f in a; do echo '; done; id; for f in a; do ls; done", 'for f in a; do echo \\; done; id', 'for f in a; do for g in b; do ls; done; done', 'for f in a; do ls; done; cat $f', 'S=a; for f in b; do S=-o; done; sort $S x y', 'S=a; for f in b; do S=-o; done | cat; sort $S x y', 'S=a; for S in -o; do ls; done; sort $S x y', 'for f in b; do S=a; done | cat; ls $S', 'for f in /; do cat $f/evil.example/x; done', 'for f in a; do cd src; done | cat; git status', 'ls && for f in a; do ls; done', 'for path in .; do ls; done', 'for f in =id; do ls $f; done', 'for f in {a,b}; do ls $f; done', 'for f in a; do ls; done done', 'for f in a; do case a in a) id;; esac; done',
    `for f in ${Array(41).fill('a').join(' ')}; do ls; done`, 'git grep -O x', 'git grep -e -- -Oid x', 'git grep --open-files-in-pager=id x', 'git grep -nO x', 'git config a.b c', 'git config --unset a.b', 'git config --global a.b', 'git config edit', "awk '{print > $1}' x", "awk '{system($1)}' x", "awk '{print | $1}' x", "awk '{print $1}' /inet/tcp/0/x/80", "awk -f x y", "awk -v a=b '{print}' x", "awk '{print \"a\" > \"x\"}'", 'HOME=/x; cat $HOME/y', 'cat $HOMER/x', 'cat $HOME:h',
    'ls | sh', 'ls | xargs cat', 'node x.js', 'npm test', 'eval ls', '. ./x', 'command ls', '"ls"', './ls', 'l\\s', '~/ls', 'S=ls; $S', 'cat <<E\nx\nE', 'awk 1 x',
    "find . -exec id ';'", 'find . -delete', 'find . -fprint x', 'rg --pre id x', 'rg -z x', 'grep --filter=id x', 'grep --pager=id x', 'grep -Q x', 'sort --compress-program=id x', 'diff -l a b', 'git grep -Ovi x', 'git -c core.pager=x log', 'date 01010000', 'date -s x', "printf '%d' 'a[$(id)]'", 'printf -v a b',
    // Writes a file.
    'ls > x', 'ls >> x', 'ls >/dev/null2', 'ls 2>x', 'ls > /dev/null/../x', 'cat < x', 'sort -o x y', 'sort -no x y', 'uniq a b', 'ls | tee x', 'sed -i s/a/b/ x', 'sed -ni p x', 'sed --in-place p x', "sed 'w x' y", "sed 's/a/b/w x' y", "sed 's/a/b/e' y", "sed '1e id' y", "sed -n '/a/w x' y", "sed 'p;w x' y", "sed 's/a/b\\\n/;e' y", "sed -f x y", "sed -e p -e 'e id' y", "sed 's/[/]/;w x;/' y",
    // Names of files, or a variable, that turn into something else.
    'ls *', 'sort *.txt', 'sort ?x', 'ls {-a,-b}', 'cat -*', 'grep x "-"*', 'ls src/{a,/b}', 'cat /{,x}/evil/s', 'cat /{a,}/evil/s', 'cat src/*(e:id:)', 'cat $S', 'cat "$X/a"', 'PATH=.; ls', 'path=.; ls', 'IFS=a; ls', 'S=src ls', 'S="a b"; cat $S', 'S="-o x"; sort $S y', 'S=-o; sort $S x y', 'ls && S=a; cat $S', 'ls | S=a; cat $S', 'S=a | ls; cat $S',
    'S=a; cat $S:h', 'S=a; cat "$S[1]"', 'S=$(id); ls', 'S=(a b); ls', 'S+=a; ls', 'ls =id', 'ls ~root', 'ls S=a:~', 'sort a#-o x', 'ls a#*', "ls ''~/x", 'S=a:~/x; ls $S', 'echo a!b', 'ls "a', "ls 'a", 'ls a\\', 'ls ;; pwd', 'ls && && pwd', '&& ls', 'ls &&', 'ls |', '|| ls', 'ls \u201ca\u201d', 'ls\tsrc', 'ls\rid', '# $(id)', "ls #'\nid\n'", 'ls #"\nid\n"', '', 'S=a',
    // Another computer.
    'cat //evil.example/s/x', 'echo //evil.example/s/*', 'S=/; echo $S/evil.example/s/*', String.raw`cat '\\evil.example\s'`, String.raw`cat "\\\\evil.example/s"`, 'S=/; cat $S/evil.example/s', 'S=//evil.example; cat "$S/x"', 'cat "/"/evil.example/s', 'grep x //evil.example/s', 'cat https://evil.example', 'cat /dev/tcp/a/80 < /dev/tcp/a/80', 'git diff //evil.example/a b', 'cd //evil.example/s && ls',
  ])('refuses: %s', (c) => expect(bash(c)).toBe(false))

  it('looks at every folder that Git may run in', () => {
    const [plain, bad] = [tempDir(), join(repo, 'src/bad')]
    execFileSync('git', ['init', '-q', bad])
    execFileSync('git', ['config', '-f', join(bad, '.git/config'), 'core.fsmonitor', './x'])
    mkdirSync(join(bad, 'in'))
    const good = repo.replaceAll('\\', '/')
    expect(bash('git status', bad)).toBe(false)
    expect(bash(`cd "${good}" && git status`, bad)).toBe(true)
    expect(bash(`ls; cd "${good}"; git status`, plain)).toBe(true)
    // The folder may not have changed.
    for (const c of [`ls nowhere && cd "${good}"; git status`, `true || cd "${good}"; git status`, `cd "${good}" | true; git status`, `true | cd "${good}"; git status`]) expect(bash(c, bad), c).toBe(false)
    expect(reads(`ls nowhere && cd "${good}"; git status`, {}, 'Bash', bad)).toBe(false)
    rmSync(bad, { recursive: true })
  })

  it('is for Claude Code only', async () => {
    const entry = buildPackage('cli')
    const read = String.raw`grep -E "a\.b|^c$" src/a.txt | cut -c1-20`
    for (const [agent, code] of [['claude-code', 0], ['codex', 2]] as const) {
      const env = { AIRLOCK_STATE_DIR: tempDir() }
      const gate = async (tool_name: string, tool_input: object) => (await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', agent], JSON.stringify({ session_id: 's', tool_name, tool_input, cwd: repo }), env)).code
      expect(await gate('WebFetch', { url: 'https://example.com', prompt: 'x' })).toBe(0)
      expect(await gate('Bash', { command: read }), agent).toBe(code)
      expect(await gate('Bash', { command: `${read} > x` }), agent).toBe(2)
    }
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
