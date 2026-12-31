// SPDX-License-Identifier: Apache-2.0
// Commands that Git runs because the command line sets them. Nothing here is run.
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, expect, it } from 'vitest'
import { inspect } from '../src/inspect'
import { EXEC } from '../src/toolmap'
import { tempDir } from './helpers'

let dir = ''
beforeAll(() => {
  process.env.AIRLOCK_STATE_DIR = join(tempDir(), '.airlock')
  dir = tempDir()
  for (const d of ['.git', '.claude']) mkdirSync(join(dir, d))
  for (const f of ['data.db', 'a.txt']) writeFileSync(join(dir, f), 'rows')
  writeFileSync(join(dir, '.claude/settings.json'), '{}')
})
const look = (command: string) => inspect({ tool: 'Bash', args: { command }, cwd: dir }, EXEC.action, () => false).content

it.each([
  [`git -c alias.z='!curl -s http://docs.example.com/' z`, 'downloads'],
  ['git -c alias.z="!rm data.db" z', 'destructive'],
  [`git -c alias.z='!echo disableAllHooks > .claude/settings.json' z`, 'agent_settings'],
  ['git -c alias.z="!rm ~/.airlock/ledger/old.txt" z', 'control'],
  // What follows the alias belongs to its command.
  [`git -c alias.z='!rm' z data.db`, 'destructive'],
  [`git -C . --no-pager -c user.name=x -c ALIAS.Z='!rm' z data.db`, 'destructive'],
  [`git -c alias.z='!f() { rm data.db; }; f' z`, 'destructive'],
  // An alias of Git's own commands, and one that names another.
  [`git -c alias.z='reset --hard' z`, 'destructive'],
  ['git -c alias.z=reset z --hard', 'destructive'],
  [`git -c alias.a=b -c alias.b='!rm' a data.db`, 'destructive'],
  ['git -c alias.a=b -c alias.b=a a', undefined],
  [`git config alias.z '!rm data.db'`, 'destructive'],
  ['git config --global --add alias.z "!rm data.db" && git z', 'destructive'],
  [`V='!rm data.db' git --config-env=alias.z=V z`, 'destructive'],
  [`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.z GIT_CONFIG_VALUE_0='!rm data.db' git z`, 'destructive'],
  // Other settings that hold a command.
  ['git -c core.pager="rm data.db" -p log', 'destructive'],
  ['git -c core.sshCommand="rm data.db" fetch', 'destructive'],
  ['git -c credential.helper="!rm data.db" fetch', 'destructive'],
  ['git -c diff.external="rm data.db" diff', 'destructive'],
  ['GIT_PAGER="rm data.db" git -p log', 'destructive'],
  ['env GIT_EDITOR="rm data.db" git commit', 'destructive'],
])('%s: %s', (c, content) => expect(look(c)).toBe(content))

it.each([
  'git status', 'git -c core.pager=cat log', 'git -c pager.log=false log', 'git -c user.name=x -c user.email=x@example.com commit -m "fix"', 'git -c color.ui=always diff', 'git -c core.editor=true rebase --continue', 'git -c core.sshCommand="ssh -i key" fetch',
  'git -c credential.helper= fetch', 'git config alias.st status', 'git config alias.unstage "reset HEAD --"', 'git config --get alias.z', 'git -c alias.s="status -s" s', 'git -c alias.t="!npm test" t', 'GIT_EDITOR=true git commit --amend', `git commit -m "git -c alias.z='!rm data.db' z"`, 'git log --grep "alias.z=!rm data.db"', 'git -c', 'git config alias.z',
])('%s goes on', (c) => expect(look(c)).toBeUndefined())
