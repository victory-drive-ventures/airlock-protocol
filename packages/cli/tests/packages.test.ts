// SPDX-License-Identifier: Apache-2.0
// Package registries and GitHub show text that strangers wrote. Versions, hashes, dates and states are no such text.
import { expect, it } from 'vitest'
import { inspect } from '../src/inspect'
import { EXEC } from '../src/toolmap'
import { sourcesOf } from '../src/trust'

const brings = (command: string): boolean => Boolean(inspect({ tool: 'Bash', args: { command }, cwd: process.cwd() }, EXEC.action, () => false).brings)

it.each([
  'npm view left-pad', 'npm view left-pad readme', 'npm info left-pad description', 'npm show left-pad version readme', 'npm --silent view left-pad', 'npm --prefix app view left-pad readme', 'npm view left-pad $F', 'npm view left-pad --json',
  'npm view left-pad 2>&1 | head', 'npm search pad', 'pnpm view left-pad', 'yarn info left-pad', 'yarn npm info left-pad', 'bun pm view left-pad', 'cargo search pad', 'cargo info serde', 'docker search nginx', 'gem search rails',
  'gh repo view a/b', 'gh run view 1 --log', 'gh run view 1 --json status --log-failed', 'gh run list', 'gh run watch 1', 'gh pr checks 1', 'gh pr list --json number,title', 'gh run list --json headBranch', 'gh run view 1 --json status --json displayTitle', 'gh repo view a/b --json $F',
])('is outside content: %s', (c) => expect(brings(c)).toBe(true))

it.each([
  'npm view left-pad version', 'npm view left-pad@1 versions --json', 'npm view @a/b dist.shasum dist-tags', 'npm view left-pad version 2>/dev/null', 'npm view left-pad time > times.txt', 'npm install', 'npm run search', 'npm test', 'npm ls', 'npm run view', 'yarn why x', 'cargo build', 'docker info', 'docker ps',
  'gh run list --json status,conclusion,headSha', 'gh run view 1 --json=conclusion', "gh pr view 1 --json mergeable --jq .mergeable", 'gh repo view --json nameWithOwner,defaultBranchRef', 'gh repo clone a/b', 'gh pr create -t x -b y', 'gh auth status', 'git commit -m "npm view left-pad readme"', 'echo npm view left-pad',
])('is not: %s', (c) => expect(brings(c)).toBe(false))

it('names npm as the source, unless the command names another registry', () => {
  const from = (command: string) => sourcesOf('none', { tool: 'Bash', args: { command } })
  expect(from('npm view left-pad readme')).toEqual(['https://registry.npmjs.org'])
  expect(from('npm view left-pad --registry https://r.example')).toEqual(['?'])
  expect(from('gh repo view a/b')).toEqual(['https://github.com'])
})
