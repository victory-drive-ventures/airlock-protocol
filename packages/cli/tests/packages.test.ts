// SPDX-License-Identifier: Apache-2.0
// Package registries and GitHub show text that strangers wrote. Versions, hashes, dates and states are no such text.
import { execFileSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { inspect } from '../src/inspect'
import { EXEC } from '../src/toolmap'
import { site, sourcesOf } from '../src/trust'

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
  expect([from('gh repo view a/b'), from('gh run view 1')]).toEqual([['github a'], ['https://github.com']])
})

it('reads releases and the runs of its own pushes in the project\'s own repository like its code', () => {
  const git = (dir: string, ...a: string[]): unknown => execFileSync('git', ['-C', dir, ...a], { stdio: 'ignore' })
  const [mine, fork] = [mkdtempSync(join(tmpdir(), 'gh-own-')), mkdtempSync(join(tmpdir(), 'gh-fork-'))]
  for (const d of [mine, fork]) git(d, 'init', '-q')
  for (const d of [mine, fork]) git(d, 'remote', 'add', 'origin', 'https://github.com/me/app.git')
  git(fork, 'remote', 'add', 'upstream', 'https://github.com/them/app.git')
  const from = (command: string, cwd = mine) => sourcesOf('none', { tool: 'Bash', args: { command }, cwd })
  for (const c of ['gh release list', 'gh release view v1', 'gh repo view', 'gh workflow list', 'gh run list --event push --limit 5', 'gh run list -R me/other -e push', 'gh repo view me/app']) expect(from(c), c).toEqual(['about:blank'])
  for (const c of ['gh run list', 'gh run view 1', 'gh run list --event pull_request', 'gh run list --event push --event issues', 'gh run list --event=push', 'gh pr list', 'gh issue view 1', 'cd ../x && gh release list', 'gh release list -R them/app -R me/app', 'gh release list -Rthem/app']) expect(from(c), c).toEqual(['https://github.com'])
  expect(from('gh release view v1 -R them/app')).toEqual(['github them'])
  expect(from('gh release list', fork)).toEqual(['https://github.com'])
  git(mine, 'config', 'remote.origin.gh-resolved', 'them/app')
  expect(from('gh release list')).toEqual(['https://github.com'])
})

it('counts numbers from npm as no text, and nothing else there', () => {
  const from = (command: string) => sourcesOf('none', { tool: 'Bash', args: { command } })
  for (const u of ['https://api.npmjs.org/downloads/point/last-week/left-pad', 'https://registry.npmjs.org/-/package/@a/b/dist-tags']) expect(from(`curl -s ${u}`), u).toEqual(['about:blank'])
  for (const u of ['https://registry.npmjs.org/left-pad', 'https://registry.npmjs.org/-/package/left-pad', 'https://registry.npmjs.org/-/package/../left-pad/dist-tags', 'https://registry.npmjs.org/-/v1/search?text=x']) expect(from(`curl -s ${u}`), u).toEqual(['https://registry.npmjs.org'])
})

it('counts the part of a documentation site where visitors share code as another place', () => {
  expect(['https://go.dev/doc/', 'https://go.dev/play/p/abc', 'https://go.dev//PLAY/p/abc', 'https://go.dev/%70lay/p/abc', 'https://svelte.dev/playground/1', 'https://react.dev/learn'].map(site)).toEqual(['https://go.dev', 'https://go.dev/play', 'https://go.dev/play', 'https://go.dev/play', 'https://svelte.dev/playground', 'https://react.dev'])
})
