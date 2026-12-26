// SPDX-License-Identifier: Apache-2.0
// What must be true before a version of airlock-mcp goes to npm, and what must stay true after it.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')
/** The same text with LF line endings. Binary files stay as they are. */
export const lf = (b) => (b.includes(0) ? b : Buffer.from(b.toString('latin1').replaceAll('\r\n', '\n'), 'latin1'))
/** One hash for a package's files, the same on every system. `files` maps each path to its bytes. */
export const contentsSha256 = (files) => sha256([...files].map(([path, bytes]) => `${path}\0${sha256(lf(bytes))}\n`).sort().join(''))
export const readRecord = (root) => JSON.parse(readFileSync(join(root, 'releases/airlock-mcp.json'), 'utf8'))

/** The CI jobs that must pass on the exact commit that is published. Matrix jobs match by the start of their name. */
export const REQUIRED_JOBS = ['types, lint, Semgrep', 'policy', 'unit tests, ubuntu-latest', 'unit tests, windows-latest', 'package fails closed', 'npm package matches this source', 'every npm version is listed and tagged', 'Quint models', 'browser tests', 'Python verifier']

const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
const getJson = async (url) => {
  const r = await fetch(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(20_000) })
  if (!r.ok) throw new Error(`${url} answered ${r.status}`)
  return r.json()
}
/** The commit a tag points at on GitHub, or undefined. An annotated tag has a second line, for its commit. */
export function publicTag(url, tag, run = git) {
  const lines = run(undefined, 'ls-remote', url, `refs/tags/${tag}`, `refs/tags/${tag}^{}`).split('\n').filter(Boolean).map((l) => l.split('\t'))
  return (lines.find(([, ref]) => ref.endsWith('^{}')) ?? lines[0])?.[0]
}

/**
 * Why `version` must not be published from `root` now. An empty list means it may. Anything that cannot be checked is a
 * problem too: without GitHub there is no publish.
 */
export async function publishProblems({ root, version, pack, run = git, json = getJson, record = readRecord(root) }) {
  const release = Object.hasOwn(record.releases, version) ? record.releases[version] : undefined
  if (!release) return [`${version} is not in releases/airlock-mcp.json`]
  const tag = `airlock-mcp-v${version}`
  if (release.airlock !== tag) return [`releases/airlock-mcp.json names the tag ${release.airlock}, not ${tag}`]
  const problems = []
  const attempt = async (what, fn) => {
    try {
      const problem = await fn()
      if (problem) problems.push(problem)
    } catch (e) {
      problems.push(`could not check ${what}: ${e.message.split('\n')[0]}`)
    }
  }
  let head
  await attempt('the working folder', () => {
    head = run(root, 'rev-parse', 'HEAD')
    return run(root, 'status', '--porcelain') && 'this folder has changes that are not committed'
  })
  await attempt(`the tag ${tag}`, () => run(root, 'rev-parse', '-q', '--verify', `refs/tags/${tag}^{commit}`) !== head && `the tag ${tag} is not on this commit`)
  await attempt(`the tag ${tag} on GitHub`, () => publicTag(record.repositories.airlock, tag, run) !== head && `GitHub does not have the tag ${tag} on this commit`)
  await attempt(`the tag ${release.tarmac} on GitHub`, () => !publicTag(record.repositories.tarmac, release.tarmac, run) && `GitHub does not have tarmac-core's tag ${release.tarmac}`)
  await attempt('the tests on GitHub', async () => {
    const { total_count, check_runs } = await json(`https://api.github.com/repos/${new URL(record.repositories.airlock).pathname.slice(1)}/commits/${head}/check-runs?per_page=100`)
    if (total_count > check_runs.length) return 'GitHub has more test results than this check can read'
    const bad = check_runs.filter((c) => c.status !== 'completed' || !['success', 'skipped', 'neutral'].includes(c.conclusion)).map((c) => c.name)
    const missing = REQUIRED_JOBS.filter((name) => !check_runs.some((c) => c.name.startsWith(name) && c.conclusion === 'success'))
    return (bad.length || missing.length) && `the tests on GitHub have not all passed for this commit: ${[...new Set([...bad, ...missing])].join('; ')}`
  })
  await attempt('the package', async () => (await pack()) !== release.integrity && 'the package built here is not the one in releases/airlock-mcp.json')
  return problems
}

/** What is wrong with the versions already on npm: each needs an entry, with npm's own hash, and both tags on GitHub. */
export async function registryProblems({ record, run = git, json = getJson }) {
  const { versions } = await json(`https://registry.npmjs.org/${record.package.replace('/', '%2f')}`)
  const problems = []
  for (const [version, { dist }] of Object.entries(versions)) {
    if (Object.hasOwn(record.not_releases ?? {}, version)) continue
    const release = Object.hasOwn(record.releases, version) ? record.releases[version] : undefined
    if (!release) {
      problems.push(`${version} is on npm but not in releases/airlock-mcp.json`)
      continue
    }
    if (release.integrity !== dist.integrity) problems.push(`${version}: npm has another package than the record`)
    if (!publicTag(record.repositories.airlock, release.airlock, run)) problems.push(`${version}: GitHub does not have the tag ${release.airlock}`)
    if (!publicTag(record.repositories.tarmac, release.tarmac, run)) problems.push(`${version}: GitHub does not have tarmac-core's tag ${release.tarmac}`)
  }
  return problems
}
