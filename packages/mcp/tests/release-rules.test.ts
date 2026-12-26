// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
// @ts-expect-error -- plain JavaScript, without types
import { REQUIRED_JOBS, contentsSha256, publishProblems, readRecord, registryProblems } from '../../../scripts/release-rules.mjs'

const ROOT = join(__dirname, '../../..')
const HEAD = 'a'.repeat(40)
const release = { airlock: 'airlock-mcp-v9.9.9', tarmac: 'airlock-mcp-v0.1.12', integrity: 'sha512-ok' }
const record = { package: '@x/y', repositories: { airlock: 'https://github.com/x/airlock', tarmac: 'https://github.com/x/tarmac' }, not_releases: { '0.0.0-stage': 'empty' }, releases: { '9.9.9': release } }
const job = (name: string, conclusion: string | null = 'success') => ({ name, status: conclusion ? 'completed' : 'in_progress', conclusion })
const passed = REQUIRED_JOBS.map((n: string) => job(n))

/** A release where everything is right, with some of it replaced. */
const world = (o: { status?: string; localTag?: string; remote?: (url: string, tag: string) => string; jobs?: object[]; integrity?: string; record?: object; json?: () => Promise<unknown> } = {}) => ({
  root: '.', version: '9.9.9', record: o.record ?? record,
  pack: () => o.integrity ?? 'sha512-ok',
  run: (_cwd: unknown, cmd: string, ...a: string[]) => {
    if (cmd === 'status') return o.status ?? ''
    if (cmd === 'ls-remote') return (o.remote ?? ((_u, ref) => `${'b'.repeat(40)}\t${ref}\n${HEAD}\t${ref}^{}`))(a[0]!, a[1]!)
    return a.includes('HEAD') ? HEAD : (o.localTag ?? HEAD)
  },
  json: o.json ?? (async () => ({ total_count: (o.jobs ?? passed).length, check_runs: o.jobs ?? passed })),
})

describe('the publish gate', () => {
  it('allows a version that is recorded, tagged and tested', async () => expect(await publishProblems(world())).toEqual([]))

  it.each([
    ['no entry in the release list', { record: { ...record, releases: {} } }, /not in releases/],
    ['another tag in the list', { record: { ...record, releases: { '9.9.9': { ...release, airlock: 'v9' } } } }, /names the tag v9/],
    ['changes that are not committed', { status: ' M x' }, /not committed/],
    ['a tag on another commit', { localTag: 'c'.repeat(40) }, /is not on this commit/],
    ['no tag on GitHub', { remote: () => '' }, /GitHub does not have the tag/],
    ['a tag on another commit on GitHub', { remote: (_u: string, t: string) => `${'c'.repeat(40)}\t${t}` }, /GitHub does not have the tag/],
    ['a failed test', { jobs: [...passed, job('browser tests', 'failure')] }, /have not all passed.*browser tests/],
    ['a test that is still running', { jobs: [...passed, job('policy', null)] }, /have not all passed.*policy/],
    ['no tests at all', { jobs: [] }, /have not all passed/],
    ['a skipped required test', { jobs: [...passed.slice(1), job(REQUIRED_JOBS[0]!, 'skipped')] }, /have not all passed.*types/],
    ['another package than the recorded one', { integrity: 'sha512-other' }, /not the one in/],
    ['no connection to GitHub', { json: () => Promise.reject(new Error('offline')) }, /could not check the tests.*offline/],
  ])('refuses with %s', async (_what, o, why) => expect((await publishProblems(world(o as never))).join('\n')).toMatch(why))
})

describe('the versions on npm', () => {
  const npm = (...v: string[]) => async () => ({ versions: Object.fromEntries(v.map((x) => [x, { dist: { integrity: 'sha512-ok' } }])) })
  it('must be listed, tagged and unchanged', async () => {
    const ok = world()
    expect(await registryProblems({ record, run: ok.run, json: npm('9.9.9', '0.0.0-stage') })).toEqual([])
    expect(await registryProblems({ record, run: ok.run, json: npm('9.9.9', '9.9.10') })).toEqual(['9.9.10 is on npm but not in releases/airlock-mcp.json'])
    expect((await registryProblems({ record, run: () => '', json: npm('9.9.9') })).join()).toMatch(/tag airlock-mcp-v9\.9\.9.*tarmac-core/)
    expect(await registryProblems({ record: { ...record, releases: { '9.9.9': { ...release, integrity: 'sha512-z' } } }, run: ok.run, json: npm('9.9.9') })).toEqual(['9.9.9: npm has another package than the record'])
  })
})

it('hashes the same files the same way on every system', () => {
  const files = (nl: string) => new Map([['b.txt', Buffer.from(`x${nl}y`)], ['a.bin', Buffer.from([0, 13, 10])]])
  expect(contentsSha256(files('\r\n'))).toBe(contentsSha256(files('\n')))
  expect(contentsSha256(new Map([['b.txt', Buffer.from('z')]]))).not.toBe(contentsSha256(new Map([['b.txt', Buffer.from('y')]])))
})

it('needs only jobs that ci.yml has', () => {
  const ci = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8')
  const names = [...ci.matchAll(/^ {4}name: (.+?)\r?$/gm)].map((m) => m[1]!)
  for (const j of REQUIRED_JOBS) expect(names.some((n) => n.startsWith(j) || (n.includes('${{') && j.startsWith(n.split('${{')[0]!))), j).toBe(true)
  expect(Object.values(readRecord(ROOT).releases as Record<string, { airlock: string }>).every((r) => r.airlock.startsWith('airlock-mcp-v'))).toBe(true)
})
