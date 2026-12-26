// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { fromOutside, readPath } from '../src/localfile'
import { buildPackage, run, tempDir } from './helpers'

let entry = ''
let origin = ''
const git = (cwd: string, ...args: string[]) => execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd, stdio: 'pipe' })
const save = (dir: string) => (writeFileSync(join(dir, 'README.md'), 'hello'), git(dir, 'add', '.'), git(dir, 'commit', '-qm', 'one'))
const clone = () => {
  const dir = join(tempDir(), 'copy')
  git(origin, 'clone', '-q', origin, dir)
  return dir
}
beforeAll(() => {
  entry = buildPackage('cli')
  origin = tempDir()
  git(origin, 'init', '-q')
  save(origin)
}, 60_000)

describe('files that someone else wrote', () => {
  it('knows a clone from a repository someone works in', () => {
    const copy = clone()
    expect(fromOutside(join(origin, 'README.md'))).toBe(false)
    expect(fromOutside(join(copy, 'README.md'))).toBe(true)
    expect(fromOutside(join(copy, 'docs/deep/none.md'))).toBe(true)
    const tree = join(tempDir(), 'tree')
    git(copy, 'worktree', 'add', '-q', '-b', 'b', tree)
    expect(fromOutside(join(tree, 'README.md'))).toBe(true)
    writeFileSync(join(copy, 'mine'), '')
    save(copy)
    expect([copy, tree].map((d) => fromOutside(join(d, 'README.md')))).toEqual([false, false])
    expect(fromOutside(join(origin, 'node_modules/x/README.md'))).toBe(true)
    expect(fromOutside(join(tempDir(), 'loose.md'))).toBe(false)
  })

  it('reads the path only from reading tools', () => {
    const cwd = tempDir()
    expect(readPath('Read', { file_path: 'a.md' }, cwd)).toBe(join(cwd, 'a.md'))
    expect(readPath('Read', { file_path: 'a.md' }, undefined)).toBeUndefined()
    expect(readPath('Bash', { file_path: join(cwd, 'a.md') }, cwd)).toBeUndefined()
  })

  it('notes the read and what it would refuse, and still decides the same', async () => {
    const [state, copy] = [tempDir(), clone()]
    mkdirSync(state, { recursive: true })
    const env = { AIRLOCK_STATE_DIR: state }
    const gate = (tool_name: string, tool_input: object) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', cwd: copy, tool_name, tool_input }), env)
    const codes = []
    for (const [t, i] of [['Bash', {}], ['Read', { file_path: 'README.md' }], ['Read', { file_path: join(origin, 'README.md') }], ['Bash', {}], ['WebFetch', {}], ['Bash', {}]] as const) codes.push((await gate(t, i)).code)
    expect(codes).toEqual([0, 0, 0, 0, 0, 2])
    expect((await run(entry, ['receipt', 'seal', '--ledger', 'opfs'], '', env)).code).toBe(0)
    const text = readFileSync(join(state, 'ledger/airlock-ledger.ndjson'), 'utf8')
    expect(text.trim().split('\n').map((l) => JSON.parse(l).unmapped.context.local)).toEqual([undefined, 'read', undefined, 'would_refuse', undefined, undefined])
    expect(text).not.toContain('README')
  }, 60_000)
})
