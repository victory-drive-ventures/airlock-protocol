// SPDX-License-Identifier: Apache-2.0
// Real Git repositories, real SSH keys and the built CLI. Most of these try to get a bad commit past the check.
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { buildPackage, run, tempDir } from './helpers'

let CLI = ''
let keys = ''
const key = (name: string) => join(keys, name)
beforeAll(() => {
  CLI = buildPackage('cli')
  keys = tempDir()
  for (const k of ['ana', 'eve']) execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', k, '-f', key(k)])
  writeFileSync(key('signers'), `ana@example.com namespaces="airlock-commit" ${readFileSync(key('ana.pub'), 'utf8')}`)
}, 60_000)

function repo() {
  const dir = tempDir()
  const state = tempDir()
  const who = { NAME: 'a', EMAIL: 'a@example.com' }
  const env = {
    AIRLOCK_STATE_DIR: state, GIT_DIR: join(dir, '.git'), GIT_WORK_TREE: dir, GIT_CONFIG_GLOBAL: join(dir, 'none'), GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: who.NAME, GIT_AUTHOR_EMAIL: who.EMAIL, GIT_COMMITTER_NAME: who.NAME, GIT_COMMITTER_EMAIL: who.EMAIL,
  }
  const git = (args: string[], input = '', more = {}) => execFileSync('git', args, { cwd: dir, env: { ...process.env, ...env, ...more }, encoding: 'utf8', input, stdio: ['pipe', 'pipe', 'pipe'] }).trim()
  const commit = (text: string, more = {}) => {
    writeFileSync(join(dir, 'a.txt'), text)
    git(['add', 'a.txt'])
    git(['commit', '-q', '-m', text], '', more)
    return git(['rev-parse', 'HEAD'])
  }
  git(['init', '-q', '-b', 'main'])
  commit('base')
  git(['switch', '-q', '-c', 'work'])
  const cli = (args: string[], input = '') => run(CLI, args, input, env)
  const call = (id: string) => JSON.stringify({ session_id: 's', tool_name: 'Read', tool_use_id: id, tool_input: { file_path: 'a' }, hook_event_name: 'PostToolUse' })
  const ref = (sha: string) => `refs/notes/airlock/${sha}`
  return {
    dir, state, git, commit, cli, ref,
    gate: (id: string) => cli(['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], call(id)),
    observe: (id: string) => cli(['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], call(id)),
    sign: (who = 'ana', base = 'main') => cli(['commit', 'sign', '--base', base, '--key', key(who)]),
    verify: (...more: string[]) => cli(['commit', 'verify', '--base', 'main', '--allowed-signers', key('signers'), ...more]),
    note: (sha: string) => git(['notes', `--ref=${ref(sha)}`, 'show', sha]),
    put: (sha: string, text: string) => git(['notes', `--ref=${ref(sha)}`, 'add', '-f', '-F', '-', sha], text),
  }
}
const fails = (why: string) => ({ code: 1, stdout: '', stderr: expect.stringContaining(why) })

describe('airlock commit', () => {
  it('signs a commit and verifies it in another clone, without private details', async () => {
    const r = repo()
    const sha = r.commit('one')
    await r.gate('t1')
    await r.observe('t1')
    expect(await r.sign()).toMatchObject({ code: 0, stdout: expect.stringContaining(r.ref(sha)) })
    const ok = await r.verify()
    expect(ok).toMatchObject({ code: 0, stderr: '', stdout: expect.stringContaining('signed by ana@example.com. AirLock tool calls checked: 1 (0 refused, 0 sent for approval), from claude-code') })
    const policy = /policy ([0-9a-f]{64})/.exec(ok.stdout)![1]!
    expect((await r.verify('--policy', policy)).code).toBe(0)
    expect(await r.verify('--policy', '0'.repeat(64))).toMatchObject(fails('another policy'))
    const { summary } = JSON.parse(r.note(sha))
    expect(Object.keys(JSON.parse(summary)).sort()).toEqual(['apps', 'checked', 'commit', 'files', 'ledger', 'needs_approval', 'policies', 'refusal_ignored', 'refused', 'since', 'type', 'unchecked', 'until', 'v'])
    // What CI has: the commits, the note and the signers file, and no AirLock folder.
    const clone = tempDir()
    execFileSync('git', ['clone', '-q', '--bare', r.dir, clone])
    execFileSync('git', ['fetch', '-q', r.dir, `${r.ref(sha)}:${r.ref(sha)}`], { cwd: clone })
    const there = await run(CLI, ['commit', 'verify', '--base', 'main', '--commit', sha, '--allowed-signers', key('signers')], '', { GIT_DIR: clone, AIRLOCK_STATE_DIR: join(clone, 'never') })
    expect(there).toMatchObject({ code: 0, stdout: expect.stringContaining('OK:') })
    expect(existsSync(join(clone, 'never'))).toBe(false)
  }, 60_000)

  it('fails when a tool ran unchecked, however often it is signed, and also after a rebase', async () => {
    const r = repo()
    r.commit('one')
    await r.observe('never-checked')
    for (let i = 0; i < 2; i++) {
      expect(await r.sign()).toMatchObject({ code: 0, stderr: expect.stringContaining('will fail') })
      expect(await r.verify()).toMatchObject(fails('without being checked: 1'))
    }
    r.git(['switch', '-q', 'main'])
    r.git(['commit', '-q', '--allow-empty', '-m', 'newer base'])
    r.git(['rebase', '-q', 'main', 'work'])
    expect(await r.verify()).toMatchObject(fails('no AirLock summary'))
    await r.sign()
    expect(await r.verify()).toMatchObject(fails('without being checked: 1'))
  }, 60_000)

  it('refuses a stranger, an edited summary, a damaged note and one copied from another commit', async () => {
    const r = repo()
    const one = r.commit('one')
    expect(await r.verify()).toMatchObject(fails('no AirLock summary'))
    expect((await r.sign('eve')).code).toBe(0)
    expect(await r.verify()).toMatchObject(fails('not signed with a key from the signers file'))
    await r.sign()
    const good = r.note(one)
    const edited = JSON.parse(good)
    edited.summary = edited.summary.replace('"checked":0', '"checked":9')
    r.put(one, JSON.stringify(edited))
    expect(await r.verify()).toMatchObject(fails('the signature does not match'))
    for (const bad of ['hello', 'null', '{"v":1}', '{"v":1,"summary":"{}","signature":"x"}']) {
      r.put(one, bad)
      expect((await r.verify()).code, bad).toBe(1)
    }
    const two = r.commit('two')
    expect(await r.verify()).toMatchObject(fails('no AirLock summary'))
    r.put(two, good)
    expect(await r.verify()).toMatchObject(fails('for another commit'))
  }, 60_000)

  it('refuses a signature the same key made for something else', async () => {
    const r = repo()
    const sha = r.commit('one')
    await r.sign()
    const note = JSON.parse(r.note(sha))
    note.signature = execFileSync('ssh-keygen', ['-Y', 'sign', '-f', key('ana'), '-n', 'git'], { input: note.summary, encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] })
    r.put(sha, JSON.stringify(note))
    expect((await r.verify()).code).toBe(1)
  }, 60_000)

  it('refuses a summary that starts too late to cover the work', async () => {
    const r = repo()
    r.commit('old work', { GIT_AUTHOR_DATE: '2026-01-01T00:00:00Z' })
    r.commit('new work')
    await r.sign()
    expect((await r.verify()).code).toBe(0)
    expect((await r.sign('ana', 'HEAD')).code).toBe(0)
    expect(await r.verify()).toMatchObject(fails('starts too late'))
  }, 60_000)

  it('signs nothing over a changed record, and fails on bad arguments', async () => {
    const r = repo()
    r.commit('one')
    await r.gate('t1')
    expect((await r.cli(['receipt', 'seal', '--ledger', 'opfs'])).code).toBe(0)
    const ledger = join(r.state, 'ledger/airlock-ledger.ndjson')
    writeFileSync(ledger, readFileSync(ledger, 'utf8').replace('ALLOW', 'DENY'))
    expect(await r.sign()).toMatchObject(fails('ledger'))
    expect(await r.verify()).toMatchObject(fails('no AirLock summary'))
    const [k, s] = [key('ana'), key('signers')]
    for (const args of [
      [], ['sign'], ['sign', '--base', 'nope', '--key', k], ['sign', '--base', 'main', '--key', key('none')], ['sign', '--base', 'main', '--force'],
      ['verify', '--base', 'main'], ['verify', '--base', 'main', '--allowed-signers', key('none')], ['verify', '--base', '--output=x', '--allowed-signers', s],
      ['verify', '--base', 'main', '--allowed-signers', s, '--policy', 'x'],
    ]) expect((await r.cli(['commit', ...args])).code, args.join(' ')).toBe(1)
  }, 60_000)
})
