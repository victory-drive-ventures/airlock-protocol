// SPDX-License-Identifier: Apache-2.0
// Real Git repositories, real SSH keys and the built CLI. Most of these try to get a bad commit past the check.
import { execFileSync, spawnSync } from 'node:child_process'
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto'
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
  for (const [k, type] of [['pem', 'ecdsa'], ['pem-eve', 'ecdsa'], ['pem-ed', 'ed25519']] as const) {
    const pair = type === 'ecdsa' ? generateKeyPairSync('ec', { namedCurve: 'P-256' }) : generateKeyPairSync('ed25519')
    writeFileSync(key(k), pair.privateKey.export({ type: 'pkcs8', format: 'pem' }))
    writeFileSync(key(`${k}.pub`), pair.publicKey.export({ type: 'spki', format: 'pem' }))
  }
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

type Bundle = { mediaType: string; dsseEnvelope: { payload: string; payloadType: string; signatures: { sig: string }[] } }
const COMMIT_TYPE = 'https://victorydriveventures.com/airlock/attestation/commit/v1'
const attest = (r: ReturnType<typeof repo>, k = 'pem') => r.cli(['commit', 'sign', '--base', 'main', '--in-toto', '--key', key(k)])
const check = (r: ReturnType<typeof repo>, k = 'pem.pub', ...more: string[]) => r.cli(['commit', 'verify', '--base', 'main', '--public-key', key(k), ...more])
const cosign = spawnSync('cosign', ['version'], { stdio: 'ignore', windowsHide: true }).status === 0

describe('airlock commit as an in-toto statement', () => {
  it.each(['pem', 'pem-ed'])('says the same as the summary, and holds for a reader that knows only the standards (%s)', async (k) => {
    const r = repo()
    const sha = r.commit('one')
    await r.gate('t1')
    await r.observe('t1')
    expect(await attest(r, k)).toMatchObject({ code: 0, stdout: expect.stringContaining('as an in-toto statement') })
    expect(await check(r, `${k}.pub`)).toMatchObject({ code: 0, stderr: '', stdout: expect.stringMatching(/signed by key [0-9a-f]{12}\. AirLock tool calls checked: 1[^]*a\.txt/) })
    expect(await check(r, `${k}.pub`, '--require-covered')).toMatchObject({ code: 1, stderr: expect.stringContaining('cannot fully explain: 1') })
    const { mediaType, dsseEnvelope: e } = JSON.parse(r.note(sha)) as Bundle
    const body = Buffer.from(e.payload, 'base64')
    expect([mediaType, e.payloadType]).toEqual(['application/vnd.dev.sigstore.bundle.v0.3+json', 'application/vnd.in-toto+json'])
    // Checked from the text of the DSSE standard, without AirLock's code.
    expect(verify(k === 'pem' ? 'sha256' : null, Buffer.concat([Buffer.from(`DSSEv1 28 application/vnd.in-toto+json ${body.length} `), body]), createPublicKey(readFileSync(key(`${k}.pub`))), Buffer.from(e.signatures[0]!.sig, 'base64'))).toBe(true)
    expect(JSON.parse(body.toString())).toMatchObject({ _type: 'https://in-toto.io/Statement/v1', subject: [{ digest: { gitCommit: sha } }], predicateType: COMMIT_TYPE, predicate: { v: 1, checked: 1, files: [{ path: 'a.txt', coverage: 'unknown' }] } })
  }, 60_000)

  it.skipIf(!cosign).each(['pem', 'pem-ed'])('is accepted by cosign, and only for its own commit, key and content (%s)', async (k) => {
    const r = repo()
    const sha = r.commit('one')
    await attest(r, k)
    const file = join(r.dir, 'bundle.json')
    const judge = (digest: string, pub = `${k}.pub`) => spawnSync('cosign', ['verify-blob-attestation', '--bundle', file, '--key', key(pub), '--insecure-ignore-tlog', '--type', COMMIT_TYPE, '--digest', digest, '--digestAlg', 'gitCommit'], { encoding: 'utf8', windowsHide: true })
    writeFileSync(file, r.note(sha))
    const good = judge(sha)
    expect([good.status, good.stderr]).toEqual([0, expect.stringContaining('Verified OK')])
    expect([judge('0'.repeat(40)).status, judge(sha, 'pem-eve.pub').status]).not.toContain(0)
    const b = JSON.parse(r.note(sha)) as Bundle
    b.dsseEnvelope.payload = Buffer.from(Buffer.from(b.dsseEnvelope.payload, 'base64').toString().replace('"checked":0', '"checked":9')).toString('base64')
    writeFileSync(file, JSON.stringify(b))
    expect(judge(sha).status).not.toBe(0)
  }, 60_000)

  it('refuses another key, another commit, changed content and the other kind of signature', async () => {
    const r = repo()
    const sha = r.commit('one')
    await attest(r)
    const good = r.note(sha)
    expect(await check(r, 'pem-eve.pub')).toEqual(fails('not signed with a key from the public key file'))
    expect(await r.verify()).toEqual(fails('Check it with --public-key'))
    for (const [from, to] of [['"checked":0', '"checked":9'], ['"unchecked":0', '"unchecked":1'], [sha, '0'.repeat(40)]] as const) {
      const b = JSON.parse(good) as Bundle
      const text = Buffer.from(b.dsseEnvelope.payload, 'base64').toString()
      expect(text).toContain(from)
      r.put(sha, JSON.stringify({ ...b, dsseEnvelope: { ...b.dsseEnvelope, payload: Buffer.from(text.replace(from, to)).toString('base64') } }))
      expect(await check(r)).toEqual(fails('or it was changed'))
    }
    for (const bad of ['{}', '[]', 'null', '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}', JSON.stringify({ ...JSON.parse(good), dsseEnvelope: { ...JSON.parse(good).dsseEnvelope, signatures: [] } })]) {
      r.put(sha, bad)
      expect((await check(r)).code, bad).toBe(1)
    }
    await r.sign()
    expect(await check(r)).toEqual(fails('signed with an SSH key'))
    expect((await r.verify()).code).toBe(0)
    // A good statement of one commit says nothing about another.
    const next = r.commit('two')
    r.put(next, good)
    expect(await check(r)).toEqual(fails('for another commit'))
  }, 60_000)

  it('needs a usable key, and one kind of trust', async () => {
    const r = repo()
    r.commit('one')
    expect((await r.cli(['commit', 'sign', '--base', 'main', '--in-toto'])).code).toBe(1)
    expect(await attest(r, 'ana')).toEqual(fails('cannot be read'))
    expect((await r.cli(['commit', 'verify', '--base', 'main'])).code).toBe(1)
    expect((await r.cli(['commit', 'verify', '--base', 'main', '--public-key', key('pem.pub'), '--allowed-signers', key('signers')])).code).toBe(1)
    await attest(r)
    expect(await check(r, 'ana.pub')).toEqual(fails('has no PEM public key'))
  }, 60_000)
})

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
