// SPDX-License-Identifier: Apache-2.0
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { canonicalStringify, createSigningIdentity, jwkThumbprint, signText, verifyText, type SigningIdentity } from '@airlock/tarmac'
import { sha256 } from '../src/context'
import { buildPackage, run, tempDir } from './helpers'

vi.setConfig({ testTimeout: 60_000 })
let entry = ''
let signer: SigningIdentity
beforeAll(async () => {
  entry = buildPackage('cli')
  signer = await createSigningIdentity()
}, 60_000)

interface Point { count: number; head: string; log: string }
interface Batch { ledger: string; from: number; prev: Point; to: Point; lines: string[]; seals: string[]; keys: JsonWebKey[] }
const TOKEN = 'test-token-0123456789'
const open: Server[] = []
afterEach(() => open.splice(0).forEach((s) => s.close()))

/** Does what AUDIT-COLLECTOR-v1.md asks of a collector, in memory. */
async function collector(tamper: { ack?: (b: Batch) => object; dropAnswer?: boolean; status?: number; signer?: SigningIdentity } = {}) {
  const records = new Map<string, { lines: string[]; at: Point }>()
  const seen: { text: string; device?: string }[] = []
  const zero = { count: 0, head: '0'.repeat(64), log: '0'.repeat(64) }
  const server = createServer(async (req, res) => {
    let body = ''
    for await (const c of req) body += c
    if (tamper.status) return void res.writeHead(tamper.status).end()
    if (req.url !== '/audit/v1/batches' || req.headers.authorization !== `Bearer ${TOKEN}`) return void res.writeHead(401).end()
    const { batch, device } = JSON.parse(body) as { batch: string; device?: string }
    const b = JSON.parse(batch) as Batch
    seen.push({ text: batch, device })
    const have = records.get(b.ledger) ?? { lines: [], at: zero }
    let code = 409
    if (b.from === have.at.count && canonicalStringify(b.prev) === canonicalStringify(have.at)) {
      const at = [have.at]
      for (const line of b.lines) {
        const u = JSON.parse(line).unmapped
        const last = at.at(-1)!
        if (u.seq !== last.count + 1 || u.prev_hash !== last.head || u.entry_hash !== sha256(last.head + canonicalStringify(u.receipt))) return void res.writeHead(422).end()
        at.push({ count: u.seq, head: u.entry_hash, log: sha256(last.log + line) })
      }
      for (const s of b.seals) {
        const { sig, ...seal } = JSON.parse(s)
        const key = (await Promise.all(b.keys.map(async (k) => ((await jwkThumbprint(k)) === seal.kid ? k : undefined)))).find(Boolean)
        const p = at.find((x) => x.count === seal.count)
        if (!key || p?.head !== seal.head || p?.log !== seal.log || !(await verifyText(key, canonicalStringify(seal), sig))) return void res.writeHead(422).end()
      }
      if (canonicalStringify(at.at(-1)) !== canonicalStringify(b.to)) return void res.writeHead(422).end()
      records.set(b.ledger, { lines: [...have.lines, ...b.lines], at: at.at(-1)! })
      code = 200
    }
    if (tamper.dropAnswer) return void req.socket.destroy()
    const key = tamper.signer ?? signer
    const ack = canonicalStringify({ v: 1, type: 'airlock-audit-ack', ledger: b.ledger, ...(records.get(b.ledger)?.at ?? zero), batch_sha256: sha256(batch), received_at: new Date().toISOString(), kid: key.kid, ...tamper.ack?.(b) })
    res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify({ ack, sig: await signText(key, ack) }))
  })
  open.push(server)
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  return { records, seen, tamper, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/audit` }
}

function world() {
  const dir = tempDir()
  const env = { AIRLOCK_STATE_DIR: dir, AIRLOCK_TOOL_MAP: '', AIRLOCK_POLICY_WASM: '' }
  const cli = (...args: string[]) => run(entry, args, '', env)
  const files = tempDir()
  writeFileSync(join(files, 'key.jwk'), JSON.stringify(signer.publicKeyJwk))
  writeFileSync(join(files, 'token'), `${TOKEN}\n`)
  const gate = (command: string) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', tool_name: 'Bash', tool_input: { command } }), env)
  const seal = () => cli('receipt', 'seal', '--ledger', 'opfs')
  const ledger = join(dir, 'ledger/airlock-ledger.ndjson')
  return {
    dir, files, cli, gate, ledger,
    turn: async (command = 'secret-argument') => (await gate(command), await seal()),
    connect: (url: string, ...more: string[]) => cli('audit', 'connect', url, '--key', join(files, 'key.jwk'), '--token-file', join(files, 'token'), ...more),
    lines: () => readFileSync(ledger, 'utf8').trim().split('\n'),
  }
}

describe('airlock audit', () => {
  it('copies every sealed receipt, keeps the signed answers, and sends no argument', async () => {
    const [w, c] = [world(), await collector()]
    await w.turn()
    const on = await w.connect(c.url)
    expect([on.code, on.stdout]).toEqual([0, expect.stringContaining('1 receipts copied')])
    await w.turn()
    await w.gate('x')
    await w.turn()
    const [record] = c.records.values()
    expect(record!.lines).toEqual(w.lines())
    expect(record!.lines).toHaveLength(4)
    const status = await w.cli('audit', 'status')
    expect([status.code, status.stdout]).toEqual([0, expect.stringContaining('signed for 4 of 4')])
    expect(JSON.stringify(c.seen)).not.toContain('secret-argument')
    expect(readFileSync(join(w.dir, 'audit.json'), 'utf8')).not.toContain(TOKEN)
    expect((await w.cli('audit', 'off')).code).toBe(0)
    await w.turn()
    expect([...c.records.values()][0]!.lines).toHaveLength(4)
  })

  it('sends a long record in parts', async () => {
    const [w, c] = [world(), await collector()]
    await w.turn()
    const [first] = w.lines()
    // 1,100 receipts, chained by the ledger's own rule, then sealed by the real command.
    const { unmapped, ...rest } = JSON.parse(first!)
    let prev = unmapped.entry_hash
    const more = Array.from({ length: 1099 }, (_, i) => {
      const entry_hash = sha256(prev + canonicalStringify(unmapped.receipt))
      const line = JSON.stringify({ ...rest, unmapped: { ...unmapped, seq: i + 2, prev_hash: prev, entry_hash } })
      prev = entry_hash
      return line
    })
    writeFileSync(w.ledger, [first, ...more].join('\n') + '\n')
    expect((await w.turn()).code).toBe(0)
    expect((await w.connect(c.url)).code).toBe(0)
    expect(c.seen.map((s) => (JSON.parse(s.text) as Batch).lines.length)).toEqual([500, 500, 101])
    expect([...c.records.values()][0]!.lines).toEqual(w.lines())
  })

  it('still seals when the collector is away, catches up later, and recovers from a lost answer', async () => {
    const [w, c] = [world(), await collector()]
    await w.turn()
    await w.connect(c.url)
    c.tamper.status = 503
    const away = await w.turn()
    expect([away.code, away.stderr]).toEqual([0, expect.stringContaining('answered 503')])
    expect((await w.cli('audit', 'status')).code).toBe(1)
    c.tamper.status = undefined
    c.tamper.dropAnswer = true
    expect((await w.turn()).code).toBe(0)
    c.tamper.dropAnswer = false
    // The collector has 3 by now, and this computer knows of 1.
    expect((await w.turn()).stderr).toBe('')
    expect([...c.records.values()][0]!.lines).toEqual(w.lines())
    expect((await w.cli('audit', 'status')).stdout).toContain('signed for 4 of 4')
  })

  it('notices a replaced record that verifies on its own, stops sending, and leaves the copy alone', async () => {
    const [w, c] = [world(), await collector()]
    await w.turn()
    await w.turn()
    await w.connect(c.url)
    const copy = [...c.records.values()][0]!.lines
    rmSync(join(w.dir, 'ledger'), { recursive: true })
    for (let i = 0; i < 3; i++) await w.turn()
    expect((await w.cli('receipt', 'verify', '--ledger', 'opfs')).code).toBe(0)
    const status = await w.cli('audit', 'status')
    expect([status.code, status.stderr]).toEqual([1, expect.stringContaining('no longer contains the 2 receipts')])
    expect((await w.cli('audit', 'send')).stderr).toContain('until a person looks')
    expect([...c.records.values()].map((r) => r.lines)).toEqual([copy])
    // A person who starts again gets a new record. The collector keeps the old one.
    expect((await w.connect(c.url)).code).toBe(0)
    expect([...c.records.values()].map((r) => r.lines.length)).toEqual([2, 3])
  })

  it('accepts only the key it was given, and an answer that fits', async () => {
    const [w, c] = [world(), await collector({ signer: await createSigningIdentity() })]
    await w.turn()
    expect((await w.connect(c.url)).stderr).toContain('not signed with the key you gave')
    c.tamper.signer = undefined
    for (const wrong of [{ ledger: 'f'.repeat(32) }, { count: 9 }, { batch_sha256: '0'.repeat(64) }, { head: '1'.repeat(64) }]) {
      c.tamper.ack = () => wrong
      expect((await w.connect(c.url)).code, JSON.stringify(wrong)).toBe(1)
    }
    expect(existsSync(join(w.dir, 'audit.json'))).toBe(false)
    for (const bad of ['http://example.com', 'https://u:p@example.com', 'https://example.com?x=1', 'nope']) expect((await w.connect(bad)).code, bad).toBe(2)
    // A changed answer on disk does not pass either.
    c.tamper.ack = undefined
    expect((await w.connect(c.url)).code).toBe(0)
    const acks = join(w.dir, 'audit-acks.ndjson')
    const text = readFileSync(acks, 'utf8')
    writeFileSync(acks, text.replace('\\"count\\":1', '\\"count\\":2'))
    expect(readFileSync(acks, 'utf8')).not.toBe(text)
    expect((await w.cli('audit', 'status')).stderr).toContain('not signed with the key')
  })

  it('signs each batch with a device key that the collector can check', async () => {
    const [w, c] = [world(), await collector()]
    const key = join(w.files, 'device')
    expect(spawnSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'laptop', '-f', key]).status).toBe(0)
    await w.turn()
    expect((await w.connect(c.url, '--device-key', key)).code).toBe(0)
    const { text, device } = c.seen[0]!
    writeFileSync(join(w.files, 'sig'), device!)
    writeFileSync(join(w.files, 'signers'), `laptop ${readFileSync(`${key}.pub`, 'utf8')}`)
    const verify = (input: string) => spawnSync('ssh-keygen', ['-Y', 'verify', '-f', join(w.files, 'signers'), '-I', 'laptop', '-n', 'airlock-audit', '-s', join(w.files, 'sig')], { input }).status
    expect(verify(text)).toBe(0)
    expect(verify(`${text} `)).not.toBe(0)
  })
})
