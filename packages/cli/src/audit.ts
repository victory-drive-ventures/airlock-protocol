// SPDX-License-Identifier: Apache-2.0
// `airlock audit`: copies the sealed ledger to a collector that someone else runs, and keeps what that collector signs in return.
// The signing key is the collector's, so whoever controls this computer can neither make its answers nor change its copy. An
// optional device key, on a security key or in a TPM, says which computer sent a batch. Protocol: AUDIT-COLLECTOR-v1.md.
// Off until a person connects it. Receipts name tools, agents and decisions, and hold no arguments and no output.
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { canonicalStringify, jwkThumbprint, verifyText } from '@airlock/tarmac'
import { sshSign } from './commit'
import { sha256 } from './context'
import { err, GateError, oneLine, option, out, rejectUnknown } from './io'
import { LEDGER, SEALS, verifyLedger } from './seal'
import { addAck, dropAudit, oneAtATime, readAcks, readAudit, readKey, readLines, writeAudit, type Audit } from './state'

const GENESIS = '0'.repeat(64)
const HEX = /^[0-9a-f]{64}$/
const MOST_LINES = 500
const MOST_BYTES = 2 * 1024 * 1024
const MAX_REPLY = 64 * 1024
const NAMESPACE = 'airlock-audit'

interface Ack {
  v: 1
  type: 'airlock-audit-ack'
  ledger: string
  count: number
  head: string
  log: string
  batch_sha256: string
  received_at: string
  kid: string
}
type Point = Pick<Ack, 'count' | 'head' | 'log'>

const headOf = (line: string): string => (JSON.parse(line) as { unmapped: { entry_hash: string } }).unmapped.entry_hash
/** The chain hash and the running hash of the exact lines, at each count: the two values a seal signs. */
function points(lines: readonly string[]): Point[] {
  const all: Point[] = [{ count: 0, head: GENESIS, log: GENESIS }]
  for (const line of lines) all.push({ count: all.length, head: headOf(line), log: sha256(all.at(-1)!.log + line) })
  return all
}
const same = (a: Point | undefined, b: Point): boolean => a !== undefined && a.count === b.count && a.head === b.head && a.log === b.log

/** Reads nothing from an answer before its signature holds. */
async function checkAck(c: Pick<Audit, 'key' | 'ledger'>, text: unknown, sig: unknown): Promise<Ack> {
  if (typeof text !== 'string' || typeof sig !== 'string' || !(await verifyText(c.key, text, sig).catch(() => false))) throw new Error('the collector\'s answer is not signed with the key you gave')
  const a = JSON.parse(text) as Ack
  const ok = a.v === 1 && a.type === 'airlock-audit-ack' && a.ledger === c.ledger && Number.isSafeInteger(a.count) && a.count >= 0 && [a.head, a.log, a.batch_sha256].every((h) => HEX.test(h)) && Number.isFinite(Date.parse(a.received_at)) && a.kid === (await jwkThumbprint(c.key))
  if (!ok) throw new Error('the collector signed something that is not an answer for this record')
  return a
}

async function post(c: Audit, body: string, signal: AbortSignal): Promise<{ status: number; ack: unknown; sig: unknown }> {
  const token = readFileSync(c.tokenFile, 'utf8').trim()
  if (!/^[\x21-\x7e]{16,4096}$/.test(token)) throw new Error('the token file must hold one token of 16 characters or more')
  const reply = await fetch(`${c.url}/v1/batches`, { method: 'POST', body, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', 'user-agent': 'airlock' }, redirect: 'error', signal })
  const chunks: Uint8Array[] = []
  let size = 0
  for await (const chunk of reply.body ?? []) {
    size += chunk.length
    if (size > MAX_REPLY) throw new Error('the collector sent too much')
    chunks.push(chunk)
  }
  if (!reply.ok && reply.status !== 409) throw new Error(`the collector answered ${reply.status}`)
  const { ack, sig } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { ack: unknown; sig: unknown }
  return { status: reply.status, ack, sig }
}

const BUSY = 'receipts are being sent already; try again in a moment'

class Mismatch extends Error {}

/** Sends what the collector does not have yet. Throws `Mismatch` when the record here is not the one it signed for. */
async function send(start: Audit, sealed: number, signal: AbortSignal): Promise<Audit> {
  let c = start
  const lines = readLines(LEDGER).slice(0, sealed)
  const seals = readLines(SEALS).map((line) => ({ line, ...(JSON.parse(line) as { count: number; kid: string }) }))
  const at = points(lines)
  const adopt = (a: Ack, text: string, sig: string): void => {
    if (!same(at[a.count], a)) throw new Mismatch(`the collector signed for ${a.count} receipts that this record does not contain. It may have been replaced or shortened`)
    addAck(JSON.stringify({ ack: text, sig }))
    c = { ...c, count: a.count, head: a.head, log: a.log, at: a.received_at }
    writeAudit(c)
  }
  if (!same(at[c.count], c)) throw new Mismatch(`this record no longer contains the ${c.count} receipts the collector signed for on ${c.at}. It may have been replaced or shortened`)
  for (let caughtUp = 0; c.count < lines.length; ) {
    const from = c.count
    let [to, bytes] = [from, 0]
    while (to < lines.length && to - from < MOST_LINES && (to === from || bytes + lines[to]!.length < MOST_BYTES)) bytes += lines[to++]!.length
    const covered = seals.filter((s) => s.count > from && s.count <= to)
    const batch = canonicalStringify({ v: 1, type: 'airlock-audit-batch', ledger: c.ledger, from, prev: at[from], to: at[to], lines: lines.slice(from, to), seals: covered.map((s) => s.line), keys: covered.map((s) => readKey(s.kid)), sent_at: new Date().toISOString() })
    const device = c.deviceKey === undefined ? undefined : sshSign(batch, c.deviceKey, NAMESPACE, 10_000)
    const reply = await post(c, JSON.stringify({ batch, ...(device && { device }) }), signal)
    const ack = await checkAck(c, reply.ack, reply.sig)
    // 409: it has another number of receipts than we thought, for example because its last answer was lost. It says which.
    if (reply.status === 409 ? caughtUp++ > 0 || ack.count === from : ack.count !== to || ack.batch_sha256 !== sha256(batch)) throw new Error('the collector\'s answer does not fit what was sent')
    adopt(ack, reply.ack as string, reply.sig as string)
  }
  return c
}

/** After a seal. The receipts are sealed already, so a collector that is away cannot turn that into a failure. */
export async function auditAfterSeal(sealed: number): Promise<void> {
  try {
    // After a mismatch nothing more is sent until a person looks: new batches would bury it.
    const c = readAudit()
    if (!c || c.mismatch) return
    await oneAtATime(async () => {
      const now = readAudit() ?? c
      try {
        await send(now, sealed, AbortSignal.timeout(8000))
      } catch (e) {
        const latest = readAudit() ?? now
        writeAudit({ ...latest, [e instanceof Mismatch ? 'mismatch' : 'problem']: oneLine((e as Error).message) })
        throw e
      }
      const { problem: _gone, ...fine } = readAudit()!
      writeAudit(fine)
    })
  } catch (e) {
    err(`airlock audit: ${oneLine((e as Error).message)}. The receipts are kept here\n`)
  }
}

function address(text: string): string {
  const url = URL.canParse(text) ? new URL(text) : undefined
  const local = url?.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)
  if (!url || (url.protocol !== 'https:' && !local) || url.username || url.password || url.search || url.hash) throw new GateError('usage', 'the collector must be an https:// address')
  return url.href.replace(/\/+$/, '')
}

async function connect(args: readonly string[]): Promise<number> {
  const [where = '', ...rest] = args
  rejectUnknown(rest, ['--key', '--token-file', '--device-key'], [])
  const [keyFile, tokenFile, deviceKey] = [option(rest, '--key'), option(rest, '--token-file'), option(rest, '--device-key')]
  const url = address(where)
  if (!keyFile || !tokenFile) throw new GateError('usage', USAGE)
  for (const f of [keyFile, tokenFile, ...(deviceKey ? [deviceKey] : [])]) if (!existsSync(f)) throw new Error(`there is no file ${oneLine(f)}`)
  const { kty, crv, x, y } = JSON.parse(readFileSync(keyFile, 'utf8')) as JsonWebKey
  if (kty !== 'EC' || crv !== 'P-256' || typeof x !== 'string' || typeof y !== 'string') throw new Error('the collector\'s key must be a P-256 public key as a JWK')
  const key = { kty, crv, x, y }
  const s = await verifyLedger()
  if (s.sealed !== s.count) throw new Error('some receipts are not sealed yet; run "npx @victorydriveventures/airlock-mcp receipt seal --ledger opfs" first')
  const old = readAudit()
  const kid = await jwkThumbprint(key)
  // The same collector goes on with the same record, unless that record was replaced: then this is a new one, and it keeps the old.
  const goesOn = old && !old.mismatch && old.url === url && (await jwkThumbprint(old.key)) === kid
  const c: Audit = { ...(goesOn ? { ledger: old.ledger, count: old.count, head: old.head, log: old.log, at: old.at } : { ledger: randomBytes(16).toString('hex'), count: 0, head: GENESIS, log: GENESIS }), url, key, tokenFile: resolve(tokenFile), ...(deviceKey && { deviceKey: resolve(deviceKey) }) }
  if (s.count === 0) throw new Error('there are no receipts yet, so the collector cannot be tried. Connect it after your agent\'s first turn')
  // Nothing is saved before the collector has answered with the right key.
  const ran = await oneAtATime(async () => {
    const done = await send(c, s.count, AbortSignal.timeout(120_000))
    writeAudit(done)
    out(`Connected to ${url}\nRecord ${done.ledger}, ${done.count} receipts copied. The collector signs with key ${kid}.\nFrom now on, AirLock sends new receipts each time it seals them. They name tools, agents and decisions, and hold no arguments and no output.\n`)
  })
  if (!ran) throw new Error(BUSY)
  return 0
}

async function status(): Promise<number> {
  const c = readAudit()
  if (!c) {
    out('No collector is connected.\n')
    return 0
  }
  const s = await verifyLedger()
  const at = points(readLines(LEDGER))
  let signed = 0
  for (const line of readAcks()) {
    const { ack, sig } = JSON.parse(line) as { ack: string; sig: string }
    // Answers for an earlier record, or from an earlier collector, say nothing about this one.
    if ((JSON.parse(ack) as Ack).ledger !== c.ledger) continue
    const a = await checkAck(c, ack, sig)
    if (!same(at[a.count], a)) throw new Error(`this record no longer contains the ${a.count} receipts the collector signed for on ${a.received_at}`)
    signed = Math.max(signed, a.count)
  }
  out(`Collector: ${c.url}\nRecord: ${c.ledger}\nThe collector has signed for ${signed} of ${s.count} receipts${c.at ? `, last on ${c.at}` : ''}.\n`)
  if (c.mismatch) throw new Error(`${c.mismatch}. Nothing more is sent until a person looks`)
  if (c.problem) err(`airlock audit: the last try failed: ${c.problem}\n`)
  return c.problem ? 1 : 0
}

const USAGE = 'expected: npx @victorydriveventures/airlock-mcp audit (connect <https address> --key <public key file> --token-file <file> [--device-key <SSH key file>] | status | send | off)'
export async function runAudit(args: readonly string[]): Promise<number> {
  try {
    const [verb, ...rest] = args
    if (verb === 'connect') return await connect(rest)
    if (rest.length || !['status', 'send', 'off'].includes(verb ?? '')) throw new GateError('usage', USAGE)
    if (verb === 'status') return await status()
    if (verb === 'off') {
      dropAudit()
      out('No more receipts are sent. The collector keeps what it has.\n')
      return 0
    }
    const c = readAudit()
    if (!c) throw new Error('no collector is connected')
    if (c.mismatch) throw new Error(`${c.mismatch}. Nothing more is sent until a person looks`)
    const ran = await oneAtATime(async () => {
      const { problem: _gone, ...fine } = await send(c, (await verifyLedger()).sealed, AbortSignal.timeout(120_000))
      writeAudit(fine)
      out(`The collector has signed for ${fine.count} receipts.\n`)
    })
    if (!ran) throw new Error(BUSY)
    return 0
  } catch (e) {
    err(`airlock audit: ${oneLine((e as Error).message)}\n`)
    return e instanceof GateError ? 2 : 1
  }
}
