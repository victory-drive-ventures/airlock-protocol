// SPDX-License-Identifier: Apache-2.0
// `airlock receipt anchor`: a proof, from outside this computer, of when the ledger existed. It writes a small file with
// the ledger's fingerprint and an OpenTimestamps proof (.ots) beside it, which the public calendars tie to a Bitcoin block.
// Only a hash mixed with a random number is sent, and only when someone runs this. The proof rests on hashes, not on a
// signature. Whoever replaces the ledger can anchor the new one, but only with a new date.
// Format: python-opentimestamps, core/timestamp.py and core/notary.py. Any OpenTimestamps client can check the files.
import { createHash, randomBytes } from 'node:crypto'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { err, GateError, oneLine, out, rejectUnknown } from './io'
import { readLines, readPending, stateDir, writeNew } from './state'

const MAGIC = Buffer.concat([Buffer.from('\0OpenTimestamps\0\0Proof\0', 'latin1'), Buffer.from('bf89e2e884e8929401', 'hex')])
const PENDING = '83dfe30d2ef90c8e'
const BITCOIN = '0588960d73d71901'
const SHA256 = 0x08
const APPEND = 0xf0
const PREPEND = 0xf1
/** The reference client's defaults. AIRLOCK_CALENDARS replaces them, for example with a calendar of your own. */
const DEFAULTS = ['https://a.pool.opentimestamps.org', 'https://b.pool.opentimestamps.org', 'https://a.pool.eternitywall.com', 'https://ots.btc.catallaxy.com']
/** Where a proof from those may send us for the rest of it. A proof is a file, so its addresses are not trusted. */
const KNOWN = /^https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*\.calendar\.(?:opentimestamps\.org|eternitywall\.com|catallaxy\.com)$|^https:\/\/ots\.btc\.catallaxy\.com$/
const MAX_REPLY = 10_000
const MAX_DEPTH = 256

const sha256 = (b: Uint8Array): Buffer => createHash('sha256').update(b).digest()

/** One message in the proof, what attests to it, and the operations that lead on from it. */
export interface Stamp {
  readonly msg: Buffer
  readonly attestations: Map<string, { tag: string; payload: Buffer }>
  readonly ops: Map<string, { op: Buffer; next: Stamp }>
}
const stamp = (msg: Buffer): Stamp => ({ msg, attestations: new Map(), ops: new Map() })

const varuint = (n: number): Buffer => {
  const bytes: number[] = []
  for (; n > 127; n = Math.floor(n / 128)) bytes.push((n % 128) | 128)
  return Buffer.from([...bytes, n])
}
const varbytes = (b: Uint8Array): Buffer => Buffer.concat([varuint(b.length), b])

class Reader {
  at = 0
  readonly #bytes: Buffer
  constructor(bytes: Buffer) {
    this.#bytes = bytes
  }
  take(n: number): Buffer {
    if (this.at + n > this.#bytes.length) throw new Error('the timestamp proof is cut short')
    return this.#bytes.subarray(this.at, (this.at += n))
  }
  varuint(): number {
    let value = 0
    for (let shift = 1; shift <= 2 ** 35; shift *= 128) {
      const b = this.take(1)[0]!
      value += (b & 127) * shift
      if (b < 128) return value
    }
    throw new Error('the timestamp proof has a number that is too large')
  }
  varbytes(max: number): Buffer {
    const n = this.varuint()
    if (n > max) throw new Error('the timestamp proof has a field that is too long')
    return this.take(n)
  }
  end(): void {
    if (this.at !== this.#bytes.length) throw new Error('the timestamp proof has extra bytes')
  }
}

function apply(op: Buffer, arg: Buffer, msg: Buffer): Buffer {
  switch (op[0]) {
    case SHA256: return sha256(msg)
    // Only in some calendars' older proofs, always under a SHA-256 of their own.
    case 0x02: return createHash('sha1').update(msg).digest()
    case 0x03: return createHash('ripemd160').update(msg).digest()
    case APPEND: return Buffer.concat([msg, arg])
    case PREPEND: return Buffer.concat([arg, msg])
    default: throw new Error('the timestamp proof uses an operation AirLock does not know')
  }
}

function read(r: Reader, msg: Buffer, depth = 0): Stamp {
  if (depth > MAX_DEPTH || msg.length > 4096) throw new Error('the timestamp proof is too deep')
  const s = stamp(msg)
  for (let more = true; more;) {
    let tag = r.take(1)
    more = tag[0] === 0xff
    if (more) tag = r.take(1)
    if (tag[0] === 0) {
      const a = { tag: r.take(8).toString('hex'), payload: r.varbytes(8192) }
      s.attestations.set(a.tag + a.payload.toString('hex'), a)
      continue
    }
    const arg = tag[0] === APPEND || tag[0] === PREPEND ? r.varbytes(4096) : Buffer.alloc(0)
    const op = arg.length ? Buffer.concat([tag, varbytes(arg)]) : tag
    const key = op.toString('hex')
    if (s.ops.has(key)) throw new Error('the timestamp proof repeats an operation')
    s.ops.set(key, { op, next: read(r, apply(tag, arg, msg), depth + 1) })
  }
  return s
}

function write(s: Stamp): Buffer {
  const items = [
    ...[...s.attestations.values()].map((a) => Buffer.concat([Buffer.of(0), Buffer.from(a.tag, 'hex'), varbytes(a.payload)])),
    ...[...s.ops.values()].map(({ op, next }) => Buffer.concat([op, write(next)])),
  ]
  return Buffer.concat(items.flatMap((item, i) => (i < items.length - 1 ? [Buffer.of(0xff), item] : [item])))
}

function merge(into: Stamp, from: Stamp): void {
  for (const [k, a] of from.attestations) into.attestations.set(k, a)
  for (const [k, o] of from.ops) {
    const mine = into.ops.get(k)
    if (mine) merge(mine.next, o.next)
    else into.ops.set(k, o)
  }
}

/** Every attestation, with the message it is about. */
function* attested(s: Stamp): Generator<{ tag: string; payload: Buffer; at: Stamp }> {
  for (const a of s.attestations.values()) yield { ...a, at: s }
  for (const { next } of s.ops.values()) yield* attested(next)
}

export function parseProof(file: Buffer, digest: Buffer): Stamp {
  const r = new Reader(file)
  if (!r.take(MAGIC.length).equals(MAGIC) || r.take(1)[0] !== SHA256) throw new Error('this is not an OpenTimestamps proof of a SHA-256 hash')
  if (!r.take(32).equals(digest)) throw new Error('the timestamp proof belongs to another file')
  const s = read(r, digest)
  r.end()
  return s
}
export const writeProof = (s: Stamp): Buffer => Buffer.concat([MAGIC, Buffer.of(SHA256), s.msg, write(s)])

/** The Bitcoin blocks the proof leads to, and the Merkle root each must have. AirLock does not ask Bitcoin. */
export function blocks(s: Stamp): { height: number; merkleRoot: string }[] {
  return [...attested(s)].filter((a) => a.tag === BITCOIN && a.at.msg.length === 32).map((a) => {
    const r = new Reader(a.payload)
    const height = r.varuint()
    r.end()
    return { height, merkleRoot: Buffer.from(a.at.msg).reverse().toString('hex') }
  }).sort((a, b) => a.height - b.height)
}

function calendars(): string[] {
  const own = process.env.AIRLOCK_CALENDARS?.trim()
  if (!own) return DEFAULTS
  return own.split(',').map((text) => {
    const url = URL.canParse(text.trim()) ? new URL(text.trim()) : undefined
    const local = url?.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)
    if (!url || (url.protocol !== 'https:' && !local) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new GateError('usage', 'AIRLOCK_CALENDARS must be a comma-separated list of https:// addresses without a path')
    return url.origin
  })
}

async function ask(url: string, msg: Buffer, body?: Buffer): Promise<Stamp | undefined> {
  const reply = await fetch(url, {
    ...(body && { method: 'POST', body: new Uint8Array(body) }),
    headers: { accept: 'application/vnd.opentimestamps.v1', 'user-agent': 'airlock' },
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  })
  if (reply.status === 404 && !body) return undefined // not in a block yet
  if (!reply.ok || !reply.body) throw new Error(`answered ${reply.status}`)
  const chunks: Uint8Array[] = []
  let size = 0
  for await (const chunk of reply.body) {
    size += chunk.length
    if (size > MAX_REPLY) throw new Error('sent too much')
    chunks.push(chunk)
  }
  const r = new Reader(Buffer.concat(chunks))
  const s = read(r, msg)
  r.end()
  return s
}

async function create(digest: Buffer, from: readonly string[]): Promise<Stamp> {
  const nonce = randomBytes(16) // so a calendar cannot tell which file, or that two proofs are of the same one
  const blinded = stamp(Buffer.concat([digest, nonce]))
  const sent = stamp(sha256(blinded.msg))
  const replies = await Promise.allSettled(from.map((c) => ask(`${c}/digest`, sent.msg, sent.msg)))
  const good = replies.flatMap((r) => (r.status === 'fulfilled' && r.value ? [r.value] : []))
  if (good.length < Math.min(2, from.length)) {
    const why = replies.map((r, i) => `${from[i]}: ${r.status === 'rejected' ? oneLine((r.reason as Error).message) : 'ok'}`).join('; ')
    throw new Error(`too few calendars answered, so nothing was anchored (${why})`)
  }
  for (const s of good) merge(sent, s)
  const root = stamp(digest)
  blinded.ops.set('08', { op: Buffer.of(SHA256), next: sent })
  const op = Buffer.concat([Buffer.of(APPEND), varbytes(nonce)])
  root.ops.set(op.toString('hex'), { op, next: blinded })
  return root
}

/** Asks each calendar that promised a Bitcoin proof whether it has one. True when the proof grew. */
async function complete(s: Stamp, own: readonly string[]): Promise<boolean> {
  const waiting = [...attested(s)].filter((a) => a.tag === PENDING).flatMap((a) => {
    const uri = new Reader(a.payload).varbytes(1000).toString('latin1').replace(/\/$/, '')
    return KNOWN.test(uri) || own.includes(uri) ? [{ uri, at: a.at }] : []
  })
  const replies = await Promise.allSettled(waiting.map((w) => ask(`${w.uri}/timestamp/${w.at.msg.toString('hex')}`, w.at.msg)))
  let grew = false
  for (const [i, r] of replies.entries()) {
    if (r.status !== 'fulfilled' || !r.value) continue
    merge(waiting[i]!.at, r.value)
    grew = true
  }
  return grew
}

const folder = (): string => join(stateDir(), 'anchors')
const FILE = /^airlock-receipts-(\d{1,15})\.txt$/

/** What is anchored: the count, the newest chain hash, and the SHA-384 of the exact ledger lines. */
function statement(lines: readonly string[], count: number): string {
  const head = (JSON.parse(lines[count - 1]!) as { unmapped: { entry_hash: string } }).unmapped.entry_hash
  const hash = createHash('sha384')
  for (const line of lines.slice(0, count)) hash.update(line + '\n')
  return `AirLock receipts\nreceipts: ${count}\nhash: ${head}\nsha384: ${hash.digest('hex')}\n`
}

/** The caller has verified the ledger, and every receipt in it is sealed. `--check` stays offline. */
export async function runAnchor(args: readonly string[], sealed: number): Promise<number> {
  rejectUnknown(args, [], ['--check'])
  const offline = args.includes('--check')
  const from = calendars()
  // Not what another session may have added since: only what was verified.
  const lines = readLines('airlock-ledger.ndjson').slice(0, sealed)
  if (!lines.length) throw new Error('there are no receipts yet')
  const dir = folder()
  const counts = existsSync(dir) ? readdirSync(dir).flatMap((f) => (FILE.exec(f) ? [Number(FILE.exec(f)![1])] : [])).sort((a, b) => a - b) : []
  const known: { count: number; proof: Stamp }[] = []
  for (const count of counts) {
    const file = join(dir, `airlock-receipts-${count}.txt`)
    const text = readFileSync(file)
    if (count < 1 || count > lines.length || text.toString('utf8') !== statement(lines, count)) throw new Error(`the ledger no longer contains the ${count} receipts anchored in ${file}. It may have been replaced or shortened. Keep both as they are`)
    if (existsSync(`${file}.ots`)) known.push({ count, proof: parseProof(readFileSync(`${file}.ots`), sha256(text)) })
  }
  if (!offline) {
    for (const k of known) if (!blocks(k.proof).length && (await complete(k.proof, from))) writeNew(dir, `airlock-receipts-${k.count}.txt.ots`, writeProof(k.proof))
    if (known.at(-1)?.count !== lines.length) {
      const text = statement(lines, lines.length)
      const proof = await create(sha256(Buffer.from(text)), from)
      writeNew(dir, `airlock-receipts-${lines.length}.txt`, text)
      writeNew(dir, `airlock-receipts-${lines.length}.txt.ots`, writeProof(proof))
      known.push({ count: lines.length, proof })
    }
  }
  if (!known.length) throw new Error('nothing is anchored yet; run "npx @victorydriveventures/airlock-mcp receipt anchor"')
  for (const { count, proof } of known) {
    const [first] = blocks(proof)
    out(`receipts 1-${count}: ${first ? `Bitcoin block ${first.height}, Merkle root ${first.merkleRoot}` : 'waiting for a Bitcoin block'}\n`)
  }
  const waiting = readPending().length
  if (waiting) err(`airlock: ${waiting} newer ${waiting === 1 ? 'receipt is' : 'receipts are'} not sealed yet, so not included\n`)
  if (known.some((k) => !blocks(k.proof).length)) err('airlock: a Bitcoin block takes a few hours. Run "npx @victorydriveventures/airlock-mcp receipt anchor" again later to complete the proof\n')
  err(`airlock: the proofs are in ${dir}. Keep a copy somewhere else. AirLock does not ask Bitcoin itself: check a .ots file with any OpenTimestamps client\n`)
  return 0
}
