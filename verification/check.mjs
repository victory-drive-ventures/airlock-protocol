#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Checks AirLock's records without AirLock: only Node's own crypto, no packages, no network. Read it first; it is short.
//   node verification/check.mjs                     the examples in vectors/, and what happens when they are changed
//   node verification/check.mjs --state ~/.airlock  your own records
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ZERO = '0'.repeat(64)
const hex = (data, alg = 'sha256') => createHash(alg).update(data).digest('hex')
/** JSON with the keys of every object sorted, and no spaces. */
const canonical = (v) => JSON.stringify(v, (_, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x))
const need = (ok, why) => { if (!ok) throw new Error(why) }
const lines = (text) => text.split('\n').filter(Boolean)
const thumbprint = ({ crv, kty, x, y }) => createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest('base64url')
const ES256 = { dsaEncoding: 'ieee-p1363' }
/** FIPS 204 parameter sets: the start of the public key in DER, and its hash. */
const ML_DSA = { 'ML-DSA-65': ['308207b2300b0609608648016503040312038207a100', 'sha256', 'mldsa65'], 'ML-DSA-87': ['30820a32300b060960864801650304031303820a2100', 'sha384', 'mldsa87'] }

/** The second signature of a seal. Node older than 24 cannot check it, and then this says so. */
function postQuantum(pq, text) {
  const [head, alg, name] = ML_DSA[pq.alg] ?? []
  const der = Buffer.from(String(pq.publicKeySpki), 'base64url')
  need(head && der.toString('hex').startsWith(head) && pq.kid === `${name}:${hex(der, alg)}`, 'the post-quantum key does not match its name')
  let key
  try { key = createPublicKey({ key: der, format: 'der', type: 'spki' }) } catch { return 'not checked: needs Node 24 or later' }
  need(verify(null, Buffer.from(`tarmac.horizon/v1|${hex(`airlock-seal/v1|${text}`, alg)}`), key, Buffer.from(pq.sig, 'base64url')), 'a post-quantum signature is wrong')
  return pq.alg
}

/**
 * The receipts and their seals. Each receipt's hash covers the one before it. Each seal signs the newest hash, a hash of every
 * line, and the seal before it. Its key was made for that one seal, and its private half was never stored.
 */
export function checkLedger({ ledger, seals, keys }) {
  const heads = [ZERO], logs = [ZERO], all = lines(ledger)
  all.forEach((line, i) => {
    const u = JSON.parse(line).unmapped
    need(u.seq === i + 1 && u.prev_hash === heads[i] && u.entry_hash === hex(heads[i] + canonical(u.receipt)), `receipt ${i + 1} breaks the chain`)
    need(!u.context || u.context.receipt_sha256 === hex(canonical(u.receipt)), `receipt ${i + 1} has the details of another one`)
    heads.push(u.entry_hash)
    logs.push(hex(logs[i] + line))
  })
  let last = ZERO, sealed = 0, second = 'none'
  lines(seals).forEach((line, i) => {
    const { sig, ...body } = JSON.parse(line), { pq, ...first } = body, at = `seal ${i + 1}`
    need(body.prev === last && Number.isInteger(body.count) && body.count > sealed, `${at} is out of order`)
    need(heads[body.count] === body.head && logs[body.count] === body.log, `${at} does not match the receipts`)
    need(!('sha384' in body) && pq?.alg !== 'ML-DSA-87' || body.sha384 === hex(all.slice(0, body.count).map((l) => `${l}\n`).join(''), 'sha384'), `${at} does not match the receipts (SHA-384)`)
    const jwk = keys[body.kid]
    need(jwk && thumbprint(jwk) === body.kid, `${at} names a key that is not there`)
    need(verify('sha256', Buffer.from(canonical(body)), { key: createPublicKey({ key: jwk, format: 'jwk' }), ...ES256 }, Buffer.from(sig, 'base64url')), `${at} has a wrong signature`)
    second = pq ? postQuantum(pq, canonical(first)) : 'none'
    sealed = body.count
    last = hex(canonical({ ...body, sig }))
  })
  need(sealed === all.length, `${all.length - sealed} receipts have no seal`)
  return `${all.length} receipts, ${lines(seals).length} seals, second signature: ${second}`
}

/** The record of one commit: an in-toto statement in a DSSE envelope. `commit` is Git's own text of that commit. */
export function checkCommit({ bundle, key, commit }) {
  const { payload, payloadType, signatures } = JSON.parse(bundle).dsseEnvelope
  const body = Buffer.from(payload, 'base64')
  const signed = Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${body.length} `), body])
  need(payloadType === 'application/vnd.in-toto+json' && signatures.some((s) => verify('sha256', signed, key, Buffer.from(s.sig, 'base64'))), 'the signature is wrong')
  const s = JSON.parse(body)
  need(s._type === 'https://in-toto.io/Statement/v1' && s.predicateType === 'https://victorydriveventures.com/airlock/attestation/commit/v1', 'this is another kind of statement')
  const id = createHash('sha1').update(`commit ${Buffer.byteLength(commit)}\0${commit}`).digest('hex')
  need(s.subject.length === 1 && s.subject[0].digest.gitCommit === id, 'the statement is about another commit')
  return `commit ${id.slice(0, 12)}: ${s.predicate.checked} calls checked, ${s.predicate.refused} refused, ${s.predicate.files.map((f) => `${f.path} ${f.coverage}`).join(', ')}`
}

const read = (...p) => readFileSync(join(...p), 'utf8')
const keysIn = (dir) => Object.fromEntries(readdirSync(dir).filter((f) => f.endsWith('.jwk')).map((f) => [f.slice(0, -4), JSON.parse(read(dir, f))]))

/** Changes to good records. `false`: this check must refuse the result. `true`: it cannot see the change, and the README says so. */
function changes(good, attested) {
  const ledger = lines(good.ledger), seals = lines(good.seals), out = (l) => `${l.join('\n')}\n`
  const edit = (list, i, from, to) => { const c = list.with(i, list.at(i).replace(from, to)); need(c.at(i) !== list.at(i), `the example has no ${from}`); return out(c) }
  const L = (more) => () => checkLedger({ ...good, ...more })
  const C = (more) => () => checkCommit({ ...attested, ...more })
  const payload = (from, to) => { const b = JSON.parse(attested.bundle), t = Buffer.from(b.dsseEnvelope.payload, 'base64').toString(); need(t.includes(from), `the example has no ${from}`); b.dsseEnvelope.payload = Buffer.from(t.replace(from, to)).toString('base64'); return JSON.stringify(b) }
  const refused = ledger.findIndex((l) => l.includes('"status":"DENY"'))
  const first = JSON.parse(seals[0])
  const rewrite = () => {
    // Everything again from the start, without the refused call, and with a new key.
    const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' }), jwk = pair.publicKey.export({ format: 'jwk' })
    let head = ZERO, log = ZERO
    const made = ledger.filter((_, i) => i !== refused).map((l, i) => {
      const e = JSON.parse(l), entry = hex(head + canonical(e.unmapped.receipt))
      const line = JSON.stringify({ ...e, unmapped: { ...e.unmapped, seq: i + 1, prev_hash: head, entry_hash: entry } })
      head = entry
      log = hex(log + line)
      return line
    })
    const body = { v: 1, count: made.length, head, log, prev: ZERO, issued_at: first.issued_at, kid: thumbprint(jwk) }
    const sig = sign('sha256', Buffer.from(canonical(body)), { key: pair.privateKey, ...ES256 }).toString('base64url')
    return checkLedger({ ledger: out(made), seals: out([JSON.stringify({ ...body, sig })]), keys: { [body.kid]: jwk } })
  }
  return [
    ['a refused call says it was allowed', false, L({ ledger: edit(ledger, refused, '"allow":false', '"allow":true') })],
    ['a receipt is missing from the middle', false, L({ ledger: out(ledger.toSpliced(refused, 1)) })],
    ['two receipts change places', false, L({ ledger: out([ledger[1], ledger[0], ...ledger.slice(2)]) })],
    ['the time of a receipt, outside its own hash', false, L({ ledger: edit(ledger, 0, /"time":\d/, '"time":9') })],
    ['the newest receipt is missing, its seal is not', false, L({ ledger: out(ledger.slice(0, -1)) })],
    ['the first seal is missing', false, L({ seals: out(seals.slice(1)) })],
    ['the count in a seal', false, L({ seals: edit(seals, -1, `"count":${ledger.length}`, `"count":${ledger.length - 1}`) })],
    ['the date of a seal', false, L({ seals: edit(seals, -1, /"issued_at":"\d/, '"issued_at":"9') })],
    // Before Node 24, AirLock makes no second signature.
    ...(first.pq ? [['the second signature is taken off a seal', false, L({ seals: out(seals.map((s) => { const b = JSON.parse(s); delete b.pq; return JSON.stringify(b) })) })]] : []),
    ['another key takes the place of a seal\'s key', false, L({ keys: { ...good.keys, [first.kid]: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }) } })],
    ['the commit record counts fewer refusals', false, C({ bundle: payload('"refused":1', '"refused":0') })],
    ['the commit record calls a file covered', false, C({ bundle: payload('"coverage":"unknown"', '"coverage":"covered"') })],
    ['the commit record is used for another commit', false, C({ commit: attested.commit.replace('Add', 'Bad') })],
    ['the commit record is checked with another key', false, C({ key: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey })],
    ['CAN\'T SEE: the newest receipts are gone, and their seal too', true, L({ ledger: out(ledger.slice(0, first.count)), seals: out(seals.slice(0, 1)) })],
    ['CAN\'T SEE: everything was written again without the refusal, with a new key', true, rewrite],
  ]
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const at = process.argv.indexOf('--state')
  const here = join(dirname(fileURLToPath(import.meta.url)), 'vectors')
  const state = at > 0 ? process.argv[at + 1] : undefined
  if (process.argv.length > 2 && !state) throw new Error('usage: node verification/check.mjs [--state <folder>]')
  const good = state
    ? { ledger: read(state, 'ledger', 'airlock-ledger.ndjson'), seals: read(state, 'ledger', 'airlock-seals.ndjson'), keys: keysIn(join(state, '.well-known', 'airlock', 'keys')) }
    : { ledger: read(here, 'airlock-ledger.ndjson'), seals: read(here, 'airlock-seals.ndjson'), keys: keysIn(join(here, 'keys')) }
  console.log(`ok       ${checkLedger(good)}`)
  if (!state) {
    const attested = { bundle: read(here, 'commit.sigstore.json'), key: createPublicKey(read(here, 'commit.pub')), commit: read(here, 'commit.txt') }
    console.log(`ok       ${checkCommit(attested)}\n`)
    let wrong = 0
    for (const [what, passes, run] of changes(good, attested)) {
      let said
      try { run(); said = 'accepted' } catch (e) { said = `refused: ${e.message}` }
      const right = (said === 'accepted') === passes
      if (!right) wrong++
      console.log(`${right ? 'ok   ' : 'WRONG'}    ${what}\n           ${said}`)
    }
    console.log(wrong ? `\n${wrong} WRONG` : '\nAll as expected.')
    process.exitCode = wrong ? 1 : 0
  }
}
