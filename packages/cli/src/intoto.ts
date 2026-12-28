// SPDX-License-Identifier: Apache-2.0
// The commit summary as an in-toto Statement v1 in a DSSE envelope, inside a Sigstore bundle. Verifiers that other people wrote, such
// as cosign, can check it with the signer's public key. Tarmac's own envelopes sign in another encoding (P1363), which they refuse.
import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { canonicalStringify } from '@airlock/tarmac'
import { oneLine } from './io'

const BUNDLE = 'application/vnd.dev.sigstore.bundle.v0.3+json'
const PAYLOAD = 'application/vnd.in-toto+json'
const STATEMENT = 'https://in-toto.io/Statement/v1'
/** Changes with every change that an older reader would misread, and only then. */
export const COMMIT_PREDICATE = 'https://victorydriveventures.com/airlock/attestation/commit/v1'

const pae = (body: Buffer): Buffer => Buffer.concat([Buffer.from(`DSSEv1 ${PAYLOAD.length} ${PAYLOAD} ${body.length} `), body])
const fingerprint = (key: KeyObject): string => createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex')
/** Ed25519 signs the bytes themselves; P-256 signs their SHA-256, in the encoding that OpenSSL and Go expect. */
const hashFor = (key: KeyObject): string | null => {
  if (key.asymmetricKeyType === 'ed25519') return null
  if (key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1') return 'sha256'
  throw new Error('the key has to be ECDSA P-256 or Ed25519')
}
const HOW = 'It has to be a PEM file without a passphrase. To make one: ssh-keygen -t ecdsa -b 256 -m PKCS8 -N "" -f <file>'

export function signStatement(commit: string, predicate: object, file: string): { text: string; keyid: string } {
  if (!existsSync(file)) throw new Error(`there is no key file ${oneLine(file)}`)
  let key: KeyObject
  try {
    key = createPrivateKey(readFileSync(file))
  } catch {
    throw new Error(`the key ${oneLine(file)} cannot be read. ${HOW}`)
  }
  const body = Buffer.from(canonicalStringify({ _type: STATEMENT, subject: [{ name: 'commit', digest: { gitCommit: commit } }], predicateType: COMMIT_PREDICATE, predicate }))
  const keyid = fingerprint(createPublicKey(key))
  const signature = sign(hashFor(key), pae(body), key).toString('base64')
  // No key id beside the signature: tools name keys in their own ways, and cosign passes over a signature with another name than its own.
  return {
    keyid,
    text: JSON.stringify({ mediaType: BUNDLE, verificationMaterial: { publicKey: { hint: keyid } }, dsseEnvelope: { payload: body.toString('base64'), payloadType: PAYLOAD, signatures: [{ sig: signature }] } }),
  }
}

/** Every public key in a PEM file. */
function publicKeys(file: string): KeyObject[] {
  const blocks = existsSync(file) ? (readFileSync(file, 'utf8').match(/-----BEGIN PUBLIC KEY-----[^-]+-----END PUBLIC KEY-----/g) ?? []) : []
  if (!blocks.length) throw new Error('the public key file is missing, or has no PEM public key. To make one from an SSH key: ssh-keygen -e -m PKCS8 -f <file>.pub')
  return blocks.map((b) => createPublicKey(b))
}

export const isBundle = (note: unknown): boolean => (note as { mediaType?: unknown } | null)?.mediaType === BUNDLE

/** What the statement says about which commit. Throws unless one of the keys signed exactly these bytes. */
export function readStatement(note: unknown, file: string): { commit: string; predicate: unknown; keyid: string } {
  const e = (note as { dsseEnvelope?: { payload?: unknown; payloadType?: unknown; signatures?: unknown } }).dsseEnvelope
  if (typeof e?.payload !== 'string' || e.payloadType !== PAYLOAD || !Array.isArray(e.signatures)) throw new Error('the note is not an in-toto statement')
  const body = Buffer.from(e.payload, 'base64')
  const signatures = (e.signatures as ({ sig?: unknown } | null)[]).slice(0, 8).flatMap((s) => (typeof s?.sig === 'string' ? [Buffer.from(s.sig, 'base64')] : []))
  // Every listed key is tried, and the name printed is worked out from the key, not from what the note says.
  const key = publicKeys(file).find((k) => signatures.some((s) => verify(hashFor(k), pae(body), k, s)))
  if (!key) throw new Error('it was not signed with a key from the public key file, or it was changed')
  const s = JSON.parse(body.toString('utf8')) as { _type?: unknown; subject?: { digest?: { gitCommit?: unknown } }[]; predicateType?: unknown; predicate?: unknown } | null
  const commit = s?.subject?.[0]?.digest?.gitCommit
  if (s?._type !== STATEMENT || s.predicateType !== COMMIT_PREDICATE || s.subject?.length !== 1 || typeof commit !== 'string') throw new Error('the statement is not about a commit that AirLock recorded')
  return { commit, predicate: s.predicate, keyid: fingerprint(key) }
}
