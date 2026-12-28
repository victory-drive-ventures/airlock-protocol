// SPDX-License-Identifier: Apache-2.0
// What `airlock trust site` leaves behind when a person confirms it, made with a passkey that exists only in this program.
// It is only for a throwaway state folder: it writes its own list of passkeys there.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { mkdirSync, realpathSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const sha = (v) => createHash('sha256').update(v).digest()
const canonical = (o) => JSON.stringify(Object.fromEntries(Object.entries(o).sort(([a], [b]) => (a < b ? -1 : 1))))

export function trustSite(state, project, site, port = 47615) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const { x, y } = publicKey.export({ format: 'jwk' })
  const credentialId = randomBytes(16).toString('base64url')
  const git = realpathSync.native(join(project, '.git'))
  const entry = { id: randomBytes(4).toString('hex'), origin: site, project: process.platform === 'win32' ? git.toLowerCase() : git, until: Date.now() + 86_400_000 }
  const [actionDigest, nonce, exp, origin] = [sha(canonical({ v: 1, kind: 'site.trust', ...entry })).toString('hex'), randomBytes(16).toString('base64url'), Math.floor(Date.now() / 1000) + 300, `http://localhost:${port}`]
  const client = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: sha(canonical({ actionDigest, nonce, exp })).toString('base64url'), origin }))
  const auth = Buffer.concat([sha('localhost'), Buffer.from([5, 0, 0, 0, 0])])
  const assertion = { credentialId, clientDataJSON: client.toString('base64url'), authenticatorData: auth.toString('base64url'), signature: sign('sha256', Buffer.concat([auth, sha(client)]), privateKey).toString('base64url') }
  const kid = sha(JSON.stringify({ crv: 'P-256', kty: 'EC', x, y })).toString('base64url')
  mkdirSync(state, { recursive: true })
  writeFileSync(join(state, 'passkeys.json'), JSON.stringify([{ id: credentialId, name: 'person', publicKeyJwk: { kty: 'EC', crv: 'P-256', x, y }, signCount: 0, synced: false, added: '2026-12-27T00:00:00.000Z' }]))
  writeFileSync(join(state, 'trusted-sites.json'), JSON.stringify([{ ...entry, proof: { v: 1, actionDigest, nonce, exp, rpId: 'localhost', origin, credentialId, kid, assertion, signCount: 0, userVerified: true } }]))
}
