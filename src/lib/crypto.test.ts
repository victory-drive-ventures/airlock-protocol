// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  canonicalStringify,
  exportPublicKeyJwk,
  generateSigningKeyPair,
  jwkThumbprint,
  sha256Hex,
  signCanonicalJson,
  tamperLatency,
  verifyCanonicalJson,
} from './crypto'

describe('canonicalStringify', () => {
  it('sorts object keys regardless of input order', () => {
    const a = canonicalStringify({ b: 1, a: 2, c: { z: 1, y: 2 } })
    const b = canonicalStringify({ c: { y: 2, z: 1 }, a: 2, b: 1 })
    expect(a).toBe(b)
    expect(a).toBe('{"a":2,"b":1,"c":{"y":2,"z":1}}')
  })

  it('preserves array order (arrays are not sorted)', () => {
    expect(canonicalStringify({ list: [3, 1, 2] })).toBe('{"list":[3,1,2]}')
  })
})

describe('hex/base64 round trips', () => {
  it('bytesToHex/base64 and back reproduce the original bytes', () => {
    const original = new Uint8Array([0, 1, 2, 254, 255, 16, 127])
    expect(bytesToHex(original)).toBe('000102feff107f')

    const b64 = bytesToBase64(original)
    const roundTripped = base64ToBytes(b64)
    expect(Array.from(roundTripped)).toEqual(Array.from(original))
  })
})

describe('tamperLatency', () => {
  it('bumps the latency_us field by one, leaving the rest untouched', () => {
    const canonical = '{"action":"x","latency_us":42,"status":"ALLOW"}'
    const tampered = tamperLatency(canonical)
    expect(tampered).toBe('{"action":"x","latency_us":43,"status":"ALLOW"}')
    expect(tampered).not.toBe(canonical)
  })
})

describe('ECDSA sign/verify + tamper detection', () => {
  it('a valid signature verifies, and any tamper breaks it', async () => {
    const keyPair = await generateSigningKeyPair()
    const receipt = canonicalStringify({
      action: 'mcp.storage.local_wasm_query',
      latency_us: 25,
      status: 'ALLOW',
    })

    const signature = await signCanonicalJson(keyPair.privateKey, receipt)
    await expect(verifyCanonicalJson(keyPair.publicKey, receipt, signature)).resolves.toBe(true)

    const tampered = tamperLatency(receipt)
    await expect(verifyCanonicalJson(keyPair.publicKey, tampered, signature)).resolves.toBe(false)

    // Reverting the tamper must verify again -- proves verification is
    // genuinely checking the bytes, not just failing unconditionally.
    await expect(verifyCanonicalJson(keyPair.publicKey, receipt, signature)).resolves.toBe(true)
  })

  it('a signature from a different key fails verification', async () => {
    const keyPairA = await generateSigningKeyPair()
    const keyPairB = await generateSigningKeyPair()
    const receipt = canonicalStringify({ a: 1 })

    const signature = await signCanonicalJson(keyPairA.privateKey, receipt)
    await expect(verifyCanonicalJson(keyPairB.publicKey, receipt, signature)).resolves.toBe(false)
  })
})

describe('wire parity with the pre-Tarmac implementation', () => {
  // Fixed vectors computed by the implementation this file used before
  // re-platforming onto @airlock/tarmac. Any drift breaks AIRLOCK-WIRE-v1.
  it('canonical JSON: key order, nesting, undefined members, unicode', () => {
    expect(canonicalStringify({ b: 1, a: undefined, c: [undefined, { z: 'é', Z: 1 }] })).toBe('{"b":1,"c":[null,{"Z":1,"z":"é"}]}')
  })

  it('sha256Hex of the empty string and of a receipt-shaped string', async () => {
    expect(await sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
    expect(await sha256Hex('0'.repeat(64) + '{"a":1}')).toMatch(/^[0-9a-f]{64}$/)
  })

  it('RFC 7638 thumbprint of the RFC 7517 Appendix A.1 EC key', async () => {
    const jwk = { kty: 'EC', crv: 'P-256', x: 'MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4', y: '4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM' }
    expect(await jwkThumbprint(jwk)).toBe('cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s')
  })

  it('keys are generated non-extractable; signatures are standard base64', async () => {
    const pair = await generateSigningKeyPair()
    expect(pair.privateKey.extractable).toBe(false)
    const sig = await signCanonicalJson(pair.privateKey, '{"a":1}')
    expect(sig).toMatch(/^[A-Za-z0-9+/]+={0,2}$/)
    expect(base64ToBytes(sig)).toHaveLength(64) // IEEE P1363 r||s
  })

  it('rejects non-EC JWKs for the wire kid', async () => {
    await expect(jwkThumbprint({ kty: 'RSA', n: 'x', e: 'AQAB' })).rejects.toThrow(/EC public JWKs/)
  })
})

describe('jwkThumbprint', () => {
  it('is deterministic for the same EC public key', async () => {
    const keyPair = await generateSigningKeyPair()
    const jwk = await exportPublicKeyJwk(keyPair.publicKey)

    const thumbprint1 = await jwkThumbprint(jwk)
    const thumbprint2 = await jwkThumbprint(jwk)
    expect(thumbprint1).toBe(thumbprint2)
    // RFC 7638 thumbprints are base64url: no +, /, or = padding.
    expect(thumbprint1).toMatch(/^[A-Za-z0-9_-]+$/)
  })

  it('differs between two distinct keypairs', async () => {
    const keyPairA = await generateSigningKeyPair()
    const keyPairB = await generateSigningKeyPair()
    const thumbprintA = await jwkThumbprint(await exportPublicKeyJwk(keyPairA.publicKey))
    const thumbprintB = await jwkThumbprint(await exportPublicKeyJwk(keyPairB.publicKey))
    expect(thumbprintA).not.toBe(thumbprintB)
  })
})
