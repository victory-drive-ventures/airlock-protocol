// SPDX-License-Identifier: Apache-2.0
import { bytesToBase64, concatBytes } from './crypto'

/** Only ES256 (ECDSA P-256) is verified -- matches the page's own signing curve. */
const ES256_ALG = -7
/** Offered alongside ES256 only to satisfy Chromium's broad-compatibility advisory; never accepted below. */
const RS256_ALG = -257

export function isWebAuthnSupported(): boolean {
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined'
}

export interface PasskeyRegistration {
  credentialId: ArrayBuffer
  publicKeySpki: ArrayBuffer
}

export interface PasskeyAssertion {
  credentialIdB64: string
  authenticatorData: ArrayBuffer
  clientDataJSON: ArrayBuffer
  signatureRaw: ArrayBuffer
  authenticatorDataB64: string
  clientDataJSONB64: string
  signatureRawB64: string
}

/** Converts a WebAuthn/ASN.1 DER ECDSA signature (SEQUENCE of two INTEGERs) to raw r||s, as crypto.subtle.verify expects. */
function derToRawEcdsaSignature(der: ArrayBuffer, fieldSize = 32): ArrayBuffer {
  const bytes = new Uint8Array(der)
  if (bytes[0] !== 0x30) throw new Error('Not a DER SEQUENCE')

  let offset = 2
  if (bytes[1] & 0x80) offset += bytes[1] & 0x7f // long-form length

  function readInteger(): Uint8Array {
    if (bytes[offset] !== 0x02) throw new Error('Expected DER INTEGER')
    offset += 1
    let len = bytes[offset]
    offset += 1
    if (len & 0x80) {
      const n = len & 0x7f
      len = 0
      for (let i = 0; i < n; i++) len = (len << 8) | bytes[offset + i]
      offset += n
    }
    const value = bytes.slice(offset, offset + len)
    offset += len
    return value
  }

  function toFixedLength(value: Uint8Array): Uint8Array {
    const trimmed = value[0] === 0x00 ? value.slice(1) : value
    if (trimmed.length > fieldSize) throw new Error('Integer too large for field size')
    const out = new Uint8Array(fieldSize)
    out.set(trimmed, fieldSize - trimmed.length)
    return out
  }

  const r = toFixedLength(readInteger())
  const s = toFixedLength(readInteger())
  return concatBytes(r, s).buffer as ArrayBuffer
}

/**
 * Registers a fresh platform/cross-platform passkey bound to this origin.
 * No backend: the challenge and user handle are locally generated and never
 * leave the browser -- this authenticates "a passkey this browser produced
 * just now", the same self-attestation posture as the page's ECDSA key.
 */
export async function registerPasskey(): Promise<PasskeyRegistration> {
  const challenge: Uint8Array<ArrayBuffer> = crypto.getRandomValues(new Uint8Array(32))
  const userId: Uint8Array<ArrayBuffer> = crypto.getRandomValues(new Uint8Array(16))

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'Airlock Protocol', id: window.location.hostname },
      user: { id: userId, name: 'airlock-reviewer', displayName: 'Airlock Reviewer' },
      pubKeyCredParams: [
        { type: 'public-key', alg: ES256_ALG },
        { type: 'public-key', alg: RS256_ALG },
      ],
      authenticatorSelection: { userVerification: 'preferred' },
      timeout: 60_000,
      attestation: 'none',
    },
  })) as PublicKeyCredential | null

  if (!credential) throw new Error('Passkey registration returned no credential.')

  const response = credential.response as AuthenticatorAttestationResponse
  if (!response.getPublicKey) {
    throw new Error('This authenticator did not return an extractable public key (getPublicKey unsupported).')
  }
  const publicKeySpki = response.getPublicKey()
  if (!publicKeySpki) throw new Error('No public key returned by the authenticator.')
  if (response.getPublicKeyAlgorithm() !== ES256_ALG) {
    throw new Error('Authenticator used an unsupported algorithm (only ES256/P-256 is handled here).')
  }

  return { credentialId: credential.rawId, publicKeySpki }
}

/**
 * Produces a WebAuthn assertion over `challenge` -- pass the receipt's own
 * SHA-256 hash bytes to cryptographically bind this step-up to that exact
 * decision, not just a generic "user is present" check.
 */
export async function signWithPasskey(
  credentialId: ArrayBuffer,
  challenge: Uint8Array<ArrayBuffer>,
): Promise<PasskeyAssertion> {
  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge,
      allowCredentials: [{ id: credentialId, type: 'public-key' }],
      userVerification: 'preferred',
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null

  if (!credential) throw new Error('Passkey assertion returned no credential.')

  const response = credential.response as AuthenticatorAssertionResponse
  const signatureRaw = derToRawEcdsaSignature(response.signature)

  return {
    credentialIdB64: bytesToBase64(new Uint8Array(credential.rawId)),
    authenticatorData: response.authenticatorData,
    clientDataJSON: response.clientDataJSON,
    signatureRaw,
    authenticatorDataB64: bytesToBase64(new Uint8Array(response.authenticatorData)),
    clientDataJSONB64: bytesToBase64(new Uint8Array(response.clientDataJSON)),
    signatureRawB64: bytesToBase64(new Uint8Array(signatureRaw)),
  }
}

/** Independently verifies a passkey assertion against the registered public key, same recipe the browser's own authenticator used to produce it. */
export async function verifyPasskeyAssertion(
  publicKeySpki: ArrayBuffer,
  assertion: Pick<PasskeyAssertion, 'authenticatorData' | 'clientDataJSON' | 'signatureRaw'>,
): Promise<boolean> {
  const key = await crypto.subtle.importKey(
    'spki',
    publicKeySpki,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  )
  const clientDataHash = await crypto.subtle.digest('SHA-256', assertion.clientDataJSON)
  const verificationData = concatBytes(
    new Uint8Array(assertion.authenticatorData),
    new Uint8Array(clientDataHash),
  )
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    assertion.signatureRaw,
    verificationData,
  )
}
