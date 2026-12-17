// SPDX-License-Identifier: Apache-2.0
// AIRLOCK-WIRE-v2.6 identity proofing: IdentityProofClaim on principal grants and on the
// 401 / MCP challenge. Provider-neutral: the claim records what a document-verified
// identity proofing provider asserted (NIST SP 800-63 IAL/AAL levels, a salted subject
// hash, a digest of the verified attributes) and the hardware key it is bound to
// (WebAuthn credential with the PRF extension and user verification). The host verifies
// the provider's own signature; this module never calls a provider and never carries
// raw identity attributes. Rego: policies/primitives/identity_proofing.rego.

import { canonicalStringify, sha256Hex } from '@airlock/tarmac'

export const IDENTITY_DECISION_ENTRYPOINT = 'airlock/identity/decision'
export const IDENTITY_SENSITIVE_CLASSES = ['IP', 'FINANCIAL', 'PHI', 'CUI', 'ITAR'] as const
export type IdentitySensitiveClass = (typeof IDENTITY_SENSITIVE_CLASSES)[number]

/** How the principal logged in. Only `document_verified` can satisfy the policy. */
export type IdentityProofMethod = 'document_verified' | 'session' | 'social' | 'email'

export interface IdentityProofClaim {
  method: IdentityProofMethod
  /** Opaque identifier of the proofing provider (the host pins which ones it trusts). */
  provider: string
  ial: 'IAL1' | 'IAL2' | 'IAL3'
  aal: 'AAL1' | 'AAL2' | 'AAL3'
  /** SHA-256 hex of salt + provider subject id; never the subject id itself. */
  subject_hash: string
  /** SHA-256 hex of the canonical verified-attribute set; never the attributes. */
  verified_attributes_digest: string
  /** Epoch seconds. */
  expires_at: number
  key_binding: { prf: boolean; credential_id: string; user_verified: boolean }
}

export type IdentityReason =
  | 'idp_not_required'
  | 'idp_missing'
  | 'idp_login_method_rejected'
  | 'idp_ial_insufficient'
  | 'idp_aal_insufficient'
  | 'idp_subject_unbound'
  | 'idp_attributes_unbound'
  | 'idp_expired'
  | 'idp_no_hardware_prf'
  | 'idp_user_not_verified'
  | 'idp_key_mismatch'
  | 'idp_verified'

export interface IdentityDecision {
  allow: boolean
  status: 'ALLOW' | 'CHALLENGE_REQUIRED'
  reason_code: IdentityReason
}

export interface IdentityProofInput {
  data_classes: string[]
  identity_proof: IdentityProofClaim | null
  counter_signature_credential_id: string | null
  now: number
}

export function identityProofInput(dataClasses: readonly string[], claim: IdentityProofClaim | null, counterSignatureCredentialId: string | null, nowSec: number): IdentityProofInput {
  return { data_classes: [...dataClasses], identity_proof: claim, counter_signature_credential_id: counterSignatureCredentialId, now: nowSec }
}

/** Salted subject hash: the only form a subject identifier takes on the wire. */
export async function identitySubjectHash(salt: string, providerSubjectId: string): Promise<string> {
  if (salt.length < 16) throw new Error('identity: salt must be at least 16 characters')
  return sha256Hex(`${salt}\u0000${providerSubjectId}`)
}

/** Digest of the verified attribute set (names and values), canonical JSON. */
export function verifiedAttributesDigest(attributes: Record<string, string | boolean>): Promise<string> {
  return sha256Hex(canonicalStringify(attributes))
}

const RANK: Record<string, number> = { IAL1: 1, IAL2: 2, IAL3: 3, AAL1: 1, AAL2: 2, AAL3: 3 }
const HEX64 = /^[0-9a-f]{64}$/
const obj = (v: unknown): Record<string, unknown> => (v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {})
const rank = (v: unknown, prefix: string) => (typeof v === 'string' && v.startsWith(prefix) ? (RANK[v] ?? 0) : 0)

/** TS mirror of identity_proofing.rego (same order, same codes). */
export function decideIdentityProof(input: unknown): IdentityDecision {
  const i = obj(input)
  const out = (reason_code: IdentityReason, allow: boolean): IdentityDecision => ({ allow, status: allow ? 'ALLOW' : 'CHALLENGE_REQUIRED', reason_code })
  const classes = i.data_classes
  const needs = !Array.isArray(classes) || classes.some((c) => (IDENTITY_SENSITIVE_CLASSES as readonly unknown[]).includes(c))
  if (!needs) return out('idp_not_required', true)
  const p = obj(i.identity_proof)
  if (Object.keys(p).length === 0) return out('idp_missing', false)
  if (p.method !== 'document_verified') return out('idp_login_method_rejected', false)
  if (rank(p.ial, 'IAL') < 2) return out('idp_ial_insufficient', false)
  if (rank(p.aal, 'AAL') < 2) return out('idp_aal_insufficient', false)
  if (typeof p.subject_hash !== 'string' || !HEX64.test(p.subject_hash)) return out('idp_subject_unbound', false)
  if (typeof p.verified_attributes_digest !== 'string' || !HEX64.test(p.verified_attributes_digest)) return out('idp_attributes_unbound', false)
  const now = typeof i.now === 'number' ? i.now : null
  if (typeof p.expires_at !== 'number' || now === null || now >= p.expires_at) return out('idp_expired', false)
  const b = obj(p.key_binding)
  if (b.prf !== true || typeof b.credential_id !== 'string' || b.credential_id === '') return out('idp_no_hardware_prf', false)
  if (b.user_verified !== true) return out('idp_user_not_verified', false)
  if (b.credential_id !== i.counter_signature_credential_id) return out('idp_key_mismatch', false)
  return out('idp_verified', true)
}

/** The 401/MCP challenge body when identity proofing is required (JSON-RPC -32001). */
export function identityChallenge(nonce: string, decision: IdentityDecision): {
  code: -32001
  message: string
  data: { airlock: { status: 'CHALLENGE_REQUIRED'; nonce: string; reason_code: IdentityReason; required_identity: { method: 'document_verified'; ial: 'IAL2'; aal: 'AAL2'; key_binding: 'webauthn-prf+uv' } } }
} {
  return {
    code: -32001,
    message: 'Airlock: identity proofing required',
    data: { airlock: { status: 'CHALLENGE_REQUIRED', nonce, reason_code: decision.reason_code, required_identity: { method: 'document_verified', ial: 'IAL2', aal: 'AAL2', key_binding: 'webauthn-prf+uv' } } },
  }
}
