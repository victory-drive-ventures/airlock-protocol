// SPDX-License-Identifier: Apache-2.0
// airlock-protocol/wire -- AIRLOCK-WIRE-v2.1 hardening contracts (Apache-2.0).
//
// Two additions to v2 (see ../../AIRLOCK-WIRE-v2.md §7):
//
//   §7.1 Step-up   a WebAuthn passkey counter-signature for a high-risk call
//                  travels in the `Airlock-Step-Up` header (or MCP
//                  `_meta.airlock.step_up`) as base64url canonical JSON.
//   §7.2 CRL-Lite  the PEP checks the Visa jti and issuer kid against a
//                  verified CRL-Lite revocation list and hands Rego booleans.
//
// Mechanisms (WebAuthn verification, Bloom filters) come from
// @airlock/tarmac; this module fixes how they travel. No I/O.

import {
  base64UrlDecode,
  base64UrlEncode,
  canonicalStringify,
  requiresStepUp,
  type StepUpCounterSignature,
  type StepUpResult,
} from '@airlock/tarmac'
import type { CrlLiteCheck } from '@airlock/tarmac/internal/beacon'

export const WIRE_V2_1 = 'AIRLOCK-WIRE-v2.1'
export const STEP_UP_HEADER = 'Airlock-Step-Up'

const enc = new TextEncoder()
const dec = new TextDecoder()

/** §7.1: the counter-signature as one header value. */
export function stepUpHeaders(cs: StepUpCounterSignature): Record<string, string> {
  return { [STEP_UP_HEADER]: base64UrlEncode(enc.encode(canonicalStringify(cs))) }
}

/** Reads the header back as a structurally sound counter-signature; verification is still the PEP's job. */
export function readStepUpHeader(headers: Record<string, string | undefined>): StepUpCounterSignature | null {
  const raw = Object.entries(headers).find(([k]) => k.toLowerCase() === STEP_UP_HEADER.toLowerCase())?.[1]
  if (!raw || !/^[A-Za-z0-9_-]+$/.test(raw) || raw.length > 16_384) return null
  try {
    const cs = JSON.parse(dec.decode(base64UrlDecode(raw))) as StepUpCounterSignature
    const a = cs?.assertion
    const ok =
      cs?.v === 1 &&
      typeof cs.actionDigest === 'string' &&
      /^[0-9a-f]{64}$/.test(cs.actionDigest) &&
      typeof cs.kid === 'string' &&
      typeof cs.rpId === 'string' &&
      typeof cs.origin === 'string' &&
      !!a &&
      ['credentialId', 'clientDataJSON', 'authenticatorData', 'signature'].every((k) => typeof (a as unknown as Record<string, unknown>)[k] === 'string')
    return ok ? cs : null
  } catch {
    return null
  }
}

/** Rego input for `data.airlock.primitives.step_up_decision`. */
export interface StepUpWireInput {
  action: string
  high_risk: boolean
  step_up: { present: boolean; verified: boolean; action_bound: boolean; user_verified: boolean }
}

export function stepUpWireInput(action: string, present: boolean, result: StepUpResult | null, actionDigest: string | null): StepUpWireInput {
  const ok = result?.ok === true
  return {
    action,
    high_risk: requiresStepUp(action),
    step_up: {
      present,
      verified: ok,
      action_bound: ok && actionDigest !== null && result.counterSignature.actionDigest === actionDigest,
      user_verified: ok && result.counterSignature.userVerified,
    },
  }
}

/** Rego input for `data.airlock.primitives.revocation_decision`. */
export interface RevocationWireInput {
  crl: { verified: boolean; seq: number }
  revoked: { visa_jti: boolean; issuer_kid: boolean; holder_jkt: boolean }
}

/**
 * §7.2: checks the three ids a Visa presentation rests on. `check` must
 * come from verifyCrlLite / pollCrlLite (null when no list verified, which
 * the policy treats as a denial for privileged calls).
 */
export async function revocationWireInput(
  check: CrlLiteCheck | null,
  ids: { visaJti: string; issuerKid: string; holderJkt: string },
): Promise<RevocationWireInput> {
  if (!check) return { crl: { verified: false, seq: -1 }, revoked: { visa_jti: false, issuer_kid: false, holder_jkt: false } }
  const [visa_jti, issuer_kid, holder_jkt] = await Promise.all([check.isRevoked(ids.visaJti), check.isRevoked(ids.issuerKid), check.isRevoked(ids.holderJkt)])
  return { crl: { verified: true, seq: check.seq }, revoked: { visa_jti, issuer_kid, holder_jkt } }
}
