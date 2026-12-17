// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { createSigningIdentity, type StepUpCounterSignature, type StepUpResult } from '@airlock/tarmac'
import { buildCrlLite, signCrlLite, verifyCrlLite } from '@airlock/tarmac/internal/beacon'
import { readStepUpHeader, revocationWireInput, STEP_UP_HEADER, stepUpHeaders, stepUpWireInput } from './index'

const cs: StepUpCounterSignature = {
  v: 1,
  actionDigest: 'a'.repeat(64),
  nonce: 'n',
  exp: 100,
  rpId: 'pep.example',
  origin: 'https://pep.example',
  credentialId: 'c',
  kid: 'k',
  assertion: { credentialId: 'c', clientDataJSON: 'e30', authenticatorData: 'AA', signature: 'MAA' },
  signCount: 1,
  userVerified: true,
}

describe('WIRE-v2.1 §7.1 step-up header', () => {
  it('round-trips and rejects malformed values', () => {
    const h = stepUpHeaders(cs)
    expect(Object.keys(h)).toEqual([STEP_UP_HEADER])
    expect(readStepUpHeader({ 'airlock-step-up': h[STEP_UP_HEADER] })).toEqual(cs)
    expect(readStepUpHeader({})).toBeNull()
    expect(readStepUpHeader({ [STEP_UP_HEADER]: 'not base64 !' })).toBeNull()
    expect(readStepUpHeader(stepUpHeaders({ ...cs, actionDigest: 'x' }))).toBeNull()
  })

  it('builds Rego input that is bound only to the matching digest', () => {
    const ok: StepUpResult = { ok: true, code: 'step_up_ok', counterSignature: cs, signCount: 1 }
    expect(stepUpWireInput('mcp:egress', true, ok, cs.actionDigest)).toEqual({
      action: 'mcp:egress',
      high_risk: true,
      step_up: { present: true, verified: true, action_bound: true, user_verified: true },
    })
    expect(stepUpWireInput('mcp:egress', true, ok, 'b'.repeat(64)).step_up.action_bound).toBe(false)
    expect(stepUpWireInput('mcp:read', false, null, null).high_risk).toBe(false)
  })
})

describe('WIRE-v2.1 §7.2 CRL-Lite revocation input', () => {
  it('flags exactly the revoked ids and reports an unverified list', async () => {
    const reg = await createSigningIdentity()
    const signed = await signCrlLite(await buildCrlLite({ revoked: ['jti-bad'], seq: 9, issuedAt: 0, nextUpdate: 10 }), reg)
    const v = await verifyCrlLite(signed, { trustedKids: new Set([reg.kid]), now: 1 })
    if (!v.ok) throw new Error(v.code)
    expect(await revocationWireInput(v.check, { visaJti: 'jti-bad', issuerKid: 'iss', holderJkt: 'jkt' })).toEqual({
      crl: { verified: true, seq: 9 },
      revoked: { visa_jti: true, issuer_kid: false, holder_jkt: false },
    })
    expect((await revocationWireInput(null, { visaJti: 'a', issuerKid: 'b', holderJkt: 'c' })).crl.verified).toBe(false)
  })
})
