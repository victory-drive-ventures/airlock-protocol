// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { createWasmPolicy, type PolicyProvider } from '@airlock/tarmac'
import { compileRegoToWasm } from '@airlock/tarmac/build'
import {
  IDENTITY_DECISION_ENTRYPOINT,
  decideIdentityProof,
  identityChallenge,
  identityProofInput,
  identitySubjectHash,
  verifiedAttributesDigest,
  type IdentityProofClaim,
} from './identity'
import { CapabilityLeaseManager, LEASE_DECISION_ENTRYPOINT, LeaseError, decideLease } from './leases'

const ab = (b: Uint8Array) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer
const cache = new Map<string, Promise<PolicyProvider<unknown>>>()
async function wasm(entrypoint: string, input: unknown): Promise<unknown> {
  let p = cache.get(entrypoint)
  if (!p) {
    p = compileRegoToWasm({ name: entrypoint.replace(/\//g, '-'), entrypoint, roots: ['policies/primitives'] }).then((b) => createWasmPolicy<unknown>(ab(b.wasm), entrypoint))
    cache.set(entrypoint, p)
  }
  const v = (await p).evaluate(input) as unknown
  return Array.isArray(v) ? (v[0] as { result: unknown }).result : v
}

// Deterministic PRNG so failures reproduce.
function rng(seed: number) {
  return () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff)
}
const pick = <T,>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!

describe('identity proofing (IdentityProofClaim)', async () => {
  const subject = await identitySubjectHash('pepper-0123456789abcdef', 'provider-subject-1')
  const attrs = await verifiedAttributesDigest({ name_verified: true, document_class: 'government_id' })
  const claim: IdentityProofClaim = {
    method: 'document_verified',
    provider: 'proofing-provider-demo',
    ial: 'IAL2',
    aal: 'AAL2',
    subject_hash: subject,
    verified_attributes_digest: attrs,
    expires_at: 2000,
    key_binding: { prf: true, credential_id: 'cred-1', user_verified: true },
  }

  it('dual attestation: proofed identity and the same PRF hardware key that counter-signed', async () => {
    const ok = identityProofInput(['CUI'], claim, 'cred-1', 1000)
    expect(decideIdentityProof(ok)).toEqual({ allow: true, status: 'ALLOW', reason_code: 'idp_verified' })
    expect(await wasm(IDENTITY_DECISION_ENTRYPOINT, ok)).toEqual(decideIdentityProof(ok))
    for (const method of ['session', 'social', 'email'] as const) {
      expect(decideIdentityProof(identityProofInput(['ITAR'], { ...claim, method }, 'cred-1', 1000)).reason_code).toBe('idp_login_method_rejected')
    }
    expect(decideIdentityProof(identityProofInput(['PHI'], claim, 'other-key', 1000)).reason_code).toBe('idp_key_mismatch')
    const challenge = identityChallenge('n1', decideIdentityProof(identityProofInput(['FINANCIAL'], null, null, 1000)))
    expect(challenge.data.airlock).toMatchObject({ status: 'CHALLENGE_REQUIRED', reason_code: 'idp_missing', required_identity: { ial: 'IAL2', aal: 'AAL2', key_binding: 'webauthn-prf+uv' } })
    await expect(identitySubjectHash('short', 'x')).rejects.toThrow(/salt/)
  })

  it('TS mirror matches the compiled Rego under fuzzed and hostile input, reaching every code', async () => {
    const r = rng(7)
    const seen = new Set<string>()
    for (let n = 0; n < 400; n++) {
      const kb = pick(r, [claim.key_binding, { prf: false, credential_id: 'cred-1', user_verified: true }, { prf: true, credential_id: '', user_verified: true }, { prf: true, credential_id: 'cred-1', user_verified: false }, { prf: true, credential_id: 5, user_verified: true }, 'hw', null])
      const proof = pick(r, [
        null,
        'yes',
        { ...claim, key_binding: kb },
        { ...claim, method: pick(r, ['session', 'social', 'email', 'document_verified', 3]), key_binding: kb },
        { ...claim, ial: pick(r, ['IAL1', 'IAL2', 'IAL3', 2, null]) },
        { ...claim, aal: pick(r, ['AAL1', 'AAL3', 'IAL2', null]) },
        { ...claim, subject_hash: pick(r, [subject, 'jdoe', null]) },
        { ...claim, verified_attributes_digest: pick(r, [attrs, subject.toUpperCase(), 1]) },
        { ...claim, expires_at: pick(r, [2000, 999, '2000', null]) },
      ])
      const input = {
        data_classes: pick(r, [['PHI'], ['IP', 'PUBLIC'], ['PUBLIC'], [], 'PHI', null, ['ITAR']]),
        identity_proof: proof,
        counter_signature_credential_id: pick(r, ['cred-1', 'cred-2', null]),
        now: pick(r, [1000, 2000, '1000', null]),
      }
      const ts = decideIdentityProof(input)
      expect(await wasm(IDENTITY_DECISION_ENTRYPOINT, input), JSON.stringify(input)).toEqual(ts)
      seen.add(ts.reason_code)
    }
    expect([...seen].sort()).toEqual(
      ['idp_aal_insufficient', 'idp_attributes_unbound', 'idp_expired', 'idp_ial_insufficient', 'idp_key_mismatch', 'idp_login_method_rejected', 'idp_missing', 'idp_no_hardware_prf', 'idp_not_required', 'idp_subject_unbound', 'idp_user_not_verified', 'idp_verified'].sort(),
    )
  })
})

describe('non-escalating capability leases', () => {
  it('delegation narrows only; escalation, depth and expiry are refused; revocation cascades', async () => {
    let now = 1000
    const m = new CapabilityLeaseManager({ maxDepth: 2, nowSec: () => now })
    const root = await m.issue({ lease_id: 'L0', holder: 'team:ops', actions: ['read', 'write'], resources: ['repo:a', 'repo:b'], expires_at: 5000, max_uses: 3 })
    const child = await m.delegate(root.hash, { lease_id: 'L1', holder: 'agent:1', actions: ['read'], resources: ['repo:a'], expires_at: 4000, max_uses: 2 })
    expect(child.lease.delegation_depth).toBe(1)
    const refused = async (p: Promise<unknown>) => ((await p.then(() => null, (e: LeaseError) => e)) as LeaseError | null)?.code
    expect(await refused(m.delegate(root.hash, { lease_id: 'x', holder: 'a', actions: ['read', 'delete'], resources: ['repo:a'], expires_at: 4000, max_uses: 1 }))).toBe('lease_action_escalation')
    expect(await refused(m.delegate(root.hash, { lease_id: 'x', holder: 'a', actions: ['read'], resources: ['repo:c'], expires_at: 4000, max_uses: 1 }))).toBe('lease_resource_escalation')
    expect(await refused(m.delegate(root.hash, { lease_id: 'x', holder: 'a', actions: ['read'], resources: ['repo:a'], expires_at: 6000, max_uses: 1 }))).toBe('lease_expiry_escalation')
    expect(await refused(m.delegate(root.hash, { lease_id: 'x', holder: 'a', actions: ['read'], resources: ['repo:a'], expires_at: 4000, max_uses: 9 }))).toBe('lease_uses_escalation')
    const grand = await m.delegate(child.hash, { lease_id: 'L2', holder: 'agent:2', actions: ['read'], resources: ['repo:a'], expires_at: 3000, max_uses: 1 })
    expect(await refused(m.delegate(grand.hash, { lease_id: 'L3', holder: 'agent:3', actions: ['read'], resources: ['repo:a'], expires_at: 3000, max_uses: 1 }))).toBe('lease_depth_exceeded')

    const req = { action: 'read', resource: 'repo:a' }
    expect(m.use(grand.hash, req).reason_code).toBe('lease_ok')
    expect(m.use(grand.hash, req).reason_code).toBe('lease_exhausted')
    expect(m.use(child.hash, { action: 'write', resource: 'repo:a' }).reason_code).toBe('lease_action_not_granted')
    expect(m.use('unknown', req).reason_code).toBe('lease_malformed')
    // Revoking the root revokes the whole subtree.
    expect(m.revoke(root.hash).sort()).toEqual([root.hash, child.hash, grand.hash].sort())
    expect(m.use(child.hash, req).reason_code).toBe('lease_revoked')
    expect(await refused(m.delegate(child.hash, { lease_id: 'L9', holder: 'a', actions: ['read'], resources: ['repo:a'], expires_at: 3000, max_uses: 1 }))).toBe('lease_revoked')
    now = 5000
    const fresh = new CapabilityLeaseManager({ maxDepth: 1, nowSec: () => 1000 })
    const r2 = await fresh.issue({ lease_id: 'R', holder: 'h', actions: ['read'], resources: ['repo:a'], expires_at: 1500, max_uses: 1 })
    expect(fresh.use(r2.hash, req).allow).toBe(true)
  })

  it('TS mirror matches the compiled Rego under fuzzed and hostile input, reaching every code', async () => {
    const r = rng(11)
    const root = { v: 1, lease_id: 'L0', holder: 'h', actions: ['read', 'write'], resources: ['repo:a', 'repo:b'], expires_at: 5000, max_uses: 10, uses: 0, reserved: 0, delegation_depth: 0, parent_lease_hash: null }
    const child = { ...root, lease_id: 'L1', actions: ['read'], resources: ['repo:a'], expires_at: 4000, max_uses: 5, delegation_depth: 1, parent_lease_hash: 'ph' }
    const valid = (c: boolean) => ({ lease: c ? child : root, parent: c ? root : null, parent_hash: c ? 'ph' : null, admission: r() < 0.5, revoked_chain: false, max_depth: 2, now: 1000, request: { action: 'read', resource: 'repo:a' } })
    const leaseMutations: Record<string, unknown[]> = {
      actions: [['read', 'delete'], [], ['*'], 'read', ['write']],
      resources: [['repo:c'], [''], null, ['repo:a', 'repo:b']],
      expires_at: [6000, 1000, '4000', 4500],
      max_uses: [11, 0, 1],
      uses: [1, 5, 10, -1, '0'],
      reserved: [1, 4, 6, 10, -1, '0', undefined],
      delegation_depth: [0, 2, 3, -1],
      parent_lease_hash: ['other', null],
    }
    const inputMutations: Record<string, unknown[]> = {
      lease: [null, 'x'],
      parent: [null, { ...root, actions: [] }, 'p', { ...root, uses: 6 }, { ...root, reserved: 6 }, { ...root, uses: 3, reserved: 2 }, { ...root, reserved: undefined }],
      admission: [true, false, 'yes', undefined],
      parent_hash: ['other', null],
      revoked_chain: [true, 'no', undefined],
      max_depth: [0, 1, '2', undefined],
      now: [4000, 5000, null, '1'],
      request: [{ action: 'write', resource: 'repo:a' }, { action: 'read', resource: 'repo:b' }, null, 'read'],
    }
    const seen = new Set<string>()
    for (let n = 0; n < 1500; n++) {
      const input: Record<string, unknown> = valid(r() < 0.6)
      for (let k = 0, muts = 1 + Math.floor(r() * 2); k < muts; k++) {
        if (r() < 0.5) {
          const f = pick(r, Object.keys(leaseMutations))
          input.lease = { ...(input.lease as object), [f]: pick(r, leaseMutations[f]!) }
        } else {
          const f = pick(r, Object.keys(inputMutations))
          input[f] = pick(r, inputMutations[f]!)
        }
      }
      const ts = decideLease(input)
      expect(await wasm(LEASE_DECISION_ENTRYPOINT, input), JSON.stringify(input)).toEqual(ts)
      seen.add(ts.reason_code)
    }
    expect(seen.size).toBe(15)
  })

  it('budgets are shared down the tree: a subtree never uses more than its root (WIRE v2.7)', async () => {
    const m = new CapabilityLeaseManager({ maxDepth: 2, nowSec: () => 1000 })
    const refused = async (p: Promise<unknown>) => ((await p.then(() => null, (e: LeaseError) => e)) as LeaseError | null)?.code
    const lease = (id: string, max_uses: number) => ({ lease_id: id, holder: `agent:${id}`, actions: ['read'], resources: ['repo:a'], expires_at: 5000, max_uses })
    const req = { action: 'read', resource: 'repo:a' }
    const root = await m.issue(lease('R', 3))
    const a = await m.delegate(root.hash, lease('A', 2))
    expect(m.remaining(root.hash)).toBe(1)
    // A second child with 2 uses no longer fits; one with 1 does, and then the root is spent.
    expect(await refused(m.delegate(root.hash, lease('B', 2)))).toBe('lease_budget_exceeded')
    const b = await m.delegate(root.hash, lease('B', 1))
    expect(m.remaining(root.hash)).toBe(0)
    expect(m.use(root.hash, req).reason_code).toBe('lease_exhausted')
    expect(await refused(m.delegate(root.hash, lease('C', 1)))).toBe('lease_budget_exceeded')
    // The children still have their own reserved uses, and no more.
    expect([m.use(a.hash, req), m.use(a.hash, req), m.use(a.hash, req)].map((d) => d.reason_code)).toEqual(['lease_ok', 'lease_ok', 'lease_exhausted'])
    expect([m.use(b.hash, req), m.use(b.hash, req)].map((d) => d.reason_code)).toEqual(['lease_ok', 'lease_exhausted'])
    // Grandchildren draw on their parent's reservation, not the root's.
    const fresh = new CapabilityLeaseManager({ maxDepth: 2, nowSec: () => 1000 })
    const r2 = await fresh.issue(lease('R2', 4))
    const c = await fresh.delegate(r2.hash, lease('C2', 3))
    expect(fresh.use(c.hash, req).allow).toBe(true)
    expect(await refused(fresh.delegate(c.hash, lease('G', 3)))).toBe('lease_budget_exceeded')
    const g = await fresh.delegate(c.hash, lease('G', 2))
    expect(fresh.remaining(c.hash)).toBe(0)
    // Re-admitting an identical lease returns it and reserves nothing more.
    expect((await fresh.delegate(c.hash, lease('G', 2))).hash).toBe(g.hash)
    expect(fresh.remaining(c.hash)).toBe(0)
    expect(fresh.remaining(r2.hash)).toBe(1)
  })
})
