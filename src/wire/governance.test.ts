// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { createSigningIdentity, type DsseTrustedKey } from '@airlock/tarmac'
import {
  attestReceipt,
  buildEscalationBrief,
  buildReceipt,
  escalationChallenge,
  hardwareQuoteBinding,
  issueSelectiveDisclosureReceipt,
  mlbomWireInput,
  receiptAsPep740,
  signCompactReceipt,
  signEscalationBrief,
  ssrfTarget,
  verifyCompactReceipt,
  verifyEscalationBrief,
  verifyReceiptAttestation,
  type CycloneDxMlbomManifest,
  type Decision,
} from './index'

const decision: Decision = { allow: true, status: 'ALLOW', reason: 'ok', reason_code: 'ok', blast_radius: 'LOW', output_taint_lineage: ['untrusted/external'] } as Decision

async function fixture() {
  const signer = await createSigningIdentity()
  const receipt = buildReceipt({ action: 'mcp:read', taint_lineage: ['untrusted/external'] } as never, decision, 42, 's1', '2026-12-14T00:00:00.000Z')
  const compact = await signCompactReceipt(receipt, signer)
  const trusted = new Map<string, DsseTrustedKey>([[signer.kid, { publicKeyJwk: signer.publicKeyJwk, alg: 'ES256', minRevocationEpoch: 1 }]])
  return { signer, receipt, compact, trusted }
}

describe('AIRLOCK-WIRE-v2.2 §8.2 receipt attestations', () => {
  it('attests a v1 receipt without changing it, and exports PEP 740', async () => {
    const { signer, receipt, compact, trusted } = await fixture()
    const env = await attestReceipt(compact, signer, { revocationEpoch: 1, localInference: { tainted: true } })
    expect((await verifyCompactReceipt(compact, receipt, signer.publicKeyJwk)).ok).toBe(true)
    const v = await verifyReceiptAttestation(env, compact, trusted)
    expect(v.ok && v.predicate.local_inference).toEqual({ host: '127.0.0.1', tainted: true })
    expect(receiptAsPep740(env).envelope.signature).toBe(env.signatures[0]!.sig)
  })

  it('refuses a mismatched receipt, a stale epoch and an unbound hardware quote', async () => {
    const { signer, compact, trusted } = await fixture()
    const env = await attestReceipt(compact, signer, { revocationEpoch: 1 })
    expect((await verifyReceiptAttestation(env, { ...compact, dec: 'D' }, trusted)).ok).toBe(false)
    const stale = await attestReceipt(compact, signer, { revocationEpoch: 0 })
    expect((await verifyReceiptAttestation(stale, compact, trusted)).ok).toBe(false)
    await expect(attestReceipt(compact, signer, { hardwareQuote: { scheme: 'tpm2', binding: 'x', nonce: 'n', quote: 'q' } })).rejects.toThrow(/not bound/)
    const quote = { scheme: 'tpm2' as const, nonce: 'n1', binding: await hardwareQuoteBinding(compact.rid, 'n1'), quote: 'q' }
    const bound = await attestReceipt(compact, signer, { revocationEpoch: 1, hardwareQuote: quote })
    expect((await verifyReceiptAttestation(bound, compact, trusted, { requireHardwareQuote: true })).ok).toBe(true)
    expect((await verifyReceiptAttestation(env, compact, trusted, { requireHardwareQuote: true })).ok).toBe(false)
  })

  it('binds a Selective-Disclosure receipt into the subject', async () => {
    const { signer, compact, trusted } = await fixture()
    const sd = await issueSelectiveDisclosureReceipt({ decision: { class: 'decision', value: 'ALLOW' }, patient: { class: 'phi', value: 'x' } }, signer, { rid: compact.rid })
    const env = await attestReceipt(compact, signer, { revocationEpoch: 1, sd: sd.receipt })
    const v = await verifyReceiptAttestation(env, compact, trusted)
    expect(v.ok && v.statement.subject).toHaveLength(2)
    const other = await issueSelectiveDisclosureReceipt({ d: { class: 'decision', value: 1 } }, signer, { rid: 'f'.repeat(64) })
    await expect(attestReceipt(compact, signer, { sd: other.receipt })).rejects.toThrow(/another rid/)
  })
})

describe('AIRLOCK-WIRE-v2.2 §8.5–§8.7 governance helpers', () => {
  it('splits SSRF targets', () => {
    expect(ssrfTarget('http://169.254.169.254/latest/meta-data', false)).toEqual({ host: '169.254.169.254', port: 80, resolved_public: false })
    expect(ssrfTarget('https://DB.Internal./x', true)?.host).toBe('db.internal')
    expect(ssrfTarget('not a url', true)).toBeNull()
  })

  it('signs a redacted escalation brief and carries it in a -32001 challenge', async () => {
    const signer = await createSigningIdentity()
    const brief = await buildEscalationBrief({
      ruleId: 'tool_commit_step_up',
      verdict: 'ESCALATE',
      confidence: 0.62,
      lineage: [{ origin: 'untrusted/external', source: 'mail:inbox/123' }],
      tool: 'payments.transfer',
      verb: 'transfer',
      args: { to: 'acct-9', amount: 5000 },
      diff: [{ field: 'balance', before: 9000, after: 4000 }],
    })
    expect(JSON.stringify(brief)).not.toContain('acct-9')
    expect(JSON.stringify(brief)).not.toContain('inbox/123')
    const env = await signEscalationBrief(brief, signer)
    const trusted = new Map<string, DsseTrustedKey>([[signer.kid, { publicKeyJwk: signer.publicKeyJwk, alg: 'ES256', minRevocationEpoch: 0 }]])
    expect(await verifyEscalationBrief(env, trusted)).toEqual(brief)
    expect(escalationChallenge(env, 'n').code).toBe(-32001)
  })

  it('maps a CycloneDX ML-BOM to gate facts', () => {
    const sha = 'ab'.repeat(32)
    const bom: CycloneDxMlbomManifest = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      components: [{ type: 'machine-learning-model', name: 'm', purl: 'pkg:huggingface/acme/m@1', hashes: [{ alg: 'SHA-256', content: sha }], published: '2026-12-01' }],
      vulnerabilities: [{ affects: [{ ref: 'pkg:huggingface/acme/m@1' }], analysis: { state: 'exploitable' } }],
    }
    const out = mlbomWireInput(bom, { now: new Date('2026-12-14'), verifiedDigests: new Map([['pkg:huggingface/acme/m@1', sha]]), signatureOk: () => true })
    expect(out.mlbom.components[0]).toEqual({ kind: 'model', purl: 'pkg:huggingface/acme/m@1', sha256: sha, digest_verified: true, signed: true, age_days: 13, vex_state: 'exploitable' })
  })
})
