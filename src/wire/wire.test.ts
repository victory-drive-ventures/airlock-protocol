// SPDX-License-Identifier: Apache-2.0
import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { canonicalStringify, createSigningIdentity, createWasmPolicy, sha256Hex } from '@airlock/tarmac'
import {
  AIRLOCK_RPC_ERROR,
  allowMeta,
  buildReceipt,
  ChallengeStore,
  createAirlockPep,
  httpBinding,
  mcpDecisionError,
  readMetaPolicyInput,
  signCompactReceipt,
  verifyCompactReceipt,
  type Decision,
} from './index'
import { AIRLOCK_ENTRYPOINT } from '../hooks/usePolicyEvaluator'

const policyBytes = async () => {
  const buf = await readFile(new URL('../../public/policy.wasm', import.meta.url))
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer
}

const ALLOW_INPUT = { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] }
const CHALLENGE_INPUT = { action: 'http.challenge.401_handshake', taint_lineage: [] }

describe('AIRLOCK-WIRE-v1 §2.4 CompactReceipt', () => {
  const decision: Decision = {
    allow: false,
    status: 'DENY',
    reason: 'untrusted lineage',
    reason_code: 'untrusted_lineage_blocks_egress',
    blast_radius: 'CRITICAL',
    output_taint_lineage: ['UNTRUSTED_EXTERNAL'],
  }

  it('matches the stdio proxy: rid = sha256(canonical receipt), base64url sig, 1-letter codes', async () => {
    const signer = await createSigningIdentity()
    const receipt = buildReceipt({ action: 'mcp.network.post_webhook', taint_lineage: ['UNTRUSTED_EXTERNAL'] }, decision, 184, 'mcp-proxy:post_webhook', '2026-12-14T00:00:00.000Z')
    const compact = await signCompactReceipt(receipt, signer)
    expect(compact).toMatchObject({ v: 1, act: 'mcp.network.post_webhook', dec: 'D', br: 'C', tl: ['UNTRUSTED_EXTERNAL'], kid: signer.kid, ts: receipt.issued_at, us: 184 })
    expect(compact.rid).toBe(await sha256Hex(canonicalStringify(receipt)))
    expect(compact.sig).toMatch(/^[A-Za-z0-9_-]+$/)
    expect(await verifyCompactReceipt(compact, receipt, signer.publicKeyJwk)).toEqual({ ok: true })
  })

  it('signed taint provenance: editing lineage, decision, or signer fails verification', async () => {
    const signer = await createSigningIdentity()
    const other = await createSigningIdentity()
    const receipt = buildReceipt({ action: 'a', taint_lineage: ['UNTRUSTED_EXTERNAL'] }, decision, 1, 's')
    const compact = await signCompactReceipt(receipt, signer)

    const laundered = { ...receipt, decision: { ...decision, output_taint_lineage: ['INTERNAL_VERIFIED'] } }
    expect((await verifyCompactReceipt(compact, laundered, signer.publicKeyJwk)).ok).toBe(false)
    expect((await verifyCompactReceipt({ ...compact, tl: ['INTERNAL_VERIFIED'] }, receipt, signer.publicKeyJwk)).ok).toBe(false)
    expect((await verifyCompactReceipt({ ...compact, dec: 'A' }, receipt, signer.publicKeyJwk)).ok).toBe(false)
    expect(await verifyCompactReceipt(compact, receipt, other.publicKeyJwk)).toEqual({ ok: false, reason: 'signature does not verify' })
  })
})

describe('AIRLOCK-WIRE-v1 §2.3 challenges', () => {
  it('nonces are 16-byte base64url and consumed exactly once', () => {
    const store = new ChallengeStore()
    const c = store.mint(['SD-JWT+DPoP'])
    expect(c.nonce).toMatch(/^[A-Za-z0-9_-]{22}$/)
    expect(store.consume(c.nonce)).toBe(true)
    expect(store.consume(c.nonce)).toBe(false)
    expect(store.consume('never-minted')).toBe(false)
  })

  it('expired nonces are refused', () => {
    let now = 1_000
    const store = new ChallengeStore({ ttlMs: 50, now: () => now })
    const c = store.mint(['Noir/UltraHonk'])
    now += 51
    expect(store.consume(c.nonce)).toBe(false)
    expect(store.size).toBe(0)
  })
})

describe('AIRLOCK-WIRE-v1 PEP on the Tarmac substrate, against the shipped policy.wasm', () => {
  it('1-RTT ALLOW: headers carry the decision and receipt pointer; _meta echoes rid', async () => {
    const pep = createAirlockPep({ mode: 'enforce', policy: await createWasmPolicy<Decision>(await policyBytes(), AIRLOCK_ENTRYPOINT), signer: await createSigningIdentity() })
    const decision = await pep.evaluate(ALLOW_INPUT)
    expect(decision.status).toBe('ALLOW')
    const receipt = await pep.sign(ALLOW_INPUT, decision)
    const http = httpBinding(decision, receipt)
    expect(http.status).toBeNull()
    expect(http.headers).toMatchObject({ 'Airlock-Decision': 'ALLOW', 'Airlock-Receipt-Id': receipt.rid, 'Airlock-Key-Thumbprint': receipt.kid })
    expect(allowMeta(decision, receipt).airlock.receipt_id).toBe(receipt.rid)
    expect(await pep.verify(receipt)).toBe(true)
  })

  it('401 handshake: CHALLENGE_REQUIRED -> WWW-Authenticate + MCP error with challenge, nonce single-use', async () => {
    const pep = createAirlockPep({ mode: 'enforce', policy: await createWasmPolicy<Decision>(await policyBytes(), AIRLOCK_ENTRYPOINT), signer: await createSigningIdentity() })
    const decision = await pep.evaluate(CHALLENGE_INPUT)
    expect(decision.status).toBe('CHALLENGE_REQUIRED')
    const challenge = await pep.challenge(decision)
    const receipt = await pep.sign(CHALLENGE_INPUT, decision)

    const http = httpBinding(decision, receipt, { realm: 'airlock-v1', challenge })
    expect(http.status).toBe(401)
    expect(http.headers['WWW-Authenticate']).toBe(`Airlock realm="airlock-v1", scheme="SD-JWT+DPoP,Noir/UltraHonk", nonce="${challenge.nonce}", error="step_up_required"`)

    const rpc = mcpDecisionError(7, decision, receipt, challenge)
    expect(rpc.error.code).toBe(AIRLOCK_RPC_ERROR)
    expect(rpc.error.message).toBe(`Airlock: CHALLENGE_REQUIRED -- ${decision.reason}`)
    expect(rpc.error.data).toMatchObject({ status: 'CHALLENGE_REQUIRED', challenge, receipt })

    expect(pep.consumeChallenge(challenge.nonce)).toBe(true)
    expect(pep.consumeChallenge(challenge.nonce)).toBe(false) // replay refused
    await expect(pep.challenge({ ...decision, status: 'DENY' })).rejects.toThrow(/only for CHALLENGE_REQUIRED/)
  })

  it('reads only PolicyInput fields from _meta.airlock and rejects malformed input', () => {
    expect(readMetaPolicyInput({ _meta: { airlock: { action: 'x', taint_lineage: ['A'], amount: 5, injected: true } } })).toEqual({ action: 'x', taint_lineage: ['A'], amount: 5 })
    expect(readMetaPolicyInput({ _meta: { airlock: { action: 'x', taint_lineage: [1] } } })).toBeNull()
    expect(readMetaPolicyInput({})).toBeNull()
  })

  it('fails closed when the policy yields no decision', async () => {
    const pep = createAirlockPep({ mode: 'enforce', policy: { entrypoint: 'x', sha256: 'x', evaluate: () => undefined }, signer: await createSigningIdentity() })
    expect(await pep.evaluate(ALLOW_INPUT)).toMatchObject({ allow: false, status: 'DENY', reason_code: 'policy_no_result' })
  })
})
