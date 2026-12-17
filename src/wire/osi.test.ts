// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { createWasmPolicy, type PolicyProvider } from '@airlock/tarmac'
import { compileRegoToWasm } from '@airlock/tarmac/build'
import { OSI_DECISION_ENTRYPOINT, osiApplicationInput, osiLayerOf, osiNetworkInput, osiPresentationInput } from './osi'

type D = { layer: string; allow: boolean; status: string; reason_code: string }
const ab = (b: Uint8Array) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer

let policy: Promise<PolicyProvider<D>> | null = null
const run = async (input: unknown): Promise<D> => {
  policy ??= compileRegoToWasm({ name: 'osi', entrypoint: OSI_DECISION_ENTRYPOINT, roots: ['policies/primitives'] }).then((b) => createWasmPolicy<D>(ab(b.wasm), OSI_DECISION_ENTRYPOINT))
  const v = (await policy).evaluate(input) as unknown
  return (Array.isArray(v) ? (v[0] as { result: D }).result : v) as D
}

describe('OSI layer controls', () => {
  it('L3/L4: metadata and private suffixes are refused, a cloud MITM proxy is refused, a plain loopback proxy is not', async () => {
    expect((await run(osiNetworkInput({ host: '169.254.169.254' }))).reason_code).toBe('ssrf_metadata')
    expect((await run(osiNetworkInput({ host: 'vault.corp.internal' }))).reason_code).toBe('ssrf_private_suffix')
    expect((await run(osiNetworkInput({ host: 'nas.local' }))).reason_code).toBe('ssrf_private_suffix')
    const pub = { host: 'api.example', resolved_public: true }
    expect((await run(osiNetworkInput(pub))).allow).toBe(true)
    expect((await run(osiNetworkInput(pub, { proxy: { host: '127.0.0.1', kind: 'cloud_swg' } }))).reason_code).toBe('osi_l4_cloud_mitm_proxy')
    expect((await run(osiNetworkInput(pub, { proxy: { host: '127.0.0.1', terminatesTls: true } }))).reason_code).toBe('osi_l4_cloud_mitm_proxy')
    expect((await run(osiNetworkInput(pub, { proxy: { host: 'gw.vendor.example' } }))).reason_code).toBe('osi_l4_remote_proxy')
    expect((await run(osiNetworkInput(pub, { proxy: { host: '127.0.0.1' } }))).allow).toBe(true)
  })

  it('L6: one pinned suite, DSSE, canonical, provenance present', async () => {
    const good = { canonical: true, payloadType: 'application/vnd.in-toto+json', alg: 'ES256+ML-DSA-65', algFromKeyPin: true, taint: ['INTERNAL_VERIFIED'] }
    expect((await run(osiPresentationInput(good))).reason_code).toBe('osi_l6_ok')
    expect((await run(osiPresentationInput({ ...good, algFromKeyPin: false }))).reason_code).toBe('osi_l6_alg_from_envelope')
    expect((await run(osiPresentationInput({ ...good, alg: 'EdDSA' }))).reason_code).toBe('osi_l6_suite')
    expect((await run(osiPresentationInput({ ...good, taint: null }))).reason_code).toBe('osi_l6_no_provenance')
  })

  it('L7: passes the gate verdict through only when the receipt was sealed first', async () => {
    expect((await run(osiApplicationInput({ allow: false, reason_code: 'untrusted_lineage_blocks_mutation' }, true))).reason_code).toBe('untrusted_lineage_blocks_mutation')
    expect((await run(osiApplicationInput({ allow: true, reason_code: 'trusted_mutation' }, false))).reason_code).toBe('osi_l7_receipt_after_dispatch')
    expect((await run(osiApplicationInput(null, true))).reason_code).toBe('osi_l7_no_gate_decision')
  })

  it('osiLayerOf agrees with the layer the policy reports', async () => {
    const inputs = [
      osiNetworkInput({ host: '169.254.1.1' }),
      osiNetworkInput({ host: 'localhost' }),
      osiNetworkInput({ host: '127.0.0.1', port: 9 }),
      osiNetworkInput({ host: 'x.example' }),
      osiNetworkInput({ host: 'x.example', resolved_public: true }, { proxy: { host: '127.0.0.1', kind: 'tls_inspection' } }),
      osiPresentationInput({ canonical: false, payloadType: '', alg: '', algFromKeyPin: false, taint: null }),
      osiPresentationInput({ canonical: true, payloadType: 'application/vnd.in-toto+json', alg: 'ES256', algFromKeyPin: true, taint: [] }),
      osiApplicationInput({ allow: true, reason_code: 'trusted_mutation' }, true),
    ]
    for (const i of inputs) {
      const d = await run(i)
      expect(d.layer, JSON.stringify(i)).toBe(osiLayerOf(d.reason_code))
    }
  })
})
