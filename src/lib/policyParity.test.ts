// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { canonicalStringify, createWasmPolicy } from '@airlock/tarmac'
import { compileRegoToWasm, opaAvailable } from '@airlock/tarmac/build'
import { CONSUMER_SCENARIOS, CORE_PROTOCOL_SCENARIOS, INSTITUTIONAL_SCENARIOS, TAINT_TAGS } from './airlock'
import { AIRLOCK_ENTRYPOINT } from '../hooks/usePolicyEvaluator'

// public/policy.wasm is committed (deploys never need opa). Bytes differ
// across opa versions, so staleness is judged by decisions, not bytes: the
// committed module must decide every input exactly as a fresh Tarmac
// compile of policies/airlock.rego does.
const ab = (b: Uint8Array) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer

describe.skipIf(!(await opaAvailable()))('committed policy.wasm vs policies/airlock.rego', () => {
  it('decides every scenario x taint x attestation input identically', async () => {
    const committed = await createWasmPolicy(ab(readFileSync('public/policy.wasm')), AIRLOCK_ENTRYPOINT)
    const fresh = await compileRegoToWasm({ name: 'airlock', entrypoint: AIRLOCK_ENTRYPOINT, roots: ['policies'] })
    const rebuilt = await createWasmPolicy(ab(fresh.wasm), AIRLOCK_ENTRYPOINT)

    const scenarios = [...CORE_PROTOCOL_SCENARIOS, ...CONSUMER_SCENARIOS, ...INSTITUTIONAL_SCENARIOS]
    const inputs: unknown[] = scenarios.map((s) => s.input)
    for (const s of scenarios)
      for (const tag of TAINT_TAGS)
        for (const scheme of [undefined, 'SD-JWT+DPoP', 'Noir/UltraHonk', 'SLSA-Provenance'])
          inputs.push({ ...s.input, taint_lineage: [tag], attestation_scheme: scheme })
    inputs.push({ action: '__self_test__', taint_lineage: [] }, {}, { action: 1 })

    const differing = inputs.filter((i) => canonicalStringify(committed.evaluate(i)) !== canonicalStringify(rebuilt.evaluate(i)))
    expect(inputs.length).toBeGreaterThan(500)
    expect(differing).toEqual([])
  }, 120_000)
})
