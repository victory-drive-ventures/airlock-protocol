// SPDX-License-Identifier: Apache-2.0
// What a host needs, besides `airlock-protocol/wire`, to run the policy shipped in this package.
import { createWasmPolicy, type PolicyProvider } from '@airlock/tarmac'
import type { Decision, DecisionStatus } from './spec/airlock-pep'

export { canonicalStringify, createSigningIdentity, createWasmPolicy, jwkThumbprint, sha256Hex } from '@airlock/tarmac'
export type { DsseTrustedKey, PolicyProvider, SigningIdentity } from '@airlock/tarmac'

/** Entrypoint compiled into `airlock-protocol/policy.wasm`. */
export const AIRLOCK_ENTRYPOINT = 'airlock/authz/decision'

const GENERIC_CODE: Readonly<Record<DecisionStatus, string>> = { ALLOW: 'policy_allow', DENY: 'policy_deny', CHALLENGE_REQUIRED: 'step_up_required' }

/**
 * Loads the packaged policy. AIRLOCK-WIRE-v1 §2.2 requires a `reason_code`, which the v1 policy does not emit
 * (without one, `httpBinding` produces an invalid header). This adds a generic code per status; it never
 * changes the status, and a code the policy does emit is kept.
 */
export async function createAirlockPolicy(wasm: Uint8Array): Promise<PolicyProvider<Decision>> {
  const policy = await createWasmPolicy<Decision>(new Uint8Array(wasm).buffer, AIRLOCK_ENTRYPOINT)
  return {
    entrypoint: policy.entrypoint,
    sha256: policy.sha256,
    evaluate(input) {
      const decision = policy.evaluate(input)
      return decision && { ...decision, reason_code: decision.reason_code ?? GENERIC_CODE[decision.status] ?? 'policy_deny' }
    },
  }
}
