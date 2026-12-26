// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useRef, useState } from 'react'
import { benchmarkPolicy, createWasmPolicy, type PolicyProvider } from '@airlock/tarmac'
import type { Decision, PolicyInput } from '../lib/airlock'

/** The single entrypoint compiled into public/policy.wasm (npm run build:policy). */
export const AIRLOCK_ENTRYPOINT = 'airlock/authz/decision'

export type PolicyStatus =
  | { phase: 'loading' }
  | { phase: 'ready'; benchmarkLatencyUs: number; sha256: string }
  | { phase: 'error'; message: string }

export function usePolicyEvaluator(wasmUrl = `${import.meta.env.BASE_URL}policy.wasm`) {
  const policyRef = useRef<PolicyProvider<Decision> | null>(null)
  const [status, setStatus] = useState<PolicyStatus>({ phase: 'loading' })

  useEffect(() => {
    let cancelled = false

    // The app fetches the bytes; the @airlock/tarmac evaluator only ever
    // takes bytes (its data path makes no network calls) and pins their
    // SHA-256, so the UI can show exactly which compiled policy is enforcing.
    fetch(wasmUrl)
      .then((res) => {
        if (!res.ok) throw new Error(`policy fetch failed: HTTP ${res.status}`)
        return res.arrayBuffer()
      })
      .then((bytes) => createWasmPolicy<Decision>(bytes, AIRLOCK_ENTRYPOINT))
      .then((policy) => {
        if (cancelled) return
        policyRef.current = policy
        // Timed self-test against a harmless unmatched action (default-deny).
        // A single call is below the browser's coarsened timer resolution, so
        // Tarmac times a warm batch and reports the mean.
        const benchmarkLatencyUs = Math.round(benchmarkPolicy(policy, { action: '__self_test__', taint_lineage: [] }, 500) * 10) / 10
        setStatus({ phase: 'ready', benchmarkLatencyUs, sha256: policy.sha256 })
      })
      .catch((error: unknown) => {
        if (cancelled) return
        setStatus({
          phase: 'error',
          message: error instanceof Error ? error.message : String(error),
        })
      })

    return () => {
      cancelled = true
    }
  }, [wasmUrl])

  // Stable identity: reads only the ref, so memoized consumers don't re-run.
  const evaluate = useCallback((input: PolicyInput): Decision | null => {
    const policy = policyRef.current
    if (!policy) return null
    return policy.evaluate(input) ?? null
  }, [])

  return { status, evaluate }
}
