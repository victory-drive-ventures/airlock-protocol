// SPDX-License-Identifier: Apache-2.0
import { useCallback, useRef, useState } from 'react'
import type { PolicyStatus } from './usePolicyEvaluator'
import type { SigningKeyState } from './useSigningKey'
import type { AuditLedgerApi } from './useAuditLedger'
import type { PasskeyState } from './usePasskey'
import {
  canonicalStringify,
  hexToBytes,
  sha256Hex,
  signCanonicalJson,
  tamperLatency,
  verifyCanonicalJson,
} from '../lib/crypto'
import type {
  ContestabilityReceipt,
  Decision,
  PolicyInput,
  ScenarioSpec,
  WebAuthnAssertion,
} from '../lib/airlock'
import { signWithPasskey, verifyPasskeyAssertion } from '../lib/webauthn'

export type PasskeyRunState =
  | { phase: 'idle' }
  | { phase: 'signing' }
  | { phase: 'done'; assertion: WebAuthnAssertion; verified: boolean }
  | { phase: 'error'; message: string }

export type DoneRun = {
  phase: 'done'
  /** The exact input evaluated -- may differ from spec.input when a user moved a slider or toggle. */
  input: PolicyInput
  decision: Decision
  latencyUs: number
  canonical: string
  hashHex: string
  signatureB64: string
  tampered: boolean
  verified: boolean | 'checking'
  ledgerSeq: number | null
  ledgerHead: string | null
}

export type RunState =
  | { phase: 'idle' }
  | { phase: 'running' }
  | { phase: 'error'; message: string }
  | DoneRun

export interface PasskeyApi {
  state: PasskeyState
  ensureRegistered: () => Promise<Extract<PasskeyState, { phase: 'ready' }>>
}

/**
 * One engine behind every persona skin. Each run evaluates the real
 * policy.wasm, canonicalizes + hashes + ECDSA-signs the resulting
 * Contestability Receipt, and appends it to the OPFS hash-chained ledger --
 * identical regardless of whether it was triggered from the consumer phone
 * UI, the business approvals queue, or the institutional console.
 */
export function useScenarioRuns({
  status,
  evaluate,
  signingKey,
  passkey,
  ledger,
}: {
  status: PolicyStatus
  evaluate: (input: PolicyInput) => Decision | null
  signingKey: SigningKeyState
  passkey: PasskeyApi
  ledger: AuditLedgerApi
}) {
  const [runs, setRuns] = useState<Record<string, RunState>>({})
  const [passkeyRuns, setPasskeyRuns] = useState<Record<string, PasskeyRunState>>({})
  // Latest-wins guard: a slider can fire many runs for one scenario; only
  // the newest one may land in state, so an older, slower signature can
  // never overwrite a newer decision.
  const generation = useRef<Record<string, number>>({})

  const ready = status.phase === 'ready' && signingKey.phase === 'ready'

  // evaluate() and the ledger API are fresh objects every render; reading
  // them through a ref keeps run/runMany referentially stable so effects
  // that depend on them don't re-fire (and re-seal receipts) on each render.
  // Assigned during render (not in an effect) on purpose: child components'
  // effects run before this parent's, so an effect-updated ref would still
  // hold the stale 'loading' state when a child fires runMany on readiness.
  const deps = useRef({ status, evaluate, signingKey, ledger })
  deps.current = { status, evaluate, signingKey, ledger }

  const run = useCallback(
    async (spec: ScenarioSpec, inputOverride?: PolicyInput) => {
      const { status, evaluate, signingKey, ledger } = deps.current
      if (status.phase !== 'ready' || signingKey.phase !== 'ready') return
      const gen = (generation.current[spec.id] ?? 0) + 1
      generation.current[spec.id] = gen
      const input = inputOverride ?? spec.input

      setRuns((prev) => ({ ...prev, [spec.id]: { phase: 'running' } }))

      const t0 = performance.now()
      const decision = evaluate(input)
      const t1 = performance.now()

      if (!decision) {
        setRuns((prev) => ({
          ...prev,
          [spec.id]: { phase: 'error', message: 'Policy evaluation returned no result.' },
        }))
        return
      }

      const latencyUs = Math.round((t1 - t0) * 1000)
      const receipt: ContestabilityReceipt = {
        version: 1,
        scenario_id: spec.id,
        action: input.action,
        taint_lineage: input.taint_lineage,
        attestation_scheme: input.attestation_scheme ?? null,
        decision,
        latency_us: latencyUs,
        issued_at: new Date().toISOString(),
      }

      const canonical = canonicalStringify(receipt)
      const hashHex = await sha256Hex(canonical)
      const signatureB64 = await signCanonicalJson(signingKey.keyPair.privateKey, canonical)
      const ledgerResult = await ledger.append(receipt)

      if (generation.current[spec.id] !== gen) return

      setRuns((prev) => ({
        ...prev,
        [spec.id]: {
          phase: 'done',
          input,
          decision,
          latencyUs,
          canonical,
          hashHex,
          signatureB64,
          tampered: false,
          verified: true,
          ledgerSeq: ledgerResult?.seq ?? null,
          ledgerHead: ledgerResult?.head ?? null,
        },
      }))
      setPasskeyRuns((prev) => ({ ...prev, [spec.id]: { phase: 'idle' } }))
    },
    [],
  )

  const runMany = useCallback(
    (specs: ScenarioSpec[]) => {
      for (const spec of specs) void run(spec)
    },
    [run],
  )

  async function signPasskey(spec: ScenarioSpec) {
    const current = runs[spec.id]
    if (!current || current.phase !== 'done') return

    setPasskeyRuns((prev) => ({ ...prev, [spec.id]: { phase: 'signing' } }))
    try {
      const reg = passkey.state.phase === 'ready' ? passkey.state : await passkey.ensureRegistered()
      const raw = await signWithPasskey(reg.credentialId, hexToBytes(current.hashHex))
      const verified = await verifyPasskeyAssertion(reg.publicKeySpki, raw)
      const assertion: WebAuthnAssertion = {
        credential_id_b64: raw.credentialIdB64,
        algorithm: 'ES256',
        challenge_sha256_hex: current.hashHex,
        authenticator_data_b64: raw.authenticatorDataB64,
        client_data_json_b64: raw.clientDataJSONB64,
        signature_raw_b64: raw.signatureRawB64,
      }
      setPasskeyRuns((prev) => ({ ...prev, [spec.id]: { phase: 'done', assertion, verified } }))
    } catch (error: unknown) {
      setPasskeyRuns((prev) => ({
        ...prev,
        [spec.id]: { phase: 'error', message: error instanceof Error ? error.message : String(error) },
      }))
    }
  }

  async function toggleTamper(spec: ScenarioSpec) {
    const current = runs[spec.id]
    if (!current || current.phase !== 'done' || signingKey.phase !== 'ready') return

    const nextTampered = !current.tampered
    setRuns((prev) => ({ ...prev, [spec.id]: { ...current, verified: 'checking' } }))
    const text = nextTampered ? tamperLatency(current.canonical) : current.canonical
    const ok = await verifyCanonicalJson(signingKey.keyPair.publicKey, text, current.signatureB64)
    setRuns((prev) => {
      const latest = prev[spec.id]
      if (!latest || latest.phase !== 'done' || latest.hashHex !== current.hashHex) return prev
      return { ...prev, [spec.id]: { ...latest, tampered: nextTampered, verified: ok } }
    })
  }

  function download(spec: ScenarioSpec) {
    const current = runs[spec.id]
    if (!current || current.phase !== 'done' || signingKey.phase !== 'ready') return
    const pk = passkeyRuns[spec.id]
    const bundle = {
      algorithm: 'ECDSA_P256_SHA256',
      receipt: JSON.parse(current.canonical) as unknown,
      signature_b64: current.signatureB64,
      public_key_jwk: signingKey.publicJwk,
      webauthn_assertion: pk?.phase === 'done' ? pk.assertion : null,
      ledger_position: current.ledgerHead ? { seq: current.ledgerSeq, head: current.ledgerHead } : null,
    }
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `airlock-receipt-${spec.id}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return {
    ready,
    runs,
    passkeyRuns,
    passkeySupported: passkey.state.phase !== 'unsupported',
    run,
    runMany,
    signPasskey,
    toggleTamper,
    download,
  }
}

export type ScenarioRunsApi = ReturnType<typeof useScenarioRuns>

export function canonicalForDisplay(run: DoneRun): string {
  return run.tampered ? tamperLatency(run.canonical) : run.canonical
}
