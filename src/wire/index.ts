// SPDX-License-Identifier: Apache-2.0
// airlock-protocol/wire -- the AIRLOCK-WIRE-v1 reference implementation.
//
// Apache-2.0. The open protocol layer: HTTP 401 / MCP challenge-response
// handshakes (§1, §2.3, §3), CompactReceipts (§2.4), and signed taint
// provenance (every receipt signs the decision's output_taint_lineage).
// It runs on the @airlock/tarmac substrate (canonical JSON, SHA-256,
// non-extractable P-256, compiled Rego Wasm) and depends on nothing else.
// Commercial adapters build on this module; it never imports them
// (Semgrep `airlock-no-proprietary-imports`).

import {
  canonicalStringify,
  sha256Hex,
  signText,
  verifyText,
  base64UrlEncode,
  type PolicyProvider,
  type SigningIdentity,
} from '@airlock/tarmac'
import type {
  AirlockConfig,
  AirlockMode,
  AirlockPolicyEnforcementPoint,
  BlastRadius,
  Challenge,
  CompactReceipt,
  Decision,
  DecisionStatus,
  PolicyInput,
} from '../../spec/airlock-pep'

export type {
  AirlockConfig,
  AirlockMode,
  AirlockPolicyEnforcementPoint,
  BlastRadius,
  Challenge,
  CompactReceipt,
  Decision,
  DecisionStatus,
  PolicyInput,
}
export { TAINT_TAGS, ATTESTATION_SCHEMES } from '../lib/airlock'
// AIRLOCK-WIRE-v2: Reef / Jetway / Visa contracts and Selective-Disclosure receipts.
export * from './primitives'
// AIRLOCK-WIRE-v2.1: step-up counter-signatures and CRL-Lite revocation inputs.
export * from './hardening'
// AIRLOCK-WIRE-v2.2: DSSE/in-toto receipt attestations and governance shapes.
export * from './attestation'
export * from './governance'
// AIRLOCK-WIRE-v2.3: idempotency, bounded loops, bounded retrieval, citations, transitive impact.
export * from './execution'
// AIRLOCK-WIRE-v2.4: cascade, principal grants, taint graph, velocity, hybrid post-quantum receipts.
export * from './principals'

export * from './osi'
// AIRLOCK-WIRE-v2.6: identity proofing claims and non-escalating capability leases.
export * from './identity'
export * from './leases'

export const WIRE_VERSION = 'AIRLOCK-WIRE-v1'
/** JSON-RPC error code for any non-ALLOW decision (§2.3). */
export const AIRLOCK_RPC_ERROR = -32001

export const DEC_CODE: Readonly<Record<DecisionStatus, CompactReceipt['dec']>> = { ALLOW: 'A', DENY: 'D', CHALLENGE_REQUIRED: 'C' }
export const BR_CODE: Readonly<Record<BlastRadius, CompactReceipt['br']>> = { NONE: 'N', LOW: 'L', MEDIUM: 'M', HIGH: 'H', CRITICAL: 'C' }

// ---------------------------------------------------------------------------
// §2.4 receipts: the full receipt is what gets hashed and signed; the
// CompactReceipt is its wire-weight pointer.
// ---------------------------------------------------------------------------

/** The full receipt, field-for-field what scripts/airlock-mcp-proxy.mjs signs. */
export interface WireReceipt {
  version: 1
  scenario_id: string
  action: string
  taint_lineage: string[]
  attestation_scheme: string | null
  decision: Decision
  latency_us: number
  issued_at: string
}

export function buildReceipt(input: PolicyInput, decision: Decision, latencyUs: number, scenarioId: string, issuedAt = new Date().toISOString()): WireReceipt {
  return {
    version: 1,
    scenario_id: scenarioId,
    action: input.action,
    taint_lineage: input.taint_lineage ?? [],
    attestation_scheme: input.attestation_scheme ?? null,
    decision,
    latency_us: latencyUs,
    issued_at: issuedAt,
  }
}

/** Signs a full receipt and derives its CompactReceipt (rid = SHA-256 of the canonical receipt). */
export async function signCompactReceipt(receipt: WireReceipt, signer: SigningIdentity): Promise<CompactReceipt> {
  const canonical = canonicalStringify(receipt)
  return {
    v: 1,
    rid: await sha256Hex(canonical),
    act: receipt.action,
    dec: DEC_CODE[receipt.decision.status] ?? 'D',
    br: BR_CODE[receipt.decision.blast_radius] ?? 'H',
    tl: receipt.decision.output_taint_lineage ?? [],
    sig: await signText(signer, canonical),
    kid: signer.kid,
    ts: receipt.issued_at,
    us: receipt.latency_us,
  }
}

export type CompactVerification = { ok: true } | { ok: false; reason: string }

/** §2.4 verifier: the full receipt must hash to `rid`, agree with every
 * compact field, and carry a valid signature from the key `kid` resolves to. */
export async function verifyCompactReceipt(compact: CompactReceipt, receipt: WireReceipt, publicKeyJwk: JsonWebKey): Promise<CompactVerification> {
  const canonical = canonicalStringify(receipt)
  if ((await sha256Hex(canonical)) !== compact.rid) return { ok: false, reason: 'rid does not match the full receipt' }
  const mismatch =
    compact.v !== 1 ||
    compact.act !== receipt.action ||
    compact.dec !== DEC_CODE[receipt.decision.status] ||
    compact.br !== BR_CODE[receipt.decision.blast_radius] ||
    compact.ts !== receipt.issued_at ||
    compact.us !== receipt.latency_us ||
    canonicalStringify(compact.tl) !== canonicalStringify(receipt.decision.output_taint_lineage ?? [])
  if (mismatch) return { ok: false, reason: 'compact fields disagree with the signed receipt' }
  if (!(await verifyText(publicKeyJwk, canonical, compact.sig))) return { ok: false, reason: 'signature does not verify' }
  return { ok: true }
}

// ---------------------------------------------------------------------------
// §2.3 challenges: single-use nonces, consumed exactly once.
// ---------------------------------------------------------------------------

export class ChallengeStore {
  readonly #live = new Map<string, number>()
  readonly #ttlMs: number
  readonly #now: () => number

  constructor(options: { ttlMs?: number; now?: () => number } = {}) {
    this.#ttlMs = options.ttlMs ?? 120_000
    this.#now = options.now ?? Date.now
  }

  mint(acceptedSchemes: readonly string[]): Challenge {
    const nonce = base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)))
    const expires = this.#now() + this.#ttlMs
    this.#live.set(nonce, expires)
    return { nonce, accepted_schemes: [...acceptedSchemes], expires_at: new Date(expires).toISOString() }
  }

  /** True exactly once per live nonce; false if unknown, expired, or already used. */
  consume(nonce: string): boolean {
    const expires = this.#live.get(nonce)
    this.#live.delete(nonce)
    this.#sweep()
    return expires !== undefined && expires > this.#now()
  }

  get size(): number {
    this.#sweep()
    return this.#live.size
  }

  #sweep(): void {
    const now = this.#now()
    for (const [n, exp] of this.#live) if (exp <= now) this.#live.delete(n)
  }
}

// ---------------------------------------------------------------------------
// §1 transport bindings.
// ---------------------------------------------------------------------------

export function wwwAuthenticate(realm: string, challenge: Challenge): string {
  const q = (v: string) => v.replace(/["\\]/g, '')
  return `Airlock realm="${q(realm)}", scheme="${q(challenge.accepted_schemes.join(','))}", nonce="${q(challenge.nonce)}", error="step_up_required"`
}

/** §1.1: HTTP status override (403 DENY, 401 CHALLENGE_REQUIRED, none for ALLOW) and headers. */
export function httpBinding(
  decision: Decision,
  receipt: CompactReceipt,
  options: { realm?: string; challenge?: Challenge } = {},
): { status: 401 | 403 | null; headers: Record<string, string> } {
  const headers: Record<string, string> = {
    'Airlock-Decision': decision.status,
    'Airlock-Reason-Code': decision.reason_code,
    'Airlock-Blast-Radius': decision.blast_radius,
    'Airlock-Taint-Lineage': (decision.output_taint_lineage ?? []).join(','),
    'Airlock-Receipt-Id': receipt.rid,
    'Airlock-Receipt-Sig': receipt.sig,
    'Airlock-Key-Thumbprint': receipt.kid,
  }
  if (decision.status === 'CHALLENGE_REQUIRED') {
    if (!options.challenge) throw new Error('CHALLENGE_REQUIRED needs a minted challenge')
    headers['WWW-Authenticate'] = wwwAuthenticate(options.realm ?? 'airlock', options.challenge)
    return { status: 401, headers }
  }
  return { status: decision.status === 'DENY' ? 403 : null, headers }
}

/** §1.2 request side: the PolicyInput carried in `params._meta.airlock`, or null. */
export function readMetaPolicyInput(params: unknown): PolicyInput | null {
  const meta = (params as { _meta?: { airlock?: unknown } } | null)?._meta?.airlock
  if (!meta || typeof meta !== 'object') return null
  const m = meta as Record<string, unknown>
  if (typeof m.action !== 'string' || !Array.isArray(m.taint_lineage) || !m.taint_lineage.every((t) => typeof t === 'string')) return null
  const input: PolicyInput = { action: m.action, taint_lineage: [...(m.taint_lineage as string[])] }
  if (typeof m.attestation_scheme === 'string') input.attestation_scheme = m.attestation_scheme
  if (typeof m.amount === 'number') input.amount = m.amount
  if (typeof m.limit === 'number') input.limit = m.limit
  return input
}

/** §1.2 response side for ALLOW: the Decision plus the receipt pointer. */
export function allowMeta(decision: Decision, receipt: CompactReceipt): { airlock: Decision & { receipt_id: string; latency_us: number } } {
  return { airlock: { ...decision, receipt_id: receipt.rid, latency_us: receipt.us } }
}

/** §2.3 / proxy error shape for any non-ALLOW decision. */
export function mcpDecisionError(id: string | number | null, decision: Decision, receipt?: CompactReceipt, challenge?: Challenge) {
  return {
    jsonrpc: '2.0' as const,
    id,
    error: {
      code: AIRLOCK_RPC_ERROR,
      message: `Airlock: ${decision.status} -- ${decision.reason}`,
      data: { ...decision, ...(challenge ? { challenge } : {}), ...(receipt ? { receipt } : {}) },
    },
  }
}

// ---------------------------------------------------------------------------
// The PEP contract (spec/airlock-pep.ts), implemented on Tarmac.
// ---------------------------------------------------------------------------

export interface PepOptions {
  readonly mode: AirlockMode
  /** Compiled airlock.rego, loaded via @airlock/tarmac createWasmPolicy. */
  readonly policy: PolicyProvider<Decision>
  /** Non-extractable P-256 identity (createSigningIdentity from @airlock/tarmac). */
  readonly signer: SigningIdentity
  readonly acceptedSchemes?: readonly string[]
  readonly challenges?: ChallengeStore
  /** Resolves a kid to its public JWK for verify(); defaults to this PEP's own key. */
  readonly resolveKey?: (kid: string) => Promise<JsonWebKey | null>
  /** Resolves a CompactReceipt's full receipt by rid (e.g. from the receipt log). */
  readonly resolveReceipt?: (rid: string) => Promise<WireReceipt | null>
  readonly onDecision?: AirlockConfig['onDecision']
  readonly scenarioId?: string
}

const FAIL_CLOSED: Decision = {
  allow: false,
  status: 'DENY',
  reason: 'Policy produced no decision for this input.',
  reason_code: 'policy_no_result',
  blast_radius: 'HIGH',
  output_taint_lineage: [],
}

export interface AirlockPep extends AirlockPolicyEnforcementPoint {
  /** Step-up replay (§2.3): true exactly once for a nonce this PEP minted and that has not expired. */
  consumeChallenge(nonce: string): boolean
  /** The full receipt behind the most recent sign() (for the downloadable bundle / receipt log). */
  lastReceipt(): WireReceipt | null
}

export function createAirlockPep(options: PepOptions): AirlockPep {
  const challenges = options.challenges ?? new ChallengeStore()
  const acceptedSchemes = options.acceptedSchemes ?? ['SD-JWT+DPoP', 'Noir/UltraHonk']
  const receipts = new Map<string, WireReceipt>()
  // evaluate() latency, carried to sign() by decision identity (each evaluate returns a fresh object).
  const latencyUs = new WeakMap<Decision, number>()
  let last: WireReceipt | null = null
  return {
    mode: options.mode,
    async evaluate(input) {
      const t0 = performance.now()
      const raw = options.policy.evaluate(input)
      const decision: Decision = { ...(raw ?? FAIL_CLOSED) }
      latencyUs.set(decision, Math.round((performance.now() - t0) * 1000))
      options.onDecision?.(input, decision)
      return decision
    },
    async sign(input, decision) {
      const receipt = buildReceipt(input, decision, latencyUs.get(decision) ?? 0, options.scenarioId ?? 'pep')
      const compact = await signCompactReceipt(receipt, options.signer)
      receipts.set(compact.rid, receipt)
      last = receipt
      return compact
    },
    async verify(compact) {
      const receipt = receipts.get(compact.rid) ?? (await options.resolveReceipt?.(compact.rid)) ?? null
      const jwk = compact.kid === options.signer.kid ? options.signer.publicKeyJwk : ((await options.resolveKey?.(compact.kid)) ?? null)
      if (!receipt || !jwk) return false
      return (await verifyCompactReceipt(compact, receipt, jwk)).ok
    },
    async challenge(decision) {
      if (decision.status !== 'CHALLENGE_REQUIRED') throw new Error(`challenge() is only for CHALLENGE_REQUIRED, got ${decision.status}`)
      return challenges.mint(acceptedSchemes)
    },
    consumeChallenge: (nonce) => challenges.consume(nonce),
    lastReceipt: () => last,
  }
}
