// SPDX-License-Identifier: Apache-2.0
// spec/airlock-pep.ts
//
// Reference interfaces for AIRLOCK-WIRE-v1 (see ../AIRLOCK-WIRE-v1.md).
// Design artifact only: nothing in src/, policies/, or the build graph
// imports this file, and nothing here is wired into the deployed demo.
// It exists to pin the shape of a future @airlock/core + adapter split
// before any package actually exists, so that split can be built against
// a fixed contract instead of improvising one mid-refactor.
//
// Self-contained on purpose: every type below is restated rather than
// imported from src/lib/airlock.ts, so this file has zero path dependency
// on the current repo layout and survives a future move into its own
// package untouched.

// ---------------------------------------------------------------------
// Wire payloads (mirrors AIRLOCK-WIRE-v1.md §2 exactly)
// ---------------------------------------------------------------------

export type BlastRadius = 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type DecisionStatus = 'ALLOW' | 'DENY' | 'CHALLENGE_REQUIRED'

export interface PolicyInput {
  action: string
  taint_lineage: string[]
  attestation_scheme?: string
  amount?: number
  limit?: number
}

export interface Decision {
  allow: boolean
  status: DecisionStatus
  reason: string
  /** Stable, machine-routable twin of `reason` -- see AIRLOCK-WIRE-v1.md §2.2. */
  reason_code: string
  blast_radius: BlastRadius
  output_taint_lineage: string[]
}

export interface Challenge {
  /** Single-use; consumed server-side on first successful step-up. */
  nonce: string
  accepted_schemes: string[]
  expires_at: string
}

/** The per-call, wire-weight receipt -- see AIRLOCK-WIRE-v1.md §2.4. */
export interface CompactReceipt {
  v: 1
  rid: string
  act: string
  dec: 'A' | 'D' | 'C'
  br: 'N' | 'L' | 'M' | 'H' | 'C'
  tl: string[]
  sig: string
  kid: string
  ts: string
  us: number
}

// ---------------------------------------------------------------------
// The one contract every adapter implements
// ---------------------------------------------------------------------

export type AirlockMode = 'audit' | 'enforce'

export interface AirlockConfig {
  mode: AirlockMode
  /** Defaults to ./policy.wasm next to the adapter's own entry point. */
  policyPath?: string
  /** Called for every decision, in both modes -- the hook `audit` relies on. */
  onDecision?: (input: PolicyInput, decision: Decision) => void
}

/**
 * AirlockPolicyEnforcementPoint -- implemented once per surface
 * (stdio proxy, browser-extension service worker, enterprise-browser
 * adapter, Envoy/Cloudflare edge filter). Each implementation differs in
 * *where* it runs and *how* it gets attestation proofs verified; none of
 * them differ in this contract.
 */
export interface AirlockPolicyEnforcementPoint {
  readonly mode: AirlockMode

  /** Evaluate input against the loaded policy.wasm. Pure, no side effects. */
  evaluate(input: PolicyInput): Promise<Decision>

  /**
   * Sign a decision into a CompactReceipt. The PEP holds the signing key
   * (non-extractable CryptoKey in a browser/worker context); the policy
   * engine itself never sees key material.
   */
  sign(input: PolicyInput, decision: Decision): Promise<CompactReceipt>

  /** Verify a CompactReceipt against the key its `kid` resolves to. */
  verify(receipt: CompactReceipt): Promise<boolean>

  /**
   * Mint a single-use step-up challenge for a CHALLENGE_REQUIRED decision.
   * The PEP is responsible for consuming the nonce exactly once.
   */
  challenge(decision: Decision): Promise<Challenge>
}

export declare function createAirlockPep(
  config: AirlockConfig,
): Promise<AirlockPolicyEnforcementPoint>

// ---------------------------------------------------------------------
// <=5-line adoption surface (AIRLOCK-WIRE-v1 Wedge A)
// ---------------------------------------------------------------------

/**
 * Wraps an MCP server instance so every `tools/call` is evaluated and
 * signed per AIRLOCK-WIRE-v1 before the server's own handler runs.
 *
 * Planned; the package does not export this yet:
 *
 *   import { withAirlock } from '@victorydriveventures/airlock-mcp'
 *   const server = withAirlock(new McpServer(), { mode: 'audit' })
 *   // every tools/call is now evaluated + signed; audit mode never blocks.
 *
 * In `audit` mode, a non-ALLOW decision is recorded via `onDecision` and
 * logged, but the call proceeds to the wrapped server's own handler
 * regardless -- this is the baselining mode a team runs before ever
 * flipping to `enforce`.
 *
 * In `enforce` mode, a non-ALLOW decision short-circuits the call with the
 * JSON-RPC error shape from AIRLOCK-WIRE-v1.md §2.3/§3, fail-closed: if
 * `policy.wasm` fails to load or evaluate at all, `enforce` mode denies
 * rather than passing the call through.
 */
export declare function withAirlock<Server>(server: Server, config: AirlockConfig): Server

/**
 * CLI/stdio equivalent of withAirlock, for a downstream MCP server you
 * don't control the source of -- generalizes the pattern
 * scripts/airlock-mcp-proxy.mjs already implements by hand in this repo.
 *
 * Planned; the package has no `wrap` command yet:
 *
 *   npx @victorydriveventures/airlock-mcp wrap --mode audit -- <downstream-command> [args...]
 */
export declare function wrapMcpServer<Server>(
  server: Server,
  config?: Partial<AirlockConfig>,
): Server
