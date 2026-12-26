// SPDX-License-Identifier: Apache-2.0
// airlock-protocol/wire -- AIRLOCK-WIRE-v2.2 governance shapes (Apache-2.0).
//
// See ../../AIRLOCK-WIRE-v2.md §8.3–§8.7. Constants and wire shapes for the
// decisions in policies/primitives/airlock_governance.rego, plus the PEP-side
// helpers that turn raw facts into the booleans Rego receives:
//
//   MARKING_ALLOWLIST   which data markings may reach which endpoints
//   AUTONOMY_TIERS      A1 (read-only) .. A5 (self-modifying)
//   DRAFT_VS_COMMIT     verbs that mutate external state need step-up
//   ssrfTarget          host/port facts for ssrf_decision
//   SignedEscalationBrief  DSSE-signed brief sent with a 401/MCP challenge
//   CycloneDxMlbomManifest supply-chain facts for mlbom_decision
//
// No I/O; DNS resolution and signature checks are the host PEP's job.

import {
  canonicalStringify,
  intotoStatement,
  sha256Hex,
  signStatement,
  verifyStatement,
  type DsseEnvelope,
  type DsseSignOptions,
  type DsseTrustedKey,
  type PqVerifier,
  type SigningIdentity,
} from '@airlock/tarmac'

export type DataMarking = 'PHI' | 'PCI' | 'CUI' | 'ITAR' | 'USML' | 'EAR' | 'NONE'

/** Mirrors `marking_rules` in airlock_governance.rego. Local (127.0.0.1 / WebGPU) is always allowed. */
export const MARKING_ALLOWLIST: Readonly<Record<Exclude<DataMarking, 'NONE'>, { localOnly: boolean; endpointAttestation: string }>> = {
  PHI: { localOnly: false, endpointAttestation: 'baa' },
  PCI: { localOnly: false, endpointAttestation: 'pci_dss' },
  CUI: { localOnly: false, endpointAttestation: 'fedramp_moderate' },
  EAR: { localOnly: false, endpointAttestation: 'us_persons_only' },
  ITAR: { localOnly: true, endpointAttestation: 'never' },
  USML: { localOnly: true, endpointAttestation: 'never' },
}

export type AutonomyTier = 'A1' | 'A2' | 'A3' | 'A4' | 'A5'
export const AUTONOMY_TIERS: Readonly<Record<AutonomyTier, string>> = {
  A1: 'read-only',
  A2: 'read + local draft (no external side effects)',
  A3: 'reversible external writes inside the tenant',
  A4: 'irreversible or cross-tenant external writes',
  A5: 'self-modifying (policy, MCP config, skills): never autonomous',
}

/** Verbs whose effect leaves the session: draft freely, commit only after step-up. */
export const DRAFT_VS_COMMIT: Readonly<{ draft: readonly string[]; commit: readonly string[] }> = {
  draft: ['draft', 'preview', 'plan', 'read', 'list', 'search'],
  commit: ['commit', 'submit', 'transfer', 'publish', 'send', 'delete', 'merge', 'deploy'],
}

export interface ToolPin {
  tier: AutonomyTier
  args_schema_sha256: string
  recipients: string[]
}

/** Digest a JSON Schema the way pins record it. */
export async function argsSchemaDigest(schema: unknown): Promise<string> {
  return sha256Hex(canonicalStringify(schema))
}

// ---------------------------------------------------------------- SSRF

export interface SsrfTargetFacts {
  host: string
  port: number | null
  /** The PEP resolved the name and every address was public (not RFC 1918/6598/loopback/link-local). */
  resolved_public: boolean
}

/** Splits a URL into the facts ssrf_decision reads. `resolvedPublic` comes from the PEP's resolver. */
export function ssrfTarget(url: string, resolvedPublic: boolean): SsrfTargetFacts | null {
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return null
  }
  const host = u.hostname.toLowerCase().replace(/\.$/, '')
  const port = u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : u.protocol === 'http:' ? 80 : null
  return { host, port, resolved_public: resolvedPublic }
}

// ---------------------------------------------------------------- pre-flight + escalation

export type PreflightVerdict = 'ALLOW' | 'ESCALATE' | 'QUARANTINE'

export const ESCALATION_BRIEF_PREDICATE = 'https://airlock.dev/attestation/escalation-brief/v1'

export interface SignedEscalationBrief {
  v: 1
  /** Rego rule / reason code that stopped the call. */
  rule_id: string
  verdict: PreflightVerdict
  confidence: number
  /** Taint lineage with source identifiers replaced by their SHA-256. */
  redacted_lineage: { origin: string; source_sha256: string }[]
  /** The pending tools/call, with argument values hashed; only names and the diff are clear. */
  pending_call: { tool: string; verb: string; arg_names: string[]; args_sha256: string }
  diff: { field: string; before_sha256: string | null; after_sha256: string | null }[]
  issued_at: string
}

export async function buildEscalationBrief(input: {
  ruleId: string
  verdict: PreflightVerdict
  confidence: number
  lineage: { origin: string; source: string }[]
  tool: string
  verb: string
  args: Record<string, unknown>
  diff?: { field: string; before: unknown; after: unknown }[]
  issuedAt?: string
}): Promise<SignedEscalationBrief> {
  const h = async (v: unknown) => (v === undefined ? null : sha256Hex(canonicalStringify(v)))
  return {
    v: 1,
    rule_id: input.ruleId,
    verdict: input.verdict,
    confidence: input.confidence,
    redacted_lineage: await Promise.all(input.lineage.map(async (l) => ({ origin: l.origin, source_sha256: await sha256Hex(l.source) }))),
    pending_call: { tool: input.tool, verb: input.verb, arg_names: Object.keys(input.args).sort(), args_sha256: await sha256Hex(canonicalStringify(input.args)) },
    diff: await Promise.all((input.diff ?? []).map(async (d) => ({ field: d.field, before_sha256: await h(d.before), after_sha256: await h(d.after) }))),
    issued_at: input.issuedAt ?? new Date().toISOString(),
  }
}

export async function signEscalationBrief(brief: SignedEscalationBrief, signer: SigningIdentity, options: DsseSignOptions = {}): Promise<DsseEnvelope> {
  const digest = await sha256Hex(canonicalStringify(brief))
  return signStatement(intotoStatement([{ name: `escalation:${brief.rule_id}`, digest: { sha256: digest } }], ESCALATION_BRIEF_PREDICATE, brief), signer, options)
}

export async function verifyEscalationBrief(envelope: DsseEnvelope, trusted: ReadonlyMap<string, DsseTrustedKey>, pq?: PqVerifier): Promise<SignedEscalationBrief | null> {
  const v = await verifyStatement<SignedEscalationBrief>(envelope, trusted, { predicateType: ESCALATION_BRIEF_PREDICATE, ...(pq ? { pq } : {}) })
  if (!v.ok) return null
  const digest = await sha256Hex(canonicalStringify(v.statement.predicate))
  return v.statement.subject.some((s) => s.digest.sha256 === digest) ? v.statement.predicate : null
}

/** The 401/MCP challenge body that carries a brief (JSON-RPC error data, -32001). */
export function escalationChallenge(envelope: DsseEnvelope, nonce: string): { code: -32001; message: string; data: { airlock: { status: 'CHALLENGE_REQUIRED'; nonce: string; escalation_brief: DsseEnvelope } } } {
  return { code: -32001, message: 'Airlock: escalation required', data: { airlock: { status: 'CHALLENGE_REQUIRED', nonce, escalation_brief: envelope } } }
}

// ---------------------------------------------------------------- CycloneDX ML-BOM

export interface CycloneDxComponent {
  type: 'machine-learning-model' | 'library' | 'application' | 'data'
  name: string
  purl: string
  hashes?: { alg: 'SHA-256'; content: string }[]
  /** ISO date the artifact was first published. */
  published?: string
  signature?: unknown
}

export interface CycloneDxMlbomManifest {
  bomFormat: 'CycloneDX'
  specVersion: string
  components: CycloneDxComponent[]
  vulnerabilities?: { affects: { ref: string }[]; analysis?: { state: string } }[]
}

export interface MlbomComponentFacts {
  kind: 'model' | 'other'
  purl: string
  sha256: string | null
  digest_verified: boolean
  signed: boolean
  age_days: number | null
  vex_state: string
}

/**
 * Turns a CycloneDX ML-BOM into the facts mlbom_decision reads.
 * `verifiedDigests` (purl -> sha256 the host computed over the bytes it holds)
 * and `signatureOk` come from the PEP.
 */
export function mlbomWireInput(
  bom: CycloneDxMlbomManifest,
  facts: { now: Date; verifiedDigests: ReadonlyMap<string, string>; signatureOk: (c: CycloneDxComponent) => boolean },
): { mlbom: { bomFormat: string; components: MlbomComponentFacts[] } } {
  const vex = new Map<string, string>()
  for (const v of bom.vulnerabilities ?? []) for (const a of v.affects ?? []) vex.set(a.ref, v.analysis?.state ?? 'in_triage')
  return {
    mlbom: {
      bomFormat: bom.bomFormat,
      components: bom.components.map((c) => {
        const sha = c.hashes?.find((x) => x.alg === 'SHA-256')?.content.toLowerCase() ?? null
        const pub = c.published ? Date.parse(c.published) : NaN
        return {
          kind: c.type === 'machine-learning-model' ? 'model' : 'other',
          purl: c.purl,
          sha256: sha,
          digest_verified: sha !== null && facts.verifiedDigests.get(c.purl) === sha,
          signed: facts.signatureOk(c),
          age_days: Number.isFinite(pub) ? Math.floor((facts.now.getTime() - pub) / 86_400_000) : null,
          vex_state: vex.get(c.purl) ?? 'none',
        }
      }),
    },
  }
}
