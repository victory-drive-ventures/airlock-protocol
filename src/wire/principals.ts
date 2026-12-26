// SPDX-License-Identifier: Apache-2.0
// airlock-protocol/wire -- AIRLOCK-WIRE-v2.4 multi-principal governance (Apache-2.0).
//
// See ../../AIRLOCK-WIRE-v2.md §10. PEP-side halves of the decisions in
// policies/primitives/airlock_principals.rego:
//
//   CascadingPolicyResolver   org -> dept -> team layers + principal grants,
//                             with directory-sync hooks (§10.1)
//   PrincipalGrantEnvelope    DSSE-signed peer grants, view | interact (§10.1)
//   TaintPropagationGraph     high-watermark taint across agents, shared
//                             workspaces and clipboard; declassification
//                             receipts (§10.2)
//   inferToolCapabilities     deterministic lexical tool inspection (§10.3)
//   adaptiveRiskScore         risk-scaled dwell time on escalation briefs (§10.4)
//   VelocityWindow / sanctions lists                                   (§10.5)
//   hybrid post-quantum profile, WebAuthn PRF custody, HSM hooks and
//   dual-signed escrow dispute receipts                                (§10.6)
//
// Mechanisms come from @airlock/tarmac. No I/O, no model calls: identity
// providers, HR systems and HSMs are host adapters. ML-DSA comes from the
// runtime's WebCrypto, or from a host adapter where it has none.

import {
  canonicalStringify,
  intotoStatement,
  sha256Hex,
  signStatement,
  verifyStatement,
  type DsseAlg,
  type DsseEnvelope,
  type DsseTrustedKey,
  type InTotoStatement,
  type PolicyProvider,
  type PqSigner,
  type PqVerifier,
  type SigningIdentity,
} from '@airlock/tarmac'
import { webCryptoPqVerifier } from '@airlock/tarmac/internal/cove'
import type { DataMarking } from './governance'
import type { IdentityProofClaim } from './identity'

export const WIRE_V2_4 = 'AIRLOCK-WIRE-v2.4'
export const PRINCIPAL_GRANT_PREDICATE = 'https://airlock.dev/attestation/principal-grant/v1'
export const DECLASSIFICATION_PREDICATE = 'https://airlock.dev/attestation/declassification/v1'
export const SANCTIONS_LIST_PREDICATE = 'https://airlock.dev/attestation/sanctions-list/v1'
export const ESCROW_DISPUTE_PREDICATE = 'https://airlock.dev/attestation/escrow-dispute/v1'

type Marking = Exclude<DataMarking, 'NONE'>
export const TAINT_MARKINGS: readonly Marking[] = ['PHI', 'PCI', 'CUI', 'ITAR', 'USML', 'EAR']

type Decision = { allow: boolean; status: string; reason_code: string; reason?: string; blast_radius?: string }

/** Verifies the payload digest is one of the statement's subjects (same rule as escalation briefs). */
async function verifyBound<P>(envelope: DsseEnvelope, trusted: ReadonlyMap<string, DsseTrustedKey>, predicateType: string, pq?: PqVerifier): Promise<{ keyid: string; predicate: P } | null> {
  const v = await verifyStatement<P>(envelope, trusted, { predicateType, ...(pq ? { pq } : {}) })
  if (!v.ok) return null
  const digest = await sha256Hex(canonicalStringify(v.statement.predicate))
  return v.statement.subject.some((s) => s.digest.sha256 === digest) ? { keyid: v.keyid, predicate: v.statement.predicate } : null
}

async function signBound<P>(name: string, predicateType: string, predicate: P, signer: SigningIdentity, options: { alg?: DsseAlg; pq?: PqSigner } = {}): Promise<DsseEnvelope> {
  const digest = await sha256Hex(canonicalStringify(predicate))
  const statement: InTotoStatement<P> = intotoStatement([{ name, digest: { sha256: digest } }], predicateType, predicate)
  return signStatement(statement, signer, { ...(options.alg ? { alg: options.alg } : {}), ...(options.pq ? { pq: options.pq } : {}) })
}

// ---------------------------------------------------------------- §10.1 principal grants

export type GrantMode = 'view' | 'interact'

/** A scoped, peer-to-peer capability grant: one grantor, one grantee, one resource. */
export interface PrincipalGrant {
  v: 1
  grant_id: string
  grantor: string
  grantee: string
  /** Opaque resource URI, e.g. `surface:chat/channel/42` or `surface:doc/abc`. */
  resource: string
  mode: GrantMode
  /** The grantor's own cascade path, org first: a grant never outlives its grantor's place. */
  cascade_path: string[]
  not_before: number
  not_after: number
  /** WebAuthn credential id (base64url) of the hardware key that approved the grant. */
  webauthn_credential_id: string | null
  /** v2.6: the grantor's identity proof, bound to webauthn_credential_id (see identity.ts). */
  identity_proof?: IdentityProofClaim
}

export type PrincipalGrantEnvelope = DsseEnvelope

const MAX_GRANT_TTL_SEC = 30 * 24 * 3600

export function buildPrincipalGrant(g: Omit<PrincipalGrant, 'v' | 'webauthn_credential_id'> & { webauthn_credential_id?: string | null }): PrincipalGrant {
  if (!g.grant_id || !g.grantor || !g.grantee || !g.resource) throw new Error('grant: id, grantor, grantee and resource are required')
  if (g.grantor === g.grantee) throw new Error('grant: a principal cannot grant to itself')
  if (g.mode !== 'view' && g.mode !== 'interact') throw new Error('grant: mode must be view or interact')
  if (/[*?]/.test(g.resource)) throw new Error('grant: wildcard resources are not grantable')
  if (!Number.isInteger(g.not_before) || !Number.isInteger(g.not_after) || g.not_after <= g.not_before) throw new Error('grant: window must be integer seconds, not_after > not_before')
  if (g.not_after - g.not_before > MAX_GRANT_TTL_SEC) throw new Error('grant: window exceeds 30 days')
  if (g.cascade_path.length === 0) throw new Error('grant: grantor cascade path is required')
  return { v: 1, ...g, cascade_path: [...g.cascade_path], webauthn_credential_id: g.webauthn_credential_id ?? null }
}

export function signPrincipalGrant(grant: PrincipalGrant, grantor: SigningIdentity): Promise<PrincipalGrantEnvelope> {
  return signBound(`principal-grant:${grant.grant_id}`, PRINCIPAL_GRANT_PREDICATE, grant, grantor)
}

/** Facts for `cascade_decision`'s `grant` object. */
export interface GrantFacts {
  present: boolean
  verified: boolean
  revoked: boolean
  in_window: boolean
  subject_matches: boolean
  mode: GrantMode | null
  /**
   * Who the grant is from and to, taken from the signed grant and only when its signature
   * verified (null otherwise). `cascade_decision` ignores them; a composing policy uses them
   * to bind other stages (the lease holder, the identity proof) to this grant.
   */
  grantee: string | null
  grantor: string | null
}

export const NO_GRANT: GrantFacts = { present: false, verified: false, revoked: true, in_window: false, subject_matches: false, mode: null, grantee: null, grantor: null }

/**
 * Verifies a grant envelope. `grantorKeys` resolves the grantor principal to the
 * key that must have signed it, so a grant signed by anyone else is unverified.
 */
export async function principalGrantFacts(
  envelope: PrincipalGrantEnvelope | null,
  ctx: {
    trusted: ReadonlyMap<string, DsseTrustedKey>
    grantorKid: (principal: string) => string | null
    principal: string
    resource: string
    nowSec: number
    isRevoked: (grant: PrincipalGrant) => boolean
  },
): Promise<GrantFacts & { grant: PrincipalGrant | null }> {
  if (!envelope) return { ...NO_GRANT, grant: null }
  const v = await verifyBound<PrincipalGrant>(envelope, ctx.trusted, PRINCIPAL_GRANT_PREDICATE)
  if (!v || v.predicate.v !== 1) return { ...NO_GRANT, present: true, grant: null }
  const g = v.predicate
  const signedByGrantor = ctx.grantorKid(g.grantor) === v.keyid
  return {
    present: true,
    verified: signedByGrantor,
    revoked: ctx.isRevoked(g),
    in_window: ctx.nowSec >= g.not_before && ctx.nowSec < g.not_after,
    subject_matches: g.grantee === ctx.principal && g.resource === ctx.resource,
    mode: g.mode === 'view' || g.mode === 'interact' ? g.mode : null,
    grantee: signedByGrantor && typeof g.grantee === 'string' ? g.grantee : null,
    grantor: signedByGrantor && typeof g.grantor === 'string' ? g.grantor : null,
    grant: g,
  }
}

// ---------------------------------------------------------------- §10.1 cascade + directory sync

export type CascadeLayer = 'org' | 'dept' | 'team'
export const CASCADE_LAYERS: readonly CascadeLayer[] = ['org', 'dept', 'team']
export type LayerStatus = 'ALLOW' | 'DENY' | 'CHALLENGE' | 'ABSTAIN'

export interface DirectoryEntry {
  principal: string
  org: string
  dept: string | null
  team: string | null
  active: boolean
}

/**
 * A normalized directory event. Hosts translate their identity provider
 * (OIDC/SCIM, an agent-identity registry, an HR system's offboarding feed)
 * into these; Airlock never calls the provider.
 */
export type DirectorySyncEvent =
  | { kind: 'upsert'; source: string; entry: Omit<DirectoryEntry, 'active'>; seq: number }
  | { kind: 'offboard'; source: string; principal: string; seq: number }

export interface LayerVerdict {
  status: LayerStatus
  reason_code?: string
}

/** One layer's policy: the compiled Rego (or a TS mirror) for one org/dept/team node. */
export type LayerPolicy = PolicyProvider<LayerVerdict> | { evaluate(input: unknown): LayerVerdict | undefined }

export interface CascadeInput {
  principal: string
  resource: string
  action: { tool: string; mutating: boolean; [k: string]: unknown }
  grant: PrincipalGrantEnvelope | null
  nowSec: number
}

/**
 * Deterministic cascade resolver. Layers are looked up by the principal's
 * directory placement (org -> dept -> team), each evaluated independently,
 * then combined by `cascade_decision` (compiled Rego) so the combining rule
 * has one implementation. A missing dept/team policy ABSTAINs; a missing org
 * policy leaves `layers.org` absent, which the cascade denies.
 */
export class CascadingPolicyResolver {
  readonly #directory = new Map<string, DirectoryEntry>()
  readonly #policies = new Map<string, LayerPolicy>()
  readonly #revokedGrants = new Set<string>()
  readonly #offboarded = new Set<string>()
  #seq = -1

  readonly #cascade: { evaluate(input: unknown): Decision | undefined }
  readonly #keys: { trusted: ReadonlyMap<string, DsseTrustedKey>; grantorKid: (principal: string) => string | null }

  constructor(
    cascade: { evaluate(input: unknown): Decision | undefined },
    keys: { trusted: ReadonlyMap<string, DsseTrustedKey>; grantorKid: (principal: string) => string | null },
  ) {
    this.#cascade = cascade
    this.#keys = keys
  }

  /** Registers a node policy: `org:<id>`, `dept:<org>/<id>` or `team:<org>/<dept>/<id>`. */
  setPolicy(node: string, policy: LayerPolicy): void {
    if (!/^(org|dept|team):[^\s*]+$/.test(node)) throw new Error(`cascade: bad node id ${node}`)
    this.#policies.set(node, policy)
  }

  /** Applies a directory event. Events are ordered by `seq`; replays and stale events are ignored. */
  applyDirectoryEvent(e: DirectorySyncEvent): boolean {
    if (!Number.isInteger(e.seq) || e.seq <= this.#seq) return false
    this.#seq = e.seq
    if (e.kind === 'upsert') {
      if (this.#offboarded.has(e.entry.principal)) return true
      this.#directory.set(e.entry.principal, { ...e.entry, active: true })
    } else {
      this.#offboarded.add(e.principal)
      const cur = this.#directory.get(e.principal)
      if (cur) this.#directory.set(e.principal, { ...cur, active: false })
    }
    return true
  }

  revokeGrant(grantId: string): void {
    this.#revokedGrants.add(grantId)
  }

  /** The node ids, org first, that govern a principal (empty when unknown or offboarded). */
  pathOf(principal: string): string[] {
    const d = this.#directory.get(principal)
    if (!d || !d.active) return []
    const path = [`org:${d.org}`]
    if (d.dept) path.push(`dept:${d.org}/${d.dept}`)
    if (d.dept && d.team) path.push(`team:${d.org}/${d.dept}/${d.team}`)
    return path
  }

  #isRevoked = (g: PrincipalGrant): boolean => {
    if (this.#revokedGrants.has(g.grant_id) || this.#offboarded.has(g.grantor) || this.#offboarded.has(g.grantee)) return true
    // A grant never outlives its grantor's place: a move out of the cascade path revokes it.
    const now = this.pathOf(g.grantor)
    return now.length === 0 || g.cascade_path.some((n, i) => now[i] !== n)
  }

  /** The facts `cascade_decision` reads, built from the directory, layer policies and grant. */
  async facts(input: CascadeInput): Promise<{ layers: Partial<Record<CascadeLayer, LayerVerdict>>; grant: GrantFacts; action: CascadeInput['action'] }> {
    const layers: Partial<Record<CascadeLayer, LayerVerdict>> = {}
    const path = this.pathOf(input.principal)
    const layerInput = { principal: input.principal, resource: input.resource, action: input.action }
    for (const layer of CASCADE_LAYERS) {
      const node = path.find((n) => n.startsWith(`${layer}:`))
      const policy = node ? this.#policies.get(node) : undefined
      if (!policy) {
        if (layer !== 'org') layers[layer] = { status: 'ABSTAIN' }
        continue
      }
      let v: LayerVerdict | undefined
      try {
        v = policy.evaluate(layerInput) as LayerVerdict | undefined
      } catch {
        v = undefined
      }
      layers[layer] = v && typeof v.status === 'string' ? v : { status: 'DENY', reason_code: `${layer}_policy_error` }
    }
    const g = await principalGrantFacts(input.grant, { ...this.#keys, principal: input.principal, resource: input.resource, nowSec: input.nowSec, isRevoked: this.#isRevoked })
    const { grant: _g, ...grant } = g
    return { layers, grant, action: input.action }
  }

  async resolve(input: CascadeInput): Promise<Decision> {
    const out = this.#cascade.evaluate(await this.facts(input))
    return out ?? { allow: false, status: 'DENY', reason_code: 'policy_no_result' }
  }
}

// ---------------------------------------------------------------- §10.2 taint graph

export type TaintNodeKind = 'agent' | 'workspace' | 'clipboard' | 'message' | 'sink'

interface TaintNode {
  kind: TaintNodeKind
  clearance: Set<Marking>
  taint: Set<Marking>
}

export interface DeclassificationReceipt {
  v: 1
  /** Who signed: a human principal, never an agent. */
  approver: string
  from_node: string
  to_sink: string
  covers: Marking[]
  /** SHA-256 of the exact content being released. */
  content_sha256: string
  justification: string
  issued_at: string
}

/**
 * High-watermark taint across agents, shared workspaces and clipboard. Taint only
 * grows along edges (summaries, messages, file writes, paste); it is cleared
 * only by a human-signed declassification receipt bound to the exact content.
 */
export class TaintPropagationGraph {
  readonly #nodes = new Map<string, TaintNode>()
  readonly #edges = new Map<string, Set<string>>()

  addNode(id: string, kind: TaintNodeKind, clearance: readonly Marking[] = []): void {
    if (this.#nodes.has(id)) throw new Error(`taint: node ${id} exists`)
    for (const m of clearance) if (!TAINT_MARKINGS.includes(m)) throw new Error(`taint: unknown marking ${m}`)
    this.#nodes.set(id, { kind, clearance: new Set(clearance), taint: new Set() })
    this.#edges.set(id, new Set())
  }

  /** Data carrying `markings` entered `id` (e.g. an agent read a PHI record). */
  stamp(id: string, markings: readonly Marking[]): void {
    const n = this.#node(id)
    for (const m of markings) {
      if (!TAINT_MARKINGS.includes(m)) throw new Error(`taint: unknown marking ${m}`)
      n.taint.add(m)
    }
    this.#propagate(id)
  }

  /** `from` handed data to `to` (message, shared OPFS file, clipboard). Persistent: later taint on `from` flows too. */
  connect(from: string, to: string): void {
    this.#node(from)
    this.#node(to)
    this.#edges.get(from)!.add(to)
    this.#propagate(from)
  }

  taintOf(id: string): Marking[] {
    return [...this.#node(id).taint].sort()
  }

  clearanceOf(id: string): Marking[] {
    return [...this.#node(id).clearance].sort()
  }

  /** The `flow` facts for `taint_flow_decision`: may `from` release data to `sink`? */
  flowFacts(from: string, sink: string, declassification: { verified: boolean; covers: Marking[] } | null = null): {
    flow: { source_markings: Marking[]; sink_clearance: Marking[]; declassification: { verified: boolean; covers: Marking[] } }
  } {
    return { flow: { source_markings: this.taintOf(from), sink_clearance: this.clearanceOf(sink), declassification: declassification ?? { verified: false, covers: [] } } }
  }

  #node(id: string): TaintNode {
    const n = this.#nodes.get(id)
    if (!n) throw new Error(`taint: unknown node ${id}`)
    return n
  }

  #propagate(start: string): void {
    const queue = [start]
    while (queue.length) {
      const id = queue.shift()!
      const src = this.#nodes.get(id)!
      for (const to of this.#edges.get(id)!) {
        const dst = this.#nodes.get(to)!
        const before = dst.taint.size
        for (const m of src.taint) dst.taint.add(m)
        if (dst.taint.size !== before) queue.push(to)
      }
    }
  }
}

export function signDeclassification(r: DeclassificationReceipt, approver: SigningIdentity): Promise<DsseEnvelope> {
  if (r.covers.length === 0) throw new Error('declassification: covers nothing')
  if (!/^[0-9a-f]{64}$/.test(r.content_sha256)) throw new Error('declassification: content_sha256 must be SHA-256 hex')
  return signBound(`declassification:${r.from_node}->${r.to_sink}`, DECLASSIFICATION_PREDICATE, r, approver)
}

/**
 * Verifies a declassification receipt for one release. `humanKeys` holds only
 * keys of human approvers (hardware-backed, enrolled out of band); an agent's
 * key is never in it, so an agent cannot declassify for itself.
 */
export async function declassificationFacts(
  envelope: DsseEnvelope | null,
  release: { from: string; sink: string; content: string },
  humanKeys: ReadonlyMap<string, DsseTrustedKey>,
): Promise<{ verified: boolean; covers: Marking[] }> {
  if (!envelope) return { verified: false, covers: [] }
  const v = await verifyBound<DeclassificationReceipt>(envelope, humanKeys, DECLASSIFICATION_PREDICATE)
  if (!v) return { verified: false, covers: [] }
  const r = v.predicate
  const bound = r.from_node === release.from && r.to_sink === release.sink && r.content_sha256 === (await sha256Hex(release.content))
  return bound ? { verified: true, covers: r.covers.filter((m) => TAINT_MARKINGS.includes(m)) } : { verified: false, covers: [] }
}

// ---------------------------------------------------------------- §10.3 tool semantics

export type ToolCapability = 'read' | 'write' | 'delete' | 'exec' | 'payment' | 'credential' | 'egress' | 'admin'

const CAP_LEXICON: ReadonlyArray<[ToolCapability, RegExp]> = [
  ['delete', /\b(delete|remove|drop|purge|destroy|truncate|wipe|erase|rm|unlink|revoke)\b/],
  ['exec', /\b(exec|execute|eval|shell|spawn|run|command|cmd|script|bash|powershell|subprocess)\b/],
  ['payment', /\b(pay|payment|payout|transfer|refund|charge|invoice|wire|amount|iban|routing|swift)\b/],
  ['credential', /\b(token|secret|password|passwd|api_?key|credential|private_?key|oauth|session_?cookie)\b/],
  ['egress', /\b(url|webhook|callback|endpoint|upload|send|email|post|publish|share|recipient|forward)\b/],
  ['admin', /\b(admin|role|permission|grant|acl|policy|sudo|owner|impersonate|invite)\b/],
  ['write', /\b(write|update|set|create|insert|put|patch|modify|edit|save|append|commit|merge)\b/],
]

function words(s: string): string {
  return s
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/[^A-Za-z0-9_]+/g, ' ')
    .replace(/_/g, ' ')
    .toLowerCase()
}

function schemaKeys(schema: unknown, out: string[] = [], depth = 0): string[] {
  if (!schema || typeof schema !== 'object' || depth > 6) return out
  const s = schema as Record<string, unknown>
  const props = s.properties
  if (props && typeof props === 'object') {
    for (const [k, v] of Object.entries(props as Record<string, unknown>)) {
      out.push(k)
      schemaKeys(v, out, depth + 1)
    }
  }
  if (s.items) schemaKeys(s.items, out, depth + 1)
  return out
}

/**
 * Deterministic, lexical inspection of an MCP tool's name and input schema
 * (descriptions are attacker-controlled and ignored). Over-reports by design:
 * a false "delete" costs a step-up, a missed one costs data.
 */
export function inferToolCapabilities(tool: { name: string; inputSchema?: unknown }): ToolCapability[] {
  const text = ` ${words(tool.name)} ${schemaKeys(tool.inputSchema).map(words).join(' ')} `
  const caps = new Set<ToolCapability>()
  for (const [cap, re] of CAP_LEXICON) if (re.test(text)) caps.add(cap)
  if (caps.size === 0) caps.add('read')
  return [...caps].sort()
}

export function toolSemanticsFacts(tool: { name: string; inputSchema?: unknown; annotations?: { readOnlyHint?: boolean } }, declaredEffect: 'read' | 'write' | null = null) {
  return {
    tool: {
      inferred_capabilities: inferToolCapabilities(tool),
      read_only_hint: tool.annotations?.readOnlyHint === true,
      declared_effect: declaredEffect,
    },
  }
}

// ---------------------------------------------------------------- §10.4 adaptive risk + dwell

const BR_WEIGHT = { NONE: 0, LOW: 10, MEDIUM: 30, HIGH: 50, CRITICAL: 70 } as const

/** 0-100. Blast radius dominates; markings, irreversibility, egress and novelty add on. */
export function adaptiveRiskScore(f: { blastRadius: keyof typeof BR_WEIGHT; markings: readonly Marking[]; irreversible: boolean; egress: boolean; firstSeenTool: boolean }): number {
  const base = BR_WEIGHT[f.blastRadius] ?? 70
  const marks = Math.min(20, new Set(f.markings).size * 7)
  return Math.min(100, base + marks + (f.irreversible ? 15 : 0) + (f.egress ? 10 : 0) + (f.firstSeenTool ? 5 : 0))
}

/** Same formula as `required_dwell_ms` in Rego. */
export function requiredDwellMs(risk: number): number {
  return 2000 + risk * 80
}

export function escalationDwellFacts(e: { riskScore: number; briefVerified: boolean; openedAtMs: number; approvedAtMs: number; diffViewed: boolean }) {
  return { escalation: { risk_score: e.riskScore, brief_verified: e.briefVerified, dwell_ms: Math.max(0, Math.floor(e.approvedAtMs - e.openedAtMs)), diff_viewed: e.diffViewed } }
}

// ---------------------------------------------------------------- §10.5 velocity + sanctions

/** Sliding-window counter for one principal/agent; the PEP records only executed actions. */
export class VelocityWindow {
  readonly #events: { at: number; value: number }[] = []
  readonly windowMs: number
  constructor(windowMs = 3_600_000) {
    this.windowMs = windowMs
  }
  record(atMs: number, value = 0): void {
    if (!Number.isFinite(value) || value < 0) throw new Error('velocity: value must be a non-negative number')
    this.#events.push({ at: atMs, value })
  }
  totals(nowMs: number): { actions: number; value: number } {
    while (this.#events.length && this.#events[0]!.at <= nowMs - this.windowMs) this.#events.shift()
    return { actions: this.#events.length, value: Math.ceil(this.#events.reduce((s, e) => s + e.value, 0)) }
  }
}

export interface SanctionsList {
  v: 1
  source: string
  /** ISO 3166-1 alpha-2 jurisdictions under comprehensive sanctions. */
  countries: string[]
  issued_at: string
  next_update: string
}

export function signSanctionsList(list: SanctionsList, publisher: SigningIdentity): Promise<DsseEnvelope> {
  if (!list.countries.every((c) => /^[A-Z]{2}$/.test(c))) throw new Error('sanctions: countries must be ISO alpha-2')
  return signBound(`sanctions-list:${list.source}`, SANCTIONS_LIST_PREDICATE, list, publisher)
}

/** A list is verified only when signed by a pinned publisher and not past `next_update`. */
export async function sanctionsFacts(envelope: DsseEnvelope | null, trusted: ReadonlyMap<string, DsseTrustedKey>, nowIso: string): Promise<{ verified: boolean; countries: string[] }> {
  if (!envelope) return { verified: false, countries: [] }
  const v = await verifyBound<SanctionsList>(envelope, trusted, SANCTIONS_LIST_PREDICATE)
  if (!v || Date.parse(nowIso) >= Date.parse(v.predicate.next_update)) return { verified: false, countries: [] }
  return { verified: true, countries: [...v.predicate.countries] }
}

export function velocityFacts(v: {
  tier: string
  window: { actions: number; value: number }
  counterpartyCountry: string | null
  egressRegion: string | null
  residencyRegions: string[] | null
  sanctions: { verified: boolean; countries: string[] }
}) {
  return {
    velocity: {
      tier: v.tier,
      actions_in_window: v.window.actions,
      value_in_window: v.window.value,
      counterparty_country: v.counterpartyCountry ?? '',
      egress_region: v.egressRegion ?? '',
      ...(v.residencyRegions ? { residency_regions: v.residencyRegions } : {}),
      sanctions: v.sanctions,
    },
  }
}

// ---------------------------------------------------------------- §10.6 hybrid post-quantum, PRF custody, HSM, escrow

export const CNSA_HYBRID_ALG: DsseAlg = 'ES256+ML-DSA-65'
/** FIPS 204 ML-DSA-65 sizes, used to reject malformed keys and signatures before verify. */
export const ML_DSA_65 = { publicKeyBytes: 1952, signatureBytes: 3309 } as const

/** `createMlDsaIdentity` makes the key, `webCryptoPqSigner` signs with it, and `mlDsaRawPublicKey` is what `profileKey` pins. */
export { createMlDsaIdentity, mlDsaRawPublicKey, mlDsaSupported, webCryptoPqSigner, type MlDsaIdentity } from '@airlock/tarmac/internal/cove'
/** Checks ML-DSA-65 with the runtime's WebCrypto (Node 24+). False, so refused, where it has none. */
export const runtimePqVerifier: PqVerifier = strictPqVerifier(webCryptoPqVerifier)

export type ReceiptProfile = 'ES256' | 'CNSA2-HYBRID'

/** Trusted-key pin for a profile: the profile decides the alg, never the envelope. */
export function profileKey(profile: ReceiptProfile, publicKeyJwk: JsonWebKey, pqPublicKeyB64?: string, minRevocationEpoch = 0): DsseTrustedKey {
  if (profile === 'ES256') return { publicKeyJwk, alg: 'ES256', minRevocationEpoch }
  if (!pqPublicKeyB64) throw new Error('cnsa: hybrid profile needs an ML-DSA-65 public key')
  return { publicKeyJwk, alg: CNSA_HYBRID_ALG, minRevocationEpoch, pqPublicKey: pqPublicKeyB64 }
}

/**
 * Wraps a host ML-DSA-65 verifier with FIPS 204 size checks; anything that
 * throws counts as a failed verification. No ML-DSA implementation ships here.
 */
export function strictPqVerifier(inner: PqVerifier): PqVerifier {
  return {
    async verify(publicKey, pae, sig) {
      try {
        const pk = Uint8Array.from(atob(publicKey), (c) => c.charCodeAt(0))
        if (pk.length !== ML_DSA_65.publicKeyBytes || sig.length !== ML_DSA_65.signatureBytes) return false
        return (await inner.verify(publicKey, pae, sig)) === true
      } catch {
        return false
      }
    },
  }
}

/**
 * Derives a non-extractable AES-GCM key-encryption key from a WebAuthn PRF
 * output (the `prf` extension's `results.first`), via HKDF-SHA-256. The PRF
 * output itself never leaves the authenticator ceremony's caller.
 */
export async function deriveCustodyKey(prfOutput: Uint8Array, context: { credentialId: string; purpose: string }): Promise<CryptoKey> {
  if (prfOutput.length < 32) throw new Error('custody: PRF output must be at least 32 bytes')
  const ikm = await crypto.subtle.importKey('raw', prfOutput as Uint8Array<ArrayBuffer>, 'HKDF', false, ['deriveKey'])
  const enc = new TextEncoder()
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(`airlock-custody/v1:${context.credentialId}`), info: enc.encode(context.purpose) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

export interface WrappedSecret {
  v: 1
  credential_id: string
  purpose: string
  iv_b64: string
  ct_b64: string
}

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b))
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))

/** Seals a secret (e.g. ML-DSA-65 secret key bytes) under the PRF-derived KEK; the purpose is bound as AAD. */
export async function wrapUnderPrf(secret: Uint8Array, prfOutput: Uint8Array, credentialId: string, purpose: string): Promise<WrappedSecret> {
  const kek = await deriveCustodyKey(prfOutput, { credentialId, purpose })
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(`${credentialId}|${purpose}`) }, kek, secret as Uint8Array<ArrayBuffer>))
  return { v: 1, credential_id: credentialId, purpose, iv_b64: b64(iv), ct_b64: b64(ct) }
}

/** Opens a wrapped secret; throws on a different authenticator, credential or purpose. */
export async function unwrapUnderPrf(w: WrappedSecret, prfOutput: Uint8Array): Promise<Uint8Array> {
  const kek = await deriveCustodyKey(prfOutput, { credentialId: w.credential_id, purpose: w.purpose })
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(w.iv_b64), additionalData: new TextEncoder().encode(`${w.credential_id}|${w.purpose}`) }, kek, unb64(w.ct_b64))
  return new Uint8Array(pt)
}

/** Host hook for an external HSM / key-management attestation (vendor-specific; Airlock only binds it). */
export interface HsmAttestationVerifier {
  /** True when `quote` attests that the key with this JWK thumbprint lives in an HSM, fresh for `nonce`. */
  verify(quote: Uint8Array, keyThumbprint: string, nonce: string): Promise<boolean>
}

export async function hsmKeyFacts(verifier: HsmAttestationVerifier | null, quote: Uint8Array | null, keyThumbprint: string, nonce: string): Promise<{ hsm_attested: boolean }> {
  if (!verifier || !quote) return { hsm_attested: false }
  try {
    return { hsm_attested: (await verifier.verify(quote, keyThumbprint, nonce)) === true }
  } catch {
    return { hsm_attested: false }
  }
}

export interface EscrowDispute {
  v: 1
  escrow_id: string
  /** The disputed receipt(s), by rid. */
  receipt_rids: string[]
  claim: string
  resolution: 'release' | 'refund' | 'split' | 'arbitration'
  amount_minor: number
  currency: string
  issued_at: string
}

/** Both parties sign the same statement; the envelope carries two signatures. */
export async function dualSignEscrowDispute(d: EscrowDispute, buyer: SigningIdentity, vendor: SigningIdentity, options: { alg?: DsseAlg; buyerPq?: PqSigner; vendorPq?: PqSigner } = {}): Promise<DsseEnvelope> {
  if (buyer.kid === vendor.kid) throw new Error('escrow: buyer and vendor keys must differ')
  if (!Number.isInteger(d.amount_minor) || d.amount_minor < 0 || !/^[A-Z]{3}$/.test(d.currency)) throw new Error('escrow: amount must be non-negative minor units, currency ISO 4217')
  const name = `escrow-dispute:${d.escrow_id}`
  const a = await signBound(name, ESCROW_DISPUTE_PREDICATE, d, buyer, { ...(options.alg ? { alg: options.alg } : {}), ...(options.buyerPq ? { pq: options.buyerPq } : {}) })
  const b = await signBound(name, ESCROW_DISPUTE_PREDICATE, d, vendor, { ...(options.alg ? { alg: options.alg } : {}), ...(options.vendorPq ? { pq: options.vendorPq } : {}) })
  if (a.payload !== b.payload) throw new Error('escrow: parties signed different payloads')
  return { ...a, signatures: [...a.signatures, ...b.signatures] }
}

/** Valid only when the buyer's pinned key AND the vendor's pinned key both verify the same payload. */
export async function verifyEscrowDispute(envelope: DsseEnvelope, buyerKeys: ReadonlyMap<string, DsseTrustedKey>, vendorKeys: ReadonlyMap<string, DsseTrustedKey>, pq?: PqVerifier): Promise<EscrowDispute | null> {
  for (const k of buyerKeys.keys()) if (vendorKeys.has(k)) return null
  const a = await verifyBound<EscrowDispute>(envelope, buyerKeys, ESCROW_DISPUTE_PREDICATE, pq)
  const b = await verifyBound<EscrowDispute>(envelope, vendorKeys, ESCROW_DISPUTE_PREDICATE, pq)
  return a && b && a.keyid !== b.keyid ? a.predicate : null
}
