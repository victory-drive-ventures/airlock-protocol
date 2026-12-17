// SPDX-License-Identifier: Apache-2.0
// airlock-protocol/wire -- AIRLOCK-WIRE-v2.3 execution integrity (Apache-2.0).
//
// See ../../AIRLOCK-WIRE-v2.md §9. Wire shapes for the decisions in
// policies/primitives/airlock_execution.rego, plus the PEP-side helpers that
// turn raw requests into the facts Rego receives:
//
//   idempotencyKey / idempotencyFacts   deterministic per-step keys (§9.1)
//   iterationFacts / checkpointDigest   bounded loops, Continue-As-New (§9.2)
//   BoundedRetrievalEnvelope            query-bounded plain-text highlights (§9.3)
//   CitedToolOutput / citationFacts     field-level provenance (§9.4)
//   impactFacts                         transitive blast-radius gate input (§9.5)
//
// No I/O and no model calls; the host PEP supplies stores and analyzers.

import { canonicalStringify, sha256Hex } from '@airlock/tarmac'

// ---------------------------------------------------------------- §9.1 idempotency

/** Execution fields carried in `params._meta.airlock.execution` of a Jetway tools/call. */
export interface ExecutionMeta {
  idempotency_key: string
  session_id: string
  step_index: number
  iteration_count: number
  checkpoint_epoch: number
}

/** SHA-256 over the canonical (session, step, tool, arguments). Same inputs, same key, on every host. */
export async function idempotencyKey(sessionId: string, stepIndex: number, tool: string, args: unknown): Promise<string> {
  if (!sessionId || !Number.isInteger(stepIndex) || stepIndex < 0 || !tool) throw new Error('idempotencyKey: session, non-negative integer step and tool are required')
  return sha256Hex(canonicalStringify({ v: 1, session_id: sessionId, step_index: stepIndex, tool, args: args ?? null }))
}

/** The ExecutionMeta of a tools/call, or null when absent or malformed. */
export function readExecutionMeta(params: unknown): ExecutionMeta | null {
  const m = (params as { _meta?: { airlock?: { execution?: unknown } } } | null)?._meta?.airlock?.execution
  if (!m || typeof m !== 'object') return null
  const e = m as Record<string, unknown>
  const nat = (v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 0
  if (typeof e.idempotency_key !== 'string' || typeof e.session_id !== 'string' || !nat(e.step_index) || !nat(e.iteration_count) || !nat(e.checkpoint_epoch)) return null
  return { idempotency_key: e.idempotency_key, session_id: e.session_id, step_index: e.step_index as number, iteration_count: e.iteration_count as number, checkpoint_epoch: e.checkpoint_epoch as number }
}

export interface IdempotencyRecord {
  receipt_rid: string
  mutating: boolean
  at: string
}

/** Keys the PEP has executed, with the receipt each produced. Back it with a durable log in production. */
export class IdempotencyRegistry {
  readonly #seen = new Map<string, IdempotencyRecord>()
  get(key: string): IdempotencyRecord | undefined {
    return this.#seen.get(key)
  }
  /** Records the first execution; a second record of the same key is refused. */
  record(key: string, rec: IdempotencyRecord): void {
    if (this.#seen.has(key)) throw new Error('idempotency key already recorded')
    this.#seen.set(key, rec)
  }
  get size(): number {
    return this.#seen.size
  }
}

/** Facts for idempotency_decision; `original` is the receipt to return for a duplicate. */
export async function idempotencyFacts(meta: ExecutionMeta | null, tool: string, args: unknown, registry: IdempotencyRegistry, mutating: boolean) {
  if (!meta) return { facts: { idempotency: { key: '', recomputed_match: false, seen: false, mutating } }, original: null }
  const expected = await idempotencyKey(meta.session_id, meta.step_index, tool, args)
  const prior = registry.get(meta.idempotency_key) ?? null
  return {
    facts: { idempotency: { key: meta.idempotency_key, recomputed_match: expected === meta.idempotency_key, seen: prior !== null, mutating } },
    original: prior,
  }
}

// ---------------------------------------------------------------- §9.2 bounded loops

/** What a Continue-As-New checkpoint commits to: the next epoch starts from this state only. */
export interface ContinueAsNewCheckpoint {
  v: 1
  session_id: string
  from_epoch: number
  to_epoch: number
  /** SHA-256 of the canonical carried state (never the state itself). */
  carried_state_sha256: string
  /** rid of the last receipt of the closed epoch. */
  last_receipt_rid: string
}

export async function checkpointDigest(cp: ContinueAsNewCheckpoint): Promise<string> {
  if (cp.to_epoch !== cp.from_epoch + 1) throw new Error('checkpoint must advance exactly one epoch')
  return sha256Hex(canonicalStringify(cp))
}

export function iterationFacts(meta: ExecutionMeta | null, session: { checkpoint_epoch: number }, opts: { checkpointVerified?: boolean; maxIterations?: number } = {}) {
  return {
    loop: meta ? { iteration_count: meta.iteration_count, checkpoint_epoch: meta.checkpoint_epoch } : {},
    session: { checkpoint_epoch: session.checkpoint_epoch },
    checkpoint: { verified: opts.checkpointVerified === true },
    ...(opts.maxIterations !== undefined ? { limits: { max_iterations: opts.maxIterations } } : {}),
  }
}

// ---------------------------------------------------------------- §9.3 bounded retrieval

export type RetrievalContentType = 'text/plain' | 'text/markdown'

export interface RetrievalHighlight {
  text: string
  /** SHA-256 of `text`; citations point at this. */
  sha256: string
}

/** External content as it may enter a context window: query-bounded plain-text highlights only. */
export interface BoundedRetrievalEnvelope {
  v: 1
  query: string
  query_sha256: string
  source: { url: string; domain: string }
  content_type: RetrievalContentType
  retrieved_at: string
  highlights: RetrievalHighlight[]
}

/** Markup or script that must have been stripped before content reaches an envelope. */
export const ACTIVE_MARKUP = /<\s*\/?\s*[a-z!][^>]*>|javascript\s*:|\bon[a-z]+\s*=\s*["']|&lt;\s*script/i

const queryTerms = (q: string) => [...new Set(q.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter((t) => t.length >= 3))]

export async function buildRetrievalEnvelope(query: string, url: string, highlights: string[], contentType: RetrievalContentType = 'text/plain', retrievedAt = new Date().toISOString()): Promise<BoundedRetrievalEnvelope> {
  const u = new URL(url)
  if (u.protocol !== 'https:') throw new Error('retrieval sources must be https')
  return {
    v: 1,
    query,
    query_sha256: await sha256Hex(query),
    source: { url: u.toString(), domain: u.hostname.toLowerCase() },
    content_type: contentType,
    retrieved_at: retrievedAt,
    highlights: await Promise.all(highlights.map(async (text) => ({ text, sha256: await sha256Hex(text) }))),
  }
}

/** Facts for retrieval_decision. A highlight is query-bound when it contains a query term (3+ chars). */
export async function retrievalFacts(env: BoundedRetrievalEnvelope, opts: { allowedDomains: readonly string[]; maxHighlights?: number; maxChars?: number }) {
  const terms = queryTerms(env.query)
  const hashesOk = (await Promise.all(env.highlights.map(async (h) => (await sha256Hex(h.text)) === h.sha256))).every(Boolean) && (await sha256Hex(env.query)) === env.query_sha256
  const bound = terms.length > 0 && env.highlights.length > 0 && env.highlights.every((h) => terms.some((t) => h.text.toLowerCase().includes(t)))
  return {
    allowed_domains: [...opts.allowedDomains],
    retrieval: {
      domain: env.source.domain,
      content_type: env.content_type,
      markup_detected: env.highlights.some((h) => ACTIVE_MARKUP.test(h.text)),
      query_bound: bound && hashesOk,
      highlight_count: env.highlights.length,
      total_chars: env.highlights.reduce((n, h) => n + h.text.length, 0),
    },
    limits: { ...(opts.maxHighlights ? { max_highlights: opts.maxHighlights } : {}), ...(opts.maxChars ? { max_chars: opts.maxChars } : {}) },
  }
}

// ---------------------------------------------------------------- §9.4 field-level citations

export interface FieldCitation {
  source_url: string
  /** SHA-256 of the highlight the value came from. */
  quote_sha256: string
}

/** A structured tool output whose every leaf field cites an admitted retrieval (keys are JSON Pointers). */
export interface CitedToolOutput<T = unknown> {
  fields: T
  citations: Record<string, FieldCitation>
}

/** JSON Pointers (RFC 6901) of every leaf value. */
export function leafPointers(value: unknown, base = ''): string[] {
  if (value !== null && typeof value === 'object') {
    const entries = Array.isArray(value) ? value.map((v, i) => [String(i), v] as const) : Object.entries(value)
    if (entries.length === 0) return []
    return entries.flatMap(([k, v]) => leafPointers(v, `${base}/${k.replace(/~/g, '~0').replace(/\//g, '~1')}`))
  }
  return [base]
}

export function citationFacts(output: CitedToolOutput, admitted: readonly BoundedRetrievalEnvelope[]) {
  const leaves = leafPointers(output.fields)
  const bySource = new Map(admitted.map((e) => [e.source.url, new Set(e.highlights.map((h) => h.sha256))]))
  const cited = Object.entries(output.citations)
  return {
    citations: {
      field_count: leaves.length,
      uncited_fields: leaves.filter((p) => !output.citations[p]),
      unknown_sources: [...new Set(cited.filter(([, c]) => !bySource.has(c.source_url)).map(([, c]) => c.source_url))],
      quotes_verified: cited.every(([, c]) => bySource.get(c.source_url)?.has(c.quote_sha256) === true),
    },
  }
}

// ---------------------------------------------------------------- §9.5 transitive impact

export type ImpactMarking = 'PCI' | 'HIPAA' | 'PHI' | 'CUI' | 'ITAR' | 'USML' | 'EAR' | 'NONE'

/** What a static blast-radius analyzer hands the PEP for one proposed edit. */
export interface BlastRadiusReport {
  edited_paths: string[]
  impacted_markings: ImpactMarking[]
  /** Shortest dependency path from an edited file to each restricted file. */
  paths: { from: string; to: string; marking: ImpactMarking; hops: string[] }[]
  graph_sha256: string
  /** Revision the dependency graph was built from. */
  revision: string
}

export function impactFacts(report: BlastRadiusReport | null, headRevision: string, actor: { usPersonAttested?: boolean } = {}, stepUp?: { verified: boolean; authenticatorAttachment: 'platform' | 'cross-platform'; userVerified: boolean }) {
  return {
    impact: report ? { impacted_markings: [...report.impacted_markings], graph_current: report.revision === headRevision } : {},
    actor: { us_person_attested: actor.usPersonAttested === true },
    ...(stepUp ? { step_up: { verified: stepUp.verified, authenticator_attachment: stepUp.authenticatorAttachment, user_verified: stepUp.userVerified } } : {}),
  }
}
